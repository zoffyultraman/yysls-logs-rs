//! Live state coordinator connecting `CaptureServiceEvent` -> `SimpleRdpsStream` + `CombatModel`
//! + `BossQiTracker` + `SchoolDisplayFeed` + `BuffMonitor` (`monitor-targets.json` + 30s 四时无常调息)
//! + `BossHpTracker` (Choulingke split + `boss-hp-markers.json`) + legacy-compatible `LedgerWriter`
//! & `IdentityCache` persistence under `%APPDATA%\YyslsLogs\`.

use chrono::Utc;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use yysls_capture::session::{CaptureServiceEvent, CaptureStatusKind, LiveSessionMetadata};
use yysls_config::{MonitorBuffCatalog, OverlayBuffsConfig, OverlaySchoolsCatalog, SchoolPresentation};
use yysls_domain::combat_model::{BossQiTracker, CombatModel, EncounterClock};
use yysls_domain::policy::{
    DomainContext, EncounterDifficultyInfo, format_difficulty_label,
};
use yysls_domain::rdps_stream::{RdpsSnapshot, SimpleRdpsStream};
use yysls_proto::msgpack_rpc::StatisticRpc;
use yysls_proto::streams::{
    BuffEvent, DecodedRpcOutput, EncounterEvent, EncounterIdentityContext, MonitorControlEvent,
};
use yysls_storage::session_store::{
    IdentityCache, IdentityRecord, LedgerWriter, atomic_write_json, portable_logs_dir,
};
use yysls_types::ActorId;

/// Persisted monitor target entry matching `monitor-targets.json` (schemaVersion 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorTargetItem {
    pub key: String,
    pub target: String, // "self" | "boss"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MonitorTargetsDoc {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    selection: Vec<MonitorTargetItem>,
}

/// Persisted Boss HP threshold marker matching `boss-hp-markers.json` (schemaVersion 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BossHpMarker {
    pub id: String,
    pub percent: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BossHpMarkersDoc {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    markers: Vec<BossHpMarker>,
}

/// Snapshot pushed to `DpsOverlayView`.
#[derive(Debug, Clone)]
pub struct DpsCombatantRow {
    pub rank: usize,
    pub actor_id: Option<ActorId>,
    pub name: String,
    pub school_name: String,
    pub school_rgb: u32,
    pub total_damage: f64,
    pub dps: f64,
    pub rdps: f64,
    pub rdps_delta: f64,
    /// Validated per-actor outgoing Qi damage (`None` when the game protocol provides
    /// no per-source Qi counter — never inferred from `Behit.hurt` or target Qi bar loss).
    pub qi_total: Option<f64>,
    pub qi_dps: Option<f64>,
    pub is_mechanic: bool,
    pub is_self: bool,
}

#[derive(Debug, Clone)]
pub struct ArchivedFightSnapshot {
    pub id: String,
    pub title: String,
    pub difficulty_mode: String,
    pub duration_secs: Option<f64>,
    pub rows: Vec<DpsCombatantRow>,
    pub rdps_status: String,
}

#[derive(Debug, Clone)]
pub struct DpsUiSnapshot {
    pub status_label: String,
    pub status_detail: String,
    pub capture_live: bool,
    pub current: Option<ArchivedFightSnapshot>,
    pub history: Vec<ArchivedFightSnapshot>,
}

/// Snapshot pushed to `BuffOverlayView`.
#[derive(Debug, Clone)]
pub struct ActiveBuffCard {
    pub key: String,
    pub title: String,
    pub detail: String,
    pub remaining_secs: f32,
    pub duration_secs: f32,
    pub stacks: Option<u32>,
    pub accent_rgb: u32,
    pub is_boss: bool,
    pub estimated: bool,
}

#[derive(Debug, Clone)]
pub struct IdentityCandidate {
    pub actor_id: ActorId,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct BuffUiSnapshot {
    pub cards: Vec<ActiveBuffCard>,
    pub selection: Vec<MonitorTargetItem>,
    pub active_self_actor: Option<ActorId>,
    pub identity_candidates: Vec<IdentityCandidate>,
    pub identity_conflict: bool,
}

/// Snapshot pushed to `BossHpOverlayView`.
#[derive(Debug, Clone)]
pub struct BossHpUiSnapshot {
    pub boss_name: String,
    pub has_live_boss: bool,
    pub split_mode: bool,
    pub real_hp: Option<f64>,
    pub real_hp_max: Option<f64>,
    pub real_pct: f32,
    pub real_shield: Option<f64>,
    pub real_shield_max: Option<f64>,
    pub fake_hp: Option<f64>,
    pub fake_hp_max: Option<f64>,
    pub fake_pct: f32,
    pub fake_shield: Option<f64>,
    pub fake_shield_max: Option<f64>,
    pub qi_current: Option<f64>,
    pub qi_weak: bool,
    pub qi_remaining_secs: f32,
    pub qi_extra_secs: f32,
    pub markers: Vec<BossHpMarker>,
}

#[derive(Debug, Clone)]
struct TrackedBuffInstance {
    buff_no: u32,
    target_actor: ActorId,
    source_actor: Option<ActorId>,
    bag: String,
    stacks: Option<u32>,
    duration_secs: f64,
    expires_ms: i64,
    resource_change_success: Option<bool>,
}

#[derive(Debug, Clone)]
struct CooldownEstimateState {
    rule_id: u32,
    actor: ActorId,
    started_ms: i64,
    expires_ms: i64,
    label: String,
    duration_secs: f64,
    last_raw_start_ts: f64,
}

#[derive(Debug, Clone, Default)]
struct ActorHpState {
    hp: Option<f64>,
    hp_max: Option<f64>,
    shield_total: Option<f64>,
    shield_self: Option<f64>,
    shield_max: Option<f64>,
}

impl ActorHpState {
    fn observe_shield(&mut self, attr_name: &str, val: f64) {
        if !val.is_finite() {
            return;
        }
        let clean = val.max(0.0);
        match attr_name {
            "TOTAL_HP_SHIELD" => {
                if clean <= 0.5 {
                    self.shield_total = Some(0.0);
                    self.shield_self = None;
                    self.shield_max = None;
                } else {
                    self.shield_total = Some(clean);
                    if self.shield_self.is_some_and(|s| s > clean) {
                        self.shield_self = Some(clean);
                    }
                    self.shield_max = Some(self.shield_max.unwrap_or(0.0).max(clean));
                }
            }
            "SELF_HP_SHIELD" => {
                if clean <= 0.5 {
                    self.shield_self = Some(0.0);
                    if self.shield_total.unwrap_or(0.0) <= 0.5 {
                        self.shield_max = None;
                    }
                } else {
                    self.shield_self = Some(clean);
                    let cur = self.shield_total.unwrap_or(0.0).max(clean);
                    self.shield_max = Some(self.shield_max.unwrap_or(0.0).max(cur));
                }
            }
            _ => {}
        }
    }

    fn clear_shield(&mut self) {
        self.shield_total = None;
        self.shield_self = None;
        self.shield_max = None;
    }

    fn active_shield(&self) -> (Option<f64>, Option<f64>) {
        let cur = match (self.shield_total, self.shield_self) {
            (Some(t), Some(s)) => t.max(s),
            (Some(t), None) => t,
            (None, Some(s)) => s,
            (None, None) => 0.0,
        };
        if cur > 0.5 {
            let max = self.shield_max.unwrap_or(cur).max(cur);
            (Some(cur), Some(max))
        } else {
            (None, None)
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveBattleLedger {
    id: String,
    path_key: String,
    npc_no: i64,
    start_iso: String,
    start_ms: i64,
    end_iso: Option<String>,
    space_hash: ActorId,
    identity_ctx: Option<EncounterIdentityContext>,
    last_stats_val: Option<Value>,
}

pub struct LiveOverlayEngine {
    data_dir: PathBuf,
    domain: Arc<DomainContext>,
    buff_catalog: Arc<MonitorBuffCatalog>,
    overlay_buffs: OverlayBuffsConfig,
    schools_catalog: OverlaySchoolsCatalog,

    // Status
    status_label: String,
    status_detail: String,
    capture_live: bool,
    session_meta: Option<LiveSessionMetadata>,
    session_capture_dir: Option<PathBuf>,
    ledger: LedgerWriter,
    identity_cache: Option<IdentityCache>,
    live_names: FxHashMap<ActorId, String>,

    // Combat & rDPS
    rdps: SimpleRdpsStream,
    combat: CombatModel,
    last_rdps_snapshot: Option<RdpsSnapshot>,
    current_clock: Option<EncounterClock>,
    current_context: Option<EncounterIdentityContext>,
    battle_active: bool,
    battle_counter: u64,
    active_battle_ledger: Option<ActiveBattleLedger>,
    last_finalized_battle: Option<ActiveBattleLedger>,

    // Per-fight school display (display-only!)
    actor_school_totals: FxHashMap<ActorId, FxHashMap<u32, (SchoolPresentation, f64, u64)>>,
    current_fight_has_xueji: bool,
    archived_fights: Vec<ArchivedFightSnapshot>,

    // Boss HP & Qi
    boss_qi: BossQiTracker,
    actor_hp: FxHashMap<ActorId, ActorHpState>,
    boss_markers: Vec<BossHpMarker>,
    custom_boss_names: FxHashMap<i64, String>,
    last_stat_npc_no: Option<i64>,

    // Buff monitor
    monitor_selection: Vec<MonitorTargetItem>,
    live_buffs: FxHashMap<(ActorId, String), TrackedBuffInstance>,
    cooldown_estimates: FxHashMap<(ActorId, u32), CooldownEstimateState>,
    self_actor_candidates: Vec<ActorId>,
    pinned_self_actor: Option<ActorId>,
}

impl LiveOverlayEngine {
    pub fn new(
        resources_dir: &Path,
        data_dir: PathBuf,
        buff_catalog: Arc<MonitorBuffCatalog>,
    ) -> anyhow::Result<Self> {
        let domain = Arc::new(DomainContext::load(resources_dir)?);
        let overlay_buffs = OverlayBuffsConfig::load(resources_dir).unwrap_or_default();
        let schools_catalog = OverlaySchoolsCatalog::load(resources_dir).unwrap_or_default();
        let boss_markers = read_boss_markers(&data_dir);
        let monitor_selection = read_monitor_selection(&data_dir);
        let custom_boss_names = read_custom_boss_names(&data_dir);
        let live_names = seed_cached_names(&data_dir);
        // Ensure portable `<exe_dir>\logs` exists right away on startup.
        let _ = portable_logs_dir();

        let rdps = SimpleRdpsStream::new(Arc::clone(&domain), None);

        Ok(Self {
            data_dir,
            domain,
            buff_catalog,
            overlay_buffs,
            schools_catalog,
            status_label: "等待游戏启动".to_string(),
            status_detail: "启动《燕云十六声》并进入角色后自动采集".to_string(),
            capture_live: false,
            session_meta: None,
            session_capture_dir: None,
            ledger: LedgerWriter::new(),
            identity_cache: None,
            live_names,
            rdps,
            combat: CombatModel::new(),
            last_rdps_snapshot: None,
            current_clock: None,
            current_context: None,
            battle_active: false,
            battle_counter: 0,
            active_battle_ledger: None,
            last_finalized_battle: None,
            actor_school_totals: FxHashMap::default(),
            current_fight_has_xueji: false,
            archived_fights: Vec::new(),
            boss_qi: BossQiTracker::default(),
            actor_hp: FxHashMap::default(),
            boss_markers,
            custom_boss_names,
            last_stat_npc_no: None,
            monitor_selection,
            live_buffs: FxHashMap::default(),
            cooldown_estimates: FxHashMap::default(),
            self_actor_candidates: Vec::new(),
            pinned_self_actor: None,
        })
    }

    pub fn has_active_countdowns(&self) -> bool {
        self.boss_qi.weak || !self.live_buffs.is_empty() || !self.cooldown_estimates.is_empty()
    }

    pub fn pin_self_actor(&mut self, actor: ActorId) {
        self.pinned_self_actor = Some(actor);
    }

    pub fn set_monitor_selection(&mut self, selection: Vec<MonitorTargetItem>) {
        self.monitor_selection = selection;
        let _ = save_monitor_selection(&self.data_dir, &self.monitor_selection);
    }

    pub fn add_monitor_target(&mut self, key: String, target: &str) {
        let tgt = if target == "boss" { "boss" } else { "self" };
        if self
            .monitor_selection
            .iter()
            .any(|m| m.key == key && m.target == tgt)
        {
            return;
        }
        self.monitor_selection.push(MonitorTargetItem {
            key,
            target: tgt.to_string(),
        });
        let _ = save_monitor_selection(&self.data_dir, &self.monitor_selection);
    }

    pub fn remove_monitor_target(&mut self, key: &str, target: &str) {
        self.monitor_selection
            .retain(|m| !(m.key == key && m.target == target));
        let _ = save_monitor_selection(&self.data_dir, &self.monitor_selection);
    }

    pub fn add_boss_marker(&mut self, percent: f32) {
        if self.boss_markers.len() >= 16 {
            return;
        }
        let clamped = (percent.clamp(0.1, 99.9) * 10.0).round() / 10.0;
        let id = format!(
            "m_{:x}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64 & 0xffff_ffff_ffff
        );
        self.boss_markers.push(BossHpMarker {
            id,
            percent: clamped,
        });
        sort_markers(&mut self.boss_markers);
        let _ = save_boss_markers(&self.data_dir, &self.boss_markers);
    }

    pub fn update_boss_marker(&mut self, id: &str, percent: f32) {
        let clamped = (percent.clamp(0.1, 99.9) * 10.0).round() / 10.0;
        if let Some(m) = self.boss_markers.iter_mut().find(|m| m.id == id) {
            m.percent = clamped;
            sort_markers(&mut self.boss_markers);
            let _ = save_boss_markers(&self.data_dir, &self.boss_markers);
        }
    }

    pub fn remove_boss_marker(&mut self, id: &str) {
        self.boss_markers.retain(|m| m.id != id);
        let _ = save_boss_markers(&self.data_dir, &self.boss_markers);
    }

    pub fn flush_and_close(&mut self) {
        self.archive_current_fight_snapshot(Utc::now().timestamp_millis());
        self.finalize_active_battle_ledger();
        if let Some(ref cache) = self.identity_cache {
            let _ = cache.publish();
        }
        let _ = self.ledger.close();
    }

    pub fn handle_capture_event(&mut self, event: CaptureServiceEvent) {
        match event {
            CaptureServiceEvent::Status(st) => {
                self.status_label = st.message;
                self.status_detail = st.detail;
                self.capture_live = matches!(st.kind, CaptureStatusKind::LiveReady);
            }
            CaptureServiceEvent::SessionStarted(meta) => {
                self.start_new_session(meta);
            }
            CaptureServiceEvent::TransportGap { .. } => {
                self.rdps.mark_gap();
                self.boss_qi.clear_extension_buffs();
                self.live_buffs.clear();
                self.cooldown_estimates.clear();
            }
            CaptureServiceEvent::Decoded {
                ordinal,
                observed_at_ms,
                observed_at_utc,
                output,
            } => {
                self.ingest_decoded(ordinal, observed_at_ms, &observed_at_utc, output);
            }
            CaptureServiceEvent::SessionEnded { .. } => {
                self.capture_live = false;
                self.archive_current_fight_snapshot(Utc::now().timestamp_millis());
                self.finalize_active_battle_ledger();
                if let Some(ref cache) = self.identity_cache {
                    let _ = cache.publish();
                }
                let _ = self.ledger.flush();
            }
        }
    }

    fn start_new_session(&mut self, meta: LiveSessionMetadata) {
        self.archive_current_fight_snapshot(Utc::now().timestamp_millis());
        self.finalize_active_battle_ledger();
        let _ = self.ledger.close();

        let gd_sha = meta.game_data.manifest_sha256.clone();
        self.rdps = SimpleRdpsStream::new(Arc::clone(&self.domain), gd_sha);
        self.live_buffs.clear();
        self.cooldown_estimates.clear();
        self.actor_hp.clear();
        self.boss_qi = BossQiTracker::default();
        self.current_context = None;
        self.battle_active = false;
        self.last_finalized_battle = None;
        self.current_fight_has_xueji = false;
        self.self_actor_candidates.clear();

        // Initialize versioned IdentityCache and recover cached nicknames
        let mut cache = IdentityCache::new(
            self.data_dir.join("identity-cache.json"),
            &meta.client_build_sha256,
        );
        cache.recover(Utc::now().timestamp_millis(), &[], true);
        for rec in cache.names.values() {
            if let Some(aid) = ActorId::from_hex_16(&rec.id_hash) {
                self.live_names.insert(aid, rec.name.clone());
            }
        }
        self.identity_cache = Some(cache);

        // Create session directory inside portable `<exe_dir>\logs\` folder
        let logs_root = portable_logs_dir();
        let stamp = Utc::now()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
            .replace([':', '.'], "-");
        let session_dir = logs_root.join(format!("{stamp}-{}", meta.pid));
        let capture_dir = session_dir.join("capture");
        if fs::create_dir_all(capture_dir.join("battles")).is_ok() {
            let _ = atomic_write_json(
                &capture_dir.join("manifest.json"),
                &json!({
                    "schemaVersion": 1,
                    "sessionId": meta.session_id,
                    "mode": "live",
                    "clientBuildSha256": meta.client_build_sha256,
                    "gameData": meta.game_data,
                    "schemaPreset": meta.schema_preset,
                }),
            );
            self.session_capture_dir = Some(capture_dir);
        }
        self.session_meta = Some(meta);
    }

    fn source_json(&self) -> Value {
        match &self.session_meta {
            Some(m) => json!({
                "sessionId": m.session_id,
                "mode": "live",
                "gameData": m.game_data,
            }),
            None => json!({ "sessionId": "local", "mode": "live" }),
        }
    }

    fn ingest_decoded(
        &mut self,
        ordinal: u64,
        obs_ms: i64,
        obs_iso: &str,
        out: DecodedRpcOutput,
    ) {
        let cap_dir = self.session_capture_dir.clone();
        let src_json = self.source_json();

        // 1. Identities
        let mut names_dirty = false;
        for id_ev in out.identities {
            self.live_names.insert(id_ev.id_hash, id_ev.name.clone());
            if let Some(ref mut cache) = self.identity_cache {
                if cache.observe_live(IdentityRecord {
                    id_hash: id_ev.id_hash.to_hex_16(),
                    name: id_ev.name,
                    name_source: id_ev.name_source,
                    observed_at: obs_iso.to_string(),
                    from_identity_cache: false,
                    identity_recovery: None,
                }) {
                    names_dirty = true;
                }
            }
        }
        if names_dirty {
            if let (Some(dir), Some(cache)) = (&cap_dir, &self.identity_cache) {
                let rows: Vec<&IdentityRecord> = cache.names.values().collect();
                let _ = atomic_write_json(
                    &dir.join("identities.json"),
                    &json!({ "source": src_json, "names": rows }),
                );
                let _ = cache.publish();
            }
        }

        // 2. Attributes (Boss HP + Yellow Shield + rDPS W_DEF / resistances / shields)
        for attr in &out.attribute_events {
            self.rdps.observe_attribute(attr);
            if attr.status == "invalidated" {
                if let Some(actor) = attr.target_actor_hash {
                    let remove_actor = attr.reason.as_deref().is_some_and(|r| {
                        r.starts_with("observed_aoi_") || r.starts_with("guid_rebound")
                    });
                    if remove_actor {
                        self.actor_hp.remove(&actor);
                    } else if let Some(st) = self.actor_hp.get_mut(&actor) {
                        st.clear_shield();
                    }
                } else {
                    for st in self.actor_hp.values_mut() {
                        st.clear_shield();
                    }
                }
            } else if let (Some(actor), Some(attr_name), Some(val)) =
                (attr.target_actor_hash, attr.attribute.as_deref(), attr.value)
            {
                if attr.status == "decoded-observation" && val.is_finite() {
                    if attr_name == "HP" {
                        self.actor_hp.entry(actor).or_default().hp = Some(val);
                    } else if attr_name == "HP_MAX" && val > 0.0 {
                        self.actor_hp.entry(actor).or_default().hp_max = Some(val);
                    } else if matches!(attr_name, "SELF_HP_SHIELD" | "TOTAL_HP_SHIELD") {
                        self.actor_hp
                            .entry(actor)
                            .or_default()
                            .observe_shield(attr_name, val);
                    }
                }
            }
            if let Some(ref dir) = cap_dir {
                let _ = self.ledger.append_json(
                    &dir.join("attribute-events.jsonl"),
                    &json!({
                        "source": src_json,
                        "observedAt": obs_iso,
                        "transportRecordOrdinal": ordinal,
                        "targetActorHash": attr.target_actor_hash,
                        "targetClass": attr.target_class,
                        "attribute": attr.attribute,
                        "initial": attr.initial,
                        "saltGeneration": attr.salt_generation,
                        "saltKnown": attr.salt_known,
                        "status": attr.status,
                        "value": attr.value,
                        "reason": attr.reason,
                    }),
                );
            }
        }

        // 3. Monitor Control Events (identity conflict + buff invalidation + live buff tracking)
        for mev in &out.monitor_events {
            match mev {
                MonitorControlEvent::Identity {
                    target_actor_hash, ..
                } => {
                    if !self.self_actor_candidates.contains(target_actor_hash) {
                        self.self_actor_candidates.push(*target_actor_hash);
                    }
                }
                MonitorControlEvent::Invalidate {
                    target_actor_hash,
                    bag,
                    ..
                } => {
                    let target_actor = *target_actor_hash;
                    self.rdps
                        .observe_monitor_invalidate(target_actor, bag.as_deref(), obs_ms);
                    if target_actor.is_none()
                        || target_actor.is_some_and(|a| self.is_current_boss(a))
                    {
                        self.boss_qi.clear_extension_buffs();
                    }
                    match (target_actor, bag.as_deref()) {
                        (Some(a), Some(bag_name)) => {
                            self.live_buffs
                                .retain(|(actor, _), inst| *actor != a || inst.bag != bag_name);
                        }
                        (Some(a), None) => {
                            self.live_buffs.retain(|(actor, _), _| *actor != a);
                            self.cooldown_estimates.retain(|(actor, _), _| *actor != a);
                        }
                        (None, Some(bag_name)) => {
                            self.live_buffs.retain(|_, inst| inst.bag != bag_name);
                        }
                        (None, None) => {
                            self.live_buffs.clear();
                            self.cooldown_estimates.clear();
                        }
                    }
                }
                MonitorControlEvent::Buff(b) => {
                    self.observe_monitor_buff(b, obs_ms);
                }
            }
        }

        // 4. Buff events (rDPS + Boss Qi extension + direct 血祭 challenge detection + ledger)
        for b in &out.buff_events {
            self.rdps.observe_buff(b, obs_ms);
            if let Some(no) = b.buff_no {
                if self.domain.challenge_buff_ids.contains(&no)
                    && b.kind != "remove_candidate"
                    && !b.kind.contains("clear")
                {
                    self.current_fight_has_xueji = true;
                }
                if matches!(no, 200172 | 200173)
                    && b.target_actor_hash.is_none_or(|a| self.is_current_boss(a))
                {
                    let inst = b.buff_instance_hash.as_deref().unwrap_or("");
                    if b.kind == "remove_candidate" || b.kind.contains("clear") {
                        if inst.is_empty() {
                            self.boss_qi.clear_extension_buffs();
                        } else {
                            self.boss_qi.remove_extension_buff_instance(inst);
                        }
                    } else {
                        let stacks = b.charge_level.unwrap_or(1).clamp(1, u32::MAX as i64) as u32;
                        self.boss_qi.observe_extension_buff_instance(inst, no, stacks);
                    }
                }
            }
            if let Some(ref dir) = cap_dir {
                let _ = self.ledger.append_json(
                    &dir.join("buff-events.jsonl"),
                    &json!({
                        "source": src_json,
                        "observedAt": obs_iso,
                        "transportRecordOrdinal": ordinal,
                        "kind": b.kind,
                        "bag": b.bag,
                        "targetActorHash": b.target_actor_hash,
                        "targetClass": b.target_class,
                        "buffInstanceHash": b.buff_instance_hash,
                        "buffNo": b.buff_no,
                        "level": b.level,
                        "charge_level": b.charge_level,
                        "sourceActorHash": b.source_actor_hash,
                        "duration": b.duration,
                        "durationSeconds": b.duration_seconds,
                        "startTimestampSeconds": b.start_timestamp_seconds,
                        "initial": b.initial,
                        "sourceChanged": b.source_changed,
                        "resourceChangeSuccess": b.resource_change_success,
                    }),
                );
            }
        }

        // 5. Encounter events (Boss battle state + Dungeon completion + Target Qi)
        for ev in &out.encounter_events {
            self.rdps.observe_encounter(ev, obs_iso, obs_ms);
            match ev {
                EncounterEvent::Identity(ctx) => {
                    let prev_space = self.current_context.as_ref().map(|c| c.space_hash);
                    if ctx.space_hash != ActorId(0)
                        && prev_space.is_some_and(|s| s != ctx.space_hash)
                    {
                        self.actor_hp.retain(|actor, _| {
                            ctx.npcs.iter().any(|npc| npc.actor_hash == *actor)
                        });
                    }
                    self.current_context = Some(ctx.clone());
                }
                EncounterEvent::BossBattleState {
                    active,
                    initial,
                    previous_active,
                    state_changed,
                    space_hash,
                    context,
                } => {
                    let prev_space = self.current_context.as_ref().map(|c| c.space_hash);
                    let space_changed = prev_space.is_some_and(|s| s != *space_hash);

                    if *active && !*initial && *previous_active == Some(false) {
                        self.archive_current_fight_snapshot(obs_ms);
                        self.combat.archive();
                        self.finalize_active_battle_ledger();
                        self.current_context = Some(context.clone());
                        self.battle_active = true;
                        self.last_finalized_battle = None;
                        self.actor_school_totals.clear();
                        self.boss_qi = BossQiTracker::default();
                        for st in self.actor_hp.values_mut() {
                            st.clear_shield();
                        }
                        self.last_rdps_snapshot = None;
                        self.current_fight_has_xueji = false;
                        self.last_stat_npc_no = None;
                        self.battle_counter += 1;
                        let sid = self
                            .session_meta
                            .as_ref()
                            .map(|m| m.session_id.as_str())
                            .unwrap_or("local");
                        let bid = format!("{sid}-{:03}", self.battle_counter);
                        self.current_clock = Some(EncounterClock {
                            session_id: sid.to_string(),
                            // Always bind to the first live StatisticRpc of THIS encounter, never
                            // inheriting the previous boss's `npc_no` in multi-boss dungeons!
                            npc_no: 0,
                            start_ms: obs_ms,
                            end_ms: None,
                            space_hash: Some(*space_hash),
                        });
                        self.active_battle_ledger = Some(ActiveBattleLedger {
                            id: bid.clone(),
                            path_key: bid.clone(),
                            npc_no: 0,
                            start_iso: obs_iso.to_string(),
                            start_ms: obs_ms,
                            end_iso: None,
                            space_hash: *space_hash,
                            identity_ctx: Some(context.clone()),
                            last_stats_val: None,
                        });
                        if let Some(ref dir) = cap_dir {
                            let _ = self.ledger.append_json(
                                &dir.join("battles/index.jsonl"),
                                &json!({
                                    "id": bid,
                                    "path": bid,
                                    "startObservedAt": obs_iso,
                                }),
                            );
                            let _ = self.ledger.flush();
                        }
                    } else if (!*active && !*initial) || *initial || space_changed {
                        // Fight ended (`!active && !initial`) OR we transitioned into a new map/space
                        // (e.g., entering Boss 2's map sends `active=false, initial=true, space=S2`).
                        // Freeze & archive Boss 1 BEFORE switching `current_context` to the new map!
                        let has_open_fight =
                            self.combat.current.as_ref().is_some_and(|c| !c.finalized)
                                || self
                                    .current_clock
                                    .as_ref()
                                    .is_some_and(|c| c.end_ms.is_none())
                                || self.active_battle_ledger.is_some();
                        if has_open_fight {
                            if let Some(clk) = self.current_clock.as_mut() {
                                if clk.end_ms.is_none() {
                                    clk.end_ms = Some(obs_ms);
                                }
                            }
                            self.combat.mark_clock_ended(obs_ms);
                            self.archive_current_fight_snapshot(obs_ms);
                            if let Some(bl) = self.active_battle_ledger.as_mut() {
                                if bl.end_iso.is_none() && !*initial {
                                    bl.end_iso = Some(obs_iso.to_string());
                                }
                            }
                            self.finalize_active_battle_ledger();
                        }
                        self.current_context = Some(context.clone());
                        self.battle_active = *active;
                        if *initial || space_changed {
                            // Detach previous space's clock & ledger so stale Boss 1 heartbeats on
                            // Boss 2's map never mutate Boss 1's battle or Boss 2's HP bar label!
                            self.current_clock = None;
                            self.last_finalized_battle = None;
                            self.last_stat_npc_no = None;
                            self.boss_qi = BossQiTracker::default();
                            for st in self.actor_hp.values_mut() {
                                st.clear_shield();
                            }
                        }
                    } else {
                        self.current_context = Some(context.clone());
                        self.battle_active = *active;
                    }
                    if space_changed {
                        self.actor_hp.retain(|actor, _| {
                            context.npcs.iter().any(|npc| npc.actor_hash == *actor)
                        });
                    }
                    if let Some(ref dir) = cap_dir {
                        let _ = self.ledger.append_json(
                            &dir.join("encounter-events.jsonl"),
                            &json!({
                                "source": src_json,
                                "observedAt": obs_iso,
                                "transportRecordOrdinal": ordinal,
                                "kind": "boss-battle-state",
                                "active": active,
                                "initial": initial,
                                "previousActive": previous_active,
                                "stateChanged": state_changed,
                                "spaceHash": space_hash,
                                "identityContext": context,
                            }),
                        );
                    }
                }
                EncounterEvent::DungeonCompleted {
                    space_hash,
                    context,
                } => {
                    if self.combat.current.as_ref().is_some_and(|c| !c.finalized)
                        || self
                            .current_clock
                            .as_ref()
                            .is_some_and(|c| c.end_ms.is_none())
                        || self.active_battle_ledger.is_some()
                    {
                        if let Some(clk) = self.current_clock.as_mut() {
                            if clk.end_ms.is_none() {
                                clk.end_ms = Some(obs_ms);
                            }
                        }
                        self.combat.mark_clock_ended(obs_ms);
                        self.archive_current_fight_snapshot(obs_ms);
                        if let Some(bl) = self.active_battle_ledger.as_mut() {
                            if bl.end_iso.is_none() {
                                bl.end_iso = Some(obs_iso.to_string());
                            }
                        }
                        self.finalize_active_battle_ledger();
                    }
                    if let Some(ref dir) = cap_dir {
                        let ev_json = json!({
                            "source": src_json,
                            "observedAt": obs_iso,
                            "transportRecordOrdinal": ordinal,
                            "kind": "dungeon-completed",
                            "initial": false,
                            "spaceHash": space_hash,
                            "identityContext": context,
                        });
                        let _ = self
                            .ledger
                            .append_json(&dir.join("encounter-events.jsonl"), &ev_json);
                        let _ = self
                            .ledger
                            .append_json(&dir.join("fight-outcome-events.jsonl"), &ev_json);
                    }
                }
                EncounterEvent::TargetQiState {
                    target_actor_hash,
                    current_qi,
                    weak,
                    initial,
                } => {
                    if self.is_current_boss(*target_actor_hash) {
                        self.boss_qi.observe_qi(*current_qi, *weak, obs_ms);
                    }
                    if let Some(ref dir) = cap_dir {
                        let _ = self.ledger.append_json(
                            &dir.join("encounter-events.jsonl"),
                            &json!({
                                "source": src_json,
                                "observedAt": obs_iso,
                                "transportRecordOrdinal": ordinal,
                                "kind": "target-qi-state",
                                "targetActorHash": target_actor_hash,
                                "currentQi": current_qi,
                                "weak": weak.unwrap_or(false),
                                "initial": initial,
                            }),
                        );
                    }
                }
            }
        }

        // 6. Damage hits (rDPS + school display inference + ledger)
        // Note: `hit.hurt` is effective HP change (including heals), NOT per-source Qi damage.
        for hit in &out.damage_events {
            self.rdps.observe_damage(hit, obs_ms, Some(ordinal));
            if hit.source_actor_hash != hit.target_actor_hash {
                if hit.amount.is_finite() && hit.amount > 0.0 {
                    if let Some(school) = self
                        .schools_catalog
                        .lookup_skill(hit.raw_skill_id, hit.raw_calcpoint_id)
                    {
                        let per_actor = self
                            .actor_school_totals
                            .entry(hit.source_actor_hash)
                            .or_default();
                        let entry = per_actor
                            .entry(school.id)
                            .or_insert_with(|| (school.clone(), 0.0, 0));
                        entry.1 += hit.amount;
                        entry.2 += 1;
                    }
                }
            }
            if let Some(ref dir) = cap_dir {
                let _ = self.ledger.append_json(
                    &dir.join("damage-events.jsonl"),
                    &json!({
                        "source": src_json,
                        "observedAt": obs_iso,
                        "transportRecordOrdinal": ordinal,
                        "sourceActorHash": hit.source_actor_hash,
                        "targetActorHash": hit.target_actor_hash,
                        "amount": hit.amount,
                        "hurt": hit.hurt,
                        "rawSkillId": hit.raw_skill_id,
                        "rawCalcpointId": hit.raw_calcpoint_id,
                        "strength": hit.strength,
                        "damageFlags": hit.damage_flags,
                    }),
                );
            }
        }

        // 7. Auxiliary number tips (heals)
        for tip in &out.number_tips {
            if let Some(ref dir) = cap_dir {
                let _ = self.ledger.append_json(
                    &dir.join("auxiliary-number-tips.jsonl"),
                    &json!({
                        "source": src_json,
                        "observedAt": obs_iso,
                        "transportRecordOrdinal": ordinal,
                        "kind": tip.kind,
                        "reason": tip.reason,
                        "syncId": tip.sync_id,
                        "sourceActorHash": tip.source_actor_hash,
                        "targetActorHash": tip.target_actor_hash,
                        "rawSkillId": tip.raw_skill_id,
                        "amount": tip.amount,
                    }),
                );
            }
        }

        // 8. Statistics & detailed settlement
        for stat in out.statistics {
            match stat {
                StatisticRpc::Live(live) => {
                    let total_dmg: f64 = live.actors.iter().map(|a| a.damage).sum();
                    let cur_space = self.current_context.as_ref().map(|c| c.space_hash);
                    let (will_reset, is_stale_ended) = match self.combat.current.as_ref() {
                        Some(c) => {
                            let regressed = live.actors.iter().any(|a| {
                                c.actors
                                    .get(&a.id_hash)
                                    .is_some_and(|old| a.damage < old.damage)
                            });
                            let cleared_to_zero =
                                total_dmg <= 0.0 && c.actors.values().any(|a| a.damage > 0.0);
                            let reset = c.npc_no != live.npc_no || regressed || cleared_to_zero;
                            let ended = c.finalized
                                || c.ended_at_ms.is_some()
                                || c.clock.as_ref().is_some_and(|clk| clk.end_ms.is_some());
                            let diff_space = c.space_hash.is_some()
                                && cur_space.is_some()
                                && c.space_hash != cur_space;
                            let end_anchor = c
                                .clock
                                .as_ref()
                                .and_then(|clk| clk.end_ms)
                                .or(c.ended_at_ms);
                            let past_grace = end_anchor.is_some_and(|e| obs_ms > e + 2_500);
                            let supplies_missing_tc = live.time_cost_seconds > 0.0
                                && c.authoritative_seconds.is_none()
                                && !diff_space;
                            let stale = !reset
                                && ended
                                && !self.battle_active
                                && (diff_space || (past_grace && !supplies_missing_tc));
                            (reset, stale)
                        }
                        None => (false, false),
                    };
                    if is_stale_ended {
                        // Ignore stale Boss 1 StatisticRpc heartbeats carried over after battle end
                        // or after entering Boss 2's map (which otherwise keep ticking DPS & rDPS!).
                        continue;
                    }
                    if will_reset {
                        // Archive the completed/wiped pull BEFORE `combat.ingest` resets it!
                        self.archive_current_fight_snapshot(obs_ms);
                        self.finalize_active_battle_ledger();
                        self.last_finalized_battle = None;
                        self.actor_school_totals.clear();
                        self.boss_qi = BossQiTracker::default();
                        for st in self.actor_hp.values_mut() {
                            st.clear_shield();
                        }
                        self.last_rdps_snapshot = None;
                        self.current_fight_has_xueji = false;
                        if total_dmg > 0.0 && live.npc_no != 0 {
                            self.rdps
                                .start_fallback_encounter(live.npc_no, obs_iso, obs_ms);
                        }
                    } else if total_dmg > 0.0
                        && live.npc_no != 0
                        && !self.rdps.has_encounter_for(live.npc_no)
                    {
                        self.rdps
                            .start_fallback_encounter(live.npc_no, obs_iso, obs_ms);
                    }

                    if live.npc_no != 0 {
                        self.last_stat_npc_no = Some(live.npc_no);
                    }
                    if let Some(clk) = self.current_clock.as_mut() {
                        if clk.npc_no == 0 && live.npc_no != 0 {
                            clk.npc_no = live.npc_no;
                        }
                    }
                    let sid = self
                        .session_meta
                        .as_ref()
                        .map(|m| m.session_id.as_str())
                        .unwrap_or("local");
                    self.combat.ingest(
                        sid,
                        live.npc_no,
                        live.time_cost_seconds,
                        obs_ms,
                        &live.actors,
                        self.current_clock.clone(),
                    );
                    if let Some(sp) = cur_space {
                        self.combat.set_current_space_hash_if_none(sp);
                    }
                    if total_dmg > 0.0 && live.npc_no != 0 {
                        self.rdps.observe_statistic(
                            live.npc_no,
                            &live.actors,
                            obs_iso,
                            obs_ms,
                            Some(ordinal),
                        );
                        let snap = self.rdps.snapshot();
                        self.last_rdps_snapshot = Some(snap.clone());

                        let enriched_actors: Vec<Value> = live
                            .actors
                            .iter()
                            .map(|a| {
                                json!({
                                    "idHash": a.id_hash,
                                    "name": self.actor_name(a.id_hash),
                                    "damage": a.damage,
                                    "heal": a.heal,
                                    "absorbDmg": a.absorb_dmg,
                                })
                            })
                            .collect();
                        let stat_row = json!({
                            "source": src_json,
                            "observedAt": obs_iso,
                            "transportRecordOrdinal": ordinal,
                            "npcNo": live.npc_no,
                            "timeCostSeconds": live.time_cost_seconds,
                            "actors": enriched_actors,
                        });
                        if let Some(ref mut bl) = self.active_battle_ledger {
                            if bl.npc_no == 0 {
                                bl.npc_no = live.npc_no;
                            }
                            bl.last_stats_val = Some(stat_row.clone());
                            if let Some(ref dir) = cap_dir {
                                let bdir = dir.join("battles").join(&bl.path_key);
                                let _ = self
                                    .ledger
                                    .append_json(&bdir.join("statistics.jsonl"), &stat_row);
                                let _ = self.ledger.append_json(
                                    &bdir.join("snapshots.jsonl"),
                                    &json!({
                                        "statistics": stat_row,
                                        "attribution": snap,
                                    }),
                                );
                            }
                        } else if let Some(mut bl) = self.last_finalized_battle.take() {
                            // Post-kill settlement StatisticRpc (carrying authoritative
                            // `timeCostSeconds` & final damage) arrived shortly after
                            // `BossBattleState(false)` — append & refresh `battle.json`!
                            if bl.npc_no == 0 || bl.npc_no == live.npc_no {
                                bl.npc_no = live.npc_no;
                                bl.last_stats_val = Some(stat_row.clone());
                                if let Some(ref dir) = cap_dir {
                                    let bdir = dir.join("battles").join(&bl.path_key);
                                    let _ = self
                                        .ledger
                                        .append_json(&bdir.join("statistics.jsonl"), &stat_row);
                                    let _ = self.ledger.append_json(
                                        &bdir.join("snapshots.jsonl"),
                                        &json!({
                                            "statistics": stat_row,
                                            "attribution": snap,
                                        }),
                                    );
                                }
                                self.write_battle_json(&bl);
                            }
                            self.last_finalized_battle = Some(bl);
                        }
                    }

                    // Keep archived snapshot updated when authoritative `timeCostSeconds` arrives
                    // or when the pull was already archived on `BossBattleState(false)`.
                    let cur_already_archived = self.combat.current.as_ref().is_some_and(|c| {
                        self.archived_fights.iter().any(|a| a.id == c.id)
                    });
                    if live.time_cost_seconds > 0.0 || cur_already_archived {
                        self.archive_current_fight_snapshot(obs_ms);
                    }
                }
                StatisticRpc::DetailedSettlement(detail) => {
                    if let Some(ref dir) = cap_dir {
                        let anchor = self
                            .active_battle_ledger
                            .as_ref()
                            .map(|b| (b.start_iso.clone(), b.npc_no));
                        let _ = self.ledger.append_json(
                            &dir.join("settlement-details.jsonl"),
                            &json!({
                                "source": src_json,
                                "observedAt": obs_iso,
                                "transportRecordOrdinal": ordinal,
                                "kind": "server-detailed-settlement",
                                "timeCostSeconds": detail.time_cost_seconds,
                                "actors": detail.actors,
                                "encounterContext": anchor.map(|(s, n)| json!({ "startObservedAt": s, "npcNo": n })),
                            }),
                        );
                    }
                }
            }
        }
    }

    fn observe_monitor_buff(&mut self, b: &BuffEvent, obs_ms: i64) {
        let Some(target) = b.target_actor_hash else {
            return;
        };
        let Some(inst) = &b.buff_instance_hash else {
            return;
        };
        let key = (target, inst.clone());
        let bag = b.bag.clone().unwrap_or_default();

        if b.kind == "remove_candidate" || b.kind.contains("clear") {
            self.live_buffs.remove(&key);
            if let Some(no) = b.buff_no {
                for rule in &self.overlay_buffs.cooldown_estimates {
                    if no == rule.id || rule.parent_buff_ids.contains(&no) {
                        self.cooldown_estimates.remove(&(target, rule.id));
                    }
                }
            }
            return;
        }

        let Some(buff_no) = b.buff_no else { return };

        // Check cooldown estimate triggers (e.g., 四时无常调息 10208233 -> 30s)
        if matches!(bag.as_str(), "ac_buffs" | "oc_buffs") {
            for rule in &self.overlay_buffs.cooldown_estimates {
                if rule.trigger_buff_ids.contains(&buff_no)
                    && !b.initial
                    && matches!(b.kind.as_str(), "apply_candidate" | "update")
                    && b.duration_seconds.is_some_and(|d| d.is_finite() && d > 0.0)
                    && b.source_actor_hash.is_none_or(|s| s == target)
                {
                    if let Some(raw_st) = b.raw_start_timestamp.filter(|v| v.is_finite()) {
                        let ck = (target, rule.id);
                        let dup = self.cooldown_estimates.get(&ck).is_some_and(|prev| {
                            (prev.last_raw_start_ts - raw_st).abs() < 1e-6
                                || obs_ms <= prev.started_ms
                        });
                        if !dup {
                            let expires_ms =
                                obs_ms + (rule.cooldown_seconds * 1000.0).round() as i64;
                            self.cooldown_estimates.insert(
                                ck,
                                CooldownEstimateState {
                                    rule_id: rule.id,
                                    actor: target,
                                    started_ms: obs_ms,
                                    expires_ms,
                                    label: rule.label.clone(),
                                    duration_secs: rule.cooldown_seconds,
                                    last_raw_start_ts: raw_st,
                                },
                            );
                        }
                    }
                }
            }
        }

        let Some(dur) = b.duration_seconds.filter(|d| d.is_finite() && *d > 0.0) else {
            return;
        };
        let expires_ms = obs_ms + (dur * 1000.0).round() as i64;
        // Real timed cooldown supersedes synthetic estimate
        if let Some(est) = self.cooldown_estimates.get(&(target, buff_no)) {
            if est.started_ms <= expires_ms {
                self.cooldown_estimates.remove(&(target, buff_no));
            }
        }

        self.live_buffs.insert(
            key,
            TrackedBuffInstance {
                buff_no,
                target_actor: target,
                source_actor: b.source_actor_hash,
                bag,
                stacks: b.charge_level.map(|c| c.max(1) as u32),
                duration_secs: dur,
                expires_ms,
                resource_change_success: b.resource_change_success,
            },
        );
    }

    fn encounter_schools_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        for (&aid, by_school) in &self.actor_school_totals {
            if let Some((school, _, _)) = by_school
                .values()
                .max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.2.cmp(&b.2)))
            {
                map.insert(
                    aid.to_hex_16(),
                    json!({
                        "liupaiName": school.name,
                        "kungfuIds": [school.id],
                    }),
                );
            }
        }
        Value::Object(map)
    }

    fn write_battle_json(&mut self, bl: &ActiveBattleLedger) {
        let Some(dir) = self.session_capture_dir.clone() else {
            return;
        };
        let Some(ref stats) = bl.last_stats_val else {
            return;
        };
        let mut attribution_val = self
            .last_rdps_snapshot
            .as_ref()
            .and_then(|s| serde_json::to_value(s).ok())
            .unwrap_or(Value::Null);
        let schools_map = self.encounter_schools_json();
        if let Some(obj) = attribution_val.as_object_mut() {
            obj.insert(
                "coverage".to_string(),
                json!({ "encounterSchools": schools_map }),
            );
        }
        let battle_doc = json!({
            "schemaVersion": 1,
            "id": bl.id,
            "status": if bl.end_iso.is_some() { "completed" } else { "interrupted" },
            "source": self.source_json(),
            "clock": {
                "startObservedAt": bl.start_iso,
                "endObservedAt": bl.end_iso,
                "spaceHash": bl.space_hash,
                "npcNo": bl.npc_no,
                "timingBasis": "server-boss-battle-state",
                "identityContext": bl.identity_ctx,
            },
            "statistics": stats,
            "attribution": attribution_val,
        });
        let bdir = dir.join("battles").join(&bl.path_key);
        let _ = atomic_write_json(&bdir.join("battle.json"), &battle_doc);
        let _ = self.ledger.flush();
    }

    fn finalize_active_battle_ledger(&mut self) {
        let Some(bl) = self.active_battle_ledger.take() else {
            return;
        };
        self.write_battle_json(&bl);
        if bl.end_iso.is_some() {
            self.last_finalized_battle = Some(bl);
        }
    }

    fn resolve_current_boss(
        &self,
    ) -> Option<(String, ActorId, Option<ActorId>, Option<EncounterDifficultyInfo>)> {
        let ctx = self.current_context.as_ref()?;
        let stat_npc = self
            .combat
            .current
            .as_ref()
            .filter(|c| c.space_hash.is_none_or(|s| s == ctx.space_hash))
            .map(|c| c.npc_no)
            .or(self.last_stat_npc_no);
        let gd_sha = self
            .session_meta
            .as_ref()
            .and_then(|m| m.game_data.manifest_sha256.as_deref());

        // Check Choulingke splitHp first
        for rule in &self.domain.display_names.split_hp {
            if ctx.dungeon_sid == Some(rule.dungeon_sid)
                && ctx.dungeon_game_id == Some(rule.dungeon_game_id)
                && stat_npc.is_none_or(|n| n == rule.statistic_npc_no)
            {
                if let Some(real_id) =
                    self.domain.resolve_attribution_boss(ctx, rule.statistic_npc_no)
                {
                    let fake_matches: Vec<ActorId> = ctx
                        .npcs
                        .iter()
                        .filter(|n| {
                            n.actor_hash != real_id.boss_actor_hash
                                && n.npc_template_no == Some(rule.fake.npc_template_no)
                                && n.custom_value_id == rule.fake.custom_value_id
                                && n.serial_id == Some(rule.fake.serial_id)
                                && n.dungeon_serial_id == rule.fake.dungeon_serial_id
                        })
                        .map(|n| n.actor_hash)
                        .collect();
                    let fake_actor = if self.battle_active && fake_matches.len() == 1 {
                        Some(fake_matches[0])
                    } else {
                        None
                    };
                    return Some((
                        real_id.boss_name,
                        real_id.boss_actor_hash,
                        fake_actor,
                        real_id.difficulty,
                    ));
                }
            }
        }

        if let Some(npc_no) = stat_npc {
            if let Some(id) = self.domain.resolve_display_identity(ctx, npc_no, gd_sha) {
                return Some((id.boss_name, id.boss_actor_hash, None, id.difficulty));
            }
        }

        // Display-only fallback for pre-pull or uncatalogued dungeon bosses:
        // select the highest HP_MAX live dungeon NPC (excluding dummy/prop templates 103300000/103300001).
        let best_npc = ctx
            .npcs
            .iter()
            .filter(|n| !matches!(n.npc_template_no, Some(103300000 | 103300001)))
            .filter_map(|n| {
                let st = self.actor_hp.get(&n.actor_hash)?;
                let max_hp = st.hp_max.filter(|&m| m > 0.0)?;
                Some((n.actor_hash, max_hp))
            })
            .max_by(|a, b| a.1.total_cmp(&b.1));
        if let Some((actor, _)) = best_npc {
            let fallback_name = stat_npc
                .and_then(|n| {
                    self.custom_boss_names
                        .get(&n)
                        .cloned()
                        .or_else(|| self.domain.display_name_by_npc_no(n))
                        .or_else(|| Some(format!("首领 · npcNo {n}")))
                })
                .unwrap_or_else(|| "首领目标".to_string());
            return Some((fallback_name, actor, None, None));
        }
        None
    }

    fn is_current_boss(&self, actor: ActorId) -> bool {
        if let Some((_, main, fake, _)) = self.resolve_current_boss() {
            actor == main || fake == Some(actor)
        } else {
            true
        }
    }

    fn primary_school_for(&self, actor: ActorId) -> (String, u32) {
        if let Some(map) = self.actor_school_totals.get(&actor) {
            if let Some((pres, _, _)) = map
                .values()
                .max_by(|a, b| a.1.total_cmp(&b.1).then(a.2.cmp(&b.2)))
            {
                return (pres.name.clone(), pres.color_rgb);
            }
        }
        ("未知武学".to_string(), 0x7c96b4)
    }

    fn actor_name(&self, actor: ActorId) -> String {
        if let Some(name) = self.live_names.get(&actor) {
            name.clone()
        } else {
            let hex = actor.to_hex_16();
            format!("玩家 {}", &hex[..6])
        }
    }

    fn build_current_fight_snapshot(&self, now_ms: i64) -> Option<ArchivedFightSnapshot> {
        let fight = self.combat.current.as_ref()?;
        let cur_space = self.current_context.as_ref().map(|c| c.space_hash);
        // Once an encounter has ended and the player entered a different boss map, keep showing
        // its exact archived frozen snapshot so Boss 2's map context never alters Boss 1's title,
        // duration, or DPS/rDPS!
        if fight.finalized
            && fight.space_hash.is_some()
            && cur_space.is_some()
            && fight.space_hash != cur_space
        {
            if let Some(archived) = self.archived_fights.iter().find(|a| a.id == fight.id) {
                return Some(archived.clone());
            }
        }
        let (dur_opt, _) = fight.duration_seconds(now_ms, self.capture_live);
        let duration_secs = dur_opt.filter(|&d| d.is_finite() && d >= 0.1);

        let rdps_snap = self
            .last_rdps_snapshot
            .as_ref()
            .filter(|s| s.status == "estimated");
        let resolved_boss = self.resolve_current_boss();
        let id_diff = resolved_boss.as_ref().and_then(|(_, _, _, d)| d.as_ref());
        let observed_challenge =
            rdps_snap.is_some_and(|s| s.difficulty == "challenge") || self.current_fight_has_xueji;

        let (diff_mode, diff_variant) = match id_diff {
            Some(d) if d.variant.as_deref() == Some("race-challenge") => {
                ("challenge", Some("race-challenge"))
            }
            Some(d) if d.variant.as_deref() == Some("race-basic") => {
                if observed_challenge {
                    ("challenge", Some("race-challenge"))
                } else {
                    ("normal", Some("race-basic"))
                }
            }
            Some(d) if d.mode == "challenge" || observed_challenge => {
                ("challenge", d.variant.as_deref())
            }
            _ if observed_challenge => ("challenge", None),
            Some(d) => (d.mode.as_str(), d.variant.as_deref()),
            None => ("normal", None),
        };

        let base_boss_name = resolved_boss
            .as_ref()
            .map(|(n, _, _, _)| n.clone())
            .or_else(|| self.custom_boss_names.get(&fight.npc_no).cloned())
            .or_else(|| self.domain.display_name_by_npc_no(fight.npc_no))
            .unwrap_or_else(|| format!("首领 · npcNo {}", fight.npc_no));
        let title = format_difficulty_label(&base_boss_name, diff_mode, diff_variant);
        let active_self = self
            .pinned_self_actor
            .or_else(|| self.self_actor_candidates.first().copied());

        let rdps_by_actor: FxHashMap<ActorId, (f64, f64)> = rdps_snap
            .map(|s| {
                s.actors
                    .iter()
                    .map(|a| (a.id, (a.external_given, a.external_gain)))
                    .collect()
            })
            .unwrap_or_default();

        let mut rows: Vec<DpsCombatantRow> = fight
            .actors
            .values()
            .map(|a| {
                let (school_name, school_rgb) = self.primary_school_for(a.id_hash);
                let (given, gain) = rdps_by_actor.get(&a.id_hash).copied().unwrap_or((0.0, 0.0));
                let rdps_total = (a.damage - gain + given).max(0.0);
                let (dps, rdps_val, rdps_delta) = match duration_secs {
                    Some(secs) => (
                        a.damage / secs,
                        rdps_total / secs,
                        (given - gain) / secs,
                    ),
                    None => (0.0, 0.0, 0.0),
                };
                DpsCombatantRow {
                    rank: 0,
                    actor_id: Some(a.id_hash),
                    name: self.actor_name(a.id_hash),
                    school_name,
                    school_rgb,
                    total_damage: a.damage,
                    dps,
                    rdps: rdps_val,
                    rdps_delta,
                    // Aligned with upstream YyslsLogs: never fabricate per-player Qi output
                    // from `Behit.hurt` or Boss Qi bar loss.
                    qi_total: None,
                    qi_dps: None,
                    is_mechanic: false,
                    is_self: active_self == Some(a.id_hash),
                }
            })
            .collect();

        if let Some(snap) = rdps_snap {
            for m in &snap.mechanics {
                if m.external_given > 0.0 {
                    let rate = duration_secs.map(|s| m.external_given / s).unwrap_or(0.0);
                    rows.push(DpsCombatantRow {
                        rank: 0,
                        actor_id: None,
                        name: format!("机制 · {}", m.name),
                        school_name: "机制独立贡献".to_string(),
                        school_rgb: 0xff9aba,
                        total_damage: m.external_given,
                        dps: 0.0,
                        rdps: rate,
                        rdps_delta: rate,
                        qi_total: None,
                        qi_dps: None,
                        is_mechanic: true,
                        is_self: false,
                    });
                }
            }
        }

        sort_combatant_rows_by_total_damage(&mut rows);

        Some(ArchivedFightSnapshot {
            id: fight.id.clone(),
            title,
            difficulty_mode: diff_mode.to_string(),
            duration_secs,
            rows,
            rdps_status: rdps_snap
                .map(|s| s.status.clone())
                .unwrap_or_else(|| "pending".to_string()),
        })
    }

    fn archive_current_fight_snapshot(&mut self, now_ms: i64) {
        let Some(snap) = self.build_current_fight_snapshot(now_ms) else {
            return;
        };
        let total_dmg: f64 = snap.rows.iter().map(|r| r.total_damage).sum();
        if snap.rows.is_empty() || total_dmg <= 0.0 {
            return;
        }
        if let Some(existing) = self.archived_fights.iter_mut().find(|a| a.id == snap.id) {
            *existing = snap;
        } else {
            self.archived_fights.push(snap);
            if self.archived_fights.len() > 30 {
                let excess = self.archived_fights.len() - 30;
                self.archived_fights.drain(..excess);
            }
        }
    }

    pub fn snapshot_dps(&self, now_ms: i64) -> DpsUiSnapshot {
        let active_self = self
            .pinned_self_actor
            .or_else(|| self.self_actor_candidates.first().copied());
        let mut history = self.archived_fights.clone();
        for fight in &mut history {
            for row in &mut fight.rows {
                if let Some(aid) = row.actor_id {
                    if let Some(name) = self.live_names.get(&aid) {
                        row.name = name.clone();
                    }
                    row.is_self = active_self == Some(aid);
                }
            }
        }
        DpsUiSnapshot {
            status_label: self.status_label.clone(),
            status_detail: self.status_detail.clone(),
            capture_live: self.capture_live,
            current: self.build_current_fight_snapshot(now_ms),
            history,
        }
    }

    pub fn snapshot_buffs(&mut self, now_ms: i64) -> BuffUiSnapshot {
        // Prune expired buffs & estimates
        self.live_buffs.retain(|_, b| b.expires_ms > now_ms);
        self.cooldown_estimates.retain(|_, e| e.expires_ms > now_ms);

        let active_self = self
            .pinned_self_actor
            .or_else(|| self.self_actor_candidates.first().copied());
        let boss_actor = self.resolve_current_boss().map(|(_, main, _, _)| main);

        // Build lookup map of watched (target_is_boss, buff_no) -> (monitor_key, title, detail, accent_rgb)
        let mut watched: FxHashMap<(bool, u32), (String, String, String, u32)> =
            FxHashMap::default();
        for item in &self.monitor_selection {
            let is_boss = item.target == "boss";
            if let Some(slot) = item.key.strip_prefix("group:") {
                let accent = slot_accent_rgb(slot);
                for (id_str, spec) in &self.overlay_buffs.buffs {
                    if spec.slot == slot {
                        if let Ok(id) = id_str.parse::<u32>() {
                            watched.insert(
                                (is_boss, id),
                                (
                                    format!("{}:{}", item.target, item.key),
                                    spec.name.clone(),
                                    spec.variant.clone(),
                                    accent,
                                ),
                            );
                        }
                    }
                }
            } else if let Ok(id) = item.key.parse::<u32>() {
                let (title, detail, accent) =
                    if let Some(spec) = self.overlay_buffs.buffs.get(&item.key) {
                        (
                            spec.name.clone(),
                            spec.variant.clone(),
                            slot_accent_rgb(&spec.slot),
                        )
                    } else {
                        let name = self
                            .buff_catalog
                            .name_of(id)
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| format!("Buff {id}"));
                        (name, format!("ID {id}"), if is_boss { 0xf5a97f } else { 0x88caff })
                    };
                watched.insert(
                    (is_boss, id),
                    (format!("{}:{}", item.target, item.key), title, detail, accent),
                );
            }
        }

        // Deduplicate by monitor key keeping longest remaining time
        let mut by_card_key: BTreeMap<String, ActiveBuffCard> = BTreeMap::new();
        for inst in self.live_buffs.values() {
            let is_self_match = active_self == Some(inst.target_actor);
            let is_boss_match = boss_actor == Some(inst.target_actor);
            for (is_boss, matched) in [(false, is_self_match), (true, is_boss_match)] {
                if !matched {
                    continue;
                }
                let Some((card_key, title, detail, accent)) = watched.get(&(is_boss, inst.buff_no))
                else {
                    continue;
                };
                if inst.buff_no == 1870156 && inst.resource_change_success != Some(true) {
                    continue;
                }
                let rem = ((inst.expires_ms - now_ms).max(0) as f32) / 1000.0;
                let replace = by_card_key
                    .get(card_key)
                    .is_none_or(|old| rem > old.remaining_secs);
                if replace {
                    by_card_key.insert(
                        card_key.clone(),
                        ActiveBuffCard {
                            key: card_key.clone(),
                            title: title.clone(),
                            detail: detail.clone(),
                            remaining_secs: rem,
                            duration_secs: inst.duration_secs.max(0.1) as f32,
                            stacks: inst.stacks,
                            accent_rgb: *accent,
                            is_boss,
                            estimated: false,
                        },
                    );
                }
            }
        }

        // Project cooldown estimates (四时无常调息 10208233)
        if let Some(self_id) = active_self {
            for est in self.cooldown_estimates.values() {
                if est.actor != self_id {
                    continue;
                }
                if let Some((card_key, title, _, _)) = watched.get(&(false, est.rule_id)) {
                    let rem = ((est.expires_ms - now_ms).max(0) as f32) / 1000.0;
                    by_card_key.entry(card_key.clone()).or_insert_with(|| ActiveBuffCard {
                        key: card_key.clone(),
                        title: title.clone(),
                        detail: est.label.clone(),
                        remaining_secs: rem,
                        duration_secs: est.duration_secs.max(1.0) as f32,
                        stacks: None,
                        accent_rgb: 0xf5cf83,
                        is_boss: false,
                        estimated: true,
                    });
                }
            }
        }

        let identity_candidates: Vec<IdentityCandidate> = self
            .self_actor_candidates
            .iter()
            .map(|&aid| IdentityCandidate {
                actor_id: aid,
                label: self.actor_name(aid),
            })
            .collect();

        BuffUiSnapshot {
            cards: by_card_key.into_values().collect(),
            selection: self.monitor_selection.clone(),
            active_self_actor: active_self,
            identity_conflict: self.self_actor_candidates.len() > 1,
            identity_candidates,
        }
    }

    pub fn snapshot_boss_hp(&self, now_ms: i64) -> BossHpUiSnapshot {
        let resolved = self.resolve_current_boss();
        let (boss_name, real_state, fake_state, split_mode) = match resolved {
            Some((name, main, fake_opt, _)) => {
                let real = self.actor_hp.get(&main).cloned().unwrap_or_default();
                let fake = fake_opt.and_then(|f| self.actor_hp.get(&f).cloned());
                (name, real, fake, fake_opt.is_some())
            }
            None => (
                "等待首领目标".to_string(),
                ActorHpState::default(),
                None,
                false,
            ),
        };

        let calc_pct = |st: &ActorHpState| -> Option<f32> {
            match (st.hp, st.hp_max) {
                (Some(h), Some(m)) if m > 0.0 => Some(((h / m).clamp(0.0, 1.0) * 100.0) as f32),
                _ => None,
            }
        };
        let real_pct_opt = calc_pct(&real_state);
        let fake_pct_opt = fake_state.as_ref().and_then(calc_pct);
        let has_live_boss = real_pct_opt.is_some();

        let (qi_weak, qi_rem, qi_extra) = match self.boss_qi.remaining_weak_secs(now_ms) {
            Some((rem, extra)) => (true, rem as f32, extra as f32),
            None => (false, 0.0, 0.0),
        };

        let (real_shield, real_shield_max) = real_state.active_shield();
        let (fake_shield, fake_shield_max) = fake_state
            .as_ref()
            .map(ActorHpState::active_shield)
            .unwrap_or((None, None));

        BossHpUiSnapshot {
            boss_name,
            has_live_boss,
            split_mode,
            real_hp: real_state.hp,
            real_hp_max: real_state.hp_max,
            real_pct: real_pct_opt.unwrap_or(100.0),
            real_shield,
            real_shield_max,
            fake_hp: fake_state.as_ref().and_then(|s| s.hp),
            fake_hp_max: fake_state.as_ref().and_then(|s| s.hp_max),
            fake_pct: fake_pct_opt.unwrap_or(100.0),
            fake_shield,
            fake_shield_max,
            qi_current: self.boss_qi.current_qi,
            qi_weak,
            qi_remaining_secs: qi_rem,
            qi_extra_secs: qi_extra,
            markers: self.boss_markers.clone(),
        }
    }
}

fn slot_accent_rgb(slot: &str) -> u32 {
    match slot {
        "shuogu" => 0x70dece,
        "lin" => 0x88caff,
        "bengjie" => 0xf5cf83,
        "xueji" => 0xff9aba,
        _ => 0x9bd1ff,
    }
}

fn sort_markers(list: &mut Vec<BossHpMarker>) {
    list.sort_by(|a, b| b.percent.total_cmp(&a.percent).then_with(|| a.id.cmp(&b.id)));
}

pub fn read_boss_markers(data_dir: &Path) -> Vec<BossHpMarker> {
    let p = data_dir.join("boss-hp-markers.json");
    let Ok(raw) = fs::read(&p) else {
        return vec![
            BossHpMarker { id: "m_default_70".into(), percent: 70.0 },
            BossHpMarker { id: "m_default_50".into(), percent: 50.0 },
            BossHpMarker { id: "m_default_30".into(), percent: 30.0 },
        ];
    };
    let Ok(doc) = serde_json::from_slice::<BossHpMarkersDoc>(&raw) else {
        return Vec::new();
    };
    if doc.schema_version != 1 {
        return Vec::new();
    }
    let mut list: Vec<BossHpMarker> = doc.markers.into_iter().take(16).collect();
    sort_markers(&mut list);
    list
}

pub fn save_boss_markers(data_dir: &Path, markers: &[BossHpMarker]) -> anyhow::Result<()> {
    atomic_write_json(
        &data_dir.join("boss-hp-markers.json"),
        &BossHpMarkersDoc {
            schema_version: 1,
            markers: markers.to_vec(),
        },
    )
}

pub fn read_monitor_selection(data_dir: &Path) -> Vec<MonitorTargetItem> {
    let p = data_dir.join("monitor-targets.json");
    if let Ok(raw) = fs::read(&p) {
        if let Ok(doc) = serde_json::from_slice::<MonitorTargetsDoc>(&raw) {
            if matches!(doc.schema_version, 2 | 3) {
                return doc.selection;
            }
        }
    }
    // Default helpful 4 built-in groups + 四时无常调息
    vec![
        MonitorTargetItem { key: "group:shuogu".into(), target: "self".into() },
        MonitorTargetItem { key: "group:lin".into(), target: "self".into() },
        MonitorTargetItem { key: "group:xueji".into(), target: "self".into() },
        MonitorTargetItem { key: "10208233".into(), target: "self".into() },
        MonitorTargetItem { key: "group:bengjie".into(), target: "boss".into() },
    ]
}

pub fn save_monitor_selection(
    data_dir: &Path,
    selection: &[MonitorTargetItem],
) -> anyhow::Result<()> {
    atomic_write_json(
        &data_dir.join("monitor-targets.json"),
        &MonitorTargetsDoc {
            schema_version: 3,
            selection: selection.to_vec(),
        },
    )
}

/// Optional user-defined boss display names (`%APPDATA%\YyslsLogs\custom-boss-names.json`),
/// e.g. `{"136": "观潮客"}`.
pub fn read_custom_boss_names(data_dir: &Path) -> FxHashMap<i64, String> {
    let mut out = FxHashMap::default();
    let p = data_dir.join("custom-boss-names.json");
    let Ok(raw) = fs::read(&p) else {
        return out;
    };
    let Ok(map) = serde_json::from_slice::<BTreeMap<String, String>>(&raw) else {
        return out;
    };
    for (k, v) in map {
        let trimmed = v.trim();
        if let Ok(npc_no) = k.trim().parse::<i64>() {
            if !trimmed.is_empty() {
                out.insert(npc_no, trimmed.to_string());
            }
        }
    }
    out
}

/// Pre-load known character nicknames across all `identity-cache/*.json` files on startup
/// so players (including the local player on mid-session attach or after client updates)
/// display their real names immediately.
fn seed_cached_names(data_dir: &Path) -> FxHashMap<ActorId, String> {
    let mut best: FxHashMap<ActorId, (String, String)> = FxHashMap::default();
    let mut files = vec![data_dir.join("identity-cache.json")];
    let cache_dir = data_dir.join("identity-cache");
    if let Ok(rd) = fs::read_dir(&cache_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            {
                files.push(p);
            }
        }
    }
    for path in files {
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok(doc) = serde_json::from_slice::<Value>(&raw) else { continue };
        let Some(arr) = doc.get("names").and_then(|v| v.as_array()) else { continue };
        for item in arr {
            let Ok(rec) = serde_json::from_value::<IdentityRecord>(item.clone()) else { continue };
            let trimmed = rec.name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(aid) = ActorId::from_hex_16(&rec.id_hash) else { continue };
            let replace = best
                .get(&aid)
                .is_none_or(|(prev_at, _)| rec.observed_at.as_str() > prev_at.as_str());
            if replace {
                best.insert(aid, (rec.observed_at, trimmed.to_string()));
            }
        }
    }
    best.into_iter().map(|(k, (_, name))| (k, name)).collect()
}

/// Sort combatant rows strictly by `total_damage` descending (keeping mechanic rows at the bottom).
pub fn sort_combatant_rows_by_total_damage(rows: &mut [DpsCombatantRow]) {
    rows.sort_by(|a, b| {
        a.is_mechanic
            .cmp(&b.is_mechanic)
            .then_with(|| b.total_damage.total_cmp(&a.total_damage))
            .then_with(|| b.rdps.total_cmp(&a.rdps))
    });
    let mut player_rank = 0usize;
    for r in rows.iter_mut() {
        if r.is_mechanic {
            r.rank = 0;
        } else {
            player_rank += 1;
            r.rank = player_rank;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_row(name: &str, total_damage: f64, rdps: f64, is_mechanic: bool) -> DpsCombatantRow {
        DpsCombatantRow {
            rank: 0,
            actor_id: None,
            name: name.to_string(),
            school_name: "测试".to_string(),
            school_rgb: 0xffffff,
            total_damage,
            dps: total_damage / 100.0,
            rdps,
            rdps_delta: 0.0,
            qi_total: None,
            qi_dps: None,
            is_mechanic,
            is_self: false,
        }
    }

    #[test]
    fn sorts_combatants_strictly_by_total_damage_descending() {
        let mut rows = vec![
            mk_row("机制 · 破核", 50_000_000.0, 500_000.0, true),
            mk_row("高rDPS辅助", 8_000_000.0, 150_000.0, false),
            mk_row("最高总伤", 20_000_000.0, 120_000.0, false),
            mk_row("次高总伤", 14_000_000.0, 110_000.0, false),
        ];
        sort_combatant_rows_by_total_damage(&mut rows);
        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["最高总伤", "次高总伤", "高rDPS辅助", "机制 · 破核"]);
        assert_eq!(rows[0].rank, 1);
        assert_eq!(rows[1].rank, 2);
        assert_eq!(rows[2].rank, 3);
        assert_eq!(rows[3].rank, 0);
    }

    #[test]
    fn boss_yellow_shield_tracks_peak_drain_and_resets_cleanly() {
        let mut st = ActorHpState::default();
        assert_eq!(st.active_shield(), (None, None));

        // Phase 1: SELF_HP_SHIELD only (e.g. 寄棺主)
        st.observe_shield("SELF_HP_SHIELD", 1_954_946.8);
        assert_eq!(st.active_shield(), (Some(1_954_946.8), Some(1_954_946.8)));
        st.observe_shield("SELF_HP_SHIELD", 1_608_921.0);
        assert_eq!(st.active_shield(), (Some(1_608_921.0), Some(1_954_946.8)));
        // Shield breaks -> resets both current and peak
        st.observe_shield("SELF_HP_SHIELD", 0.0);
        assert_eq!(st.active_shield(), (None, None));

        // Phase 2: Smaller fresh shield starts cleanly at 100% of new max
        st.observe_shield("SELF_HP_SHIELD", 800_000.0);
        assert_eq!(st.active_shield(), (Some(800_000.0), Some(800_000.0)));
        // Shield grows / refreshes higher -> max updates upward
        st.observe_shield("TOTAL_HP_SHIELD", 1_200_000.0);
        assert_eq!(st.active_shield(), (Some(1_200_000.0), Some(1_200_000.0)));
        // TOTAL_HP_SHIELD drops to 0 -> clears everything including self shield
        st.observe_shield("TOTAL_HP_SHIELD", 0.0);
        assert_eq!(st.active_shield(), (None, None));
    }
}
