//! Live state coordinator connecting `CaptureServiceEvent` -> `SimpleRdpsStream` + `CombatModel`
//! + `BossQiTracker` + `SchoolDisplayFeed` + `BuffMonitor` (`monitor-targets.json` + 30s 四时无常调息)
//! + `BossHpTracker` (Choulingke split + `boss-hp-markers.json`) + legacy-compatible `LedgerWriter`
//! & `IdentityCache` persistence under `%APPDATA%\YyslsLogs\`.

use chrono::Utc;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use yysls_capture::session::{CaptureServiceEvent, CaptureStatusKind, LiveSessionMetadata};
use yysls_config::{
    FoldedBuffEntry, MonitorBuffCatalog, OverlayBuffsConfig, OverlaySchoolsCatalog,
    RDPS_20261225_MANIFEST_SHA256, RdpsDisplayOverlay, SchoolPresentation,
};
use yysls_domain::GameDataIdentity;
use yysls_domain::combat_model::{BossQiTracker, CombatModel, EncounterClock};
use yysls_domain::policy::{
    DomainContext, EncounterDifficultyInfo, format_difficulty_label,
};
use yysls_domain::rdps_stream::{RdpsSnapshot, SimpleRdpsStream};
use yysls_proto::msgpack_rpc::{SettlementActor, StatisticRpc};
use yysls_proto::schema_dict::SchemaSource;
use yysls_proto::streams::{
    BuffEvent, DecodedRpcOutput, EncounterEvent, EncounterIdentityContext, MonitorControlEvent,
    NpcIdentityRow,
};
use yysls_storage::session_store::{
    IdentityCache, IdentityRecord, LedgerWriter, atomic_write_json, portable_logs_dir,
    prune_old_completed_sessions,
};
use yysls_types::ActorId;

/// Persisted monitor target entry matching `monitor-targets.json` (schemaVersion 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorTargetItem {
    pub key: String,
    pub target: String, // "self" | "boss"
    #[serde(rename = "ownOnly", default, skip_serializing_if = "Option::is_none")]
    pub own_only: Option<bool>,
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
    pub remaining_known: bool,
    pub duration_secs: f32,
    pub stacks: Option<u32>,
    pub accent_rgb: u32,
    pub is_boss: bool,
    pub own_only: bool,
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
    pub selection_own_only: Vec<bool>,
    pub active_self_actor: Option<ActorId>,
    pub pinned_self_actor: Option<ActorId>,
    pub identity_candidates: Vec<IdentityCandidate>,
    pub identity_conflict: bool,
}

/// Classification for compact secondary HP sub-bars rendered below the main Boss Qi bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondaryBarKind {
    Add,
    HealTarget,
    Mechanic,
}

/// Compact secondary target HP bar entry (killable add, heal target, or actively draining mechanic).
#[derive(Debug, Clone)]
pub struct SecondaryHpBar {
    pub actor_id: ActorId,
    pub label: String,
    pub hp: f64,
    pub hp_max: f64,
    pub pct: f64,
    pub shield: f64,
    pub shield_pct: Option<f64>,
    pub kind: SecondaryBarKind,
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
    pub secondary_bars: Vec<SecondaryHpBar>,
}

#[derive(Debug, Clone)]
struct TrackedBuffInstance {
    buff_no: u32,
    target_actor: ActorId,
    source_actor: Option<ActorId>,
    bag: String,
    stacks: Option<u32>,
    duration_secs: f64,
    raw_start_ts: Option<f64>,
    raw_duration: Option<f64>,
    expires_ms: Option<i64>,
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
}

#[derive(Debug, Clone, Default)]
struct ActorHpState {
    hp: Option<f64>,
    hp_max: Option<f64>,
    initial_hp: Option<f64>,
    spawn_seq: u64,
    is_avatar: bool,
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
    transport_gaps: u64,
}

pub struct LiveOverlayEngine {
    data_dir: PathBuf,
    domain: Arc<DomainContext>,
    buff_catalog: Arc<MonitorBuffCatalog>,
    overlay_buffs: OverlayBuffsConfig,
    overlay_buffs_20261225: Option<OverlayBuffsConfig>,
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
    dungeon_completed: bool,
    last_boss_battle_end: Option<(ActorId, i64)>,
    battle_counter: u64,
    active_battle_ledger: Option<ActiveBattleLedger>,
    last_finalized_battle: Option<ActiveBattleLedger>,

    // Per-fight school display (display-only!)
    actor_school_totals: FxHashMap<ActorId, FxHashMap<u32, (SchoolPresentation, f64, u64)>>,
    actor_heal_school_totals: FxHashMap<ActorId, FxHashMap<String, (SchoolPresentation, f64, u64)>>,
    current_fight_has_xueji: bool,
    archived_fights: Vec<ArchivedFightSnapshot>,

    // Boss HP & Qi
    boss_qi: FxHashMap<ActorId, BossQiTracker>,
    last_persisted_qi: FxHashMap<ActorId, (i64, bool, f64)>,
    actor_qi_peak: FxHashMap<ActorId, f64>,
    actor_hp: FxHashMap<ActorId, ActorHpState>,
    next_actor_spawn_seq: u64,
    dynamic_npcs: FxHashMap<ActorId, NpcIdentityRow>,
    actor_dmg_received: FxHashMap<ActorId, f64>,
    actor_mechanic_flags: FxHashMap<ActorId, FxHashSet<(u32, String)>>,
    boss_markers: Vec<BossHpMarker>,
    custom_boss_names: FxHashMap<i64, String>,
    last_stat_npc_no: Option<i64>,

    // Buff monitor
    monitor_selection: Vec<MonitorTargetItem>,
    live_buffs: FxHashMap<(ActorId, String, String), TrackedBuffInstance>,
    monitor_snapshot_priors: FxHashMap<(ActorId, String, String), (i64, TrackedBuffInstance)>,
    cooldown_estimates: FxHashMap<(ActorId, u32), CooldownEstimateState>,
    seen_cooldown_triggers: FxHashMap<(ActorId, u32), (f64, i64)>,
    self_actor_candidates: Vec<ActorId>,
    pinned_self_actor: Option<ActorId>,
}

impl LiveOverlayEngine {
    pub fn new(
        resources_dir: &Path,
        data_dir: PathBuf,
        buff_catalog: Arc<MonitorBuffCatalog>,
        schools_catalog: OverlaySchoolsCatalog,
        display_overlay: Option<&RdpsDisplayOverlay>,
    ) -> anyhow::Result<Self> {
        let domain = Arc::new(DomainContext::load(resources_dir)?);
        let overlay_buffs = OverlayBuffsConfig::load(resources_dir).unwrap_or_default();
        let overlay_buffs_20261225 = display_overlay.map(|d| overlay_buffs.with_20261225_extras(d));
        let boss_markers = read_boss_markers(&data_dir);
        let monitor_selection = read_monitor_selection(&data_dir);
        let custom_boss_names = read_custom_boss_names(&data_dir);
        let live_names = seed_cached_names(&data_dir);
        // Ensure portable `<exe_dir>\logs` exists right away on startup.
        let _ = portable_logs_dir();

        let rdps = SimpleRdpsStream::with_game_data_identity(
            Arc::clone(&domain),
            GameDataIdentity::ExplicitUnknown,
        );

        Ok(Self {
            data_dir,
            domain,
            buff_catalog,
            overlay_buffs,
            overlay_buffs_20261225,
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
            dungeon_completed: false,
            last_boss_battle_end: None,
            battle_counter: 0,
            active_battle_ledger: None,
            last_finalized_battle: None,
            actor_school_totals: FxHashMap::default(),
            actor_heal_school_totals: FxHashMap::default(),
            current_fight_has_xueji: false,
            archived_fights: Vec::new(),
            boss_qi: FxHashMap::default(),
            last_persisted_qi: FxHashMap::default(),
            actor_qi_peak: FxHashMap::default(),
            actor_hp: FxHashMap::default(),
            next_actor_spawn_seq: 0,
            dynamic_npcs: FxHashMap::default(),
            actor_dmg_received: FxHashMap::default(),
            actor_mechanic_flags: FxHashMap::default(),
            boss_markers,
            custom_boss_names,
            last_stat_npc_no: None,
            monitor_selection,
            live_buffs: FxHashMap::default(),
            monitor_snapshot_priors: FxHashMap::default(),
            cooldown_estimates: FxHashMap::default(),
            seen_cooldown_triggers: FxHashMap::default(),
            self_actor_candidates: Vec::new(),
            pinned_self_actor: None,
        })
    }

    fn current_game_data_sha(&self) -> Option<&str> {
        self.session_meta
            .as_ref()
            .and_then(|m| m.game_data.manifest_sha256.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    pub fn is_current_hd(&self) -> bool {
        self.current_game_data_sha() == Some(RDPS_20261225_MANIFEST_SHA256)
    }

    pub fn is_battle_active(&self) -> bool {
        self.battle_active
    }

    fn actor_hp_entry_mut(&mut self, actor: ActorId) -> &mut ActorHpState {
        let next_seq = &mut self.next_actor_spawn_seq;
        self.actor_hp.entry(actor).or_insert_with(|| {
            *next_seq += 1;
            ActorHpState {
                spawn_seq: *next_seq,
                ..ActorHpState::default()
            }
        })
    }

    fn actor_has_any_mechanic_flag(&self, actor: ActorId) -> bool {
        self.actor_mechanic_flags
            .get(&actor)
            .is_some_and(|flags| !flags.is_empty())
    }

    fn actor_has_mechanic_flag_in(&self, actor: ActorId, ids: &[u32]) -> bool {
        self.actor_mechanic_flags
            .get(&actor)
            .is_some_and(|flags| flags.iter().any(|(id, _)| ids.contains(id)))
    }

    fn active_overlay_buffs(&self) -> &OverlayBuffsConfig {
        if self.is_current_hd() {
            self.overlay_buffs_20261225
                .as_ref()
                .unwrap_or(&self.overlay_buffs)
        } else {
            &self.overlay_buffs
        }
    }

    #[allow(dead_code)]
    pub fn has_active_countdowns(&self, now_ms: i64) -> bool {
        let boss_qi_active = self
            .resolve_current_boss()
            .and_then(|(_, main, _, _)| self.boss_qi.get(&main))
            .and_then(|q| q.remaining_weak_secs(now_ms))
            .is_some();
        boss_qi_active
            || self
                .live_buffs
                .values()
                .any(|b| b.expires_ms.is_some_and(|exp| exp > now_ms))
            || self.cooldown_estimates.values().any(|e| e.expires_ms > now_ms)
    }

    fn is_local_only_session(&self) -> bool {
        self.session_meta
            .as_ref()
            .is_some_and(|m| m.schema_source == SchemaSource::LocalRuntime)
    }

    fn is_user_monitored_buff(&self, buff_no: u32) -> bool {
        let overlay_buffs = self.active_overlay_buffs();
        let id_str = buff_no.to_string();
        let overlay_slot = overlay_buffs.buffs.get(&id_str).map(|s| s.slot.as_str());
        let catalog_name = self.buff_catalog.name_of(buff_no);
        for item in &self.monitor_selection {
            if let Some(slot) = item.key.strip_prefix("group:") {
                if overlay_slot == Some(slot) {
                    return true;
                }
            } else if let Some(name) = item.key.strip_prefix("name:") {
                if catalog_name == Some(name) {
                    return true;
                }
            } else if item.key == id_str {
                return true;
            }
        }
        for rule in &self.overlay_buffs.cooldown_estimates {
            if rule.id == buff_no
                || rule.parent_buff_ids.contains(&buff_no)
                || rule.trigger_buff_ids.contains(&buff_no)
            {
                return true;
            }
        }
        false
    }

    fn should_persist_buff_event(&self, b: &BuffEvent) -> bool {
        if !self.is_local_only_session() {
            return true;
        }
        if b.kind == "remove_candidate"
            || b.kind == "unknown_operation"
            || b.kind.contains("clear")
            || b.kind.contains("aoi")
            || b.kind.contains("leave")
        {
            return true;
        }
        let Some(bno) = b.buff_no else {
            return true;
        };
        let rs = self.domain.ruleset_for(self.rdps.game_data_identity());
        rs.is_buff_relevant(bno)
            || is_tracked_mechanic_buff(bno)
            || matches!(bno, 200172 | 200173)
            || self.is_user_monitored_buff(bno)
    }

    fn should_persist_target_qi(
        &mut self,
        actor: ActorId,
        obs_ms: i64,
        current_qi: Option<f64>,
        weak: Option<bool>,
        initial: bool,
    ) -> bool {
        let weak_bool = weak.unwrap_or(false);
        let Some(qi_val) = current_qi.filter(|v| v.is_finite() && *v >= 0.0) else {
            self.last_persisted_qi.remove(&actor);
            self.actor_qi_peak.remove(&actor);
            return true;
        };
        let peak_entry = self.actor_qi_peak.entry(actor).or_insert(0.0);
        if qi_val > *peak_entry {
            *peak_entry = qi_val;
        }
        let peak = *peak_entry;
        let qi_pct = if peak > 0.0 {
            (qi_val / peak).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let should_write = if initial {
            true
        } else if let Some(&(prev_ms, prev_weak, prev_pct)) = self.last_persisted_qi.get(&actor) {
            prev_weak != weak_bool
                || obs_ms.saturating_sub(prev_ms) >= 500
                || (qi_pct - prev_pct).abs() >= 0.02
        } else {
            true
        };
        if should_write {
            self.last_persisted_qi
                .insert(actor, (obs_ms, weak_bool, qi_pct));
        }
        should_write
    }

    fn current_real_space(&self) -> Option<ActorId> {
        self.current_context
            .as_ref()
            .and_then(|c| non_zero_space(c.space_hash))
    }

    fn update_current_context(&mut self, mut next: EncounterIdentityContext) {
        if next.npcs.is_empty() {
            if let Some(prev) = self.current_context.as_ref() {
                let same_or_migrating_from_sentinel = prev.space_hash == ActorId(0)
                    || (next.space_hash != ActorId(0) && prev.space_hash == next.space_hash);
                if same_or_migrating_from_sentinel && !prev.npcs.is_empty() {
                    next.npcs = prev.npcs.clone();
                }
            }
        }
        self.current_context = Some(next);
    }

    fn freeze_open_fight(&mut self, obs_ms: i64, obs_iso: &str, set_end_iso: bool) {
        let has_open_fight = self.combat.current.as_ref().is_some_and(|c| !c.finalized)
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
                if bl.end_iso.is_none() && set_end_iso {
                    bl.end_iso = Some(obs_iso.to_string());
                }
            }
            self.finalize_active_battle_ledger();
        }
    }

    fn write_session_completion(&mut self, status: &str, reason: Option<&str>) {
        let Some(dir) = self.session_capture_dir.take() else {
            return;
        };
        let at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let session_id = self
            .session_meta
            .as_ref()
            .map(|m| m.session_id.as_str())
            .unwrap_or("local");
        let _ = atomic_write_json(
            &dir.join("completion.json"),
            &json!({
                "schemaVersion": 1,
                "at": at,
                "status": status,
                "failed": false,
                "sessionId": session_id,
                "reason": reason,
                "drainComplete": true,
            }),
        );
    }

    fn active_self_actor(&self) -> Option<ActorId> {
        self.pinned_self_actor.or_else(|| {
            (self.self_actor_candidates.len() == 1).then(|| self.self_actor_candidates[0])
        })
    }

    pub fn set_pinned_self_actor(&mut self, actor: Option<ActorId>) {
        self.pinned_self_actor = actor;
    }

    pub fn pin_self_actor(&mut self, actor: ActorId) {
        self.pinned_self_actor = Some(actor);
    }

    fn is_team_shared_boss_debuff_id(&self, buff_no: u32) -> bool {
        self.domain
            .rules_by_id
            .get(&buff_no)
            .is_some_and(|r| r.holder == "target")
            || self
                .domain
                .rdps_20261225()
                .rules_by_id
                .get(&buff_no)
                .is_some_and(|r| r.holder == "target")
            || self
                .domain
                .ruleset_for(self.rdps.game_data_identity())
                .rules_by_id
                .get(&buff_no)
                .is_some_and(|r| r.holder == "target")
    }

    pub fn effective_boss_own_only(&self, item: &MonitorTargetItem) -> bool {
        if item.target != "boss" {
            return false;
        }
        if let Some(flag) = item.own_only {
            return flag;
        }
        if let Some(slot) = item.key.strip_prefix("group:") {
            let overlay_buffs = self.active_overlay_buffs();
            let any_team = overlay_buffs
                .buffs
                .iter()
                .filter(|(_, spec)| spec.slot == slot)
                .filter_map(|(id_str, _)| id_str.parse::<u32>().ok())
                .any(|id| self.is_team_shared_boss_debuff_id(id));
            return !any_team;
        }
        if let Some(name) = item.key.strip_prefix("name:") {
            if let Some(entry) = find_folded_buff_entry(&self.buff_catalog, name) {
                let any_team = entry
                    .ids
                    .iter()
                    .copied()
                    .any(|id| self.is_team_shared_boss_debuff_id(id));
                return !any_team;
            }
            return true;
        }
        if let Ok(id) = item.key.parse::<u32>() {
            return !self.is_team_shared_boss_debuff_id(id);
        }
        true
    }

    pub fn set_monitor_selection(&mut self, selection: Vec<MonitorTargetItem>) {
        self.monitor_selection = selection;
        let _ = save_monitor_selection(&self.data_dir, &self.monitor_selection);
    }

    pub fn add_monitor_target(&mut self, key: String, target: &str, own_only: Option<bool>) {
        let tgt = if target == "boss" { "boss" } else { "self" };
        let normalized_own_only = if tgt == "boss" { own_only } else { None };
        if let Some(existing) = self
            .monitor_selection
            .iter_mut()
            .find(|m| m.key == key && m.target == tgt)
        {
            existing.own_only = normalized_own_only;
            let _ = save_monitor_selection(&self.data_dir, &self.monitor_selection);
            return;
        }
        self.monitor_selection.push(MonitorTargetItem {
            key,
            target: tgt.to_string(),
            own_only: normalized_own_only,
        });
        let _ = save_monitor_selection(&self.data_dir, &self.monitor_selection);
    }

    pub fn toggle_monitor_target_own_only(&mut self, key: &str, target: &str) {
        if target != "boss" {
            return;
        }
        let Some(idx) = self
            .monitor_selection
            .iter()
            .position(|m| m.key == key && m.target == "boss")
        else {
            return;
        };
        let next = !self.effective_boss_own_only(&self.monitor_selection[idx]);
        self.monitor_selection[idx].own_only = Some(next);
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
        self.write_session_completion("stopped", Some("collector_shutdown"));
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
                if let Some(bl) = self.active_battle_ledger.as_mut() {
                    if bl.end_iso.is_none() {
                        bl.transport_gaps = bl.transport_gaps.saturating_add(1);
                    }
                }
                self.dungeon_completed = false;
                self.boss_qi.clear();
                self.live_buffs.clear();
                self.monitor_snapshot_priors.clear();
                self.cooldown_estimates.clear();
                self.seen_cooldown_triggers.clear();
                self.actor_hp.clear();
                self.dynamic_npcs.clear();
                self.actor_dmg_received.clear();
                self.actor_mechanic_flags.clear();
                self.last_persisted_qi.clear();
                self.actor_qi_peak.clear();
            }
            CaptureServiceEvent::Decoded {
                ordinal,
                observed_at_ms,
                observed_at_utc,
                output,
            } => {
                self.ingest_decoded(ordinal, observed_at_ms, &observed_at_utc, output);
            }
            CaptureServiceEvent::SessionEnded { reason } => {
                self.capture_live = false;
                self.archive_current_fight_snapshot(Utc::now().timestamp_millis());
                self.finalize_active_battle_ledger();
                self.clear_last_finalized_battle();
                if let Some(ref cache) = self.identity_cache {
                    let _ = cache.publish();
                }
                let _ = self.ledger.close();
                self.write_session_completion("stopped", Some(&reason));
                self.dungeon_completed = false;
                self.monitor_snapshot_priors.clear();
                self.self_actor_candidates.clear();
                self.pinned_self_actor = None;
            }
            CaptureServiceEvent::Diagnostic { .. } => {}
        }
    }

    fn start_new_session(&mut self, meta: LiveSessionMetadata) {
        self.archive_current_fight_snapshot(Utc::now().timestamp_millis());
        self.finalize_active_battle_ledger();
        self.clear_last_finalized_battle();
        if let Some(ref cache) = self.identity_cache {
            let _ = cache.publish();
        }
        let _ = self.ledger.close();
        self.write_session_completion("stopped", Some("session_rotated"));

        let gd_sha = meta.game_data.manifest_sha256.clone();
        match meta.schema_source {
            SchemaSource::Builtin => {
                self.domain.set_local_runtime_preset(None);
            }
            SchemaSource::RemoteSigned => {
                self.domain.set_local_runtime_preset(None);
                if meta.decoder_proof.is_some() {
                    self.domain
                        .admit_verified_remote_preset(meta.schema_preset, gd_sha.as_deref());
                }
            }
            SchemaSource::LocalRuntime => {
                self.domain
                    .set_local_runtime_preset(Some(meta.schema_preset));
            }
        }
        self.rdps = SimpleRdpsStream::with_game_data_identity(
            Arc::clone(&self.domain),
            GameDataIdentity::from_live_manifest(gd_sha),
        );
        self.rdps.set_initial_schema_preset(Some(meta.schema_preset));
        self.live_buffs.clear();
        self.monitor_snapshot_priors.clear();
        self.cooldown_estimates.clear();
        self.seen_cooldown_triggers.clear();
        self.actor_school_totals.clear();
        self.actor_heal_school_totals.clear();
        self.actor_hp.clear();
        self.next_actor_spawn_seq = 0;
        self.dynamic_npcs.clear();
        self.actor_dmg_received.clear();
        self.actor_mechanic_flags.clear();
        self.boss_qi.clear();
        self.last_persisted_qi.clear();
        self.actor_qi_peak.clear();
        self.current_context = None;
        self.battle_active = false;
        self.dungeon_completed = false;
        self.last_boss_battle_end = None;
        self.last_finalized_battle = None;
        self.current_fight_has_xueji = false;
        self.self_actor_candidates.clear();
        self.pinned_self_actor = None;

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
            let mut schema_profile_json = json!({
                "id": meta.schema_profile_id,
                "count": meta.schema_preset,
                "sha256": meta.schema_sha256,
                "source": meta.schema_source.as_str(),
                "clientBuildSha256": meta.client_build_sha256,
                "gameDataSha256": meta.game_data.manifest_sha256,
                "legacyReplayFallback": false,
            });
            if meta.schema_source == SchemaSource::RemoteSigned {
                if let Some(ref proof) = meta.decoder_proof {
                    if let Some(obj) = schema_profile_json.as_object_mut() {
                        obj.insert("decoderProof".to_string(), json!(proof));
                    }
                }
            }
            let _ = atomic_write_json(
                &capture_dir.join("manifest.json"),
                &json!({
                    "schemaVersion": 1,
                    "sessionId": meta.session_id,
                    "mode": "live",
                    "clientBuildSha256": meta.client_build_sha256,
                    "gameData": meta.game_data,
                    "schemaPreset": meta.schema_preset,
                    "schemaSource": meta.schema_source.as_str(),
                    "uploadEligible": meta.schema_source.is_upload_eligible(),
                    "propertySchemaProfile": schema_profile_json,
                }),
            );
            self.session_capture_dir = Some(capture_dir);
            const SESSION_RETENTION_MAX_BYTES: u64 = 1_500_000_000;
            const SESSION_RETENTION_KEEP_RECENT: usize = 5;
            let (pruned_count, pruned_bytes) = prune_old_completed_sessions(
                &logs_root,
                SESSION_RETENTION_MAX_BYTES,
                SESSION_RETENTION_KEEP_RECENT,
                Some(session_dir.as_path()),
            );
            if pruned_count > 0 {
                crate::logging::log_line(&format!(
                    "Session retention pruned {pruned_count} old completed session(s), freed {:.1} MiB",
                    pruned_bytes as f64 / (1024.0 * 1024.0),
                ));
            }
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

        // 1b. Dynamic NPC spawns (`AreaCreateEntityMsg(Npc)` metadata for adds/mechanics/heal targets)
        for npc in &out.dynamic_npc_spawns {
            self.dynamic_npcs.insert(npc.actor_hash, npc.clone());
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
                        self.dynamic_npcs.remove(&actor);
                        self.actor_mechanic_flags.remove(&actor);
                        self.actor_dmg_received.remove(&actor);
                        self.boss_qi.remove(&actor);
                        self.last_persisted_qi.remove(&actor);
                        self.actor_qi_peak.remove(&actor);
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
                    let is_avatar =
                        matches!(attr.target_class.as_deref(), Some("Avatar" | "MainPlayer"));
                    if attr_name == "HP" {
                        let st = self.actor_hp_entry_mut(actor);
                        st.hp = Some(val);
                        if st.initial_hp.is_none() && val > 0.0 {
                            st.initial_hp = Some(val);
                        }
                        if is_avatar {
                            st.is_avatar = true;
                        }
                    } else if attr_name == "HP_MAX" && val > 0.0 {
                        let st = self.actor_hp_entry_mut(actor);
                        st.hp_max = Some(val);
                        if is_avatar {
                            st.is_avatar = true;
                        }
                    } else if matches!(attr_name, "SELF_HP_SHIELD" | "TOTAL_HP_SHIELD") {
                        let st = self.actor_hp_entry_mut(actor);
                        st.observe_shield(attr_name, val);
                        if is_avatar {
                            st.is_avatar = true;
                        }
                    } else if is_avatar {
                        if let Some(st) = self.actor_hp.get_mut(&actor) {
                            st.is_avatar = true;
                        }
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

        // 3. Monitor Control Events (identity conflict + buff invalidation + interleaved live buff state)
        // `ProtoDecoderWorker` emits every `BuffEvent` into `monitor_events` in exact traversal
        // order alongside `Invalidate`, so `rdps`, `boss_qi`, `current_fight_has_xueji`, and
        // `live_buffs` must all be driven here so same-`AoiProp` clears/snapshots never resurrect
        // pre-invalidation buffs.
        let mut saw_monitor_buff = false;
        self.monitor_snapshot_priors
            .retain(|_, (st_ms, _)| *st_ms == obs_ms);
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
                    reason,
                } => {
                    let target_actor = *target_actor_hash;
                    let is_bag_snapshot = reason == "bag_snapshot";
                    self.rdps.observe_monitor_invalidate_with_reason(
                        target_actor,
                        bag.as_deref(),
                        obs_ms,
                        Some(reason.as_str()),
                    );
                    if bag.is_none() || bag.as_deref() == Some("ac_buffs") {
                        if let Some(a) = target_actor {
                            if let Some(q) = self.boss_qi.get_mut(&a) {
                                q.clear_extension_buffs();
                            }
                        } else {
                            for q in self.boss_qi.values_mut() {
                                q.clear_extension_buffs();
                            }
                        }
                    }
                    // Mirror upstream `buff-monitor-feed.cjs:61` + `buff-cooldown-estimates.cjs:12`:
                    // every `monitor_invalidate` clears cooldown estimates and dedup cache for the
                    // target actor (or all actors when `None`), regardless of `bag`.
                    if let Some(a) = target_actor {
                        self.cooldown_estimates.retain(|(actor, _), _| *actor != a);
                        self.seen_cooldown_triggers
                            .retain(|(actor, _), _| *actor != a);
                    } else {
                        self.cooldown_estimates.clear();
                        self.seen_cooldown_triggers.clear();
                    }
                    if !is_bag_snapshot {
                        match (target_actor, bag.as_deref()) {
                            (Some(a), Some(bag_name)) => {
                                self.monitor_snapshot_priors
                                    .retain(|(actor, existing_bag, _), _| {
                                        *actor != a || existing_bag != bag_name
                                    });
                            }
                            (Some(a), None) => {
                                self.monitor_snapshot_priors
                                    .retain(|(actor, _, _), _| *actor != a);
                            }
                            (None, Some(bag_name)) => {
                                self.monitor_snapshot_priors
                                    .retain(|(_, existing_bag, _), _| existing_bag != bag_name);
                            }
                            (None, None) => {
                                self.monitor_snapshot_priors.clear();
                            }
                        }
                    }
                    match (target_actor, bag.as_deref()) {
                        (Some(a), Some(bag_name)) => {
                            let keys: Vec<(ActorId, String, String)> = self
                                .live_buffs
                                .keys()
                                .filter(|(actor, existing_bag, _)| {
                                    *actor == a && existing_bag == bag_name
                                })
                                .cloned()
                                .collect();
                            for k in keys {
                                if let Some(lb) = self.live_buffs.remove(&k) {
                                    if is_bag_snapshot {
                                        self.monitor_snapshot_priors
                                            .entry(k)
                                            .or_insert((obs_ms, lb));
                                    }
                                }
                            }
                            if let Some(flags) = self.actor_mechanic_flags.get_mut(&a) {
                                flags.retain(|(_, b)| b != bag_name);
                                if flags.is_empty() {
                                    self.actor_mechanic_flags.remove(&a);
                                }
                            }
                        }
                        (Some(a), None) => {
                            let keys: Vec<(ActorId, String, String)> = self
                                .live_buffs
                                .keys()
                                .filter(|(actor, _, _)| *actor == a)
                                .cloned()
                                .collect();
                            for k in keys {
                                if let Some(lb) = self.live_buffs.remove(&k) {
                                    if is_bag_snapshot {
                                        self.monitor_snapshot_priors
                                            .entry(k)
                                            .or_insert((obs_ms, lb));
                                    }
                                }
                            }
                            self.actor_mechanic_flags.remove(&a);
                            if reason == "observed_aoi_leave"
                                || reason.starts_with("observed_aoi_")
                                || reason.starts_with("guid_rebound")
                            {
                                self.actor_hp.remove(&a);
                                self.dynamic_npcs.remove(&a);
                                self.actor_dmg_received.remove(&a);
                                self.boss_qi.remove(&a);
                                self.last_persisted_qi.remove(&a);
                                self.actor_qi_peak.remove(&a);
                            }
                        }
                        (None, Some(bag_name)) => {
                            let keys: Vec<(ActorId, String, String)> = self
                                .live_buffs
                                .keys()
                                .filter(|(_, existing_bag, _)| existing_bag == bag_name)
                                .cloned()
                                .collect();
                            for k in keys {
                                if let Some(lb) = self.live_buffs.remove(&k) {
                                    if is_bag_snapshot {
                                        self.monitor_snapshot_priors
                                            .entry(k)
                                            .or_insert((obs_ms, lb));
                                    }
                                }
                            }
                            self.actor_mechanic_flags.retain(|_, flags| {
                                flags.retain(|(_, b)| b != bag_name);
                                !flags.is_empty()
                            });
                        }
                        (None, None) => {
                            for (k, lb) in self.live_buffs.drain() {
                                if is_bag_snapshot {
                                    self.monitor_snapshot_priors
                                        .entry(k)
                                        .or_insert((obs_ms, lb));
                                }
                            }
                            self.actor_mechanic_flags.clear();
                        }
                    }
                }
                MonitorControlEvent::Buff(b) => {
                    saw_monitor_buff = true;
                    self.observe_monitor_buff(b, obs_ms);
                    self.observe_live_buff_state(b, obs_ms, Some(ordinal));
                }
            }
        }

        // 4. Buff events ledger persistence (plus fallback live buff-state ingestion only if
        // synthetic input omitted `monitor_events`).
        for b in &out.buff_events {
            if !saw_monitor_buff {
                self.observe_live_buff_state(b, obs_ms, Some(ordinal));
            }
            if let Some(ref dir) = cap_dir {
                if self.should_persist_buff_event(b) {
                    let changes = if b.start_ts_changed == Some(true) {
                        json!({ "start_ts": b.raw_start_timestamp })
                    } else {
                        json!({})
                    };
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
                            "skill_id": b.skill_id,
                            "level": b.level,
                            "charge_level": b.charge_level,
                            "sourceActorHash": b.source_actor_hash,
                            "duration": b.duration,
                            "durationSeconds": b.duration_seconds,
                            "rawStartTimestamp": b.raw_start_timestamp,
                            "startTimestampSeconds": b.start_timestamp_seconds,
                            "changes": changes,
                            "initial": b.initial,
                            "completeFields": b.complete_fields,
                            "sourceChanged": b.source_changed,
                            "resourceChangeSuccess": b.resource_change_success,
                        }),
                    );
                }
            }
        }

        // 5. Encounter events (Boss battle state + Dungeon completion + Target Qi)
        for ev in &out.encounter_events {
            match ev {
                EncounterEvent::Identity(ctx) => {
                    self.rdps.observe_encounter(ev, obs_iso, obs_ms);
                    let prev_space = self.current_real_space();
                    let new_space = non_zero_space(ctx.space_hash);
                    let space_changed = prev_space.is_some()
                        && new_space.is_some()
                        && prev_space != new_space;
                    if space_changed {
                        // Freeze & archive any open fight against the OLD space context
                        // BEFORE overwriting `self.current_context` with the new space!
                        self.freeze_open_fight(obs_ms, obs_iso, false);
                        self.rdps.clear_active_encounter();
                        self.last_rdps_snapshot = None;
                        self.current_clock = None;
                        self.clear_last_finalized_battle();
                        self.last_stat_npc_no = None;
                        self.dungeon_completed = false;
                        self.boss_qi.clear();
                        self.last_persisted_qi.clear();
                        self.actor_qi_peak.clear();
                        for st in self.actor_hp.values_mut() {
                            st.clear_shield();
                        }
                        self.battle_active = false;
                        self.last_boss_battle_end = None;
                        self.actor_hp.retain(|actor, _| {
                            ctx.npcs.iter().any(|npc| npc.actor_hash == *actor)
                                || out.dynamic_npc_spawns.iter().any(|n| n.actor_hash == *actor)
                        });
                        self.dynamic_npcs.retain(|actor, _| {
                            out.dynamic_npc_spawns.iter().any(|n| n.actor_hash == *actor)
                        });
                        self.actor_mechanic_flags.retain(|actor, _| {
                            packet_has_mechanic_buff_for(
                                &out.monitor_events,
                                &out.buff_events,
                                *actor,
                            )
                        });
                        self.actor_dmg_received.clear();
                    }
                    self.update_current_context(ctx.clone());
                    if !space_changed {
                        if let Some(bl) = self.active_battle_ledger.as_mut() {
                            if bl.space_hash == ctx.space_hash {
                                bl.identity_ctx = self.current_context.clone();
                            } else if ctx.space_hash == ActorId(0) {
                                if let Some(ref mut id_ctx) = bl.identity_ctx {
                                    if id_ctx.npcs.is_empty() && !ctx.npcs.is_empty() {
                                        id_ctx.npcs = ctx.npcs.clone();
                                    }
                                } else {
                                    let mut merged = ctx.clone();
                                    merged.space_hash = bl.space_hash;
                                    bl.identity_ctx = Some(merged);
                                }
                            }
                        }
                    }
                    if ctx.space_hash != ActorId(0) {
                        if let Some(ref dir) = cap_dir {
                            let mut ev_json = json!({
                                "source": src_json,
                                "observedAt": obs_iso,
                                "transportRecordOrdinal": ordinal,
                                "kind": "encounter-identity",
                                "spaceHash": ctx.space_hash,
                                "dungeonSid": ctx.dungeon_sid,
                                "dungeonGameId": ctx.dungeon_game_id,
                                "npcs": ctx.npcs,
                                "preset": ctx.preset,
                                "nameSource": Value::Null,
                            });
                            if let Some(ref proof) = ctx.decoder_proof {
                                if let Some(obj) = ev_json.as_object_mut() {
                                    obj.insert("decoderProof".to_string(), json!(proof));
                                }
                            }
                            let _ = self
                                .ledger
                                .append_json(&dir.join("encounter-events.jsonl"), &ev_json);
                        }
                    }
                }
                EncounterEvent::BossBattleState {
                    active,
                    initial,
                    previous_active,
                    state_changed,
                    space_hash,
                    context,
                } => {
                    let prev_space = self.current_real_space();
                    let new_space = non_zero_space(*space_hash);
                    let space_changed = prev_space.is_some()
                        && new_space.is_some()
                        && prev_space != new_space;

                    if *active && !*initial && *previous_active == Some(false) {
                        let is_post_wipe_bounce = new_space.is_some()
                            && self.last_boss_battle_end.is_some_and(|(end_sp, end_ms)| {
                                Some(end_sp) == new_space
                                    && obs_ms >= end_ms
                                    && obs_ms.saturating_sub(end_ms) <= 3_000
                            });
                        if !is_post_wipe_bounce {
                            let sid = self
                                .session_meta
                                .as_ref()
                                .map(|m| m.session_id.clone())
                                .unwrap_or_else(|| "local".to_string());
                            let mut new_clock = EncounterClock {
                                session_id: sid.clone(),
                                // Always bind to the first live StatisticRpc of THIS encounter, never
                                // inheriting the previous boss's `npc_no` in multi-boss dungeons!
                                npc_no: 0,
                                start_ms: obs_ms,
                                end_ms: None,
                                space_hash: new_space,
                            };
                            let attached = self.combat.attach_early_pull_clock(
                                new_clock.clone(),
                                new_space,
                                obs_ms,
                                1_000,
                            );
                            let ledger_npc_no = if attached {
                                if self.rdps.has_active_encounter()
                                    && self.last_rdps_snapshot.is_some()
                                {
                                    self.rdps.observe_encounter(
                                        &EncounterEvent::Identity(context.clone()),
                                        obs_iso,
                                        obs_ms,
                                    );
                                    if self
                                        .rdps
                                        .reanchor_active_encounter(obs_iso, obs_ms, *space_hash)
                                    {
                                        self.last_rdps_snapshot = Some(self.rdps.snapshot());
                                    }
                                } else {
                                    self.rdps.observe_encounter(ev, obs_iso, obs_ms);
                                    self.last_rdps_snapshot = None;
                                }
                                self.finalize_active_battle_ledger();
                                self.update_current_context(context.clone());
                                self.battle_active = true;
                                self.dungeon_completed = false;
                                self.last_boss_battle_end = None;
                                self.clear_last_finalized_battle();
                                let cur_npc = self
                                    .combat
                                    .current
                                    .as_ref()
                                    .map(|c| c.npc_no)
                                    .unwrap_or(0);
                                if cur_npc != 0 {
                                    new_clock.npc_no = cur_npc;
                                    if let Some(c) = self.combat.current.as_mut() {
                                        if let Some(clk) = c.clock.as_mut() {
                                            if clk.npc_no == 0 {
                                                clk.npc_no = cur_npc;
                                            }
                                        }
                                    }
                                }
                                cur_npc
                            } else {
                                self.rdps.observe_encounter(ev, obs_iso, obs_ms);
                                self.archive_current_fight_snapshot(obs_ms);
                                self.combat.archive();
                                self.finalize_active_battle_ledger();
                                self.update_current_context(context.clone());
                                self.battle_active = true;
                                self.dungeon_completed = false;
                                self.last_boss_battle_end = None;
                                self.clear_last_finalized_battle();
                                self.actor_school_totals.clear();
                                self.actor_heal_school_totals.clear();
                                self.actor_dmg_received.clear();
                                self.boss_qi.clear();
                                self.last_persisted_qi.clear();
                                self.actor_qi_peak.clear();
                                for st in self.actor_hp.values_mut() {
                                    st.clear_shield();
                                }
                                self.last_rdps_snapshot = None;
                                self.current_fight_has_xueji = false;
                                self.last_stat_npc_no = None;
                                0
                            };
                            self.battle_counter += 1;
                            let bid = format!("{sid}-{:03}", self.battle_counter);
                            self.current_clock = Some(new_clock);
                            self.active_battle_ledger = Some(ActiveBattleLedger {
                                id: bid.clone(),
                                path_key: bid.clone(),
                                npc_no: ledger_npc_no,
                                start_iso: obs_iso.to_string(),
                                start_ms: obs_ms,
                                end_iso: None,
                                space_hash: *space_hash,
                                identity_ctx: self.current_context.clone(),
                                last_stats_val: None,
                                transport_gaps: 0,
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
                            if space_changed {
                                self.last_persisted_qi.clear();
                                self.actor_qi_peak.clear();
                                self.actor_hp.retain(|actor, _| {
                                    context.npcs.iter().any(|npc| npc.actor_hash == *actor)
                                        || out
                                            .dynamic_npc_spawns
                                            .iter()
                                            .any(|n| n.actor_hash == *actor)
                                });
                                self.dynamic_npcs.retain(|actor, _| {
                                    out.dynamic_npc_spawns.iter().any(|n| n.actor_hash == *actor)
                                });
                                self.actor_mechanic_flags.retain(|actor, _| {
                                    packet_has_mechanic_buff_for(
                                        &out.monitor_events,
                                        &out.buff_events,
                                        *actor,
                                    )
                                });
                                self.actor_dmg_received.clear();
                            }
                        }
                    } else if (!*active && !*initial) || *initial || space_changed {
                        self.rdps.observe_encounter(ev, obs_iso, obs_ms);
                        let was_battle_active = self.battle_active;
                        // On same-space BossBattleState(false), refresh current_context &
                        // active_battle_ledger.identity_ctx BEFORE freeze_open_fight writes battle.json!
                        // On map transition (initial || space_changed), freeze Boss 1 BEFORE switching context!
                        if !*active && !*initial && !space_changed {
                            self.update_current_context(context.clone());
                            if let Some(bl) = self.active_battle_ledger.as_mut() {
                                if bl.space_hash == ActorId(0) && *space_hash != ActorId(0) {
                                    bl.space_hash = *space_hash;
                                }
                                if *space_hash == ActorId(0) || bl.space_hash == *space_hash {
                                    bl.identity_ctx = self.current_context.clone();
                                }
                            }
                        }
                        self.freeze_open_fight(obs_ms, obs_iso, !*initial);
                        self.update_current_context(context.clone());
                        self.battle_active = *active;
                        if *active {
                            self.dungeon_completed = false;
                        }
                        if !*active || *initial || space_changed {
                            self.actor_dmg_received.clear();
                            self.boss_qi.clear();
                            self.last_persisted_qi.clear();
                            self.actor_qi_peak.clear();
                        }
                        if *initial || space_changed {
                            // Detach previous space's clock & ledger so stale Boss 1 heartbeats on
                            // Boss 2's map never mutate Boss 1's battle or Boss 2's HP bar label!
                            self.dungeon_completed = false;
                            self.current_clock = None;
                            self.clear_last_finalized_battle();
                            self.last_boss_battle_end = None;
                            self.last_stat_npc_no = None;
                            for st in self.actor_hp.values_mut() {
                                st.clear_shield();
                            }
                        } else if !*active && !*initial && was_battle_active {
                            self.last_boss_battle_end = new_space.map(|sp| (sp, obs_ms));
                        }
                        if space_changed {
                            self.actor_hp.retain(|actor, _| {
                                context.npcs.iter().any(|npc| npc.actor_hash == *actor)
                                    || out
                                        .dynamic_npc_spawns
                                        .iter()
                                        .any(|n| n.actor_hash == *actor)
                            });
                            self.dynamic_npcs.retain(|actor, _| {
                                out.dynamic_npc_spawns.iter().any(|n| n.actor_hash == *actor)
                            });
                            self.actor_mechanic_flags.retain(|actor, _| {
                                packet_has_mechanic_buff_for(
                                    &out.monitor_events,
                                    &out.buff_events,
                                    *actor,
                                )
                            });
                        }
                    } else {
                        self.rdps.observe_encounter(ev, obs_iso, obs_ms);
                        self.update_current_context(context.clone());
                        self.battle_active = *active;
                        if *active {
                            self.dungeon_completed = false;
                        }
                        if !space_changed {
                            if let Some(bl) = self.active_battle_ledger.as_mut() {
                                if bl.space_hash == *space_hash {
                                    bl.identity_ctx = self.current_context.clone();
                                }
                            }
                        }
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
                    self.rdps.observe_encounter(ev, obs_iso, obs_ms);
                    self.freeze_open_fight(obs_ms, obs_iso, true);
                    self.update_current_context(context.clone());
                    self.battle_active = false;
                    self.dungeon_completed = true;
                    self.boss_qi.clear();
                    self.actor_dmg_received.clear();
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
                    self.rdps.observe_encounter(ev, obs_iso, obs_ms);
                    self.boss_qi
                        .entry(*target_actor_hash)
                        .or_default()
                        .observe_qi(*current_qi, *weak, obs_ms);
                    if let Some(ref dir) = cap_dir {
                        if self.should_persist_target_qi(
                            *target_actor_hash,
                            obs_ms,
                            *current_qi,
                            *weak,
                            *initial,
                        ) {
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
        }

        // 6. Damage hits (rDPS + school display inference + secondary-add damage + ledger)
        // Note: `hit.hurt` is effective HP change (including heals), NOT per-source Qi damage.
        for hit in &out.damage_events {
            self.rdps.observe_damage(hit, obs_ms, Some(ordinal));
            if hit.amount.is_finite() && hit.amount > 0.0 {
                *self
                    .actor_dmg_received
                    .entry(hit.target_actor_hash)
                    .or_insert(0.0) += hit.amount;
                if let Some(heal_school) = self
                    .schools_catalog
                    .lookup_heal_school(hit.raw_skill_id, hit.raw_calcpoint_id)
                {
                    let key = heal_school.id.to_string();
                    let per_actor = self
                        .actor_heal_school_totals
                        .entry(hit.source_actor_hash)
                        .or_default();
                    let entry = per_actor
                        .entry(key)
                        .or_insert_with(|| (heal_school, 0.0, 0));
                    entry.1 += hit.amount;
                    entry.2 += 1;
                }
            }
            if hit.source_actor_hash != hit.target_actor_hash {
                if hit.amount.is_finite() && hit.amount > 0.0 {
                    let gd_sha = self
                        .session_meta
                        .as_ref()
                        .and_then(|m| m.game_data.manifest_sha256.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(school) = self.schools_catalog.lookup_skill_for_game_data(
                        gd_sha,
                        hit.raw_skill_id,
                        hit.raw_calcpoint_id,
                        None,
                    ) {
                        let school_id = school.id;
                        let per_actor = self
                            .actor_school_totals
                            .entry(hit.source_actor_hash)
                            .or_default();
                        let entry = per_actor
                            .entry(school_id)
                            .or_insert_with(|| (school, 0.0, 0));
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
            let parsed_raw_skill_id = tip
                .raw_skill_id
                .as_deref()
                .and_then(|s| s.trim().parse::<i64>().ok());
            if tip.amount.is_finite() && tip.amount > 0.0 {
                if let Some(src) = tip.source_actor_hash {
                    if let Some(heal_school) = self
                        .schools_catalog
                        .lookup_heal_school(parsed_raw_skill_id, None)
                    {
                        let key = heal_school.id.to_string();
                        let per_actor = self.actor_heal_school_totals.entry(src).or_default();
                        let entry = per_actor
                            .entry(key)
                            .or_insert_with(|| (heal_school, 0.0, 0));
                        entry.1 += tip.amount;
                        entry.2 += 1;
                    }
                }
            }
            if let Some(ref dir) = cap_dir {
                let raw_skill_id_json = match (parsed_raw_skill_id, tip.raw_skill_id.as_deref()) {
                    (Some(id), _) => json!(id),
                    (None, Some(s)) => json!(s),
                    (None, None) => Value::Null,
                };
                let _ = self.ledger.append_json(
                    &dir.join("auxiliary-number-tips.jsonl"),
                    &json!({
                        "source": src_json,
                        "observedAt": obs_iso,
                        "transportRecordOrdinal": ordinal,
                        "resource": "hp",
                        "kind": tip.kind,
                        "reason": tip.reason,
                        "syncId": tip.sync_id,
                        "syncSubIndex": tip.sync_sub_index,
                        "sourceActorHash": tip.source_actor_hash,
                        "targetActorHash": tip.target_actor_hash,
                        "rawSkillId": raw_skill_id_json,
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
                    let cur_space = self.current_real_space();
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
                            let fight_space = c.space_hash.filter(|&s| s != ActorId(0));
                            let diff_space = fight_space.is_some()
                                && cur_space.is_some()
                                && fight_space != cur_space;
                            let end_anchor = c
                                .clock
                                .as_ref()
                                .and_then(|clk| clk.end_ms)
                                .or(c.ended_at_ms);
                            let past_grace = end_anchor.is_some_and(|e| obs_ms > e + 2_500);
                            let supplies_missing_tc = live.time_cost_seconds > 0.0
                                && c.authoritative_seconds.is_none()
                                && !diff_space;
                            let stale_carryover = ended
                                && !self.battle_active
                                && !supplies_missing_tc
                                && yysls_domain::is_stale_carryover(&c.actors, &live.actors);
                            if stale_carryover {
                                (false, true)
                            } else if !reset
                                && ended
                                && !self.battle_active
                                && !supplies_missing_tc
                                && (diff_space || past_grace)
                            {
                                if total_dmg.is_finite() && total_dmg > 0.0 {
                                    (true, false)
                                } else {
                                    (false, true)
                                }
                            } else {
                                (reset, false)
                            }
                        }
                        None => {
                            let stale = live.time_cost_seconds <= 0.0
                                && self.combat.history.last().is_some_and(|p| {
                                    yysls_domain::is_stale_carryover(&p.actors, &live.actors)
                                });
                            (false, stale)
                        }
                    };
                    if is_stale_ended {
                        // Ignore stale carry-over StatisticRpc heartbeats after battle end,
                        // across Boss 1 -> Boss 2 map transitions, or right after combat.archive().
                        continue;
                    }
                    if will_reset {
                        // Archive the completed/wiped pull BEFORE `combat.ingest` resets it!
                        self.archive_current_fight_snapshot(obs_ms);
                        self.combat.archive();
                        self.finalize_active_battle_ledger();
                        self.clear_last_finalized_battle();
                        self.actor_school_totals.clear();
                        self.actor_heal_school_totals.clear();
                        self.actor_dmg_received.clear();
                        self.boss_qi.clear();
                        for st in self.actor_hp.values_mut() {
                            st.clear_shield();
                        }
                        self.last_rdps_snapshot = None;
                        self.current_fight_has_xueji = false;
                        if total_dmg > 0.0 && live.npc_no != 0 {
                            self.rdps
                                .start_fallback_encounter(live.npc_no, obs_iso, obs_ms);
                        } else {
                            self.rdps.clear_active_encounter();
                        }
                    } else if total_dmg > 0.0
                        && live.npc_no != 0
                        && (!self.rdps.has_encounter_for(live.npc_no)
                            || (self.combat.current.is_none()
                                && !self.rdps.has_active_encounter()
                                && self.last_finalized_battle.is_none()))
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
                        let local_only = self.is_local_only_session();
                        let mut snap_val = serde_json::to_value(&snap).unwrap_or(Value::Null);
                        if let Some(obj) = snap_val.as_object_mut() {
                            obj.insert("source".to_string(), src_json.clone());
                            if local_only {
                                obj.insert("transfers".to_string(), json!([]));
                                obj.insert("reasons".to_string(), json!([]));
                            }
                        }
                        if let Some(ref mut bl) = self.active_battle_ledger {
                            if bl.npc_no == 0 {
                                bl.npc_no = live.npc_no;
                            }
                            update_ledger_stats(bl, stat_row.clone());
                            if let Some(ref dir) = cap_dir {
                                let bdir = dir.join("battles").join(&bl.path_key);
                                let _ = self
                                    .ledger
                                    .append_json(&bdir.join("statistics.jsonl"), &stat_row);
                                let _ = self.ledger.append_json(
                                    &bdir.join("snapshots.jsonl"),
                                    &json!({
                                        "statistics": stat_row,
                                        "attribution": snap_val,
                                    }),
                                );
                            }
                        } else if let Some(mut bl) = self.last_finalized_battle.take() {
                            // Post-kill settlement StatisticRpc (carrying authoritative
                            // `timeCostSeconds` & final damage) arrived shortly after
                            // `BossBattleState(false)` — append & refresh `battle.json`!
                            if bl.npc_no == 0 || bl.npc_no == live.npc_no {
                                bl.npc_no = live.npc_no;
                                update_ledger_stats(&mut bl, stat_row.clone());
                                if let Some(ref dir) = cap_dir {
                                    let bdir = dir.join("battles").join(&bl.path_key);
                                    let _ = self
                                        .ledger
                                        .append_json(&bdir.join("statistics.jsonl"), &stat_row);
                                    let _ = self.ledger.append_json(
                                        &bdir.join("snapshots.jsonl"),
                                        &json!({
                                            "statistics": stat_row,
                                            "attribution": snap_val,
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
                            .or(self.last_finalized_battle.as_ref())
                            .map(|b| (b.start_iso.clone(), b.npc_no, b.space_hash));
                        let serialized_actors: Vec<Value> = detail
                            .actors
                            .iter()
                            .map(serialize_settlement_actor)
                            .collect();
                        let _ = self.ledger.append_json(
                            &dir.join("settlement-details.jsonl"),
                            &json!({
                                "schemaVersion": 1,
                                "source": src_json,
                                "observedAt": obs_iso,
                                "transportRecordOrdinal": ordinal,
                                "kind": "server-detailed-settlement",
                                "statType": detail.stat_type,
                                "timeCostSeconds": detail.time_cost_seconds,
                                "actors": serialized_actors,
                                "resource": "HP-statistic-categories",
                                "perHit": false,
                                "limits": [
                                    "End settlement has no per-hit timestamp or buff snapshot.",
                                    "Numeric skill totals and hit-result breakdowns are alternative views, not additive.",
                                    "Damage totals may include self/friendly damage; target hostility must be established separately.",
                                    "absorb_dmg retains server naming; not treated as qi output.",
                                    "Boss identity is contextual unless explicitly present in the payload.",
                                ],
                                "encounterContext": anchor.map(|(s, n, sp)| json!({
                                    "association": "unverified-receive-order-context",
                                    "startObservedAt": s,
                                    "npcNo": n,
                                    "spaceHash": sp,
                                })),
                            }),
                        );
                    }
                }
            }
        }
    }

    fn observe_live_buff_state(&mut self, b: &BuffEvent, obs_ms: i64, ordinal: Option<u64>) {
        self.rdps.observe_buff_with_ordinal(b, obs_ms, ordinal);
        if b.kind == "unknown_operation" {
            return;
        }
        if let Some(no) = b.buff_no {
            if let Some(actor) = b.target_actor_hash {
                if is_tracked_mechanic_buff(no) {
                    let bag = b.bag.as_deref().unwrap_or("");
                    if b.kind == "remove_candidate" || b.kind.contains("clear") {
                        if let Some(flags) = self.actor_mechanic_flags.get_mut(&actor) {
                            flags.retain(|(id, existing_bag)| {
                                *id != no || (!bag.is_empty() && existing_bag != bag)
                            });
                            if flags.is_empty() {
                                self.actor_mechanic_flags.remove(&actor);
                            }
                        }
                    } else if matches!(
                        b.kind.as_str(),
                        "apply_candidate" | "update" | "snapshot"
                    ) {
                        self.actor_mechanic_flags
                            .entry(actor)
                            .or_default()
                            .insert((no, bag.to_string()));
                    }
                }
            }
            if self.domain.challenge_buff_ids.contains(&no)
                && b.kind != "remove_candidate"
                && !b.kind.contains("clear")
            {
                self.current_fight_has_xueji = true;
            }
            if matches!(no, 200172 | 200173)
                && b.bag.as_deref().is_none_or(|bag| bag == "ac_buffs")
            {
                let inst = b.buff_instance_hash.as_deref().unwrap_or("");
                if b.kind == "remove_candidate" || b.kind.contains("clear") {
                    if let Some(target) = b.target_actor_hash {
                        if let Some(q) = self.boss_qi.get_mut(&target) {
                            if inst.is_empty() {
                                q.clear_extension_buffs();
                            } else {
                                q.remove_extension_buff_instance(inst);
                            }
                        }
                    } else {
                        for q in self.boss_qi.values_mut() {
                            if inst.is_empty() {
                                q.clear_extension_buffs();
                            } else {
                                q.remove_extension_buff_instance(inst);
                            }
                        }
                    }
                } else if matches!(
                    b.kind.as_str(),
                    "apply_candidate" | "snapshot" | "update" | "field_patch"
                ) {
                    if let Some(target) = b.target_actor_hash {
                        let inst_key = if inst.is_empty() {
                            no.to_string()
                        } else {
                            inst.to_string()
                        };
                        match b.charge_level {
                            Some(0) => {
                                if let Some(q) = self.boss_qi.get_mut(&target) {
                                    q.remove_extension_buff_instance(&inst_key);
                                }
                            }
                            Some(v) if v > 0 => {
                                let stacks = v.min(u32::MAX as i64) as u32;
                                self.boss_qi
                                    .entry(target)
                                    .or_default()
                                    .observe_extension_buff_instance_at(
                                        &inst_key, no, stacks, obs_ms,
                                    );
                            }
                            _ => {
                                self.boss_qi
                                    .entry(target)
                                    .or_default()
                                    .observe_extension_buff_instance_at(&inst_key, no, 0, obs_ms);
                            }
                        }
                    }
                }
            }
        }
    }

    fn observe_monitor_buff(&mut self, b: &BuffEvent, obs_ms: i64) {
        if b.kind == "unknown_operation" {
            return;
        }
        let Some(target) = b.target_actor_hash else {
            return;
        };
        let Some(inst) = &b.buff_instance_hash else {
            return;
        };
        let bag = b.bag.as_deref().unwrap_or("").to_string();
        let key = (target, bag.clone(), inst.clone());

        self.monitor_snapshot_priors
            .retain(|_, (st_ms, _)| *st_ms == obs_ms);

        if b.kind == "remove_candidate" || b.kind.contains("clear") {
            self.live_buffs.remove(&key);
            self.monitor_snapshot_priors.remove(&key);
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

        let unchanged_trigger_prior = self
            .monitor_snapshot_priors
            .get(&key)
            .is_some_and(|(st_ms, lb)| {
                *st_ms == obs_ms
                    && lb.expires_ms.is_none_or(|exp| exp > obs_ms)
                    && lb.buff_no == buff_no
                    && lb.raw_start_ts == b.raw_start_timestamp
                    && lb.raw_duration == b.duration
            });

        // Check cooldown estimate triggers (e.g., 四时无常调息 10208233 -> 30s)
        if matches!(bag.as_str(), "ac_buffs" | "oc_buffs") && !unchanged_trigger_prior {
            let is_trigger_event = b.kind == "apply_candidate"
                || (b.kind == "update" && b.start_ts_changed == Some(true));
            for rule in &self.overlay_buffs.cooldown_estimates {
                if rule.trigger_buff_ids.contains(&buff_no)
                    && !b.initial
                    && is_trigger_event
                    && b.duration_seconds.is_some_and(|d| d.is_finite() && d > 0.0)
                    && b.source_actor_hash.is_none_or(|s| s == target)
                {
                    if let Some(raw_st) = b.raw_start_timestamp.filter(|v| v.is_finite()) {
                        let ck = (target, rule.id);
                        let dup = self
                            .seen_cooldown_triggers
                            .get(&ck)
                            .is_some_and(|&(prev_raw_st, prev_started_ms)| {
                                (prev_raw_st - raw_st).abs() < 1e-6 || obs_ms <= prev_started_ms
                            });
                        if !dup {
                            self.seen_cooldown_triggers.insert(ck, (raw_st, obs_ms));
                            let expires_ms = obs_ms
                                .saturating_add((rule.cooldown_seconds * 1000.0).round() as i64);
                            self.cooldown_estimates.insert(
                                ck,
                                CooldownEstimateState {
                                    rule_id: rule.id,
                                    actor: target,
                                    started_ms: obs_ms,
                                    expires_ms,
                                    label: rule.label.clone(),
                                    duration_secs: rule.cooldown_seconds,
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
        if !matches!(
            b.kind.as_str(),
            "apply_candidate" | "update" | "snapshot" | "field_patch"
        ) {
            return;
        }
        let is_current_hd = self.is_current_hd();
        let (mut prior, mut restored_from_snapshot) =
            if let Some(existing) = self.live_buffs.get(&key).cloned() {
                (Some(existing), false)
            } else {
                let restored = self
                    .monitor_snapshot_priors
                    .remove(&key)
                    .filter(|(st_ms, lb)| {
                        *st_ms == obs_ms && lb.expires_ms.is_none_or(|exp| exp > obs_ms)
                    })
                    .map(|(_, lb)| lb);
                let was_restored = restored.is_some();
                (restored, was_restored)
            };
        if prior.as_ref().is_some_and(|p| p.buff_no != buff_no) {
            self.live_buffs.remove(&key);
            prior = None;
            restored_from_snapshot = false;
        }

        let unchanged_snapshot_prior = restored_from_snapshot
            && prior.as_ref().is_some_and(|p| {
                p.buff_no == buff_no
                    && p.raw_start_ts == b.raw_start_timestamp
                    && p.raw_duration == b.duration
            });
        let same_clock = is_current_hd
            && prior.as_ref().is_some_and(|p| {
                b.raw_start_timestamp.is_some_and(|s| s.is_finite())
                    && p.raw_start_ts == b.raw_start_timestamp
            });
        let duration_patch = !unchanged_snapshot_prior
            && same_clock
            && matches!(b.kind.as_str(), "field_patch" | "update" | "snapshot")
            && prior.as_ref().is_some_and(|p| p.duration_secs > 0.0)
            && dur > 0.0;
        if duration_patch
            && prior
                .as_ref()
                .and_then(|p| p.expires_ms)
                .is_some_and(|exp| obs_ms >= exp)
        {
            self.live_buffs.remove(&key);
            return;
        }

        let refresh = if unchanged_snapshot_prior {
            false
        } else if is_current_hd {
            !duration_patch
                && !b.initial
                && (b.kind == "apply_candidate"
                    || (b.kind == "update" && b.start_ts_changed == Some(true))
                    || (prior.is_some()
                        && b.raw_start_timestamp.is_some_and(|s| s.is_finite())
                        && prior.as_ref().and_then(|p| p.raw_start_ts) != b.raw_start_timestamp))
        } else {
            !b.initial
                && (if b.kind == "snapshot" {
                    prior.is_some()
                        && (prior.as_ref().and_then(|p| p.raw_start_ts) != b.raw_start_timestamp
                            || prior.as_ref().and_then(|p| p.raw_duration) != b.duration)
                } else {
                    prior.is_none()
                        || prior.as_ref().and_then(|p| p.raw_start_ts) != b.raw_start_timestamp
                        || prior.as_ref().and_then(|p| p.raw_duration) != b.duration
                })
        };

        // A patch cannot create a new lifetime after expiry, removal or loss.
        if is_current_hd
            && prior.is_none()
            && !refresh
            && b.kind != "snapshot"
            && !(b.initial && b.kind == "apply_candidate")
        {
            return;
        }

        let expires_ms = if duration_patch {
            prior.as_ref().and_then(|p| {
                p.expires_ms.map(|exp| {
                    exp.saturating_add(((dur - p.duration_secs) * 1000.0).round() as i64)
                        .min(i64::MAX / 2)
                })
            })
        } else if refresh {
            Some(
                obs_ms
                    .saturating_add((dur * 1000.0).round() as i64)
                    .min(i64::MAX / 2),
            )
        } else if prior.is_some() {
            prior.as_ref().and_then(|p| p.expires_ms)
        } else {
            None
        };
        // Real timed cooldown supersedes synthetic estimate
        if let Some(exp) = expires_ms {
            if let Some(est) = self.cooldown_estimates.get(&(target, buff_no)) {
                if est.started_ms <= exp {
                    self.cooldown_estimates.remove(&(target, buff_no));
                }
            }
        }

        let resource_change_success = b.resource_change_success.or_else(|| {
            (!refresh)
                .then(|| prior.as_ref().and_then(|p| p.resource_change_success))
                .flatten()
        });

        let source_actor = b
            .source_actor_hash
            .or_else(|| prior.as_ref().and_then(|p| p.source_actor));

        self.live_buffs.insert(
            key,
            TrackedBuffInstance {
                buff_no,
                target_actor: target,
                source_actor,
                bag,
                stacks: b.charge_level.map(|c| c.max(1) as u32),
                duration_secs: dur,
                raw_start_ts: b.raw_start_timestamp,
                raw_duration: b.duration,
                expires_ms,
                resource_change_success,
            },
        );
    }

    fn encounter_schools_json(&self, stats_val: Option<&Value>) -> Value {
        let mut actor_stats: FxHashMap<ActorId, (f64, f64)> = FxHashMap::default();
        if let Some(c) = self.combat.current.as_ref() {
            for (&aid, row) in &c.actors {
                actor_stats.insert(aid, (row.damage, row.heal));
            }
        }
        if let Some(arr) = stats_val.and_then(|v| v.get("actors")).and_then(Value::as_array) {
            for row in arr {
                if let Some(aid) = row
                    .get("idHash")
                    .and_then(Value::as_str)
                    .and_then(ActorId::from_hex_16)
                {
                    let dmg = row.get("damage").and_then(Value::as_f64).unwrap_or(0.0);
                    let heal = row.get("heal").and_then(Value::as_f64).unwrap_or(0.0);
                    actor_stats.insert(aid, (dmg, heal));
                }
            }
        }

        let mut all_actors: FxHashSet<ActorId> = self.actor_school_totals.keys().copied().collect();
        all_actors.extend(self.actor_heal_school_totals.keys().copied());

        let rs = self.domain.ruleset_for(self.rdps.game_data_identity());
        let mut map = serde_json::Map::new();
        for aid in all_actors {
            let (dmg, heal) = actor_stats.get(&aid).copied().unwrap_or((0.0, 0.0));
            if let Some(school) = self.resolve_actor_school_with_stats(aid, dmg, heal) {
                let kf_key = school.id.to_string();
                let liupai = rs
                    .kungfu_channels
                    .by_kungfu
                    .get(&kf_key)
                    .and_then(|row| rs.liupai_by_id.get(&row.liupai_id))
                    .or_else(|| {
                        self.domain
                            .kungfu_channels
                            .by_kungfu
                            .get(&kf_key)
                            .and_then(|row| self.domain.liupai_by_id.get(&row.liupai_id))
                    });
                let entry = if let Some(lp) = liupai {
                    json!({
                        "liupaiId": lp.liupai_id,
                        "liupaiName": lp.liupai_name,
                        "channel": lp.channel,
                        "attributeName": lp.attribute_name,
                        "basis": "fixed-encounter-school",
                        "kungfuIds": [school.id],
                    })
                } else {
                    json!({
                        "liupaiName": school.name,
                        "basis": "overlay-school-fallback",
                        "kungfuIds": [school.id],
                    })
                };
                map.insert(aid.to_hex_16(), entry);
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
        let src_json = self.source_json();
        let mut attribution_val = self
            .last_rdps_snapshot
            .as_ref()
            .and_then(|s| serde_json::to_value(s).ok())
            .unwrap_or(Value::Null);
        let schools_map = self.encounter_schools_json(Some(stats));
        if let Some(obj) = attribution_val.as_object_mut() {
            obj.insert("source".to_string(), src_json.clone());
            obj.insert(
                "coverage".to_string(),
                json!({
                    "encounterSchools": schools_map,
                    "transportGaps": bl.transport_gaps,
                }),
            );
        }
        let battle_doc = json!({
            "schemaVersion": 1,
            "id": bl.id,
            "status": if bl.end_iso.is_some() { "completed" } else { "interrupted" },
            "source": src_json,
            "clock": {
                "startObservedAt": bl.start_iso,
                "endObservedAt": bl.end_iso,
                "spaceHash": bl.space_hash,
                "npcNo": bl.npc_no,
                "timingBasis": "server-boss-battle-state",
                "transportGaps": bl.transport_gaps,
                "identityContext": bl.identity_ctx,
            },
            "statistics": stats,
            "attribution": attribution_val,
        });
        let bdir = dir.join("battles").join(&bl.path_key);
        let _ = atomic_write_json(&bdir.join("battle.json"), &battle_doc);
        let _ = self.ledger.flush();
    }

    fn close_battle_ledger_files(&mut self, path_key: &str) {
        if let Some(ref dir) = self.session_capture_dir {
            let _ = self.ledger.close_dir(&dir.join("battles").join(path_key));
        }
    }

    fn clear_last_finalized_battle(&mut self) {
        if let Some(old_bl) = self.last_finalized_battle.take() {
            self.close_battle_ledger_files(&old_bl.path_key);
        }
    }

    fn finalize_active_battle_ledger(&mut self) {
        let Some(bl) = self.active_battle_ledger.take() else {
            return;
        };
        self.write_battle_json(&bl);
        if bl.end_iso.is_some() {
            if let Some(old_bl) = self.last_finalized_battle.replace(bl) {
                self.close_battle_ledger_files(&old_bl.path_key);
            }
        } else {
            self.close_battle_ledger_files(&bl.path_key);
        }
    }

    fn is_actor_alive_or_unobserved(&self, actor: ActorId) -> bool {
        self.actor_hp
            .get(&actor)
            .and_then(|st| st.hp)
            .is_none_or(|hp| hp.is_finite() && hp > 0.0)
    }

    fn resolve_boss_in_context(
        &self,
        ctx: &EncounterIdentityContext,
        stat_npc: Option<i64>,
        gd_sha: Option<&str>,
        allow_dead_fallback: bool,
    ) -> Option<(String, ActorId, Option<ActorId>, Option<EncounterDifficultyInfo>)> {
        // Check Choulingke splitHp (legacy) & 2026-12-25 splitPeer first
        if let Some((real_id, fake_tuple)) =
            self.domain.resolve_split_hp_rule(ctx, stat_npc, gd_sha)
        {
            if allow_dead_fallback || self.is_actor_alive_or_unobserved(real_id.boss_actor_hash) {
                let fake_matches: Vec<ActorId> = ctx
                    .npcs
                    .iter()
                    .filter(|n| {
                        n.actor_hash != real_id.boss_actor_hash
                            && (n.entity_class.is_empty() || n.entity_class == "Npc")
                            && n.npc_template_no == Some(fake_tuple.npc_template_no)
                            && n.custom_value_id == fake_tuple.custom_value_id
                            && n.serial_id == Some(fake_tuple.serial_id)
                            && n.dungeon_serial_id == fake_tuple.dungeon_serial_id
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

        if let Some(npc_no) = stat_npc {
            if let Some(id) = self.domain.resolve_display_identity(ctx, npc_no, gd_sha) {
                if allow_dead_fallback || self.is_actor_alive_or_unobserved(id.boss_actor_hash) {
                    return Some((id.boss_name, id.boss_actor_hash, None, id.difficulty));
                }
            }
        }

        if let Some(id) = self.domain.resolve_pre_pull_boss_candidates(ctx, gd_sha) {
            if allow_dead_fallback || self.is_actor_alive_or_unobserved(id.boss_actor_hash) {
                return Some((id.boss_name, id.boss_actor_hash, None, id.difficulty));
            }
        }

        // Hardened display-only fallback for pre-pull or uncatalogued dungeon bosses:
        // exclude dummy templates (103300000/103300001) and untargetable/invulnerable mechanic
        // entities (1810063/70217/1500076/70063/200012), prefer dungeon_serial_id > 0 and alive
        // (`hp > 0`) before dead (`hp <= 0`) (mirroring upstream boss-hp-feed.cjs:444-449), then
        // pick highest HP_MAX within the preferred tier.
        let candidates: Vec<(ActorId, bool, u8, f64)> = ctx
            .npcs
            .iter()
            .filter(|n| n.entity_class.is_empty() || n.entity_class == "Npc")
            .filter(|n| !is_dummy_npc_template(n.npc_template_no))
            .filter(|n| !self.actor_has_any_mechanic_flag(n.actor_hash))
            .filter(|n| allow_dead_fallback || self.is_actor_alive_or_unobserved(n.actor_hash))
            .filter_map(|n| {
                let st = self.actor_hp.get(&n.actor_hash)?;
                let max_hp = st.hp_max.filter(|&m| m > 0.0)?;
                let alive_rank = match st.hp {
                    Some(h) if h.is_finite() && h > 0.0 => 2u8,
                    None => 1u8,
                    _ => 0u8,
                };
                Some((n.actor_hash, n.dungeon_serial_id > 0, alive_rank, max_hp))
            })
            .collect();
        let has_positive_dser = candidates.iter().any(|(_, pos_dser, _, _)| *pos_dser);
        let best_npc = candidates
            .into_iter()
            .filter(|(_, pos_dser, _, _)| !has_positive_dser || *pos_dser)
            .max_by(|a, b| a.2.cmp(&b.2).then_with(|| a.3.total_cmp(&b.3)));
        if let Some((actor, _, _, _)) = best_npc {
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

    fn resolve_exact_stat_npc_in_context(
        &self,
        ctx: &EncounterIdentityContext,
        npc_no: i64,
        gd_sha: Option<&str>,
    ) -> Option<(String, ActorId, Option<ActorId>, Option<EncounterDifficultyInfo>)> {
        if let Some((real_id, fake_tuple)) =
            self.domain.resolve_split_hp_rule(ctx, Some(npc_no), gd_sha)
        {
            let fake_matches: Vec<ActorId> = ctx
                .npcs
                .iter()
                .filter(|n| {
                    n.actor_hash != real_id.boss_actor_hash
                        && (n.entity_class.is_empty() || n.entity_class == "Npc")
                        && n.npc_template_no == Some(fake_tuple.npc_template_no)
                        && n.custom_value_id == fake_tuple.custom_value_id
                        && n.serial_id == Some(fake_tuple.serial_id)
                        && n.dungeon_serial_id == fake_tuple.dungeon_serial_id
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
        if let Some(id) = self.domain.resolve_display_identity(ctx, npc_no, gd_sha) {
            return Some((id.boss_name, id.boss_actor_hash, None, id.difficulty));
        }
        None
    }

    fn resolve_current_boss(
        &self,
    ) -> Option<(String, ActorId, Option<ActorId>, Option<EncounterDifficultyInfo>)> {
        let ctx = self.current_context.as_ref()?;
        let ctx_space = non_zero_space(ctx.space_hash);
        let stat_npc = if self.battle_active {
            self.combat
                .current
                .as_ref()
                .filter(|c| match (c.space_hash.filter(|&s| s != ActorId(0)), ctx_space) {
                    (Some(fs), Some(cs)) => fs == cs,
                    _ => true,
                })
                .map(|c| c.npc_no)
                .or(self.last_stat_npc_no)
        } else {
            self.combat
                .current
                .as_ref()
                .filter(|c| {
                    !c.finalized
                        && c.ended_at_ms.is_none()
                        && match (c.space_hash.filter(|&s| s != ActorId(0)), ctx_space) {
                            (Some(fs), Some(cs)) => fs == cs,
                            _ => true,
                        }
                })
                .map(|c| c.npc_no)
        };
        let gd_sha = self.current_game_data_sha();

        // When battle is active and a live stat_npc is bound, try exact stat_npc match first
        // so killing the bound boss preserves its 0% HP display before BossBattleState(false).
        if self.battle_active {
            if let Some(npc_no) = stat_npc {
                if let Some(res) = self.resolve_exact_stat_npc_in_context(ctx, npc_no, gd_sha) {
                    return Some(res);
                }
            }
        }

        // Always prefer alive bosses first (regardless of battle_active) so a dead Boss 1
        // lingering in ctx.npcs never hijacks Boss 2 on pull or pre-pull.
        if ctx
            .npcs
            .iter()
            .any(|n| !self.is_actor_alive_or_unobserved(n.actor_hash))
        {
            let mut live_ctx = ctx.clone();
            live_ctx
                .npcs
                .retain(|n| self.is_actor_alive_or_unobserved(n.actor_hash));
            if !live_ctx.npcs.is_empty() {
                if let Some(res) =
                    self.resolve_boss_in_context(&live_ctx, stat_npc, gd_sha, false)
                {
                    return Some(res);
                }
            }
        } else if let Some(res) = self.resolve_boss_in_context(ctx, stat_npc, gd_sha, false) {
            return Some(res);
        }

        // Fallback allowing dead bosses (e.g., all bosses in context are defeated at 0% HP).
        let fallback_stat_npc = if self.battle_active {
            stat_npc
        } else {
            self.combat
                .current
                .as_ref()
                .filter(|c| match (c.space_hash.filter(|&s| s != ActorId(0)), ctx_space) {
                    (Some(fs), Some(cs)) => fs == cs,
                    _ => true,
                })
                .map(|c| c.npc_no)
                .or(self.last_stat_npc_no)
        };
        self.resolve_boss_in_context(ctx, fallback_stat_npc, gd_sha, true)
    }

    #[allow(dead_code)]
    fn is_current_boss(&self, actor: ActorId) -> bool {
        if let Some((_, main, fake, _)) = self.resolve_current_boss() {
            actor == main || fake == Some(actor)
        } else {
            false
        }
    }

    fn resolve_actor_school_with_stats(
        &self,
        actor: ActorId,
        dmg: f64,
        heal: f64,
    ) -> Option<SchoolPresentation> {
        let best_heal = self.actor_heal_school_totals.get(&actor).and_then(|map| {
            map.values()
                .max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.2.cmp(&b.2)))
                .map(|(pres, _, _)| pres.clone())
        });
        let has_non_healer_dmg_school =
            self.actor_school_totals.get(&actor).is_some_and(|map| {
                map.keys()
                    .any(|id| !OverlaySchoolsCatalog::is_healer_school_key(&id.to_string()))
            });
        if let Some(heal_pres) = best_heal {
            if heal > dmg || !has_non_healer_dmg_school {
                return Some(heal_pres);
            }
        }
        self.actor_school_totals.get(&actor).and_then(|map| {
            map.values()
                .max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.2.cmp(&b.2)))
                .map(|(pres, _, _)| pres.clone())
        })
    }

    fn primary_school_for_with_stats(&self, actor: ActorId, dmg: f64, heal: f64) -> (String, u32) {
        if let Some(pres) = self.resolve_actor_school_with_stats(actor, dmg, heal) {
            return (pres.name, pres.color_rgb);
        }
        ("未知武学".to_string(), 0x7c96b4)
    }

    #[allow(dead_code)]
    fn primary_school_for(&self, actor: ActorId) -> (String, u32) {
        let (dmg, heal) = self
            .combat
            .current
            .as_ref()
            .and_then(|c| c.actors.get(&actor))
            .map(|row| (row.damage, row.heal))
            .unwrap_or((0.0, 0.0));
        self.primary_school_for_with_stats(actor, dmg, heal)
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
        let fight_space = fight.space_hash.filter(|&s| s != ActorId(0));
        let cur_space = self.current_real_space();
        // Once an encounter has ended and the player entered a different boss map, keep showing
        // its exact archived frozen snapshot so Boss 2's map context never alters Boss 1's title,
        // duration, or DPS/rDPS!
        if fight.finalized
            && fight_space.is_some()
            && cur_space.is_some()
            && fight_space != cur_space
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
        let resolved_boss = if !self.battle_active && fight.finalized {
            self.current_context
                .as_ref()
                .filter(|ctx| {
                    let cs = non_zero_space(ctx.space_hash);
                    fight_space.is_none() || cs.is_none() || fight_space == cs
                })
                .and_then(|ctx| {
                    self.domain
                        .resolve_display_identity(ctx, fight.npc_no, self.current_game_data_sha())
                        .map(|id| (id.boss_name, id.boss_actor_hash, None, id.difficulty))
                })
        } else {
            self.resolve_current_boss()
        };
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
        let active_self = self.active_self_actor();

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
                let (school_name, school_rgb) =
                    self.primary_school_for_with_stats(a.id_hash, a.damage, a.heal);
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
        let Some(c) = self.combat.current.as_ref() else {
            return;
        };
        if c.clock.is_none()
            && c.authoritative_seconds.is_none()
            && !c.saw_clean_start
            && !c.saw_damage_growth
        {
            return;
        }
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
        let active_self = self.active_self_actor();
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
        struct WatchedBuffEntry {
            card_key: String,
            title: String,
            detail: String,
            accent_rgb: u32,
            own_only: bool,
        }

        // Prune expired buffs & estimates
        self.live_buffs
            .retain(|_, b| b.expires_ms.is_none_or(|exp| exp > now_ms));
        self.cooldown_estimates.retain(|_, e| e.expires_ms > now_ms);

        let active_self = self.active_self_actor();
        let boss_actor = self.resolve_current_boss().map(|(_, main, _, _)| main);
        let selection_own_only: Vec<bool> = self
            .monitor_selection
            .iter()
            .map(|item| self.effective_boss_own_only(item))
            .collect();
        let overlay_buffs = self.active_overlay_buffs();

        // Build lookup map of watched (target_is_boss, buff_no) -> Vec<WatchedBuffEntry>
        let mut watched: FxHashMap<(bool, u32), Vec<WatchedBuffEntry>> = FxHashMap::default();
        for (item, &effective_own_only) in
            self.monitor_selection.iter().zip(selection_own_only.iter())
        {
            let is_boss = item.target == "boss";
            let own_only = is_boss && effective_own_only;
            if let Some(slot) = item.key.strip_prefix("group:") {
                let accent = slot_accent_rgb(slot);
                for (id_str, spec) in &overlay_buffs.buffs {
                    if spec.slot == slot {
                        if let Ok(id) = id_str.parse::<u32>() {
                            watched.entry((is_boss, id)).or_default().push(WatchedBuffEntry {
                                card_key: format!("{}:{}", item.target, item.key),
                                title: spec.name.clone(),
                                detail: spec.variant.clone(),
                                accent_rgb: accent,
                                own_only,
                            });
                        }
                    }
                }
            } else if let Some(name) = item.key.strip_prefix("name:") {
                let card_key = format!("{}:{}", item.target, item.key);
                if let Some(entry) = find_folded_buff_entry(&self.buff_catalog, name) {
                    for &id in &entry.ids {
                        let id_str = id.to_string();
                        let (title, detail, accent) =
                            if let Some(spec) = overlay_buffs.buffs.get(&id_str) {
                                (
                                    spec.name.clone(),
                                    if spec.variant.is_empty() {
                                        format!("ID {id}")
                                    } else {
                                        spec.variant.clone()
                                    },
                                    slot_accent_rgb(&spec.slot),
                                )
                            } else {
                                (
                                    entry.display_name.clone(),
                                    format!("ID {id}"),
                                    if is_boss { 0xf5a97f } else { 0x88caff },
                                )
                            };
                        watched.entry((is_boss, id)).or_default().push(WatchedBuffEntry {
                            card_key: card_key.clone(),
                            title,
                            detail,
                            accent_rgb: accent,
                            own_only,
                        });
                    }
                }
            } else if let Ok(id) = item.key.parse::<u32>() {
                let (title, detail, accent) =
                    if let Some(spec) = overlay_buffs.buffs.get(&item.key) {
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
                watched.entry((is_boss, id)).or_default().push(WatchedBuffEntry {
                    card_key: format!("{}:{}", item.target, item.key),
                    title,
                    detail,
                    accent_rgb: accent,
                    own_only,
                });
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
                let Some(entries) = watched.get(&(is_boss, inst.buff_no)) else {
                    continue;
                };
                if inst.buff_no == 1870156 && inst.resource_change_success != Some(true) {
                    continue;
                }
                let (rem, remaining_known) = match inst.expires_ms {
                    Some(exp) => (((exp - now_ms).max(0) as f32) / 1000.0, true),
                    None => (0.0, false),
                };
                for entry in entries {
                    if is_boss
                        && entry.own_only
                        && (active_self.is_none() || inst.source_actor != active_self)
                    {
                        continue;
                    }
                    let replace = by_card_key.get(&entry.card_key).is_none_or(|old| {
                        (remaining_known && !old.remaining_known)
                            || (remaining_known == old.remaining_known && rem > old.remaining_secs)
                    });
                    if replace {
                        by_card_key.insert(
                            entry.card_key.clone(),
                            ActiveBuffCard {
                                key: entry.card_key.clone(),
                                title: entry.title.clone(),
                                detail: entry.detail.clone(),
                                remaining_secs: rem,
                                remaining_known,
                                duration_secs: inst.duration_secs.max(0.1) as f32,
                                stacks: inst.stacks,
                                accent_rgb: entry.accent_rgb,
                                is_boss,
                                own_only: entry.own_only,
                                estimated: false,
                            },
                        );
                    }
                }
            }
        }

        // Project cooldown estimates (四时无常调息 10208233)
        if let Some(self_id) = active_self {
            for est in self.cooldown_estimates.values() {
                if est.actor != self_id {
                    continue;
                }
                if let Some(entries) = watched.get(&(false, est.rule_id)) {
                    let rem = ((est.expires_ms - now_ms).max(0) as f32) / 1000.0;
                    for entry in entries {
                        let should_insert = by_card_key
                            .get(&entry.card_key)
                            .is_none_or(|existing| !existing.remaining_known);
                        if should_insert {
                            by_card_key.insert(
                                entry.card_key.clone(),
                                ActiveBuffCard {
                                    key: entry.card_key.clone(),
                                    title: entry.title.clone(),
                                    detail: est.label.clone(),
                                    remaining_secs: rem,
                                    remaining_known: true,
                                    duration_secs: est.duration_secs.max(1.0) as f32,
                                    stacks: None,
                                    accent_rgb: 0xf5cf83,
                                    is_boss: false,
                                    own_only: false,
                                    estimated: true,
                                },
                            );
                        }
                    }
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
            selection_own_only,
            active_self_actor: active_self,
            pinned_self_actor: self.pinned_self_actor,
            identity_candidates,
            identity_conflict: self.self_actor_candidates.len() > 1,
        }
    }

    fn build_secondary_bars(
        &self,
        main_boss: Option<ActorId>,
        fake_boss: Option<ActorId>,
    ) -> Vec<SecondaryHpBar> {
        if !self.battle_active {
            return Vec::new();
        }

        struct Candidate {
            actor_id: ActorId,
            kind: SecondaryBarKind,
            spawn_seq: u64,
            hp: f64,
            hp_max: f64,
            pct: f64,
            shield: f64,
            shield_pct: Option<f64>,
        }

        let mut candidates: Vec<Candidate> = Vec::new();
        for (&actor, st) in &self.actor_hp {
            if main_boss == Some(actor) || fake_boss == Some(actor) {
                continue;
            }
            // Skip players (by Avatar attribute class, name cache, active combatant roster, self identity, or Avatar spawn)
            if st.is_avatar
                || self.live_names.contains_key(&actor)
                || self
                    .combat
                    .current
                    .as_ref()
                    .is_some_and(|c| c.actors.contains_key(&actor))
                || self.pinned_self_actor == Some(actor)
                || self.self_actor_candidates.contains(&actor)
                || self
                    .dynamic_npcs
                    .get(&actor)
                    .is_some_and(|n| matches!(n.entity_class.as_str(), "Avatar" | "MainPlayer"))
                || self.current_context.as_ref().is_some_and(|ctx| {
                    ctx.npcs.iter().any(|n| {
                        n.actor_hash == actor
                            && matches!(n.entity_class.as_str(), "Avatar" | "MainPlayer")
                    })
                })
            {
                continue;
            }

            let (Some(hp), Some(hp_max)) = (st.hp, st.hp_max) else {
                continue;
            };
            if !hp.is_finite() || !hp_max.is_finite() || hp <= 0.0 || hp_max < 500_000.0 {
                continue;
            }

            let template_no = self
                .dynamic_npcs
                .get(&actor)
                .and_then(|n| n.npc_template_no)
                .or_else(|| {
                    self.current_context.as_ref().and_then(|ctx| {
                        ctx.npcs
                            .iter()
                            .find(|n| n.actor_hash == actor)
                            .and_then(|n| n.npc_template_no)
                    })
                });
            if is_dummy_npc_template(template_no) {
                continue;
            }

            // Exclude permanently invulnerable / untargetable props (70063 无敌 / 200012 不可选中)
            if self.actor_has_mechanic_flag_in(actor, &[70063, 200012]) {
                continue;
            }

            let has_untargetable =
                self.actor_has_mechanic_flag_in(actor, &[1810063, 70217, 1500076]);
            let has_1810063 = self.actor_has_mechanic_flag_in(actor, &[1810063]);
            let dmg_received = self.actor_dmg_received.get(&actor).copied().unwrap_or(0.0);

            // Gate HealTarget BEFORE Add: in real logs (e.g. `婴母` 1.64M heal allies), healer
            // ticks arrive via Behit (`damage_events`) with `hit.amount > 0`, so checking `Add`
            // first (or falling through at >= 99.9%) would misclassify heal targets as adds.
            let is_heal_target =
                !has_untargetable && st.initial_hp.is_some_and(|ih| ih < hp_max * 0.5);
            let kind = if is_heal_target {
                if hp < hp_max * 0.999 {
                    SecondaryBarKind::HealTarget
                } else {
                    continue;
                }
            } else if !has_untargetable && dmg_received > 0.0 {
                SecondaryBarKind::Add
            } else if has_1810063 && hp < hp_max * 0.999 {
                SecondaryBarKind::Mechanic
            } else {
                continue;
            };

            let pct = (hp / hp_max).clamp(0.0, 1.0) * 100.0;
            let (shield_opt, shield_max_opt) = st.active_shield();
            let shield = shield_opt.unwrap_or(0.0);
            let shield_pct = match (shield_opt, shield_max_opt) {
                (Some(cur), Some(max)) if max > 0.5 => Some((cur / max).clamp(0.0, 1.0) * 100.0),
                _ => None,
            };

            candidates.push(Candidate {
                actor_id: actor,
                kind,
                spawn_seq: st.spawn_seq,
                hp,
                hp_max,
                pct,
                shield,
                shield_pct,
            });
        }

        candidates.sort_by(|a, b| {
            secondary_kind_rank(a.kind)
                .cmp(&secondary_kind_rank(b.kind))
                .then_with(|| a.spawn_seq.cmp(&b.spawn_seq))
                .then_with(|| a.actor_id.0.cmp(&b.actor_id.0))
        });
        candidates.truncate(4);

        let mut add_total = 0usize;
        let mut heal_total = 0usize;
        let mut mech_total = 0usize;
        for c in &candidates {
            match c.kind {
                SecondaryBarKind::Add => add_total += 1,
                SecondaryBarKind::HealTarget => heal_total += 1,
                SecondaryBarKind::Mechanic => mech_total += 1,
            }
        }

        let mut add_idx = 0usize;
        let mut heal_idx = 0usize;
        let mut mech_idx = 0usize;
        candidates
            .into_iter()
            .map(|c| {
                let label = match c.kind {
                    SecondaryBarKind::Add => {
                        add_idx += 1;
                        if add_total > 1 {
                            format!("小怪 {add_idx}")
                        } else {
                            "小怪".to_string()
                        }
                    }
                    SecondaryBarKind::HealTarget => {
                        heal_idx += 1;
                        if heal_total > 1 {
                            format!("治疗目标 {heal_idx}")
                        } else {
                            "治疗目标".to_string()
                        }
                    }
                    SecondaryBarKind::Mechanic => {
                        mech_idx += 1;
                        if mech_total > 1 {
                            format!("机制体 {mech_idx}")
                        } else {
                            "机制体".to_string()
                        }
                    }
                };
                SecondaryHpBar {
                    actor_id: c.actor_id,
                    label,
                    hp: c.hp,
                    hp_max: c.hp_max,
                    pct: c.pct,
                    shield: c.shield,
                    shield_pct: c.shield_pct,
                    kind: c.kind,
                }
            })
            .collect()
    }

    pub fn snapshot_boss_hp(&self, now_ms: i64) -> BossHpUiSnapshot {
        let resolved = self.resolve_current_boss();
        let (boss_name, main_boss, fake_boss, real_state, fake_state, split_mode) = match resolved {
            Some((name, main, fake_opt, _)) => {
                let real = self.actor_hp.get(&main).cloned().unwrap_or_default();
                let fake = fake_opt.and_then(|f| self.actor_hp.get(&f).cloned());
                (name, Some(main), fake_opt, real, fake, fake_opt.is_some())
            }
            None => (
                "等待首领目标".to_string(),
                None,
                None,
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
        let real_alive = real_state.hp.is_some_and(|h| h.is_finite() && h > 0.0);
        let has_live_boss =
            real_pct_opt.is_some() && !self.dungeon_completed && (self.battle_active || real_alive);

        let main_qi = main_boss.and_then(|m| self.boss_qi.get(&m));
        let (qi_weak, qi_rem, qi_extra) = if self.battle_active && real_alive {
            match main_qi.and_then(|q| q.remaining_weak_secs(now_ms)) {
                Some((rem, extra)) => (true, rem as f32, extra as f32),
                None => (false, 0.0, 0.0),
            }
        } else {
            (false, 0.0, 0.0)
        };

        let (real_shield, real_shield_max) = real_state.active_shield();
        let (fake_shield, fake_shield_max) = fake_state
            .as_ref()
            .map(ActorHpState::active_shield)
            .unwrap_or((None, None));
        let secondary_bars = self.build_secondary_bars(main_boss, fake_boss);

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
            qi_current: main_qi.and_then(|q| q.current_qi),
            qi_weak,
            qi_remaining_secs: qi_rem,
            qi_extra_secs: qi_extra,
            markers: self.boss_markers.clone(),
            secondary_bars,
        }
    }
}

fn serialize_settlement_actor(a: &SettlementActor) -> Value {
    let mut dmg_skill_sum = 0.0_f64;
    let mut heal_skill_sum = 0.0_f64;
    let mut absorb_skill_sum = 0.0_f64;

    let targets: Vec<Value> = a
        .targets
        .iter()
        .map(|t| {
            let mut categories = serde_json::Map::new();
            for kind in ["damage", "heal", "absorb_dmg"] {
                if let Some(cat) = t.categories.get(kind) {
                    match kind {
                        "damage" => dmg_skill_sum += cat.skill_total,
                        "heal" => heal_skill_sum += cat.skill_total,
                        "absorb_dmg" => absorb_skill_sum += cat.skill_total,
                        _ => {}
                    }
                    categories.insert(
                        kind.to_string(),
                        json!({
                            "skills": cat.skills,
                            "skillTotal": cat.skill_total,
                            "breakdown": cat.breakdown,
                            "breakdownPolicy": "Alternative breakdown of the same output; never added to skillTotal",
                        }),
                    );
                }
            }
            json!({
                "targetActorHash": t.target_actor_hash,
                "categories": Value::Object(categories),
            })
        })
        .collect();

    let skill_counters: Vec<Value> = a
        .own_skill_counters
        .iter()
        .map(|(skill_id, &count)| {
            json!({
                "skillId": skill_id,
                "count": count,
            })
        })
        .collect();

    json!({
        "actorHash": a.actor_hash,
        "totals": {
            "damage": a.damage,
            "heal": a.heal,
            "absorb_dmg": a.absorb_dmg,
        },
        "targets": targets,
        "targetSumResiduals": {
            "damage": a.damage - dmg_skill_sum,
            "heal": a.heal - heal_skill_sum,
            "absorb_dmg": a.absorb_dmg - absorb_skill_sum,
        },
        "ownSkillDetails": {
            "targets": a.own_skill_targets,
            "skillCounters": skill_counters,
            "perHit": false,
            "meaning": "Server per-skill min/max/count summary; counters retain server naming, not inferred casts or execution timestamps.",
        },
    })
}

fn is_tracked_mechanic_buff(buff_no: u32) -> bool {
    matches!(buff_no, 1810063 | 70217 | 1500076 | 70063 | 200012)
}

fn packet_has_mechanic_buff_for(
    monitor_events: &[MonitorControlEvent],
    buff_events: &[BuffEvent],
    actor: ActorId,
) -> bool {
    let is_active_kind = |k: &str| matches!(k, "apply_candidate" | "update" | "snapshot");
    monitor_events.iter().any(|m| {
        matches!(
            m,
            MonitorControlEvent::Buff(b)
                if is_active_kind(b.kind.as_str())
                    && b.target_actor_hash == Some(actor)
                    && b.buff_no.is_some_and(is_tracked_mechanic_buff)
        )
    }) || buff_events.iter().any(|b| {
        is_active_kind(b.kind.as_str())
            && b.target_actor_hash == Some(actor)
            && b.buff_no.is_some_and(is_tracked_mechanic_buff)
    })
}

fn is_dummy_npc_template(template_no: Option<i64>) -> bool {
    matches!(template_no, Some(103300000 | 103300001))
}

fn secondary_kind_rank(kind: SecondaryBarKind) -> u8 {
    match kind {
        SecondaryBarKind::Add => 0,
        SecondaryBarKind::HealTarget => 1,
        SecondaryBarKind::Mechanic => 2,
    }
}

fn non_zero_space(space: ActorId) -> Option<ActorId> {
    (space != ActorId(0)).then_some(space)
}

fn stats_val_time_cost(v: &Value) -> f64 {
    v.get("timeCostSeconds")
        .and_then(Value::as_f64)
        .filter(|t| t.is_finite())
        .unwrap_or(0.0)
}

fn stats_val_total_damage(v: &Value) -> f64 {
    v.get("actors")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|a| a.get("damage").and_then(Value::as_f64))
                .filter(|d| d.is_finite() && *d > 0.0)
                .sum()
        })
        .unwrap_or(0.0)
}

fn update_ledger_stats(bl: &mut ActiveBattleLedger, mut stats_val: Value) {
    if let Some(prev) = bl.last_stats_val.as_ref() {
        let prev_tc = stats_val_time_cost(prev);
        let next_tc = stats_val_time_cost(&stats_val);
        if prev_tc > 0.0 && next_tc <= 0.0 {
            let prev_dmg = stats_val_total_damage(prev);
            let next_dmg = stats_val_total_damage(&stats_val);
            if next_dmg > prev_dmg + 1e-6 {
                if let Some(obj) = stats_val.as_object_mut() {
                    obj.insert("timeCostSeconds".to_string(), json!(prev_tc));
                }
                bl.last_stats_val = Some(stats_val);
            }
            return;
        }
    }
    bl.last_stats_val = Some(stats_val);
}

fn find_folded_buff_entry<'a>(
    catalog: &'a MonitorBuffCatalog,
    display_name: &str,
) -> Option<&'a FoldedBuffEntry> {
    catalog
        .entries
        .binary_search_by(|e| e.display_name.as_str().cmp(display_name))
        .ok()
        .map(|idx| &catalog.entries[idx])
        .or_else(|| catalog.entries.iter().find(|e| e.display_name == display_name))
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
        MonitorTargetItem { key: "group:shuogu".into(), target: "self".into(), own_only: None },
        MonitorTargetItem { key: "group:lin".into(), target: "self".into(), own_only: None },
        MonitorTargetItem { key: "group:xueji".into(), target: "self".into(), own_only: None },
        MonitorTargetItem { key: "10208233".into(), target: "self".into(), own_only: None },
        MonitorTargetItem { key: "group:bengjie".into(), target: "self".into(), own_only: None },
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

    fn new_test_engine(tag: &str) -> (LiveOverlayEngine, PathBuf) {
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let tmp = std::env::temp_dir().join(format!(
            "yysls_live_engine_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&tmp).expect("create temp test dir");
        let res_dir = yysls_config::resolve_resources_dir().expect("resources dir");
        let cat = Arc::new(
            MonitorBuffCatalog::load_with_20261225_overlay(&res_dir)
                .or_else(|_| MonitorBuffCatalog::load(&res_dir))
                .expect("buff catalog"),
        );
        let schools = OverlaySchoolsCatalog::load_with_20261225_overlay(&res_dir)
            .or_else(|_| OverlaySchoolsCatalog::load(&res_dir))
            .expect("schools catalog");
        let display_overlay = RdpsDisplayOverlay::load(&res_dir).ok();
        let engine = LiveOverlayEngine::new(
            &res_dir,
            tmp.clone(),
            cat,
            schools,
            display_overlay.as_ref(),
        )
        .expect("live engine");
        (engine, tmp)
    }

    fn mk_buff_ev(
        kind: &str,
        target: ActorId,
        inst: &str,
        buff_no: u32,
        raw_duration: Option<f64>,
        raw_start_ts: Option<f64>,
        resource_change_success: Option<bool>,
    ) -> BuffEvent {
        BuffEvent {
            kind: kind.to_string(),
            raw_operation: None,
            target_actor_hash: Some(target),
            target_class: Some("Avatar".to_string()),
            initial: false,
            bag: Some("ac_buffs".to_string()),
            buff_instance_hash: Some(inst.to_string()),
            buff_no: Some(buff_no),
            skill_id: None,
            level: Some(1),
            charge_level: Some(1),
            duration: raw_duration,
            duration_seconds: raw_duration.map(|d| d * 0.1),
            raw_start_timestamp: raw_start_ts,
            start_timestamp_seconds: None,
            start_ts_changed: None,
            source_actor_hash: Some(target),
            source_changed: false,
            complete_fields: raw_duration.is_some() && raw_start_ts.is_some(),
            resource_change_remaining: None,
            resource_change_success,
        }
    }

    #[test]
    fn post_kill_detailed_settlement_uses_last_finalized_battle_anchor() {
        use yysls_proto::msgpack_rpc::{
            ActorStatisticRow, LiveStatisticPayload, SettlementActor, SettlementDetailPayload,
        };
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("detail_anchor");
        let cap_dir = tmp.join("session1").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());

        let space = ActorId(0x1111);
        let boss = ActorId(0x9001);
        let p1 = ActorId(0x0001);
        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(260),
            dungeon_game_id: Some(602),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(117000001),
                custom_value_id: Some(1170000012),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        // Pull starts
        let mut pull = DecodedRpcOutput::default();
        pull.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: space,
            context: ctx.clone(),
        });
        engine.ingest_decoded(1, 10_000, "2026-12-25T00:00:10.000Z", pull);

        // Live damage binds npc_no = 152
        let mut stat_out = DecodedRpcOutput::default();
        stat_out.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 152,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 5_000_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(2, 15_000, "2026-12-25T00:00:15.000Z", stat_out);

        // Boss kill closes active_battle_ledger -> moves into last_finalized_battle
        let mut end_out = DecodedRpcOutput::default();
        end_out.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: space,
            context: ctx,
        });
        engine.ingest_decoded(3, 20_000, "2026-12-25T00:00:20.000Z", end_out);
        assert!(engine.active_battle_ledger.is_none());
        assert!(engine.last_finalized_battle.is_some());

        // Post-kill DetailedSettlement arrives after active_battle_ledger was finalized
        let mut detail_out = DecodedRpcOutput::default();
        detail_out
            .statistics
            .push(StatisticRpc::DetailedSettlement(SettlementDetailPayload {
                stat_type: 2,
                time_cost_seconds: 10.0,
                actors: vec![SettlementActor {
                    actor_hash: p1,
                    damage: 5_000_000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                    targets: Vec::new(),
                    own_skill_targets: Vec::new(),
                    own_skill_counters: BTreeMap::new(),
                }],
            }));
        engine.ingest_decoded(4, 20_200, "2026-12-25T00:00:20.200Z", detail_out);
        let _ = engine.ledger.close();

        let raw = fs::read_to_string(cap_dir.join("settlement-details.jsonl")).unwrap();
        let line = raw.lines().find(|l| !l.trim().is_empty()).unwrap();
        let row: Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            row.pointer("/encounterContext/startObservedAt")
                .and_then(|v| v.as_str()),
            Some("2026-12-25T00:00:10.000Z")
        );
        assert_eq!(
            row.pointer("/encounterContext/npcNo")
                .and_then(|v| v.as_i64()),
            Some(152)
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mid_instance_sentinel_space_preserves_hp_npcs_and_post_kill_settlement() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, LiveStatisticPayload};
        use yysls_proto::streams::{AttributeEvent, NpcIdentityRow};

        let (mut engine, tmp) = new_test_engine("sentinel_space");
        let boss = ActorId(0x9002);
        let p1 = ActorId(0x0002);

        // Mid-instance NPC spawn emits sentinel space_hash = ActorId(0) with boss NPC + HP
        let mut init_out = DecodedRpcOutput::default();
        init_out
            .encounter_events
            .push(EncounterEvent::Identity(EncounterIdentityContext {
                space_hash: ActorId(0),
                dungeon_sid: None,
                dungeon_game_id: None,
                npcs: vec![NpcIdentityRow {
                    actor_hash: boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(117000001),
                    custom_value_id: Some(1170000012),
                    serial_id: Some(2),
                    dungeon_serial_id: 2,
                }],
                preset: 10487,
                decoder_proof: None,
            }));
        init_out.attribute_events.push(AttributeEvent {
            target_actor_hash: Some(boss),
            target_class: Some("Npc".to_string()),
            attribute: Some("HP".to_string()),
            initial: true,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(40_000_000.0),
            reason: None,
        });
        init_out.attribute_events.push(AttributeEvent {
            target_actor_hash: Some(boss),
            target_class: Some("Npc".to_string()),
            attribute: Some("HP_MAX".to_string()),
            initial: true,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(50_000_000.0),
            reason: None,
        });
        init_out.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 152,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 10_000_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(1, 10_000, "2026-12-25T00:00:10.000Z", init_out);

        // Must NEVER bind sentinel ActorId(0) onto the live fight
        assert_eq!(engine.combat.current.as_ref().unwrap().space_hash, None);

        // Recovered AoiProp synthesizes non-zero space_hash with empty npcs on boss kill
        let recovered_space = ActorId(0x9999);
        let mut kill_out = DecodedRpcOutput::default();
        kill_out.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: recovered_space,
            context: EncounterIdentityContext {
                space_hash: recovered_space,
                dungeon_sid: None,
                dungeon_game_id: None,
                npcs: Vec::new(),
                preset: 10487,
                decoder_proof: None,
            },
        });
        engine.ingest_decoded(2, 15_000, "2026-12-25T00:00:15.000Z", kill_out);

        // Boss HP and NPCs must be preserved across ActorId(0) -> recovered space migration
        assert!(engine.actor_hp.contains_key(&boss));
        assert_eq!(engine.current_context.as_ref().unwrap().npcs.len(), 1);
        assert!(engine.snapshot_boss_hp(15_000).has_live_boss);

        // Post-kill StatisticRpc carrying authoritative timeCostSeconds must NOT be dropped as stale
        let mut settle_out = DecodedRpcOutput::default();
        settle_out
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 152,
                stat_type: 1,
                time_cost_seconds: 95.4,
                actors: vec![ActorStatisticRow {
                    id_hash: p1,
                    damage: 12_500_000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                }],
            }));
        engine.ingest_decoded(3, 15_300, "2026-12-25T00:00:15.300Z", settle_out);

        assert_eq!(
            engine.combat.current.as_ref().unwrap().authoritative_seconds,
            Some(95.4)
        );
        let dps_snap = engine.snapshot_dps(15_400);
        let cur = dps_snap.current.expect("current fight snapshot");
        assert!((cur.rows[0].total_damage - 12_500_000.0).abs() < 1e-6);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn identity_space_change_freezes_open_fight_before_overwriting_context() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, LiveStatisticPayload};
        use yysls_proto::streams::{AttributeEvent, NpcIdentityRow};

        let (mut engine, tmp) = new_test_engine("space_change");
        let s1 = ActorId(0x1111);
        let s2 = ActorId(0x2222);
        let s3 = ActorId(0x3333);
        let boss1 = ActorId(0x8001);
        let boss2 = ActorId(0x8002);
        let p1 = ActorId(0x0003);

        let ctx_s1 = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(260),
            dungeon_game_id: Some(602),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss1,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(117000001),
                custom_value_id: Some(1170000012),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let ctx_s2 = EncounterIdentityContext {
            space_hash: s2,
            dungeon_sid: Some(262),
            dungeon_game_id: Some(603),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss2,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(117000001),
                custom_value_id: Some(1170000011),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let ctx_s3 = EncounterIdentityContext {
            space_hash: s3,
            dungeon_sid: None,
            dungeon_game_id: None,
            npcs: Vec::new(),
            preset: 10487,
            decoder_proof: None,
        };

        // 1. Open Boss 1 fight on S1 (枕月 挑战竞速) with HP & Qi weak active
        let mut pull1 = DecodedRpcOutput::default();
        pull1
            .encounter_events
            .push(EncounterEvent::Identity(ctx_s1.clone()));
        pull1.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s1,
            context: ctx_s1,
        });
        pull1.encounter_events.push(EncounterEvent::TargetQiState {
            target_actor_hash: boss1,
            current_qi: Some(0.0),
            weak: Some(true),
            initial: false,
        });
        pull1.attribute_events.push(AttributeEvent {
            target_actor_hash: Some(boss1),
            target_class: Some("Npc".to_string()),
            attribute: Some("HP".to_string()),
            initial: false,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(25_000_000.0),
            reason: None,
        });
        pull1.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 152,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 8_000_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(1, 10_000, "2026-12-25T00:00:10.000Z", pull1);

        // 2. Map transition to S2 emits Identity(S2) BEFORE BossBattleState(S2, initial=true)
        let mut to_s2 = DecodedRpcOutput::default();
        to_s2
            .encounter_events
            .push(EncounterEvent::Identity(ctx_s2.clone()));
        to_s2.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: true,
            previous_active: None,
            state_changed: false,
            space_hash: s2,
            context: ctx_s2.clone(),
        });
        engine.ingest_decoded(2, 30_000, "2026-12-25T00:00:30.000Z", to_s2);

        assert_eq!(engine.archived_fights.len(), 1);
        assert_eq!(engine.archived_fights[0].title, "枕月（挑战竞速）");
        assert!(!engine.battle_active);
        assert!(engine.current_clock.is_none());
        assert!(engine.active_battle_ledger.is_none());
        assert!(engine.last_finalized_battle.is_none());
        assert!(engine.last_stat_npc_no.is_none());
        assert!(engine.boss_qi.is_empty());
        assert!(!engine.actor_hp.contains_key(&boss1));

        // 3. Open Boss 2 fight on S2, then leave to a non-boss map S3 (Identity ONLY, no BossBattleState!)
        let mut pull2 = DecodedRpcOutput::default();
        pull2.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s2,
            context: ctx_s2,
        });
        pull2.encounter_events.push(EncounterEvent::TargetQiState {
            target_actor_hash: boss2,
            current_qi: Some(0.0),
            weak: Some(true),
            initial: false,
        });
        pull2.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 152,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 4_000_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(3, 40_000, "2026-12-25T00:00:40.000Z", pull2);

        let mut to_s3 = DecodedRpcOutput::default();
        to_s3
            .encounter_events
            .push(EncounterEvent::Identity(ctx_s3));
        engine.ingest_decoded(4, 55_000, "2026-12-25T00:00:55.000Z", to_s3);

        assert!(engine.combat.current.as_ref().unwrap().finalized);
        assert_eq!(engine.archived_fights.len(), 2);
        assert_eq!(engine.archived_fights[1].title, "枕月（普通竞速）");
        assert!(!engine.battle_active);
        assert!(engine.current_clock.is_none());
        assert!(engine.active_battle_ledger.is_none());
        assert!(engine.boss_qi.is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn writes_completion_json_on_session_end_rotation_and_flush_close() {
        use yysls_memory::fingerprint::GameDataProfile;
        use yysls_memory::state_reader::TransportProtocol;

        let (mut engine, tmp) = new_test_engine("completion_json");
        assert_eq!(
            engine.rdps.game_data_identity(),
            &GameDataIdentity::ExplicitUnknown
        );

        // 1. SessionEnded writes capture/completion.json atomically
        let cap1 = tmp.join("s1").join("capture");
        fs::create_dir_all(&cap1).unwrap();
        engine.session_capture_dir = Some(cap1.clone());
        engine.handle_capture_event(CaptureServiceEvent::SessionEnded {
            reason: "connection_closed".to_string(),
        });
        assert!(engine.session_capture_dir.is_none());
        let doc1: Value =
            serde_json::from_slice(&fs::read(cap1.join("completion.json")).unwrap()).unwrap();
        assert_eq!(doc1.get("status").and_then(|v| v.as_str()), Some("stopped"));
        assert_eq!(
            doc1.get("reason").and_then(|v| v.as_str()),
            Some("connection_closed")
        );
        assert_eq!(
            doc1.get("drainComplete").and_then(|v| v.as_bool()),
            Some(true)
        );

        // 2. flush_and_close writes capture/completion.json atomically
        let cap2 = tmp.join("s2").join("capture");
        fs::create_dir_all(&cap2).unwrap();
        engine.session_capture_dir = Some(cap2.clone());
        engine.flush_and_close();
        assert!(engine.session_capture_dir.is_none());
        let doc2: Value =
            serde_json::from_slice(&fs::read(cap2.join("completion.json")).unwrap()).unwrap();
        assert_eq!(doc2.get("status").and_then(|v| v.as_str()), Some("stopped"));
        assert_eq!(
            doc2.get("reason").and_then(|v| v.as_str()),
            Some("collector_shutdown")
        );

        // 3. start_new_session rotates previous session with completion.json & wires GameDataIdentity
        let cap3 = tmp.join("s3").join("capture");
        fs::create_dir_all(&cap3).unwrap();
        engine.session_capture_dir = Some(cap3.clone());
        engine.handle_capture_event(CaptureServiceEvent::SessionStarted(LiveSessionMetadata {
            session_id: "sess-unknown".to_string(),
            pid: 990_001,
            client_build_sha256: "a".repeat(64),
            game_data: GameDataProfile {
                manifest_sha256: None,
            },
            transport: TransportProtocol::Tcp,
            capture_interface: "test".to_string(),
            schema_preset: 10487,
            schema_profile_id: "schema-10487".to_string(),
            schema_sha256: "0".repeat(64),
            schema_source: SchemaSource::Builtin,
            decoder_proof: None,
        }));
        let doc3: Value =
            serde_json::from_slice(&fs::read(cap3.join("completion.json")).unwrap()).unwrap();
        assert_eq!(
            doc3.get("reason").and_then(|v| v.as_str()),
            Some("session_rotated")
        );
        assert_eq!(
            engine.rdps.game_data_identity(),
            &GameDataIdentity::ExplicitUnknown
        );
        let rotated_dir_1 = engine
            .session_capture_dir
            .as_ref()
            .and_then(|d| d.parent())
            .map(|p| p.to_path_buf());

        // Starting another session with an explicit manifest SHA wires GameDataIdentity::Manifest
        let sha = "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2".to_string();
        engine.handle_capture_event(CaptureServiceEvent::SessionStarted(LiveSessionMetadata {
            session_id: "sess-known".to_string(),
            pid: 990_002,
            client_build_sha256: "b".repeat(64),
            game_data: GameDataProfile {
                manifest_sha256: Some(sha.clone()),
            },
            transport: TransportProtocol::Kcp,
            capture_interface: "test".to_string(),
            schema_preset: 10487,
            schema_profile_id: "schema-10487".to_string(),
            schema_sha256: "0".repeat(64),
            schema_source: SchemaSource::Builtin,
            decoder_proof: None,
        }));
        assert_eq!(
            engine.rdps.game_data_identity(),
            &GameDataIdentity::Manifest(sha)
        );
        let rotated_dir_2 = engine
            .session_capture_dir
            .as_ref()
            .and_then(|d| d.parent())
            .map(|p| p.to_path_buf());
        engine.flush_and_close();

        if let Some(d) = rotated_dir_1 {
            let _ = fs::remove_dir_all(d);
        }
        if let Some(d) = rotated_dir_2 {
            let _ = fs::remove_dir_all(d);
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn monitor_buff_preserves_expiry_on_non_refresh_updates_and_ignores_unknown_op() {
        let (mut engine, tmp) = new_test_engine("buff_expiry");
        let self_actor = ActorId(0x4242);
        engine.pin_self_actor(self_actor);
        engine.set_monitor_selection(vec![MonitorTargetItem {
            key: "1870156".to_string(),
            target: "self".to_string(),
            own_only: None,
        }]);

        // Initial apply at t=10_000 for 10.0s (raw duration=100, raw_start_ts=500)
        engine.observe_monitor_buff(
            &mk_buff_ev(
                "apply_candidate",
                self_actor,
                "inst_xueji",
                1870156,
                Some(100.0),
                Some(500.0),
                None,
            ),
            10_000,
        );

        // 3 seconds later: delayed res_changed_record field_patch with identical raw_start_ts & duration
        // must enable the card WITHOUT resetting expires_ms back to 10.0s!
        engine.observe_monitor_buff(
            &mk_buff_ev(
                "field_patch",
                self_actor,
                "inst_xueji",
                1870156,
                Some(100.0),
                Some(500.0),
                Some(true),
            ),
            13_000,
        );
        let snap1 = engine.snapshot_buffs(13_000);
        assert_eq!(snap1.cards.len(), 1);
        assert!((snap1.cards[0].remaining_secs - 7.0).abs() < 0.05);

        // unknown_operation must be completely ignored
        engine.observe_monitor_buff(
            &mk_buff_ev(
                "unknown_operation",
                self_actor,
                "inst_xueji",
                1870156,
                Some(500.0),
                Some(999.0),
                Some(true),
            ),
            14_000,
        );
        let snap2 = engine.snapshot_buffs(14_000);
        assert_eq!(snap2.cards.len(), 1);
        assert!((snap2.cards[0].remaining_secs - 6.0).abs() < 0.05);

        // Genuine refresh with a new raw_start_ts recalculates expires_ms
        engine.observe_monitor_buff(
            &mk_buff_ev(
                "update",
                self_actor,
                "inst_xueji",
                1870156,
                Some(100.0),
                Some(550.0),
                Some(true),
            ),
            15_000,
        );
        let snap3 = engine.snapshot_buffs(15_000);
        assert_eq!(snap3.cards.len(), 1);
        assert!((snap3.cards[0].remaining_secs - 10.0).abs() < 0.05);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn folded_buff_name_key_monitors_all_sibling_ids_and_exact_id_stays_scoped() {
        let (mut engine, tmp) = new_test_engine("folded_buff");
        let self_actor = ActorId(0x5555);
        engine.pin_self_actor(self_actor);

        // Verify catalog folds "四时无常" across multiple sibling IDs (109003, 10208220, ...)
        let entry = find_folded_buff_entry(&engine.buff_catalog, "四时无常")
            .expect("四时无常 folded group should exist");
        assert!(entry.ids.len() > 1);
        assert!(entry.ids.contains(&109003));
        assert!(entry.ids.contains(&10208220));

        // 1. Folded group selection ("name:四时无常") watches non-primary sibling ID 10208220
        engine.set_monitor_selection(vec![MonitorTargetItem {
            key: "name:四时无常".to_string(),
            target: "self".to_string(),
            own_only: None,
        }]);
        engine.observe_monitor_buff(
            &mk_buff_ev(
                "apply_candidate",
                self_actor,
                "inst_sib",
                10208220,
                Some(120.0),
                Some(100.0),
                None,
            ),
            10_000,
        );
        let snap = engine.snapshot_buffs(12_000);
        assert_eq!(snap.cards.len(), 1);
        assert_eq!(snap.cards[0].title, "四时无常");
        assert_eq!(snap.cards[0].detail, "ID 10208220");
        assert!((snap.cards[0].remaining_secs - 10.0).abs() < 0.05);

        // 2. Exact numeric ID selection ("10208220") stays scoped to 10208220 only (ignores 109003)
        engine.live_buffs.clear();
        engine.set_monitor_selection(vec![MonitorTargetItem {
            key: "10208220".to_string(),
            target: "self".to_string(),
            own_only: None,
        }]);
        engine.observe_monitor_buff(
            &mk_buff_ev(
                "apply_candidate",
                self_actor,
                "inst_primary",
                109003,
                Some(120.0),
                Some(200.0),
                None,
            ),
            20_000,
        );
        assert!(engine.snapshot_buffs(21_000).cards.is_empty());

        engine.observe_monitor_buff(
            &mk_buff_ev(
                "apply_candidate",
                self_actor,
                "inst_exact",
                10208220,
                Some(120.0),
                Some(210.0),
                None,
            ),
            21_000,
        );
        let exact_snap = engine.snapshot_buffs(22_000);
        assert_eq!(exact_snap.cards.len(), 1);
        assert_eq!(exact_snap.cards[0].detail, "ID 10208220");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn has_active_countdowns_clears_after_boss_qi_exhaustion_and_buffs_expire() {
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("countdowns");
        assert!(!engine.has_active_countdowns(10_000));

        let boss = ActorId(0xB055);
        let add = ActorId(0xADD1);
        engine.current_context = Some(EncounterIdentityContext {
            space_hash: ActorId(0x5001),
            dungeon_sid: Some(999),
            dungeon_game_id: Some(999),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(99999999),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        });
        engine.actor_hp_entry_mut(boss).hp = Some(10_000_000.0);
        engine.actor_hp_entry_mut(boss).hp_max = Some(10_000_000.0);

        // Non-boss actor exhaustion must NOT trigger active countdowns for the primary boss.
        engine
            .boss_qi
            .entry(add)
            .or_default()
            .observe_qi(Some(0.0), Some(true), 10_000);
        assert!(!engine.has_active_countdowns(15_000));

        // Boss Qi exhaustion lasts 10s starting at t=10_000; weak flag stays true if no weak=false arrives
        engine
            .boss_qi
            .entry(boss)
            .or_default()
            .observe_qi(Some(0.0), Some(true), 10_000);
        assert!(engine.boss_qi.get(&boss).is_some_and(|q| q.weak));
        assert!(engine.has_active_countdowns(15_000));
        assert!(!engine.has_active_countdowns(20_500));

        // Timed buff expiring at t=30_000
        let self_actor = ActorId(0x7777);
        engine.observe_monitor_buff(
            &mk_buff_ev(
                "apply_candidate",
                self_actor,
                "inst_cd",
                200228,
                Some(50.0),
                Some(10.0),
                None,
            ),
            25_000,
        );
        assert!(engine.has_active_countdowns(28_000));
        assert!(!engine.has_active_countdowns(30_000));
        let _ = engine.snapshot_buffs(30_000);
        assert!(engine.live_buffs.is_empty());
        assert!(!engine.has_active_countdowns(30_000));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn interleaved_monitor_invalidation_prevents_rdps_and_boss_qi_resurrection() {
        let (mut engine, tmp) = new_test_engine("interleaved_inv");
        let player = ActorId(0x6101);
        let boss = ActorId(0x6202);

        // 1. Single AoiProp carrying [Buff(1058032), Invalidate(player, "ac_buffs")]:
        // Step 4 ledger loop must NOT resurrect 1058032 in `self.rdps` after Step 3 invalidated it.
        let ev_lin = mk_buff_ev(
            "apply_candidate",
            player,
            "inst_lin",
            1058032,
            Some(150.0),
            Some(100.0),
            None,
        );
        let mut out1 = DecodedRpcOutput::default();
        out1.buff_events.push(ev_lin.clone());
        out1.monitor_events.push(MonitorControlEvent::Buff(ev_lin));
        out1.monitor_events.push(MonitorControlEvent::Invalidate {
            target_actor_hash: Some(player),
            bag: Some("ac_buffs".to_string()),
            reason: "bag_clear".to_string(),
        });
        engine.ingest_decoded(1, 10_000, "2026-12-25T00:00:10.000Z", out1);

        assert_eq!(engine.rdps.buff_history().len(), 1);
        assert_eq!(engine.rdps.buff_history()[0].end_ms, 10_000);
        assert!(engine.live_buffs.is_empty());

        // 2. Single AoiProp carrying [Buff(200172 x5), Invalidate(boss, "ac_buffs")]:
        // Boss Qi extension stacks must stay cleared (0), not resurrected to 5.
        engine
            .boss_qi
            .entry(boss)
            .or_default()
            .observe_qi(Some(0.0), Some(true), 10_000);
        let mut ev_qi_old = mk_buff_ev(
            "apply_candidate",
            boss,
            "inst_qi_old",
            200172,
            Some(100.0),
            Some(100.0),
            None,
        );
        ev_qi_old.charge_level = Some(5);
        let mut out2 = DecodedRpcOutput::default();
        out2.buff_events.push(ev_qi_old.clone());
        out2.monitor_events
            .push(MonitorControlEvent::Buff(ev_qi_old));
        out2.monitor_events.push(MonitorControlEvent::Invalidate {
            target_actor_hash: Some(boss),
            bag: Some("ac_buffs".to_string()),
            reason: "bag_clear".to_string(),
        });
        engine.ingest_decoded(2, 11_000, "2026-12-25T00:00:11.000Z", out2);
        assert_eq!(engine.boss_qi.get(&boss).map_or(0, |q| q.extension_stacks), 0);

        // 3. Single AoiProp carrying [Buff(200172 x5), Invalidate(boss, "ac_buffs"), Buff(200172 x3)]:
        // Post-invalidation snapshot entry survives cleanly with 3 stacks.
        let mut ev_qi_pre = mk_buff_ev(
            "apply_candidate",
            boss,
            "inst_qi_pre",
            200172,
            Some(100.0),
            Some(110.0),
            None,
        );
        ev_qi_pre.charge_level = Some(5);
        let mut ev_qi_post = mk_buff_ev(
            "snapshot",
            boss,
            "inst_qi_post",
            200172,
            Some(100.0),
            Some(115.0),
            None,
        );
        ev_qi_post.charge_level = Some(3);
        let mut out3 = DecodedRpcOutput::default();
        out3.buff_events.push(ev_qi_pre.clone());
        out3.buff_events.push(ev_qi_post.clone());
        out3.monitor_events
            .push(MonitorControlEvent::Buff(ev_qi_pre));
        out3.monitor_events.push(MonitorControlEvent::Invalidate {
            target_actor_hash: Some(boss),
            bag: Some("ac_buffs".to_string()),
            reason: "bag_snapshot".to_string(),
        });
        out3.monitor_events
            .push(MonitorControlEvent::Buff(ev_qi_post));
        engine.ingest_decoded(3, 12_000, "2026-12-25T00:00:12.000Z", out3);
        assert_eq!(engine.boss_qi.get(&boss).map_or(0, |q| q.extension_stacks), 3);

        // 4. unknown_operation on 200172 and 1870156 must NOT re-insert boss_qi stacks or flip xueji.
        if let Some(q) = engine.boss_qi.get_mut(&boss) {
            q.clear_extension_buffs();
        }
        engine.current_fight_has_xueji = false;
        let mut ev_unk_qi = mk_buff_ev(
            "unknown_operation",
            boss,
            "inst_unk_qi",
            200172,
            Some(100.0),
            Some(120.0),
            None,
        );
        ev_unk_qi.charge_level = Some(4);
        let ev_unk_xueji = mk_buff_ev(
            "unknown_operation",
            player,
            "inst_unk_xj",
            1870156,
            Some(100.0),
            Some(120.0),
            Some(true),
        );
        let mut out4 = DecodedRpcOutput::default();
        out4.buff_events.push(ev_unk_qi.clone());
        out4.buff_events.push(ev_unk_xueji.clone());
        out4.monitor_events
            .push(MonitorControlEvent::Buff(ev_unk_qi));
        out4.monitor_events.push(MonitorControlEvent::Invalidate {
            target_actor_hash: Some(boss),
            bag: Some("ac_buffs".to_string()),
            reason: "unknown_instance_opcode_99".to_string(),
        });
        out4.monitor_events
            .push(MonitorControlEvent::Buff(ev_unk_xueji));
        out4.monitor_events.push(MonitorControlEvent::Invalidate {
            target_actor_hash: Some(player),
            bag: Some("ac_buffs".to_string()),
            reason: "unknown_instance_opcode_99".to_string(),
        });
        engine.ingest_decoded(4, 13_000, "2026-12-25T00:00:13.000Z", out4);
        assert_eq!(engine.boss_qi.get(&boss).map_or(0, |q| q.extension_stacks), 0);
        assert!(!engine.current_fight_has_xueji);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn start_new_session_manages_schema_sources_manifests_and_rotation() {
        use yysls_memory::fingerprint::GameDataProfile;
        use yysls_memory::state_reader::TransportProtocol;
        use yysls_proto::schema_dict::DecoderProof;
        use yysls_storage::yylogs_pack::assert_upload_eligible_manifest;

        struct CleanupDirs(Vec<PathBuf>);
        impl Drop for CleanupDirs {
            fn drop(&mut self) {
                for p in &self.0 {
                    let _ = fs::remove_dir_all(p);
                }
            }
        }

        let (mut engine, tmp) = new_test_engine("schema_sources");
        let mut cleanup = CleanupDirs(vec![tmp]);
        let gd_sha = "e".repeat(64);
        let local_preset = 10612usize;
        let remote_preset = 10613usize;

        assert!(!engine.domain.is_preset_validated(local_preset));
        assert!(!engine.domain.is_preset_validated(remote_preset));
        assert!(!engine.domain.is_verified_preset_for_game_data(&gd_sha, local_preset));
        assert!(!engine.domain.is_verified_preset_for_game_data(&gd_sha, remote_preset));

        // 1. LocalRuntime session: unlocks display/rDPS preset locally, NEVER verifies for game_data,
        // NEVER writes decoderProof, and marks manifest.json uploadEligible=false.
        engine.handle_capture_event(CaptureServiceEvent::SessionStarted(LiveSessionMetadata {
            session_id: "sess-local".to_string(),
            pid: 991_001,
            client_build_sha256: "1".repeat(64),
            game_data: GameDataProfile {
                manifest_sha256: Some(gd_sha.clone()),
            },
            transport: TransportProtocol::Tcp,
            capture_interface: "test".to_string(),
            schema_preset: local_preset,
            schema_profile_id: "runtime-10612".to_string(),
            schema_sha256: "2".repeat(64),
            schema_source: SchemaSource::LocalRuntime,
            decoder_proof: Some(DecoderProof {
                payload: "should-be-stripped".to_string(),
                signature: "should-be-stripped".to_string(),
            }),
        }));
        let cap_local = engine.session_capture_dir.clone().unwrap();
        if let Some(parent) = cap_local.parent() {
            cleanup.0.push(parent.to_path_buf());
        }
        assert!(engine.domain.is_preset_validated(local_preset));
        assert!(!engine.domain.is_verified_preset_for_game_data(&gd_sha, local_preset));

        let local_manifest: Value =
            serde_json::from_slice(&fs::read(cap_local.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(local_manifest["schemaSource"], "local-runtime-schema");
        assert_eq!(local_manifest["uploadEligible"], false);
        assert_eq!(local_manifest["schemaPreset"], local_preset);
        assert_eq!(
            local_manifest["propertySchemaProfile"]["source"],
            "local-runtime-schema"
        );
        assert!(
            local_manifest["propertySchemaProfile"]
                .get("decoderProof")
                .is_none()
        );
        assert!(assert_upload_eligible_manifest(Some(&local_manifest)).is_err());

        // 2. Rotation back to Builtin clears local_runtime_preset and writes uploadEligible=true.
        engine.handle_capture_event(CaptureServiceEvent::SessionStarted(LiveSessionMetadata {
            session_id: "sess-builtin".to_string(),
            pid: 991_002,
            client_build_sha256: "3".repeat(64),
            game_data: GameDataProfile {
                manifest_sha256: Some(gd_sha.clone()),
            },
            transport: TransportProtocol::Tcp,
            capture_interface: "test".to_string(),
            schema_preset: 10487,
            schema_profile_id: "schema-10487".to_string(),
            schema_sha256: "4".repeat(64),
            schema_source: SchemaSource::Builtin,
            decoder_proof: None,
        }));
        let cap_builtin = engine.session_capture_dir.clone().unwrap();
        if let Some(parent) = cap_builtin.parent() {
            cleanup.0.push(parent.to_path_buf());
        }
        assert!(!engine.domain.is_preset_validated(local_preset));
        assert!(engine.domain.is_preset_validated(10487));

        let builtin_manifest: Value =
            serde_json::from_slice(&fs::read(cap_builtin.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(builtin_manifest["schemaSource"], "builtin");
        assert_eq!(builtin_manifest["uploadEligible"], true);
        assert_eq!(builtin_manifest["propertySchemaProfile"]["source"], "builtin");
        assert!(
            builtin_manifest["propertySchemaProfile"]
                .get("decoderProof")
                .is_none()
        );
        assert!(assert_upload_eligible_manifest(Some(&builtin_manifest)).is_ok());

        // 3. RemoteSigned session with decoderProof admits verified remote preset & persists decoderProof.
        engine.handle_capture_event(CaptureServiceEvent::SessionStarted(LiveSessionMetadata {
            session_id: "sess-remote".to_string(),
            pid: 991_003,
            client_build_sha256: "5".repeat(64),
            game_data: GameDataProfile {
                manifest_sha256: Some(gd_sha.clone()),
            },
            transport: TransportProtocol::Kcp,
            capture_interface: "test".to_string(),
            schema_preset: remote_preset,
            schema_profile_id: "schema-10613".to_string(),
            schema_sha256: "6".repeat(64),
            schema_source: SchemaSource::RemoteSigned,
            decoder_proof: Some(DecoderProof {
                payload: "{\"format\":1}".to_string(),
                signature: "sig-b64".to_string(),
            }),
        }));
        let cap_remote = engine.session_capture_dir.clone().unwrap();
        if let Some(parent) = cap_remote.parent() {
            cleanup.0.push(parent.to_path_buf());
        }
        assert!(engine.domain.is_preset_validated(remote_preset));
        assert!(engine.domain.is_verified_preset_for_game_data(&gd_sha, remote_preset));

        let remote_manifest: Value =
            serde_json::from_slice(&fs::read(cap_remote.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(remote_manifest["schemaSource"], "remote-signed");
        assert_eq!(remote_manifest["uploadEligible"], true);
        assert_eq!(
            remote_manifest["propertySchemaProfile"]["source"],
            "remote-signed"
        );
        assert_eq!(
            remote_manifest["propertySchemaProfile"]["decoderProof"]["payload"],
            "{\"format\":1}"
        );
        assert_eq!(
            remote_manifest["propertySchemaProfile"]["decoderProof"]["signature"],
            "sig-b64"
        );
        assert!(assert_upload_eligible_manifest(Some(&remote_manifest)).is_ok());

        // 4. Diagnostic events are ignored without mutating status fields
        let prev_label = engine.status_label.clone();
        engine.handle_capture_event(CaptureServiceEvent::Diagnostic {
            level: "warn",
            message: "test diagnostic".to_string(),
        });
        assert_eq!(engine.status_label, prev_label);

        engine.flush_and_close();
    }

    fn mk_hd_20261225_session_meta() -> LiveSessionMetadata {
        use yysls_memory::fingerprint::GameDataProfile;
        use yysls_memory::state_reader::TransportProtocol;

        LiveSessionMetadata {
            session_id: "sess-hd-20261225".to_string(),
            pid: 992_001,
            client_build_sha256: "f".repeat(64),
            game_data: GameDataProfile {
                manifest_sha256: Some(RDPS_20261225_MANIFEST_SHA256.to_string()),
            },
            transport: TransportProtocol::Kcp,
            capture_interface: "test".to_string(),
            schema_preset: 10487,
            schema_profile_id: "cn-20261212-34ee58-preset10487".to_string(),
            schema_sha256: "0".repeat(64),
            schema_source: SchemaSource::Builtin,
            decoder_proof: None,
        }
    }

    #[test]
    fn current_hd_same_clock_duration_patch_extends_by_delta_and_blocks_resurrection() {
        let (mut engine, tmp) = new_test_engine("hd_duration_patch");
        let cap_dir = tmp.join("session_hd").join("capture");
        fs::create_dir_all(&cap_dir).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());

        assert!(!engine.is_current_hd());
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        assert!(engine.is_current_hd());

        let self_actor = ActorId(0x4343);
        engine.pin_self_actor(self_actor);
        engine.set_monitor_selection(vec![
            MonitorTargetItem {
                key: "21000281".to_string(),
                target: "self".to_string(),
                own_only: None,
            },
            MonitorTargetItem {
                key: "group:shuogu".to_string(),
                target: "self".to_string(),
                own_only: None,
            },
        ]);

        // 1. Initial apply of 迷津 (21000281) at t=10_000 for 15.0s -> expires_ms = 25_000
        let mut apply_ev = mk_buff_ev(
            "apply_candidate",
            self_actor,
            "inst_mijin",
            21000281,
            Some(150.0),
            Some(1000.0),
            None,
        );
        apply_ev.start_ts_changed = Some(true);
        let mut out1 = DecodedRpcOutput::default();
        out1.buff_events.push(apply_ev.clone());
        out1.monitor_events.push(MonitorControlEvent::Buff(apply_ev));
        engine.ingest_decoded(1, 10_000, "2026-12-25T00:00:10.000Z", out1);

        let snap1 = engine.snapshot_buffs(10_000);
        assert_eq!(snap1.cards.len(), 1);
        assert_eq!(snap1.cards[0].title, "迷津");
        assert!((snap1.cards[0].remaining_secs - 15.0).abs() < 0.05);
        assert!((snap1.cards[0].duration_secs - 15.0).abs() < 0.05);

        // 2. 覆泽 -> 迷津续时: sameClock field_patch at t=16_000 extending 15.0s -> 18.0s (+3.0s)
        // Must extend expires_ms to 28_000 (remaining = 12.0s), NOT reset to 16_000 + 18_000!
        let mut ext1 = mk_buff_ev(
            "field_patch",
            self_actor,
            "inst_mijin",
            21000281,
            Some(180.0),
            Some(1000.0),
            None,
        );
        ext1.start_ts_changed = Some(false);
        let mut out2 = DecodedRpcOutput::default();
        out2.buff_events.push(ext1.clone());
        out2.monitor_events.push(MonitorControlEvent::Buff(ext1));
        engine.ingest_decoded(2, 16_000, "2026-12-25T00:00:16.000Z", out2);

        let snap2 = engine.snapshot_buffs(16_000);
        assert_eq!(snap2.cards.len(), 1);
        assert!((snap2.cards[0].remaining_secs - 12.0).abs() < 0.05);
        assert!((snap2.cards[0].duration_secs - 18.0).abs() < 0.05);

        // 3. Second cumulative sameClock update at t=22_000 extending 18.0s -> 21.0s (+3.0s)
        // expires_ms = 28_000 + 3_000 = 31_000 -> remaining = 9.0s
        let mut ext2 = mk_buff_ev(
            "update",
            self_actor,
            "inst_mijin",
            21000281,
            Some(210.0),
            Some(1000.0),
            None,
        );
        ext2.start_ts_changed = Some(false);
        engine.observe_monitor_buff(&ext2, 22_000);

        let snap3 = engine.snapshot_buffs(22_000);
        assert_eq!(snap3.cards.len(), 1);
        assert!((snap3.cards[0].remaining_secs - 9.0).abs() < 0.05);
        assert!((snap3.cards[0].duration_secs - 21.0).abs() < 0.05);

        // 4. Anti-resurrection #1: delayed sameClock field_patch after expiry (32_000 >= 31_000)
        // while prior is still in live_buffs must delete it and NOT resurrect!
        let mut late_patch = mk_buff_ev(
            "field_patch",
            self_actor,
            "inst_mijin",
            21000281,
            Some(240.0),
            Some(1000.0),
            None,
        );
        late_patch.start_ts_changed = Some(false);
        engine.observe_monitor_buff(&late_patch, 32_000);
        assert!(engine.live_buffs.is_empty());
        assert!(engine.snapshot_buffs(32_000).cards.is_empty());

        // 5. Anti-resurrection #2: delayed update without start_ts change when prior is absent
        let mut late_update = mk_buff_ev(
            "update",
            self_actor,
            "inst_mijin",
            21000281,
            Some(180.0),
            Some(1000.0),
            None,
        );
        late_update.start_ts_changed = Some(false);
        engine.observe_monitor_buff(&late_update, 33_000);
        assert!(engine.live_buffs.is_empty());
        assert!(engine.snapshot_buffs(33_000).cards.is_empty());

        // 6. Genuine refresh with start_ts_changed == Some(true) starts a new lifetime
        let mut fresh_update = mk_buff_ev(
            "update",
            self_actor,
            "inst_mijin",
            21000281,
            Some(150.0),
            Some(1500.0),
            None,
        );
        fresh_update.start_ts_changed = Some(true);
        engine.observe_monitor_buff(&fresh_update, 34_000);
        let snap4 = engine.snapshot_buffs(34_000);
        assert_eq!(snap4.cards.len(), 1);
        assert!((snap4.cards[0].remaining_secs - 15.0).abs() < 0.05);

        // 7. group:shuogu monitors 200280 (+15% 攻击) when is_current_hd(), but NOT on legacy
        engine.live_buffs.clear();
        let shuogu_ev = mk_buff_ev(
            "apply_candidate",
            self_actor,
            "inst_shuogu_200280",
            200280,
            Some(120.0),
            Some(1600.0),
            None,
        );
        engine.observe_monitor_buff(&shuogu_ev, 35_000);
        let snap_hd = engine.snapshot_buffs(36_000);
        assert_eq!(snap_hd.cards.len(), 1);
        assert_eq!(snap_hd.cards[0].title, "烁鼓");
        assert_eq!(snap_hd.cards[0].detail, "+15% 攻击");

        engine.session_meta = None;
        assert!(!engine.is_current_hd());
        assert!(engine.snapshot_buffs(36_500).cards.is_empty());

        // 8. Verify buff-events.jsonl persisted rawStartTimestamp and changes.start_ts
        let _ = engine.ledger.close();
        let raw = fs::read_to_string(cap_dir.join("buff-events.jsonl")).unwrap();
        let lines: Vec<Value> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0].get("rawStartTimestamp").and_then(|v| v.as_f64()),
            Some(1000.0)
        );
        assert_eq!(
            lines[0].pointer("/changes/start_ts").and_then(|v| v.as_f64()),
            Some(1000.0)
        );
        assert_eq!(
            lines[1].get("rawStartTimestamp").and_then(|v| v.as_f64()),
            Some(1000.0)
        );
        assert_eq!(lines[1].get("changes"), Some(&json!({})));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn split_peer_resolves_20261225_choulingke_dual_hp_bars() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, LiveStatisticPayload};
        use yysls_proto::streams::{AttributeEvent, NpcIdentityRow};
        use yysls_storage::preparser::is_compatible_attribution;

        let (mut engine, tmp) = new_test_engine("split_peer_choulingke");
        let cap_dir = tmp.join("session_split").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());
        let hd_gd =
            GameDataIdentity::from_live_manifest(Some(RDPS_20261225_MANIFEST_SHA256.to_string()));
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.rdps = SimpleRdpsStream::with_game_data_identity(
            Arc::clone(&engine.domain),
            hd_gd.clone(),
        );
        engine.rdps.set_initial_schema_preset(Some(10487));

        let space = ActorId(0x3180);
        let real_boss = ActorId(0xA001);
        let fake_boss = ActorId(0xA002);
        let p1 = ActorId(0x0011);

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(318),
            dungeon_game_id: Some(648),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: real_boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(22800004),
                    custom_value_id: Some(228000049),
                    serial_id: Some(2),
                    dungeon_serial_id: 2,
                },
                NpcIdentityRow {
                    actor_hash: fake_boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(22800007),
                    custom_value_id: Some(228000079),
                    serial_id: Some(4),
                    dungeon_serial_id: 4,
                },
            ],
            preset: 10487,
            decoder_proof: None,
        };

        // 1. Pre-pull identity + HP observations: real boss resolves to 愁铃客（普通模式）, fake stays hidden until battleActive
        let mut init_out = DecodedRpcOutput::default();
        init_out
            .encounter_events
            .push(EncounterEvent::Identity(ctx.clone()));
        for (actor, hp) in [(real_boss, 40_000_000.0), (fake_boss, 75_000_000.0)] {
            init_out.attribute_events.push(AttributeEvent {
                target_actor_hash: Some(actor),
                target_class: Some("Npc".to_string()),
                attribute: Some("HP".to_string()),
                initial: true,
                salt_generation: Some(1),
                salt_known: true,
                status: "decoded-observation".to_string(),
                value: Some(hp),
                reason: None,
            });
            init_out.attribute_events.push(AttributeEvent {
                target_actor_hash: Some(actor),
                target_class: Some("Npc".to_string()),
                attribute: Some("HP_MAX".to_string()),
                initial: true,
                salt_generation: Some(1),
                salt_known: true,
                status: "decoded-observation".to_string(),
                value: Some(100_000_000.0),
                reason: None,
            });
        }
        engine.ingest_decoded(1, 10_000, "2026-12-25T00:00:10.000Z", init_out);

        let pre_snap = engine.snapshot_boss_hp(10_000);
        assert_eq!(pre_snap.boss_name, "愁铃客（普通模式）");
        assert!(pre_snap.has_live_boss);
        assert!(!pre_snap.split_mode);
        assert!((pre_snap.real_pct - 40.0).abs() < 0.05);
        assert_eq!(pre_snap.fake_hp, None);

        // 2. Boss pull starts (battle_active = true) -> splitPeer dual HP bars activate even before StatisticRpc
        let mut pull_out = DecodedRpcOutput::default();
        pull_out.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: space,
            context: ctx.clone(),
        });
        engine.ingest_decoded(2, 11_000, "2026-12-25T00:00:11.000Z", pull_out);

        let split_snap = engine.snapshot_boss_hp(11_000);
        assert_eq!(split_snap.boss_name, "愁铃客（普通模式）");
        assert!(split_snap.has_live_boss);
        assert!(split_snap.split_mode);
        assert_eq!(split_snap.real_hp, Some(40_000_000.0));
        assert!((split_snap.real_pct - 40.0).abs() < 0.05);
        assert_eq!(split_snap.fake_hp, Some(75_000_000.0));
        assert!((split_snap.fake_pct - 75.0).abs() < 0.05);
        assert!(engine.is_current_boss(real_boss));
        assert!(engine.is_current_boss(fake_boss));

        // 3. After StatisticRpc binds npc_no = 149, splitPeer dual HP bars stay active
        let mut stat_out = DecodedRpcOutput::default();
        stat_out.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 149,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 5_000_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(3, 12_000, "2026-12-25T00:00:12.000Z", stat_out);

        let stat_snap = engine.snapshot_boss_hp(12_000);
        assert_eq!(stat_snap.boss_name, "愁铃客（普通模式）");
        assert!(stat_snap.split_mode);
        assert!((stat_snap.real_pct - 40.0).abs() < 0.05);
        assert!((stat_snap.fake_pct - 75.0).abs() < 0.05);

        // 4. End pull -> verify persisted snapshots.jsonl & battle.json embed attribution.source
        // and pass 2026-12-25 `is_compatible_attribution`!
        let mut end_out = DecodedRpcOutput::default();
        end_out.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: space,
            context: ctx,
        });
        engine.ingest_decoded(4, 15_000, "2026-12-25T00:00:15.000Z", end_out);
        let _ = engine.ledger.close();

        let bdir = cap_dir.join("battles").join("sess-hd-20261225-001");
        let snap_raw = fs::read_to_string(bdir.join("snapshots.jsonl")).unwrap();
        let snap_line = snap_raw.lines().find(|l| !l.trim().is_empty()).unwrap();
        let snap_doc: Value = serde_json::from_str(snap_line).unwrap();
        assert_eq!(
            snap_doc
                .pointer("/attribution/source/gameData/manifestSha256")
                .and_then(|v| v.as_str()),
            Some(RDPS_20261225_MANIFEST_SHA256)
        );
        assert!(is_compatible_attribution(
            &engine.domain,
            &hd_gd,
            &snap_doc["attribution"]
        ));

        let battle_doc: Value =
            serde_json::from_slice(&fs::read(bdir.join("battle.json")).unwrap()).unwrap();
        assert_eq!(
            battle_doc
                .pointer("/attribution/source/gameData/manifestSha256")
                .and_then(|v| v.as_str()),
            Some(RDPS_20261225_MANIFEST_SHA256)
        );
        assert!(is_compatible_attribution(
            &engine.domain,
            &hd_gd,
            &battle_doc["attribution"]
        ));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn current_hd_school_display_resolves_new_kungfu_and_blocks_shared_hengdao_misclassification() {
        use yysls_proto::msgpack_rpc::DamageHitEvent;

        let (mut engine, tmp) = new_test_engine("hd_schools");
        engine.session_meta = Some(mk_hd_20261225_session_meta());

        let p_cangjiang = ActorId(0xB001);
        let p_jiuqu = ActorId(0xB002);
        let p_shared = ActorId(0xB003);
        let boss = ActorId(0xB999);

        let mk_hit = |src: ActorId, skill_id: i64, calcpoint_id: i64| DamageHitEvent {
            source_actor_hash: src,
            target_actor_hash: boss,
            amount: 100_000.0,
            hurt: 100_000.0,
            raw_skill_id: Some(skill_id),
            raw_calcpoint_id: Some(calcpoint_id),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        };

        let mut out = DecodedRpcOutput::default();
        out.damage_events.push(mk_hit(p_cangjiang, 20802001, 2080200101));
        out.damage_events.push(mk_hit(p_jiuqu, 21101001, 2110100101));
        out.damage_events.push(mk_hit(p_shared, 20801010, 2080101001));
        engine.ingest_decoded(1, 10_000, "2026-12-25T00:00:10.000Z", out);

        assert_eq!(
            engine.primary_school_for(p_cangjiang),
            ("苍江忽渺".to_string(), 0xe18d65)
        );
        assert_eq!(
            engine.primary_school_for(p_jiuqu),
            ("九衢龙见".to_string(), 0xce7456)
        );
        assert_eq!(
            engine.primary_school_for(p_shared),
            ("未知武学".to_string(), 0x7c96b4)
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_a_boss1_to_boss2_pre_pull_carryover_never_creates_ghost_or_wipes_schools() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("bug_a_carryover");
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.capture_live = true;

        let s1 = ActorId(0xC645_3ABF);
        let s2 = ActorId(0xFBDC_8F20);
        let boss1 = ActorId(0x8157);
        let boss2 = ActorId(0x8158);
        let p1 = ActorId(0x1001);
        let p2 = ActorId(0x1002);

        let ctx1 = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(284),
            dungeon_game_id: Some(610),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss1,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(23300013),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let ctx2 = EncounterIdentityContext {
            space_hash: s2,
            dungeon_sid: Some(286),
            dungeon_game_id: Some(611),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss2,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(23300014),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        let mk_hit = |src: ActorId, tgt: ActorId, skill_id: i64, calcpoint_id: i64| DamageHitEvent {
            source_actor_hash: src,
            target_actor_hash: tgt,
            amount: 100_000.0,
            hurt: 100_000.0,
            raw_skill_id: Some(skill_id),
            raw_calcpoint_id: Some(calcpoint_id),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        };
        let mk_row = |id: ActorId, damage: f64| ActorStatisticRow {
            id_hash: id,
            damage,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // 1. Pull Boss 1 (npc=157) with known schools and cumulative damage
        let mut pull1 = DecodedRpcOutput::default();
        pull1.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s1,
            context: ctx1.clone(),
        });
        pull1
            .damage_events
            .push(mk_hit(p1, boss1, 20802001, 2080200101));
        pull1
            .damage_events
            .push(mk_hit(p2, boss1, 21101001, 2110100101));
        pull1.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 157,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![mk_row(p1, 60_000_000.0), mk_row(p2, 40_000_000.0)],
        }));
        engine.ingest_decoded(1, 100_000, "2026-12-25T13:18:38.079Z", pull1);

        // 2. Boss 1 dies + DungeonCompleted + settlement tc=519.841s (#1 = 60,013,010.58)
        let mut kill1 = DecodedRpcOutput::default();
        kill1.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: s1,
            context: ctx1.clone(),
        });
        kill1
            .encounter_events
            .push(EncounterEvent::DungeonCompleted {
                space_hash: s1,
                context: ctx1,
            });
        engine.ingest_decoded(2, 619_841, "2026-12-25T13:27:17.920Z", kill1);

        let mut settle1 = DecodedRpcOutput::default();
        settle1
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 157,
                stat_type: 1,
                time_cost_seconds: 519.841,
                actors: vec![mk_row(p1, 60_013_010.58), mk_row(p2, 40_120_000.0)],
            }));
        engine.ingest_decoded(3, 620_505, "2026-12-25T13:27:20.505Z", settle1);

        assert_eq!(engine.archived_fights.len(), 1);
        assert!((engine.archived_fights[0].duration_secs.unwrap() - 519.841).abs() < 1e-6);
        assert_eq!(engine.primary_school_for(p1).0, "苍江忽渺");
        assert_eq!(engine.primary_school_for(p2).0, "九衢龙见");

        // 3. Zone into Boss 2's map (space s2, initial=true)
        let mut enter_s2 = DecodedRpcOutput::default();
        enter_s2
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: false,
                initial: true,
                previous_active: None,
                state_changed: false,
                space_hash: s2,
                context: ctx2.clone(),
            });
        engine.ingest_decoded(4, 652_620, "2026-12-25T13:27:52.620Z", enter_s2);
        assert!(!engine.battle_active);
        assert!(engine.current_clock.is_none());

        // 4. Pre-pull carry-over StatisticRpc(npc=158, tc=0.0, Boss 1's 6001.3万) arrives
        // 328ms before Boss 2 pull, plus a partial-regression carry-over heartbeat
        let mut carryover = DecodedRpcOutput::default();
        carryover
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 60_013_010.58), mk_row(p2, 40_120_000.0)],
            }));
        engine.ingest_decoded(5, 686_091, "2026-12-25T13:28:26.091Z", carryover);

        let mut partial_reg = DecodedRpcOutput::default();
        partial_reg
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 60_013_010.58), mk_row(p2, 40_000_000.0)],
            }));
        engine.ingest_decoded(6, 686_191, "2026-12-25T13:28:26.191Z", partial_reg);

        // Must NEVER create a ghost Boss 2 fight or wipe Boss 1's schools!
        assert_eq!(engine.archived_fights.len(), 1);
        assert_eq!(engine.combat.current.as_ref().unwrap().npc_no, 157);
        assert_eq!(engine.primary_school_for(p1).0, "苍江忽渺");
        assert_eq!(engine.primary_school_for(p2).0, "九衢龙见");

        // 5. Boss 2 real pull starts 328ms later -> NO 0.328s 18296.65万 ghost archived!
        let mut pull2 = DecodedRpcOutput::default();
        pull2.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s2,
            context: ctx2,
        });
        engine.ingest_decoded(7, 686_419, "2026-12-25T13:28:26.419Z", pull2);
        assert_eq!(engine.archived_fights.len(), 1);
        assert!(engine.combat.current.is_none());
        assert_eq!(engine.combat.history.len(), 1);

        // Defense-in-depth: a stale carry-over right after combat.archive() (current == None)
        // is also dropped against combat.history.last()!
        let mut post_pull_carryover = DecodedRpcOutput::default();
        post_pull_carryover
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 60_013_010.58), mk_row(p2, 40_120_000.0)],
            }));
        engine.ingest_decoded(8, 686_500, "2026-12-25T13:28:26.500Z", post_pull_carryover);
        assert!(engine.combat.current.is_none());

        // 6. Real Boss 2 pull damage starts cleanly
        let mut real_open = DecodedRpcOutput::default();
        real_open
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 5_531.0), mk_row(p2, 0.0)],
            }));
        engine.ingest_decoded(9, 686_995, "2026-12-25T13:28:26.995Z", real_open);

        let mut real_10s = DecodedRpcOutput::default();
        real_10s
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 1_200_000.0), mk_row(p2, 900_000.0)],
            }));
        engine.ingest_decoded(10, 696_419, "2026-12-25T13:28:36.419Z", real_10s);

        let snap = engine.snapshot_dps(696_419);
        assert_eq!(snap.history.len(), 1);
        let cur = snap.current.expect("Boss 2 live fight");
        assert!((cur.duration_secs.unwrap() - 10.0).abs() < 1e-6);
        assert!((cur.rows[0].dps - 120_000.0).abs() < 1e-3);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_b_post_wipe_same_space_bounce_is_suppressed_without_ghost_battle() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("bug_b_bounce");
        let cap_dir = tmp.join("session_b").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.capture_live = true;

        let s1 = ActorId(0xD001);
        let s2 = ActorId(0xD002);
        let boss = ActorId(0x9158);
        let p1 = ActorId(0x2001);
        let p2 = ActorId(0x2002);

        let mk_ctx = |sp: ActorId| EncounterIdentityContext {
            space_hash: sp,
            dungeon_sid: Some(286),
            dungeon_game_id: Some(611),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(23300014),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let mk_row = |id: ActorId, damage: f64| ActorStatisticRow {
            id_hash: id,
            damage,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // 1. Real pull #1 on space s1
        let mut pull1 = DecodedRpcOutput::default();
        pull1.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s1,
            context: mk_ctx(s1),
        });
        pull1.damage_events.push(DamageHitEvent {
            source_actor_hash: p1,
            target_actor_hash: boss,
            amount: 100_000.0,
            hurt: 100_000.0,
            raw_skill_id: Some(20802001),
            raw_calcpoint_id: Some(2080200101),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        });
        pull1.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 158,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![mk_row(p1, 8_405_200.0), mk_row(p2, 6_000_000.0)],
        }));
        engine.ingest_decoded(1, 100_000, "2026-12-25T13:34:08.065Z", pull1);

        // 2. Boss wipe (active=false) + post-wipe settlement tc=118.407s
        let mut wipe = DecodedRpcOutput::default();
        wipe.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: s1,
            context: mk_ctx(s1),
        });
        engine.ingest_decoded(2, 218_407, "2026-12-25T13:36:06.472Z", wipe);

        let mut settle = DecodedRpcOutput::default();
        settle
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 118.407,
                actors: vec![mk_row(p1, 8_405_200.0), mk_row(p2, 6_000_000.0)],
            }));
        engine.ingest_decoded(3, 218_884, "2026-12-25T13:36:06.949Z", settle);

        assert_eq!(engine.battle_counter, 1);
        assert_eq!(engine.archived_fights.len(), 1);
        assert_eq!(engine.last_boss_battle_end, Some((s1, 218_407)));

        // 3. +1005ms spurious same-space active=true bounce -> MUST be suppressed!
        let mut bounce = DecodedRpcOutput::default();
        bounce.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s1,
            context: mk_ctx(s1),
        });
        engine.ingest_decoded(4, 219_412, "2026-12-25T13:36:07.477Z", bounce);

        assert!(!engine.battle_active);
        assert_eq!(engine.battle_counter, 1);
        assert!(engine.active_battle_ledger.is_none());
        assert_eq!(engine.last_boss_battle_end, Some((s1, 218_407)));
        assert_eq!(engine.primary_school_for(p1).0, "苍江忽渺");

        // 4. Stale carry-over StatisticRpc right after the bounce -> MUST be dropped!
        let mut stale_stat = DecodedRpcOutput::default();
        stale_stat
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 8_405_200.0), mk_row(p2, 6_000_000.0)],
            }));
        engine.ingest_decoded(5, 220_265, "2026-12-25T13:36:08.330Z", stale_stat);
        assert_eq!(engine.archived_fights.len(), 1);
        assert_eq!(
            engine.combat.current.as_ref().unwrap().authoritative_seconds,
            Some(118.407)
        );

        // A trailing active=false from a suppressed bounce must NOT extend the 3s window
        let mut bounce_end = DecodedRpcOutput::default();
        bounce_end
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: false,
                initial: false,
                previous_active: Some(true),
                state_changed: true,
                space_hash: s1,
                context: mk_ctx(s1),
            });
        engine.ingest_decoded(6, 220_500, "2026-12-25T13:36:08.565Z", bounce_end);
        assert_eq!(engine.last_boss_battle_end, Some((s1, 218_407)));

        // 5. +633ms wipe-reset new space (initial=true, s2) clears last_boss_battle_end cleanly
        let mut reset_sp = DecodedRpcOutput::default();
        reset_sp
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: false,
                initial: true,
                previous_active: None,
                state_changed: false,
                space_hash: s2,
                context: mk_ctx(s2),
            });
        engine.ingest_decoded(7, 220_898, "2026-12-25T13:36:08.963Z", reset_sp);
        assert!(engine.last_boss_battle_end.is_none());
        assert_eq!(engine.battle_counter, 1);
        assert_eq!(engine.archived_fights.len(), 1);

        // Verify disk ledger: only 1 row in battles/index.jsonl, raw bounce still in encounter-events.jsonl
        let _ = engine.ledger.close();
        let idx_raw = fs::read_to_string(cap_dir.join("battles/index.jsonl")).unwrap();
        let idx_lines: Vec<Value> = idx_raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(idx_lines.len(), 1);
        assert_eq!(idx_lines[0]["id"], "sess-hd-20261225-001");
        assert!(!cap_dir.join("battles/sess-hd-20261225-002").exists());

        let enc_raw = fs::read_to_string(cap_dir.join("encounter-events.jsonl")).unwrap();
        let saw_raw_bounce = enc_raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|v| {
                v.get("observedAt").and_then(Value::as_str)
                    == Some("2026-12-25T13:36:07.477Z")
                    && v.get("active").and_then(Value::as_bool) == Some(true)
            });
        assert!(saw_raw_bounce);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn early_pull_statistic_before_boss_battle_state_attaches_seamlessly() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("early_pull_attach");
        let cap_dir = tmp.join("session_early").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.capture_live = true;

        let s1 = ActorId(0xE001);
        let boss = ActorId(0x9152);
        let p1 = ActorId(0x3001);
        let ctx = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(262),
            dungeon_game_id: Some(603),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(117000001),
                custom_value_id: None,
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        // 1. Enter arena (initial=true, battle inactive)
        let mut init_out = DecodedRpcOutput::default();
        init_out
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: false,
                initial: true,
                previous_active: None,
                state_changed: false,
                space_hash: s1,
                context: ctx.clone(),
            });
        engine.ingest_decoded(1, 50_000, "2026-12-25T12:00:50.000Z", init_out);

        // 2. Early pull hit + StatisticRpc arrives 47ms BEFORE BossBattleState(true)
        let mut early = DecodedRpcOutput::default();
        early.damage_events.push(DamageHitEvent {
            source_actor_hash: p1,
            target_actor_hash: boss,
            amount: 120_000.0,
            hurt: 120_000.0,
            raw_skill_id: Some(20802001),
            raw_calcpoint_id: Some(2080200101),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        });
        early.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 152,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 120_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(2, 60_000, "2026-12-25T12:01:00.000Z", early);
        assert!(engine.combat.current.as_ref().unwrap().clock.is_none());
        assert_eq!(engine.combat.current.as_ref().unwrap().space_hash, Some(s1));
        assert!(engine.archived_fights.is_empty());

        // 3. +47ms later: BossBattleState(true) attaches clock & ledger without archiving a 47ms ghost!
        let mut bbs_start = DecodedRpcOutput::default();
        bbs_start
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: s1,
                context: ctx.clone(),
            });
        engine.ingest_decoded(3, 60_047, "2026-12-25T12:01:00.047Z", bbs_start);

        assert!(engine.archived_fights.is_empty());
        assert!(engine.combat.history.is_empty());
        assert!(engine.battle_active);
        assert_eq!(engine.battle_counter, 1);
        let attached_clk = engine
            .combat
            .current
            .as_ref()
            .unwrap()
            .clock
            .as_ref()
            .expect("attached clock");
        assert_eq!(attached_clk.start_ms, 60_047);
        assert_eq!(attached_clk.npc_no, 152);
        assert_eq!(engine.current_clock.as_ref().unwrap().npc_no, 152);
        assert_eq!(engine.active_battle_ledger.as_ref().unwrap().npc_no, 152);
        assert_eq!(engine.primary_school_for(p1).0, "苍江忽渺");

        // 4. Pull continues and finishes cleanly as a single fight
        let mut mid = DecodedRpcOutput::default();
        mid.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 152,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 1_500_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(4, 70_047, "2026-12-25T12:01:10.047Z", mid);

        let mut end = DecodedRpcOutput::default();
        end.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: s1,
            context: ctx,
        });
        engine.ingest_decoded(5, 75_047, "2026-12-25T12:01:15.047Z", end);

        assert_eq!(engine.archived_fights.len(), 1);
        assert!((engine.archived_fights[0].duration_secs.unwrap() - 15.0).abs() < 1e-6);
        assert_eq!(engine.archived_fights[0].rows[0].school_name, "苍江忽渺");

        let _ = engine.ledger.close();
        let idx_raw = fs::read_to_string(cap_dir.join("battles/index.jsonl")).unwrap();
        assert_eq!(idx_raw.lines().filter(|l| !l.trim().is_empty()).count(), 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn early_pull_after_same_boss_zero_reset_starts_clean_rdps_without_leak() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("early_pull_zero_reset_rdps");
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.rdps = SimpleRdpsStream::new(Arc::clone(&engine.domain), None);
        engine.rdps.set_initial_schema_preset(Some(10487));
        engine.capture_live = true;

        let s1 = ActorId(0xE101);
        let boss = ActorId(0x9158);
        let p1 = ActorId(0x3101);
        let healer = ActorId(0x3102);
        let ctx = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(262),
            dungeon_game_id: Some(603),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(117000001),
                custom_value_id: None,
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let mk_row = |id: ActorId, damage: f64| ActorStatisticRow {
            id_hash: id,
            damage,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // 1. Pull 1 on npc=158 with external buff 1058032 (增伤·霖) from healer -> p1
        let mut pull1_start = DecodedRpcOutput::default();
        pull1_start
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: s1,
                context: ctx.clone(),
            });
        engine.ingest_decoded(1, 10_000, "2026-12-25T12:00:10.000Z", pull1_start);

        let mut ev_lin = mk_buff_ev(
            "apply_candidate",
            p1,
            "inst_lin_p1",
            1058032,
            Some(150.0),
            Some(100.0),
            None,
        );
        ev_lin.source_actor_hash = Some(healer);
        let mut pull1_buff = DecodedRpcOutput::default();
        pull1_buff.buff_events.push(ev_lin.clone());
        pull1_buff
            .monitor_events
            .push(MonitorControlEvent::Buff(ev_lin));
        engine.ingest_decoded(2, 10_100, "2026-12-25T12:00:10.100Z", pull1_buff);

        let mut pull1_dmg = DecodedRpcOutput::default();
        pull1_dmg.damage_events.push(DamageHitEvent {
            source_actor_hash: p1,
            target_actor_hash: boss,
            amount: 1_000_000.0,
            hurt: 1_000_000.0,
            raw_skill_id: Some(20802001),
            raw_calcpoint_id: Some(2080200101),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        });
        pull1_dmg
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 1_000_000.0), mk_row(healer, 0.0)],
            }));
        engine.ingest_decoded(3, 15_000, "2026-12-25T12:00:15.000Z", pull1_dmg);

        let snap1 = engine.last_rdps_snapshot.as_ref().expect("pull 1 rdps");
        assert_eq!(snap1.status, "estimated");
        let p1_s1 = snap1.actors.iter().find(|a| a.id == p1).unwrap();
        assert!((p1_s1.damage - 1_000_000.0).abs() < 1e-6);
        assert!(p1_s1.external_gain > 0.0);

        // 2. Pull 1 ends, then zero-reset clears both combat.current and stale rdps encounter
        let mut pull1_end = DecodedRpcOutput::default();
        pull1_end
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: false,
                initial: false,
                previous_active: Some(true),
                state_changed: true,
                space_hash: s1,
                context: ctx.clone(),
            });
        engine.ingest_decoded(4, 20_000, "2026-12-25T12:00:20.000Z", pull1_end);

        let mut zero_reset = DecodedRpcOutput::default();
        zero_reset
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 0.0), mk_row(healer, 0.0)],
            }));
        engine.ingest_decoded(5, 30_000, "2026-12-25T12:00:30.000Z", zero_reset);
        assert!(engine.combat.current.is_none());
        assert!(engine.last_finalized_battle.is_none());
        assert!(engine.last_rdps_snapshot.is_none());
        assert!(!engine.rdps.has_active_encounter());
        assert!(!engine.rdps.has_encounter_for(158));

        // 3. Pull 2 early stat (same npc_no=158, unbuffed 120k) arrives 47ms before BossBattleState(true)
        let mut pull2_early = DecodedRpcOutput::default();
        pull2_early.damage_events.push(DamageHitEvent {
            source_actor_hash: p1,
            target_actor_hash: boss,
            amount: 120_000.0,
            hurt: 120_000.0,
            raw_skill_id: Some(20802001),
            raw_calcpoint_id: Some(2080200101),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        });
        pull2_early
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 120_000.0)],
            }));
        engine.ingest_decoded(6, 60_000, "2026-12-25T12:01:00.000Z", pull2_early);

        assert!(engine.rdps.has_active_encounter());
        let snap2_early = engine
            .last_rdps_snapshot
            .as_ref()
            .expect("pull 2 early rdps");
        assert_eq!(snap2_early.status, "estimated");
        assert_eq!(snap2_early.actors.len(), 1);
        assert!((snap2_early.actors[0].damage - 120_000.0).abs() < 1e-6);
        assert!(snap2_early.actors[0].external_gain.abs() < 1e-6);

        // 4. +47ms later: BossBattleState(true) attaches cleanly without wiping Pull 2's rDPS or school
        let mut pull2_bbs = DecodedRpcOutput::default();
        pull2_bbs
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: s1,
                context: ctx,
            });
        engine.ingest_decoded(7, 60_047, "2026-12-25T12:01:00.047Z", pull2_bbs);

        assert_eq!(engine.battle_counter, 2);
        assert_eq!(engine.archived_fights.len(), 1);
        assert_eq!(engine.combat.history.len(), 1);
        assert_eq!(engine.primary_school_for(p1).0, "苍江忽渺");
        let snap2_after = engine
            .last_rdps_snapshot
            .as_ref()
            .expect("pull 2 rdps preserved after attach");
        assert!((snap2_after.actors[0].damage - 120_000.0).abs() < 1e-6);
        assert!(snap2_after.actors[0].external_gain.abs() < 1e-6);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_c_preserves_authoritative_time_cost_on_trailing_zero_tick_and_skips_static_lobby() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("bug_c_tc_preserve");
        let cap_dir = tmp.join("session_c").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.capture_live = true;

        let s1 = ActorId(0xF001);
        let boss = ActorId(0x9157);
        let p1 = ActorId(0x4001);
        let ctx = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(284),
            dungeon_game_id: Some(610),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(23300013),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let mk_row = |damage: f64| ActorStatisticRow {
            id_hash: p1,
            damage,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // 1. Static pre-join lobby scoreboard (no clock, no tc, no clean start, no growth)
        let mut lobby = DecodedRpcOutput::default();
        lobby
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 157,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(38_000_000.0)],
            }));
        engine.ingest_decoded(1, 5_000, "2026-12-25T10:00:05.000Z", lobby);

        // 2. Real pull starts 5s later (>1s -> not early-attached); static lobby must NOT be archived!
        let mut pull = DecodedRpcOutput::default();
        pull.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s1,
            context: ctx.clone(),
        });
        engine.ingest_decoded(2, 10_000, "2026-12-25T10:00:10.000Z", pull);
        assert!(engine.archived_fights.is_empty());

        let mut mid = DecodedRpcOutput::default();
        mid.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 157,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![mk_row(5_000_000.0)],
        }));
        engine.ingest_decoded(3, 40_000, "2026-12-25T10:00:40.000Z", mid);

        // 3. Battle ends, settlement carries authoritative tc=53.39s, then trailing tc=0.0 ticks arrive 1s later
        let mut end = DecodedRpcOutput::default();
        end.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: s1,
            context: ctx,
        });
        engine.ingest_decoded(4, 63_390, "2026-12-25T10:01:03.390Z", end);

        let mut settle = DecodedRpcOutput::default();
        settle
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 157,
                stat_type: 1,
                time_cost_seconds: 53.39,
                actors: vec![mk_row(6_000_000.0)],
            }));
        engine.ingest_decoded(5, 63_500, "2026-12-25T10:01:03.500Z", settle);

        // Trailing DoT tick 1s later with tc=0.0 and +50k damage growth
        let mut trailing_dot = DecodedRpcOutput::default();
        trailing_dot
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 157,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(6_050_000.0)],
            }));
        engine.ingest_decoded(6, 64_500, "2026-12-25T10:01:04.500Z", trailing_dot);

        // Trailing identical tick with tc=0.0
        let mut trailing_same = DecodedRpcOutput::default();
        trailing_same
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 157,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(6_050_000.0)],
            }));
        engine.ingest_decoded(7, 65_000, "2026-12-25T10:01:05.000Z", trailing_same);

        let _ = engine.ledger.close();
        let battle_path = cap_dir.join("battles/sess-hd-20261225-001/battle.json");
        let battle_doc: Value =
            serde_json::from_slice(&fs::read(&battle_path).unwrap()).unwrap();
        let persisted_tc = battle_doc
            .pointer("/statistics/timeCostSeconds")
            .and_then(Value::as_f64)
            .expect("timeCostSeconds present");
        assert!((persisted_tc - 53.39).abs() < 1e-6);
        let persisted_dmg = battle_doc
            .pointer("/statistics/actors/0/damage")
            .and_then(Value::as_f64)
            .expect("actor damage present");
        assert!((persisted_dmg - 6_050_000.0).abs() < 1e-6);

        // Direct check: update_ledger_stats leaves tc>0 last_stats_val untouched when tc==0 without growth
        let mut bl = ActiveBattleLedger {
            id: "test-001".to_string(),
            path_key: "test-001".to_string(),
            npc_no: 157,
            start_iso: "2026-12-25T10:00:10.000Z".to_string(),
            start_ms: 10_000,
            end_iso: None,
            space_hash: s1,
            identity_ctx: None,
            last_stats_val: Some(json!({
                "observedAt": "t1",
                "timeCostSeconds": 53.39,
                "actors": [{ "damage": 6_000_000.0 }],
            })),
            transport_gaps: 0,
        };
        update_ledger_stats(
            &mut bl,
            json!({
                "observedAt": "t2",
                "timeCostSeconds": 0.0,
                "actors": [{ "damage": 6_000_000.0 }],
            }),
        );
        let kept = bl.last_stats_val.as_ref().unwrap();
        assert!((kept["timeCostSeconds"].as_f64().unwrap() - 53.39).abs() < 1e-6);
        assert_eq!(kept["observedAt"].as_str(), Some("t1"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn boss_hp_lock_never_hijacked_by_higher_hp_untargetable_mechanic_entity() {
        use yysls_proto::streams::AttributeEvent;

        let (mut engine, tmp) = new_test_engine("boss_lock_hardening");
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.domain.set_local_runtime_preset(Some(11180));

        let s1 = ActorId(0x2801);
        let boss = ActorId(0x7111_22E3);
        let mech = ActorId(0x3B25_2C9A);
        let dummy = ActorId(0x1033_0001);

        let mk_attr = |actor: ActorId, name: &str, val: f64| AttributeEvent {
            target_actor_hash: Some(actor),
            target_class: Some("Npc".to_string()),
            attribute: Some(name.to_string()),
            initial: true,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(val),
            reason: None,
        };

        let ctx_yingmu = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(280),
            dungeon_game_id: Some(620),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24900036),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                },
                NpcIdentityRow {
                    actor_hash: mech,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24900037),
                    custom_value_id: None,
                    serial_id: None,
                    dungeon_serial_id: -1,
                },
                NpcIdentityRow {
                    actor_hash: dummy,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(103300000),
                    custom_value_id: None,
                    serial_id: None,
                    dungeon_serial_id: 9,
                },
            ],
            preset: 11180,
            decoder_proof: None,
        };

        // 1. Pre-pull (`stat_npc == None`): `resolve_pre_pull_boss_candidates` locks onto `婴母`
        // (87.28M, dser=1) even though `24900037` has higher HP_MAX (109.09M, dser=-1, buff 1810063)
        // and dummy 103300000 has huge HP_MAX.
        let mut init_out = DecodedRpcOutput::default();
        init_out
            .encounter_events
            .push(EncounterEvent::Identity(ctx_yingmu));
        init_out
            .attribute_events
            .push(mk_attr(boss, "HP_MAX", 87_275_822.4));
        init_out
            .attribute_events
            .push(mk_attr(boss, "HP", 87_275_822.4));
        init_out
            .attribute_events
            .push(mk_attr(mech, "HP_MAX", 109_094_778.0));
        init_out
            .attribute_events
            .push(mk_attr(mech, "HP", 109_094_778.0));
        init_out
            .attribute_events
            .push(mk_attr(dummy, "HP_MAX", 999_999_999.0));
        init_out
            .attribute_events
            .push(mk_attr(dummy, "HP", 999_999_999.0));
        let mut mech_buff = mk_buff_ev(
            "apply_candidate",
            mech,
            "inst_1810063",
            1810063,
            Some(9999.0),
            Some(100.0),
            None,
        );
        mech_buff.target_class = Some("Npc".to_string());
        init_out
            .monitor_events
            .push(MonitorControlEvent::Buff(mech_buff));
        engine.ingest_decoded(1, 10_000, "2026-12-25T15:24:00.000Z", init_out);

        let snap_pre = engine.snapshot_boss_hp(10_000);
        assert!(snap_pre.has_live_boss);
        assert_eq!(snap_pre.boss_name, "婴母（普通模式）");
        assert!((snap_pre.real_hp_max.unwrap() - 87_275_822.4).abs() < 1e-3);
        assert!(engine.is_current_boss(boss));
        assert!(!engine.is_current_boss(mech));
        assert!(snap_pre.secondary_bars.is_empty());

        // 2. Display-only fallback (uncatalogued dungeon & no game_data manifest):
        // (a) With 1810063 AND dser=-1 on mech -> STILL locks onto boss (87.28M), never mech (109.09M).
        engine.session_meta = None;
        let s2 = ActorId(0x2802);
        let ctx_uncat = EncounterIdentityContext {
            space_hash: s2,
            dungeon_sid: Some(999),
            dungeon_game_id: Some(999),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24900036),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                },
                NpcIdentityRow {
                    actor_hash: mech,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24900037),
                    custom_value_id: None,
                    serial_id: None,
                    dungeon_serial_id: -1,
                },
                NpcIdentityRow {
                    actor_hash: dummy,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(103300001),
                    custom_value_id: None,
                    serial_id: None,
                    dungeon_serial_id: 5,
                },
            ],
            preset: 11180,
            decoder_proof: None,
        };
        let mut fallback_out = DecodedRpcOutput::default();
        fallback_out
            .encounter_events
            .push(EncounterEvent::Identity(ctx_uncat));
        fallback_out
            .attribute_events
            .push(mk_attr(boss, "HP_MAX", 87_275_822.4));
        fallback_out
            .attribute_events
            .push(mk_attr(boss, "HP", 80_000_000.0));
        fallback_out
            .attribute_events
            .push(mk_attr(mech, "HP_MAX", 109_094_778.0));
        fallback_out
            .attribute_events
            .push(mk_attr(mech, "HP", 109_094_778.0));
        fallback_out
            .attribute_events
            .push(mk_attr(dummy, "HP_MAX", 999_999_999.0));
        fallback_out
            .attribute_events
            .push(mk_attr(dummy, "HP", 999_999_999.0));
        engine.ingest_decoded(2, 11_000, "2026-12-25T15:24:01.000Z", fallback_out);

        // (b) Space transition cleared old mechanic flags: even WITHOUT 1810063 on mech,
        // dser=1 > 0 still beats dser=-1 <= 0!
        assert!(!engine.actor_has_any_mechanic_flag(mech));
        let snap_fb_dser = engine.snapshot_boss_hp(11_000);
        assert!(snap_fb_dser.has_live_boss);
        assert!((snap_fb_dser.real_hp_max.unwrap() - 87_275_822.4).abs() < 1e-3);
        assert!(engine.is_current_boss(boss));
        assert!(!engine.is_current_boss(mech));

        // (c) Even if both have dser > 0, applying 1810063 excludes mech while unknown_operation
        // on boss is ignored and never excludes boss!
        let mut ctx_both_pos = engine.current_context.clone().unwrap();
        ctx_both_pos.npcs[1].dungeon_serial_id = 2;
        let mut buff_out = DecodedRpcOutput::default();
        buff_out
            .encounter_events
            .push(EncounterEvent::Identity(ctx_both_pos));
        let mut mech_invul = mk_buff_ev(
            "snapshot",
            mech,
            "inst_mech_flag",
            1810063,
            Some(9999.0),
            Some(200.0),
            None,
        );
        mech_invul.target_class = Some("Npc".to_string());
        buff_out
            .monitor_events
            .push(MonitorControlEvent::Buff(mech_invul));
        let mut boss_unk = mk_buff_ev(
            "unknown_operation",
            boss,
            "inst_boss_unk",
            1810063,
            Some(9999.0),
            Some(200.0),
            None,
        );
        boss_unk.target_class = Some("Npc".to_string());
        buff_out
            .monitor_events
            .push(MonitorControlEvent::Buff(boss_unk));
        engine.ingest_decoded(3, 12_000, "2026-12-25T15:24:02.000Z", buff_out);

        assert!(engine.actor_has_any_mechanic_flag(mech));
        assert!(!engine.actor_has_any_mechanic_flag(boss));
        let snap_fb_buff = engine.snapshot_boss_hp(12_000);
        assert!(snap_fb_buff.has_live_boss);
        assert!((snap_fb_buff.real_hp_max.unwrap() - 87_275_822.4).abs() < 1e-3);
        assert!(engine.is_current_boss(boss));
        assert!(!engine.is_current_boss(mech));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn secondary_bars_track_killable_adds_heal_targets_and_draining_mechanics_cleanly() {
        use yysls_proto::msgpack_rpc::{DamageHitEvent, WireIdentityEvent};
        use yysls_proto::streams::AttributeEvent;

        let (mut engine, tmp) = new_test_engine("secondary_bars");
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.domain.set_local_runtime_preset(Some(11180));

        let mk_attr = |actor: ActorId, name: &str, val: f64| AttributeEvent {
            target_actor_hash: Some(actor),
            target_class: Some("Npc".to_string()),
            attribute: Some(name.to_string()),
            initial: false,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(val),
            reason: None,
        };
        let mk_hit = |src: ActorId, tgt: ActorId, amount: f64| DamageHitEvent {
            source_actor_hash: src,
            target_actor_hash: tgt,
            amount,
            hurt: amount,
            raw_skill_id: Some(20802001),
            raw_calcpoint_id: Some(2080200101),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        };
        let mk_npc_spawn = |actor: ActorId, cls: &str, tmpl: Option<i64>| NpcIdentityRow {
            actor_hash: actor,
            entity_class: cls.to_string(),
            npc_template_no: tmpl,
            custom_value_id: None,
            serial_id: None,
            dungeon_serial_id: -1,
        };

        // =====================================================================
        // Scenario A: `虚妄身` (sid=286, gid=623) — 2x 1.44M Wave 1 & 3x 3.14M Wave 2 adds,
        // player & dummy 103300000 exclusion, hp=0 / observed_aoi_leave / fight-end cleanup.
        // =====================================================================
        let s_xws = ActorId(0x2860);
        let boss_xws = ActorId(0xBAE5_B157);
        let p_self = ActorId(0x1001);
        let p_avatar = ActorId(0x1002);
        let p_tank_attr = ActorId(0x1003);
        let dummy = ActorId(0x1033_0000);
        let invul_prop = ActorId(0x7006_3000);
        let add_w1_a = ActorId(0xA101);
        let add_w1_b = ActorId(0xA102);

        let ctx_xws = EncounterIdentityContext {
            space_hash: s_xws,
            dungeon_sid: Some(286),
            dungeon_game_id: Some(623),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss_xws,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(18500041),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 11180,
            decoder_proof: None,
        };

        engine.pin_self_actor(p_self);
        let mut pull_xws = DecodedRpcOutput::default();
        pull_xws.identities.push(WireIdentityEvent {
            id_hash: p_self,
            name: "测试侠客".to_string(),
            name_source: "avatar_nickname".to_string(),
        });
        pull_xws
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: s_xws,
                context: ctx_xws.clone(),
            });
        pull_xws
            .attribute_events
            .push(mk_attr(boss_xws, "HP_MAX", 293_963_180.94));
        pull_xws
            .attribute_events
            .push(mk_attr(boss_xws, "HP", 250_000_000.0));
        // Excluded distractors: player, Avatar-class spawn, 103300000 dummy, 70063 invulnerable NPC
        pull_xws
            .dynamic_npc_spawns
            .push(mk_npc_spawn(p_avatar, "Avatar", None));
        pull_xws
            .dynamic_npc_spawns
            .push(mk_npc_spawn(dummy, "Npc", Some(103300000)));
        pull_xws
            .dynamic_npc_spawns
            .push(mk_npc_spawn(invul_prop, "Npc", Some(999999)));
        for a in [p_self, p_avatar, dummy, invul_prop] {
            pull_xws
                .attribute_events
                .push(mk_attr(a, "HP_MAX", 1_000_000.0));
            pull_xws
                .attribute_events
                .push(mk_attr(a, "HP", 600_000.0));
            pull_xws.damage_events.push(mk_hit(p_self, a, 50_000.0));
        }
        // Unnamed high-HP player tank identified solely via AttributeEvent.target_class = "Avatar"
        for (attr_name, val) in [("HP_MAX", 600_000.0), ("HP", 450_000.0)] {
            let mut av_attr = mk_attr(p_tank_attr, attr_name, val);
            av_attr.target_class = Some("Avatar".to_string());
            pull_xws.attribute_events.push(av_attr);
        }
        pull_xws
            .damage_events
            .push(mk_hit(boss_xws, p_tank_attr, 150_000.0));
        let mut invul_ev = mk_buff_ev(
            "apply_candidate",
            invul_prop,
            "inst_70063",
            70063,
            Some(9999.0),
            Some(10.0),
            None,
        );
        invul_ev.target_class = Some("Npc".to_string());
        pull_xws
            .monitor_events
            .push(MonitorControlEvent::Buff(invul_ev));
        engine.ingest_decoded(1, 10_000, "2026-12-25T13:30:00.000Z", pull_xws);

        let snap0 = engine.snapshot_boss_hp(10_000);
        assert_eq!(snap0.boss_name, "虚妄身（普通模式）");
        assert!(snap0.secondary_bars.is_empty());

        // Wave 1 spawns 2x 1.44M adds and players hit them
        let mut wave1 = DecodedRpcOutput::default();
        wave1
            .dynamic_npc_spawns
            .push(mk_npc_spawn(add_w1_a, "Npc", Some(1900140)));
        wave1
            .dynamic_npc_spawns
            .push(mk_npc_spawn(add_w1_b, "Npc", Some(1900140)));
        wave1
            .attribute_events
            .push(mk_attr(add_w1_a, "HP_MAX", 1_440_000.0));
        wave1
            .attribute_events
            .push(mk_attr(add_w1_a, "HP", 1_080_000.0));
        wave1
            .attribute_events
            .push(mk_attr(add_w1_b, "HP_MAX", 1_440_000.0));
        wave1
            .attribute_events
            .push(mk_attr(add_w1_b, "HP", 720_000.0));
        wave1.damage_events.push(mk_hit(p_self, add_w1_a, 360_000.0));
        wave1.damage_events.push(mk_hit(p_self, add_w1_b, 720_000.0));
        engine.ingest_decoded(2, 20_000, "2026-12-25T13:30:10.000Z", wave1);

        let snap_w1 = engine.snapshot_boss_hp(20_000);
        assert_eq!(snap_w1.secondary_bars.len(), 2);
        assert_eq!(snap_w1.secondary_bars[0].actor_id, add_w1_a);
        assert_eq!(snap_w1.secondary_bars[0].label, "小怪 1");
        assert_eq!(snap_w1.secondary_bars[0].kind, SecondaryBarKind::Add);
        assert!((snap_w1.secondary_bars[0].pct - 75.0).abs() < 1e-3);
        assert_eq!(snap_w1.secondary_bars[1].actor_id, add_w1_b);
        assert_eq!(snap_w1.secondary_bars[1].label, "小怪 2");
        assert!((snap_w1.secondary_bars[1].pct - 50.0).abs() < 1e-3);

        // add_w1_a dies (HP=0) -> disappears immediately; remaining single add uses singular label
        let mut kill_a = DecodedRpcOutput::default();
        kill_a
            .attribute_events
            .push(mk_attr(add_w1_a, "HP", 0.0));
        engine.ingest_decoded(3, 25_000, "2026-12-25T13:30:15.000Z", kill_a);
        let snap_one = engine.snapshot_boss_hp(25_000);
        assert_eq!(snap_one.secondary_bars.len(), 1);
        assert_eq!(snap_one.secondary_bars[0].actor_id, add_w1_b);
        assert_eq!(snap_one.secondary_bars[0].label, "小怪");

        // add_w1_b leaves AOI -> cleaned up immediately from all tracking maps
        let mut leave_b = DecodedRpcOutput::default();
        leave_b.monitor_events.push(MonitorControlEvent::Invalidate {
            target_actor_hash: Some(add_w1_b),
            bag: None,
            reason: "observed_aoi_leave".to_string(),
        });
        engine.ingest_decoded(4, 26_000, "2026-12-25T13:30:16.000Z", leave_b);
        assert!(engine.snapshot_boss_hp(26_000).secondary_bars.is_empty());
        assert!(!engine.actor_hp.contains_key(&add_w1_b));
        assert!(!engine.dynamic_npcs.contains_key(&add_w1_b));
        assert!(!engine.actor_dmg_received.contains_key(&add_w1_b));

        // Wave 2: 3x 3.14M adds (plus 2 extra to verify deterministic cap at 4)
        let w2_ids = [
            ActorId(0xA201),
            ActorId(0xA202),
            ActorId(0xA203),
            ActorId(0xA204),
            ActorId(0xA205),
        ];
        let mut wave2 = DecodedRpcOutput::default();
        for &aid in &w2_ids[..3] {
            wave2
                .dynamic_npc_spawns
                .push(mk_npc_spawn(aid, "Npc", Some(1900119)));
            wave2
                .attribute_events
                .push(mk_attr(aid, "HP_MAX", 3_140_000.0));
            wave2
                .attribute_events
                .push(mk_attr(aid, "HP", 2_020_000.0));
            wave2.damage_events.push(mk_hit(p_self, aid, 1_120_000.0));
        }
        engine.ingest_decoded(5, 30_000, "2026-12-25T13:30:20.000Z", wave2);
        let snap_w2 = engine.snapshot_boss_hp(30_000);
        assert_eq!(snap_w2.secondary_bars.len(), 3);
        let labels_w2: Vec<&str> = snap_w2
            .secondary_bars
            .iter()
            .map(|b| b.label.as_str())
            .collect();
        assert_eq!(labels_w2, vec!["小怪 1", "小怪 2", "小怪 3"]);

        // Add 2 more -> capped strictly at 4 in spawn_seq order
        let mut wave2_extra = DecodedRpcOutput::default();
        for &aid in &w2_ids[3..] {
            wave2_extra
                .dynamic_npc_spawns
                .push(mk_npc_spawn(aid, "Npc", Some(1900119)));
            wave2_extra
                .attribute_events
                .push(mk_attr(aid, "HP_MAX", 3_140_000.0));
            wave2_extra
                .attribute_events
                .push(mk_attr(aid, "HP", 2_500_000.0));
            wave2_extra
                .damage_events
                .push(mk_hit(p_self, aid, 640_000.0));
        }
        engine.ingest_decoded(6, 31_000, "2026-12-25T13:30:21.000Z", wave2_extra);
        let snap_cap = engine.snapshot_boss_hp(31_000);
        assert_eq!(snap_cap.secondary_bars.len(), 4);
        assert_eq!(snap_cap.secondary_bars[3].actor_id, w2_ids[3]);
        assert_eq!(snap_cap.secondary_bars[3].label, "小怪 4");

        // Fight end immediately hides all secondary bars
        let mut end_xws = DecodedRpcOutput::default();
        end_xws
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: false,
                initial: false,
                previous_active: Some(true),
                state_changed: true,
                space_hash: s_xws,
                context: ctx_xws,
            });
        engine.ingest_decoded(7, 40_000, "2026-12-25T13:30:30.000Z", end_xws);
        assert!(engine.snapshot_boss_hp(40_000).secondary_bars.is_empty());

        // =====================================================================
        // Scenario B: `婴母` (sid=280, gid=620) — 1.64M heal target (1% -> 50% -> 100% auto-hide)
        // + static 100% vs draining 109.09M `24900037` mechanic entity.
        // =====================================================================
        let s_ym = ActorId(0x2809);
        let boss_ym = ActorId(0x7111_0001);
        let heal_ally = ActorId(0xFA45_E773);
        let mech_static = ActorId(0xB63F_15C8);
        let mech_drain = ActorId(0x171A_95C8);

        let ctx_ym = EncounterIdentityContext {
            space_hash: s_ym,
            dungeon_sid: Some(280),
            dungeon_game_id: Some(620),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss_ym,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(24900036),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 11180,
            decoder_proof: None,
        };

        let mut pull_ym = DecodedRpcOutput::default();
        pull_ym
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: s_ym,
                context: ctx_ym,
            });
        pull_ym
            .attribute_events
            .push(mk_attr(boss_ym, "HP_MAX", 87_275_822.4));
        pull_ym
            .attribute_events
            .push(mk_attr(boss_ym, "HP", 60_000_000.0));
        engine.ingest_decoded(8, 50_000, "2026-12-25T15:25:00.000Z", pull_ym);

        // Mid-fight dynamic spawns: heal target at 1% (with 229,171 healer shield),
        // static 100% 24900037 (must stay HIDDEN), and actively draining 97.5% 24900037.
        let mut ym_spawns = DecodedRpcOutput::default();
        ym_spawns
            .dynamic_npc_spawns
            .push(mk_npc_spawn(heal_ally, "Npc", Some(24900099)));
        ym_spawns
            .attribute_events
            .push(mk_attr(heal_ally, "HP_MAX", 1_636_421.67));
        ym_spawns
            .attribute_events
            .push(mk_attr(heal_ally, "HP", 16_364.22));
        ym_spawns
            .attribute_events
            .push(mk_attr(heal_ally, "TOTAL_HP_SHIELD", 229_171.0));
        ym_spawns
            .dynamic_npc_spawns
            .push(mk_npc_spawn(mech_static, "Npc", Some(24900037)));
        ym_spawns
            .attribute_events
            .push(mk_attr(mech_static, "HP_MAX", 109_094_778.0));
        ym_spawns
            .attribute_events
            .push(mk_attr(mech_static, "HP", 109_094_778.0));
        ym_spawns
            .dynamic_npc_spawns
            .push(mk_npc_spawn(mech_drain, "Npc", Some(24900037)));
        ym_spawns
            .attribute_events
            .push(mk_attr(mech_drain, "HP_MAX", 109_094_778.0));
        ym_spawns
            .attribute_events
            .push(mk_attr(mech_drain, "HP", 106_367_408.55));
        for (aid, inst) in [(mech_static, "inst_ms"), (mech_drain, "inst_md")] {
            let mut b = mk_buff_ev(
                "apply_candidate",
                aid,
                inst,
                1810063,
                Some(9999.0),
                Some(50.0),
                None,
            );
            b.target_class = Some("Npc".to_string());
            ym_spawns.monitor_events.push(MonitorControlEvent::Buff(b));
        }
        engine.ingest_decoded(9, 52_000, "2026-12-25T15:25:02.000Z", ym_spawns);

        let snap_ym1 = engine.snapshot_boss_hp(52_000);
        assert_eq!(snap_ym1.boss_name, "婴母（普通模式）");
        assert!((snap_ym1.real_hp_max.unwrap() - 87_275_822.4).abs() < 1e-3);
        assert_eq!(snap_ym1.secondary_bars.len(), 2);
        // HealTarget sorts before Mechanic
        assert_eq!(snap_ym1.secondary_bars[0].actor_id, heal_ally);
        assert_eq!(snap_ym1.secondary_bars[0].kind, SecondaryBarKind::HealTarget);
        assert_eq!(snap_ym1.secondary_bars[0].label, "治疗目标");
        assert!((snap_ym1.secondary_bars[0].pct - 1.0).abs() < 0.05);
        assert!((snap_ym1.secondary_bars[0].shield - 229_171.0).abs() < 1e-3);
        assert_eq!(snap_ym1.secondary_bars[0].shield_pct, Some(100.0));
        assert_eq!(snap_ym1.secondary_bars[1].actor_id, mech_drain);
        assert_eq!(snap_ym1.secondary_bars[1].kind, SecondaryBarKind::Mechanic);
        assert_eq!(snap_ym1.secondary_bars[1].label, "机制体");
        assert!((snap_ym1.secondary_bars[1].pct - 97.5).abs() < 0.05);

        // Heal target progresses to 50% via real Behit heal ticks (`damage_events` with amount > 0):
        // must remain `HealTarget` ("治疗目标") and NEVER flip to `Add` ("小怪")!
        let mut heal_50 = DecodedRpcOutput::default();
        let mut heal_hit_50 = mk_hit(p_self, heal_ally, 801_846.62);
        heal_hit_50.raw_skill_id = Some(20602103);
        heal_hit_50.damage_flags = 3;
        heal_50.damage_events.push(heal_hit_50);
        heal_50
            .attribute_events
            .push(mk_attr(heal_ally, "HP", 818_210.84));
        engine.ingest_decoded(10, 55_000, "2026-12-25T15:25:05.000Z", heal_50);
        let snap_ym50 = engine.snapshot_boss_hp(55_000);
        assert_eq!(snap_ym50.secondary_bars.len(), 2);
        assert_eq!(snap_ym50.secondary_bars[0].actor_id, heal_ally);
        assert_eq!(
            snap_ym50.secondary_bars[0].kind,
            SecondaryBarKind::HealTarget
        );
        assert_eq!(snap_ym50.secondary_bars[0].label, "治疗目标");
        assert!((snap_ym50.secondary_bars[0].pct - 50.0).abs() < 0.05);

        // Heal target reaches 100% with another Behit heal tick -> MUST auto-hide cleanly
        // (never falling through into `Add` despite `actor_dmg_received > 0`)!
        let mut heal_100 = DecodedRpcOutput::default();
        let mut heal_hit_100 = mk_hit(p_self, heal_ally, 818_210.83);
        heal_hit_100.raw_skill_id = Some(20602103);
        heal_hit_100.damage_flags = 3;
        heal_100.damage_events.push(heal_hit_100);
        heal_100
            .attribute_events
            .push(mk_attr(heal_ally, "HP", 1_636_421.67));
        engine.ingest_decoded(11, 60_000, "2026-12-25T15:25:10.000Z", heal_100);
        let snap_ym100 = engine.snapshot_boss_hp(60_000);
        assert_eq!(snap_ym100.secondary_bars.len(), 1);
        assert_eq!(snap_ym100.secondary_bars[0].actor_id, mech_drain);

        // Draining mechanic reaches 0 -> auto-hides cleanly!
        let mut mech_done = DecodedRpcOutput::default();
        mech_done
            .attribute_events
            .push(mk_attr(mech_drain, "HP", 0.0));
        engine.ingest_decoded(12, 65_000, "2026-12-25T15:25:15.000Z", mech_done);
        assert!(engine.snapshot_boss_hp(65_000).secondary_bars.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_4_auxiliary_number_tips_emit_hp_resource_and_numeric_raw_skill_id() {
        use yysls_proto::msgpack_rpc::NumberTipEvent;

        let (mut engine, tmp) = new_test_engine("bug4_number_tips");
        let cap_dir = tmp.join("session_tips").join("capture");
        fs::create_dir_all(&cap_dir).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());

        let healer = ActorId(0x5001);
        let ally = ActorId(0x5002);

        let mut out = DecodedRpcOutput::default();
        out.number_tips.push(NumberTipEvent {
            kind: "hp-heal-number-tip".to_string(),
            source_actor_hash: Some(healer),
            target_actor_hash: Some(ally),
            amount: 125_000.0,
            raw_skill_id: Some("20301126".to_string()),
            reason: Some(1),
            sync_id: 880_462_235,
            sync_sub_index: Some(0),
        });
        out.number_tips.push(NumberTipEvent {
            kind: "hp-heal-number-tip".to_string(),
            source_actor_hash: Some(healer),
            target_actor_hash: Some(ally),
            amount: 40_000.0,
            raw_skill_id: None,
            reason: None,
            sync_id: 880_462_235,
            sync_sub_index: Some(1),
        });
        out.number_tips.push(NumberTipEvent {
            kind: "hp-harm-number-tip".to_string(),
            source_actor_hash: Some(healer),
            target_actor_hash: Some(ally),
            amount: 10_000.0,
            raw_skill_id: Some("non_numeric_fallback".to_string()),
            reason: None,
            sync_id: 1_480_632_566,
            sync_sub_index: None,
        });
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", out);
        let _ = engine.ledger.close();

        let raw = fs::read_to_string(cap_dir.join("auxiliary-number-tips.jsonl")).unwrap();
        let rows: Vec<Value> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        for r in &rows {
            assert_eq!(r.get("resource").and_then(Value::as_str), Some("hp"));
        }
        assert_eq!(rows[0].get("rawSkillId").and_then(Value::as_i64), Some(20301126));
        assert_eq!(rows[0].get("syncSubIndex").and_then(Value::as_u64), Some(0));
        assert!(rows[1].get("rawSkillId").is_some_and(Value::is_null));
        assert_eq!(
            rows[2].get("rawSkillId").and_then(Value::as_str),
            Some("non_numeric_fallback")
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_6_early_pull_attach_reanchors_rdps_encounter_and_space_hash() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("bug6_reanchor");
        let cap_dir = tmp.join("session_reanchor").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.rdps = SimpleRdpsStream::new(Arc::clone(&engine.domain), None);
        engine.rdps.set_initial_schema_preset(Some(10487));
        engine.capture_live = true;

        let s1 = ActorId(0xE601);
        let boss = ActorId(0x9601);
        let p1 = ActorId(0x3601);
        let ctx = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(262),
            dungeon_game_id: Some(603),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(117000001),
                custom_value_id: None,
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        // 1. Early pull hit + StatisticRpc arrives BEFORE SpaceData / BossBattleState(true)
        let mut early = DecodedRpcOutput::default();
        early.damage_events.push(DamageHitEvent {
            source_actor_hash: p1,
            target_actor_hash: boss,
            amount: 250_000.0,
            hurt: 250_000.0,
            raw_skill_id: Some(20802001),
            raw_calcpoint_id: Some(2080200101),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        });
        early.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 152,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 250_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(1, 60_000, "2026-12-25T12:01:00.000Z", early);
        assert_eq!(
            engine
                .last_rdps_snapshot
                .as_ref()
                .and_then(|s| s.encounter_anchor.as_deref()),
            Some("2026-12-25T12:01:00.000Z")
        );

        // 2. +80ms later: BossBattleState(true) with real space_hash s1 attaches & reanchors!
        let mut bbs_start = DecodedRpcOutput::default();
        bbs_start
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: s1,
                context: ctx.clone(),
            });
        engine.ingest_decoded(2, 60_080, "2026-12-25T12:01:00.080Z", bbs_start);

        assert_eq!(
            engine
                .last_rdps_snapshot
                .as_ref()
                .and_then(|s| s.encounter_anchor.as_deref()),
            Some("2026-12-25T12:01:00.080Z")
        );
        assert_eq!(
            engine.rdps.current_encounter_anchor(),
            Some("2026-12-25T12:01:00.080Z")
        );

        // 3. Mid-fight stat + BossBattleState(false) -> closes rdps (proving space_hash updated!)
        // and writes battle.json with matching clock.startObservedAt == attribution.encounterAnchor!
        let mut mid = DecodedRpcOutput::default();
        mid.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 152,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 1_250_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(3, 65_080, "2026-12-25T12:01:05.080Z", mid);

        let mut bbs_end = DecodedRpcOutput::default();
        bbs_end
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: false,
                initial: false,
                previous_active: Some(true),
                state_changed: true,
                space_hash: s1,
                context: ctx,
            });
        engine.ingest_decoded(4, 70_080, "2026-12-25T12:01:10.080Z", bbs_end);

        assert!(engine.rdps.current_encounter_ended());
        let _ = engine.ledger.close();
        let battle_doc: Value = serde_json::from_slice(
            &fs::read(cap_dir.join("battles/sess-hd-20261225-001/battle.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            battle_doc.pointer("/clock/startObservedAt").and_then(Value::as_str),
            Some("2026-12-25T12:01:00.080Z")
        );
        assert_eq!(
            battle_doc
                .pointer("/attribution/encounterAnchor")
                .and_then(Value::as_str),
            Some("2026-12-25T12:01:00.080Z")
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_7_detailed_settlement_serializes_exact_upstream_p1_schema() {
        use yysls_proto::msgpack_rpc::{
            OwnSkillStat, OwnSkillTarget, SettlementActor, SettlementCategory,
            SettlementDetailPayload, SettlementSkillRow, SettlementTarget,
        };

        let (mut engine, tmp) = new_test_engine("bug7_settlement_schema");
        let cap_dir = tmp.join("session_settle").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());

        let space = ActorId(0x7001);
        let boss = ActorId(0x7999);
        let p1 = ActorId(0x7101);

        let mut pull = DecodedRpcOutput::default();
        pull.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: space,
            context: EncounterIdentityContext {
                space_hash: space,
                dungeon_sid: Some(284),
                dungeon_game_id: Some(623),
                npcs: Vec::new(),
                preset: 10487,
                decoder_proof: None,
            },
        });
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull);

        let mut target_cats = BTreeMap::new();
        let mut dmg_breakdown = BTreeMap::new();
        dmg_breakdown.insert("crit".to_string(), 600_000.0);
        target_cats.insert(
            "damage".to_string(),
            SettlementCategory {
                skills: vec![SettlementSkillRow {
                    skill_id: "20802001".to_string(),
                    amount: 950_000.0,
                }],
                skill_total: 950_000.0,
                breakdown: dmg_breakdown,
            },
        );
        target_cats.insert(
            "heal".to_string(),
            SettlementCategory {
                skills: vec![SettlementSkillRow {
                    skill_id: "20301126".to_string(),
                    amount: 200_000.0,
                }],
                skill_total: 200_000.0,
                breakdown: BTreeMap::new(),
            },
        );

        let mut own_cats = BTreeMap::new();
        own_cats.insert(
            "damage".to_string(),
            vec![OwnSkillStat {
                skill_id: "20802001".to_string(),
                count: 10,
                min: 80_000.0,
                max: 110_000.0,
            }],
        );
        let mut own_counters = BTreeMap::new();
        own_counters.insert("20802001".to_string(), 10);

        let mut detail_out = DecodedRpcOutput::default();
        detail_out
            .statistics
            .push(StatisticRpc::DetailedSettlement(SettlementDetailPayload {
                stat_type: 2,
                time_cost_seconds: 123.45,
                actors: vec![SettlementActor {
                    actor_hash: p1,
                    damage: 1_000_000.0,
                    heal: 200_000.0,
                    absorb_dmg: 50_000.0,
                    targets: vec![SettlementTarget {
                        target_actor_hash: boss,
                        categories: target_cats,
                    }],
                    own_skill_targets: vec![OwnSkillTarget {
                        target_actor_hash: boss,
                        categories: own_cats,
                    }],
                    own_skill_counters: own_counters,
                }],
            }));
        engine.ingest_decoded(2, 20_000, "2026-12-25T10:00:20.000Z", detail_out);
        let _ = engine.ledger.close();

        let raw = fs::read_to_string(cap_dir.join("settlement-details.jsonl")).unwrap();
        let row: Value = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
        assert_eq!(row.get("schemaVersion").and_then(Value::as_u64), Some(1));
        assert_eq!(row.get("statType").and_then(Value::as_i64), Some(2));
        assert_eq!(
            row.get("kind").and_then(Value::as_str),
            Some("server-detailed-settlement")
        );
        assert_eq!(
            row.get("resource").and_then(Value::as_str),
            Some("HP-statistic-categories")
        );
        assert_eq!(row.get("perHit").and_then(Value::as_bool), Some(false));

        let actor = &row["actors"][0];
        assert_eq!(
            actor.get("actorHash").and_then(Value::as_str),
            Some(p1.to_hex_16().as_str())
        );
        assert!(actor.get("damage").is_none());
        assert_eq!(actor.pointer("/totals/damage").and_then(Value::as_f64), Some(1_000_000.0));
        assert_eq!(actor.pointer("/totals/heal").and_then(Value::as_f64), Some(200_000.0));
        assert_eq!(actor.pointer("/totals/absorb_dmg").and_then(Value::as_f64), Some(50_000.0));
        assert_eq!(
            actor
                .pointer("/targetSumResiduals/damage")
                .and_then(Value::as_f64),
            Some(50_000.0)
        );
        assert_eq!(
            actor
                .pointer("/targetSumResiduals/heal")
                .and_then(Value::as_f64),
            Some(0.0)
        );
        assert_eq!(
            actor
                .pointer("/targetSumResiduals/absorb_dmg")
                .and_then(Value::as_f64),
            Some(50_000.0)
        );
        assert_eq!(
            actor
                .pointer("/targets/0/targetActorHash")
                .and_then(Value::as_str),
            Some(boss.to_hex_16().as_str())
        );
        assert_eq!(
            actor
                .pointer("/targets/0/categories/damage/skillTotal")
                .and_then(Value::as_f64),
            Some(950_000.0)
        );
        assert!(actor
            .pointer("/targets/0/categories/damage/breakdownPolicy")
            .and_then(Value::as_str)
            .is_some());
        assert_eq!(
            actor
                .pointer("/ownSkillDetails/perHit")
                .and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            actor
                .pointer("/ownSkillDetails/targets/0/categories/damage/0/skillId")
                .and_then(Value::as_str),
            Some("20802001")
        );
        assert_eq!(
            actor
                .pointer("/ownSkillDetails/targets/0/categories/damage/0/count")
                .and_then(Value::as_u64),
            Some(10)
        );
        assert_eq!(
            actor
                .pointer("/ownSkillDetails/skillCounters/0/skillId")
                .and_then(Value::as_str),
            Some("20802001")
        );
        assert_eq!(
            actor
                .pointer("/ownSkillDetails/skillCounters/0/count")
                .and_then(Value::as_u64),
            Some(10)
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_10_same_space_boss1_to_boss2_pre_pull_never_locks_on_finalized_boss1() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, LiveStatisticPayload};
        use yysls_proto::streams::{AttributeEvent, NpcIdentityRow};

        let (mut engine, tmp) = new_test_engine("bug10_same_space_boss2");
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.capture_live = true;

        let shared_space = ActorId(0x6480);
        let boss1 = ActorId(0xB148);
        let boss2_real = ActorId(0xB149);
        let boss2_fake = ActorId(0xB14A);
        let p1 = ActorId(0x1010);

        let mk_attr = |actor: ActorId, name: &str, val: f64| AttributeEvent {
            target_actor_hash: Some(actor),
            target_class: Some("Npc".to_string()),
            attribute: Some(name.to_string()),
            initial: false,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(val),
            reason: None,
        };

        let npc_boss1 = NpcIdentityRow {
            actor_hash: boss1,
            entity_class: "Npc".to_string(),
            npc_template_no: Some(24800009),
            custom_value_id: Some(248000099),
            serial_id: Some(2),
            dungeon_serial_id: 2,
        };
        let npc_boss2_real = NpcIdentityRow {
            actor_hash: boss2_real,
            entity_class: "Npc".to_string(),
            npc_template_no: Some(22800004),
            custom_value_id: Some(228000049),
            serial_id: Some(2),
            dungeon_serial_id: 2,
        };
        let npc_boss2_fake = NpcIdentityRow {
            actor_hash: boss2_fake,
            entity_class: "Npc".to_string(),
            npc_template_no: Some(22800007),
            custom_value_id: Some(228000079),
            serial_id: Some(4),
            dungeon_serial_id: 4,
        };

        // 1. Fight & kill Boss 1 (茧中老人, npc_no=148) on shared_space
        let ctx_boss1 = EncounterIdentityContext {
            space_hash: shared_space,
            dungeon_sid: Some(317),
            dungeon_game_id: Some(648),
            npcs: vec![npc_boss1.clone()],
            preset: 10487,
            decoder_proof: None,
        };
        let mut pull1 = DecodedRpcOutput::default();
        pull1.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: shared_space,
            context: ctx_boss1.clone(),
        });
        pull1
            .attribute_events
            .push(mk_attr(boss1, "HP_MAX", 120_000_000.0));
        pull1
            .attribute_events
            .push(mk_attr(boss1, "HP", 50_000_000.0));
        pull1.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 148,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 70_000_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull1);
        assert_eq!(engine.snapshot_boss_hp(10_000).boss_name, "茧中老人（普通模式）");

        let mut kill1 = DecodedRpcOutput::default();
        kill1.attribute_events.push(mk_attr(boss1, "HP", 0.0));
        kill1.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: shared_space,
            context: ctx_boss1,
        });
        engine.ingest_decoded(2, 20_000, "2026-12-25T10:00:20.000Z", kill1);
        assert!(!engine.battle_active);
        assert!(engine.combat.current.as_ref().unwrap().finalized);

        // 2. Party approaches Boss 2 (愁铃客, splitPeer, sid=318, gid=648) in the SAME space_hash
        // while dead Boss 1 (HP=0) is STILL present in ctx.npcs!
        let ctx_boss2_with_dead_boss1 = EncounterIdentityContext {
            space_hash: shared_space,
            dungeon_sid: Some(318),
            dungeon_game_id: Some(648),
            npcs: vec![npc_boss1, npc_boss2_real.clone(), npc_boss2_fake.clone()],
            preset: 10487,
            decoder_proof: None,
        };
        let mut approach = DecodedRpcOutput::default();
        approach
            .encounter_events
            .push(EncounterEvent::Identity(ctx_boss2_with_dead_boss1));
        approach
            .attribute_events
            .push(mk_attr(boss2_real, "HP_MAX", 100_000_000.0));
        approach
            .attribute_events
            .push(mk_attr(boss2_real, "HP", 100_000_000.0));
        approach
            .attribute_events
            .push(mk_attr(boss2_fake, "HP_MAX", 100_000_000.0));
        approach
            .attribute_events
            .push(mk_attr(boss2_fake, "HP", 100_000_000.0));
        engine.ingest_decoded(3, 30_000, "2026-12-25T10:00:30.000Z", approach);

        let snap_pre = engine.snapshot_boss_hp(30_000);
        assert_eq!(snap_pre.boss_name, "愁铃客（普通模式）");
        assert!(snap_pre.has_live_boss);
        assert!((snap_pre.real_pct - 100.0).abs() < 0.05);
        assert!(engine.is_current_boss(boss2_real));
        assert!(!engine.is_current_boss(boss1));

        // 3. Even if Boss 1 already left AOI and Boss 2 is uncatalogued, Boss 1's name must NOT
        // be stamped onto Boss 2!
        let boss2_uncat = ActorId(0xB999);
        let mut uncat = DecodedRpcOutput::default();
        uncat
            .encounter_events
            .push(EncounterEvent::Identity(EncounterIdentityContext {
                space_hash: shared_space,
                dungeon_sid: Some(999),
                dungeon_game_id: Some(999),
                npcs: vec![NpcIdentityRow {
                    actor_hash: boss2_uncat,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(99999999),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                }],
                preset: 10487,
                decoder_proof: None,
            }));
        uncat
            .attribute_events
            .push(mk_attr(boss2_uncat, "HP_MAX", 80_000_000.0));
        uncat
            .attribute_events
            .push(mk_attr(boss2_uncat, "HP", 80_000_000.0));
        engine.ingest_decoded(4, 35_000, "2026-12-25T10:00:35.000Z", uncat);

        let snap_uncat = engine.snapshot_boss_hp(35_000);
        assert_eq!(snap_uncat.boss_name, "首领目标");
        assert!(engine.is_current_boss(boss2_uncat));

        // 4. Even when `stat_npc` is Some(148) (old boss) during an active pull before the new
        // boss's first StatisticRpc arrives, dropping the `else` means `resolve_pre_pull_boss_candidates`
        // STILL resolves the new catalogued boss (虚妄身) instead of falling through to fallback!
        let boss3_xws = ActorId(0xB158);
        engine.battle_active = true;
        engine.last_stat_npc_no = Some(148);
        let mut xws_out = DecodedRpcOutput::default();
        xws_out
            .encounter_events
            .push(EncounterEvent::Identity(EncounterIdentityContext {
                space_hash: shared_space,
                dungeon_sid: Some(286),
                dungeon_game_id: Some(623),
                npcs: vec![NpcIdentityRow {
                    actor_hash: boss3_xws,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(18500041),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                }],
                preset: 10487,
                decoder_proof: None,
            }));
        xws_out
            .attribute_events
            .push(mk_attr(boss3_xws, "HP_MAX", 293_000_000.0));
        xws_out
            .attribute_events
            .push(mk_attr(boss3_xws, "HP", 293_000_000.0));
        engine.ingest_decoded(5, 40_000, "2026-12-25T10:00:40.000Z", xws_out);

        let snap_xws = engine.snapshot_boss_hp(40_000);
        assert_eq!(snap_xws.boss_name, "虚妄身（普通模式）");
        assert!(engine.is_current_boss(boss3_xws));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_12_cooldown_estimate_ignores_non_refresh_updates_and_dedups_after_real_cooldown() {
        let (mut engine, tmp) = new_test_engine("bug12_cooldown_dedup");
        let self_actor = ActorId(0xC001);
        engine.pin_self_actor(self_actor);
        engine.set_monitor_selection(vec![MonitorTargetItem {
            key: "10208233".to_string(),
            target: "self".to_string(),
            own_only: None,
        }]);

        // 1. Non-refresh update (start_ts_changed = Some(false)) on trigger buff 10208223
        // MUST NOT create a spurious 30s estimate!
        let mut non_refresh = mk_buff_ev(
            "update",
            self_actor,
            "inst_trig",
            10208223,
            Some(100.0),
            Some(1000.0),
            None,
        );
        non_refresh.start_ts_changed = Some(false);
        engine.observe_monitor_buff(&non_refresh, 10_000);
        assert!(engine.cooldown_estimates.is_empty());
        assert!(engine.snapshot_buffs(10_000).cards.is_empty());

        // 2. Genuine apply_candidate at t=11_000 creates the 30s estimate
        let mut apply_trig = mk_buff_ev(
            "apply_candidate",
            self_actor,
            "inst_trig",
            10208223,
            Some(100.0),
            Some(1000.0),
            None,
        );
        apply_trig.start_ts_changed = Some(true);
        engine.observe_monitor_buff(&apply_trig, 11_000);
        let snap1 = engine.snapshot_buffs(11_000);
        assert_eq!(snap1.cards.len(), 1);
        assert!(snap1.cards[0].estimated);
        assert!((snap1.cards[0].remaining_secs - 30.0).abs() < 0.05);

        // 3. Real timed cooldown 10208233 supersedes and removes the estimate
        let real_cd = mk_buff_ev(
            "apply_candidate",
            self_actor,
            "inst_real_cd",
            10208233,
            Some(250.0),
            Some(1001.0),
            None,
        );
        engine.observe_monitor_buff(&real_cd, 11_200);
        assert!(engine.cooldown_estimates.is_empty());

        // 4. Same trigger echoed via oc_buffs with identical raw_start_timestamp MUST NOT
        // re-trigger a spurious 30s estimate (blocked by seen_cooldown_triggers)!
        let mut echo_trig = mk_buff_ev(
            "apply_candidate",
            self_actor,
            "inst_trig_oc",
            10208223,
            Some(100.0),
            Some(1000.0),
            None,
        );
        echo_trig.bag = Some("oc_buffs".to_string());
        echo_trig.start_ts_changed = Some(true);
        engine.observe_monitor_buff(&echo_trig, 11_250);
        assert!(engine.cooldown_estimates.is_empty());

        // 5. Genuine refresh update (start_ts_changed = Some(true) + new raw_start_ts) at t=50_000
        // DOES create a fresh 30s estimate!
        let mut genuine_refresh = mk_buff_ev(
            "update",
            self_actor,
            "inst_trig",
            10208223,
            Some(100.0),
            Some(5000.0),
            None,
        );
        genuine_refresh.start_ts_changed = Some(true);
        engine.observe_monitor_buff(&genuine_refresh, 50_000);
        let snap2 = engine.snapshot_buffs(50_000);
        assert_eq!(snap2.cards.len(), 1);
        assert!(snap2.cards[0].estimated);
        assert!((snap2.cards[0].remaining_secs - 30.0).abs() < 0.05);

        // 6. Bag-scoped invalidation (`bag: Some("ac_buffs")`, e.g. unknown_instance_opcode_99)
        // clears both cooldown_estimates and seen_cooldown_triggers for the target actor (matching
        // upstream `buff-monitor-feed.cjs:61`), while leaving other actors intact!
        let other_actor = ActorId(0xC002);
        let mut other_trig = mk_buff_ev(
            "apply_candidate",
            other_actor,
            "inst_trig_other",
            10208223,
            Some(100.0),
            Some(6000.0),
            None,
        );
        other_trig.start_ts_changed = Some(true);
        engine.observe_monitor_buff(&other_trig, 50_500);
        assert!(engine.cooldown_estimates.contains_key(&(self_actor, 10208233)));
        assert!(engine.cooldown_estimates.contains_key(&(other_actor, 10208233)));

        let mut bag_inv_out = DecodedRpcOutput::default();
        bag_inv_out.monitor_events.push(MonitorControlEvent::Invalidate {
            target_actor_hash: Some(self_actor),
            bag: Some("ac_buffs".to_string()),
            reason: "unknown_instance_opcode_99".to_string(),
        });
        engine.ingest_decoded(1, 51_000, "2026-12-25T10:00:51.000Z", bag_inv_out);
        assert!(!engine.cooldown_estimates.contains_key(&(self_actor, 10208233)));
        assert!(!engine.seen_cooldown_triggers.contains_key(&(self_actor, 10208233)));
        assert!(engine.cooldown_estimates.contains_key(&(other_actor, 10208233)));
        assert!(engine.seen_cooldown_triggers.contains_key(&(other_actor, 10208233)));

        // 7. Global bag-scoped invalidation (`target_actor_hash: None, bag: Some("ac_buffs")`)
        // clears remaining actors' cooldown_estimates and seen_cooldown_triggers.
        let mut global_bag_inv = DecodedRpcOutput::default();
        global_bag_inv
            .monitor_events
            .push(MonitorControlEvent::Invalidate {
                target_actor_hash: None,
                bag: Some("ac_buffs".to_string()),
                reason: "bag_clear".to_string(),
            });
        engine.ingest_decoded(2, 52_000, "2026-12-25T10:00:52.000Z", global_bag_inv);
        assert!(engine.cooldown_estimates.is_empty());
        assert!(engine.seen_cooldown_triggers.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_14_main_player_excluded_from_secondary_hp_bars() {
        use yysls_proto::msgpack_rpc::DamageHitEvent;
        use yysls_proto::streams::{AttributeEvent, NpcIdentityRow};

        let (mut engine, tmp) = new_test_engine("bug14_main_player");
        let s1 = ActorId(0xE014);
        let boss = ActorId(0xB014);
        let mp_attr = ActorId(0x1401);
        let mp_dyn = ActorId(0x1402);
        let mp_ctx = ActorId(0x1403);
        let real_add = ActorId(0xA014);

        let mk_attr = |actor: ActorId, cls: &str, name: &str, val: f64| AttributeEvent {
            target_actor_hash: Some(actor),
            target_class: Some(cls.to_string()),
            attribute: Some(name.to_string()),
            initial: false,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(val),
            reason: None,
        };
        let mk_hit = |src: ActorId, tgt: ActorId, amount: f64| DamageHitEvent {
            source_actor_hash: src,
            target_actor_hash: tgt,
            amount,
            hurt: amount,
            raw_skill_id: None,
            raw_calcpoint_id: None,
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        };

        let ctx = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(286),
            dungeon_game_id: Some(623),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(18500041),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                },
                NpcIdentityRow {
                    actor_hash: mp_ctx,
                    entity_class: "MainPlayer".to_string(),
                    npc_template_no: None,
                    custom_value_id: None,
                    serial_id: None,
                    dungeon_serial_id: -1,
                },
            ],
            preset: 10487,
            decoder_proof: None,
        };

        let mut out = DecodedRpcOutput::default();
        out.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s1,
            context: ctx,
        });
        out.dynamic_npc_spawns.push(NpcIdentityRow {
            actor_hash: mp_dyn,
            entity_class: "MainPlayer".to_string(),
            npc_template_no: None,
            custom_value_id: None,
            serial_id: None,
            dungeon_serial_id: -1,
        });
        out.attribute_events
            .push(mk_attr(boss, "Npc", "HP_MAX", 200_000_000.0));
        out.attribute_events
            .push(mk_attr(boss, "Npc", "HP", 180_000_000.0));
        for (aid, cls) in [
            (mp_attr, "MainPlayer"),
            (mp_dyn, "Npc"),
            (mp_ctx, "Npc"),
            (real_add, "Npc"),
        ] {
            out.attribute_events
                .push(mk_attr(aid, cls, "HP_MAX", 900_000.0));
            out.attribute_events
                .push(mk_attr(aid, cls, "HP", 600_000.0));
            out.damage_events.push(mk_hit(boss, aid, 300_000.0));
        }
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", out);

        let snap = engine.snapshot_boss_hp(10_000);
        assert_eq!(snap.secondary_bars.len(), 1);
        assert_eq!(snap.secondary_bars[0].actor_id, real_add);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn opt_a_target_qi_state_throttles_persistence_while_preserving_hud_and_weak_transitions() {
        let (mut engine, tmp) = new_test_engine("opt_a_qi_throttle");
        let cap_dir = tmp.join("session_qi").join("capture");
        fs::create_dir_all(&cap_dir).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());

        let boss = ActorId(0x9A01);
        let send_qi = |eng: &mut LiveOverlayEngine,
                       ord: u64,
                       ms: i64,
                       qi: f64,
                       weak: bool,
                       initial: bool| {
            let mut out = DecodedRpcOutput::default();
            out.encounter_events.push(EncounterEvent::TargetQiState {
                target_actor_hash: boss,
                current_qi: Some(qi),
                weak: Some(weak),
                initial,
            });
            eng.ingest_decoded(ord, ms, "2026-12-25T10:00:00.000Z", out);
        };

        // 1. Initial (800.0) -> persisted
        send_qi(&mut engine, 1, 10_000, 800.0, false, true);
        // 2. +100ms, -0.5% (796.0) -> throttled on disk, live HUD updated!
        send_qi(&mut engine, 2, 10_100, 796.0, false, false);
        assert_eq!(
            engine.boss_qi.get(&boss).and_then(|q| q.current_qi),
            Some(796.0)
        );
        // 3. +200ms, -1.0% (792.0) -> throttled on disk, live HUD updated!
        send_qi(&mut engine, 3, 10_200, 792.0, false, false);
        assert_eq!(
            engine.boss_qi.get(&boss).and_then(|q| q.current_qi),
            Some(792.0)
        );
        // 4. +300ms, -2.5% (780.0, >= 2% delta) -> persisted
        send_qi(&mut engine, 4, 10_300, 780.0, false, false);
        // 5. +400ms, -0.25% since #4 (778.0) -> throttled
        send_qi(&mut engine, 5, 10_400, 778.0, false, false);
        // 6. +850ms (550ms >= 500ms since #4, 777.0) -> persisted
        send_qi(&mut engine, 6, 10_850, 777.0, false, false);
        // 7. +900ms (only 50ms since #6), weak transitions false -> true -> persisted immediately!
        send_qi(&mut engine, 7, 10_900, 0.0, true, false);
        assert!(engine.boss_qi.get(&boss).is_some_and(|q| q.weak));
        // 8. +1000ms, same weak=true & 0.0 -> throttled
        send_qi(&mut engine, 8, 11_000, 0.0, true, false);
        // 9. +1050ms, weak transitions true -> false -> persisted immediately!
        send_qi(&mut engine, 9, 11_050, 800.0, false, false);
        assert!(engine.boss_qi.get(&boss).is_some_and(|q| !q.weak));

        let _ = engine.ledger.close();
        let raw = fs::read_to_string(cap_dir.join("encounter-events.jsonl")).unwrap();
        let rows: Vec<Value> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 5);
        let persisted_qis: Vec<f64> = rows
            .iter()
            .map(|r| r.get("currentQi").and_then(Value::as_f64).unwrap())
            .collect();
        assert_eq!(persisted_qis, vec![800.0, 780.0, 777.0, 0.0, 800.0]);
        assert_eq!(rows[3].get("weak").and_then(Value::as_bool), Some(true));
        assert_eq!(rows[4].get("weak").and_then(Value::as_bool), Some(false));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn opt_a_local_runtime_slims_snapshots_and_buff_events_while_keeping_battle_json_and_builtin_full() {
        use yysls_memory::fingerprint::GameDataProfile;
        use yysls_memory::state_reader::TransportProtocol;
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let run_scenario = |tag: &str, schema_source: SchemaSource| -> (Vec<Value>, Value, Value) {
            let (mut engine, tmp) = new_test_engine(tag);
            let cap_dir = tmp.join("session").join("capture");
            fs::create_dir_all(cap_dir.join("battles")).unwrap();
            engine.session_capture_dir = Some(cap_dir.clone());
            engine.session_meta = Some(LiveSessionMetadata {
                session_id: format!("sess-{tag}"),
                pid: 993_001,
                client_build_sha256: "a".repeat(64),
                game_data: GameDataProfile {
                    manifest_sha256: None,
                },
                transport: TransportProtocol::Tcp,
                capture_interface: "test".to_string(),
                schema_preset: 10487,
                schema_profile_id: "schema-10487".to_string(),
                schema_sha256: "0".repeat(64),
                schema_source,
                decoder_proof: None,
            });
            engine.rdps = SimpleRdpsStream::new(Arc::clone(&engine.domain), None);
            engine.rdps.set_initial_schema_preset(Some(10487));
            engine.set_monitor_selection(vec![MonitorTargetItem {
                key: "999111".to_string(),
                target: "self".to_string(),
                own_only: None,
            }]);

            let space = ActorId(0xAA01);
            let boss = ActorId(0xBB01);
            let dps = ActorId(0xCC01);
            let healer = ActorId(0xCC02);
            let ctx = EncounterIdentityContext {
                space_hash: space,
                dungeon_sid: Some(262),
                dungeon_game_id: Some(603),
                npcs: vec![NpcIdentityRow {
                    actor_hash: boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(117000001),
                    custom_value_id: None,
                    serial_id: Some(2),
                    dungeon_serial_id: 2,
                }],
                preset: 10487,
                decoder_proof: None,
            };

            let mut pull = DecodedRpcOutput::default();
            pull.encounter_events.push(EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx.clone(),
            });
            engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull);

            let mut ev_lin =
                mk_buff_ev("apply_candidate", dps, "inst_lin", 1058032, Some(150.0), Some(100.0), None);
            ev_lin.source_actor_hash = Some(healer);
            let ev_mech =
                mk_buff_ev("apply_candidate", boss, "inst_mech", 1810063, Some(999.0), Some(100.0), None);
            let ev_watched =
                mk_buff_ev("apply_candidate", dps, "inst_watch", 999111, Some(100.0), Some(100.0), None);
            let ev_noise =
                mk_buff_ev("apply_candidate", dps, "inst_noise", 8888888, Some(100.0), Some(100.0), None);
            let ev_remove =
                mk_buff_ev("remove_candidate", dps, "inst_noise", 8888888, None, None, None);
            let ev_unk =
                mk_buff_ev("unknown_operation", dps, "inst_unk", 7777777, None, None, None);

            let mut buffs_out = DecodedRpcOutput::default();
            for ev in [&ev_lin, &ev_mech, &ev_watched, &ev_noise, &ev_remove] {
                buffs_out.buff_events.push(ev.clone());
                buffs_out
                    .monitor_events
                    .push(MonitorControlEvent::Buff(ev.clone()));
            }
            engine.ingest_decoded(2, 10_100, "2026-12-25T10:00:10.100Z", buffs_out);

            let mut dmg_out = DecodedRpcOutput::default();
            dmg_out.damage_events.push(DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 1_000_000.0,
                hurt: 1_000_000.0,
                raw_skill_id: Some(20202006),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: String::new(),
                sync_sub_index: None,
                envelope_method: 0,
            });
            dmg_out
                .statistics
                .push(StatisticRpc::Live(LiveStatisticPayload {
                    npc_no: 152,
                    stat_type: 1,
                    time_cost_seconds: 0.0,
                    actors: vec![
                        ActorStatisticRow {
                            id_hash: dps,
                            damage: 1_000_000.0,
                            heal: 0.0,
                            absorb_dmg: 0.0,
                        },
                        ActorStatisticRow {
                            id_hash: healer,
                            damage: 0.0,
                            heal: 0.0,
                            absorb_dmg: 0.0,
                        },
                    ],
                }));
            engine.ingest_decoded(3, 15_000, "2026-12-25T10:00:15.000Z", dmg_out);

            let mut unk_and_end = DecodedRpcOutput::default();
            unk_and_end.buff_events.push(ev_unk.clone());
            unk_and_end
                .monitor_events
                .push(MonitorControlEvent::Buff(ev_unk));
            unk_and_end
                .encounter_events
                .push(EncounterEvent::BossBattleState {
                    active: false,
                    initial: false,
                    previous_active: Some(true),
                    state_changed: true,
                    space_hash: space,
                    context: ctx,
                });
            engine.ingest_decoded(4, 20_000, "2026-12-25T10:00:20.000Z", unk_and_end);
            let _ = engine.ledger.close();

            let buff_rows: Vec<Value> = fs::read_to_string(cap_dir.join("buff-events.jsonl"))
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let bdir = cap_dir.join("battles").join(format!("sess-{tag}-001"));
            let snap_row: Value = serde_json::from_str(
                fs::read_to_string(bdir.join("snapshots.jsonl"))
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap(),
            )
            .unwrap();
            let battle_doc: Value =
                serde_json::from_slice(&fs::read(bdir.join("battle.json")).unwrap()).unwrap();
            let _ = fs::remove_dir_all(&tmp);
            (buff_rows, snap_row, battle_doc)
        };

        // LocalRuntime: noise apply_candidate (8888888) dropped; relevant buffs + remove + unknown kept;
        // snapshots.jsonl slims transfers/reasons to [] while battle.json keeps full transfers!
        let (local_buffs, local_snap, local_battle) =
            run_scenario("local_slim", SchemaSource::LocalRuntime);
        assert_eq!(local_buffs.len(), 5);
        assert!(!local_buffs.iter().any(|r| {
            r.get("kind").and_then(Value::as_str) == Some("apply_candidate")
                && r.get("buffNo").and_then(Value::as_u64) == Some(8888888)
        }));
        assert!(local_buffs
            .iter()
            .any(|r| r.get("buffNo").and_then(Value::as_u64) == Some(1058032)));
        assert!(local_buffs
            .iter()
            .any(|r| r.get("buffNo").and_then(Value::as_u64) == Some(1810063)));
        assert!(local_buffs
            .iter()
            .any(|r| r.get("buffNo").and_then(Value::as_u64) == Some(999111)));
        assert!(local_buffs
            .iter()
            .any(|r| r.get("kind").and_then(Value::as_str) == Some("remove_candidate")));
        assert!(local_buffs
            .iter()
            .any(|r| r.get("kind").and_then(Value::as_str) == Some("unknown_operation")));
        assert_eq!(
            local_snap
                .pointer("/attribution/transfers")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(
            local_snap
                .pointer("/attribution/reasons")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert!(
            local_battle
                .pointer("/attribution/transfers")
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
        );

        // Builtin (upload-eligible): 100% full fidelity (noise buff AND snapshot transfers preserved!)
        let (builtin_buffs, builtin_snap, builtin_battle) =
            run_scenario("builtin_full", SchemaSource::Builtin);
        assert_eq!(builtin_buffs.len(), 6);
        assert!(builtin_buffs.iter().any(|r| {
            r.get("kind").and_then(Value::as_str) == Some("apply_candidate")
                && r.get("buffNo").and_then(Value::as_u64) == Some(8888888)
        }));
        assert!(
            builtin_snap
                .pointer("/attribution/transfers")
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
        );
        assert!(
            builtin_battle
                .pointer("/attribution/transfers")
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
        );
    }

    #[test]
    fn opt_b_healer_school_classification_prefers_healer_when_heal_exceeds_damage() {
        use yysls_proto::msgpack_rpc::{
            ActorStatisticRow, DamageHitEvent, LiveStatisticPayload, NumberTipEvent,
        };
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("opt_b_healer_school");
        let cap_dir = tmp.join("session_healer").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.capture_live = true;

        let space = ActorId(0xB001);
        let boss = ActorId(0xB900);
        let p_healer = ActorId(0xB101); // 楚伯玉: 4.4M heal (明川药典) / 0.95M dmg (积矩九剑)
        let p_dps = ActorId(0xB102); // DPS: 30M dmg (积矩九剑) / 0.3M self-heal
        let p_pure_healer = ActorId(0xB103); // 0 dmg / 2M heal (千香引魂蛊 via number_tips)
        let p_behit_healer = ActorId(0xB104); // heal skill via damage_events (Behit)

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(284),
            dungeon_game_id: Some(623),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800014),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        let mut pull = DecodedRpcOutput::default();
        pull.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: space,
            context: ctx.clone(),
        });
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull);

        let mk_hit = |src: ActorId, tgt: ActorId, skill_id: i64, amount: f64| DamageHitEvent {
            source_actor_hash: src,
            target_actor_hash: tgt,
            amount,
            hurt: amount,
            raw_skill_id: Some(skill_id),
            raw_calcpoint_id: None,
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        };

        let mut combat_out = DecodedRpcOutput::default();
        // Both p_healer and p_dps deal damage with 积矩九剑 (20202006)
        combat_out
            .damage_events
            .push(mk_hit(p_healer, boss, 20202006, 950_000.0));
        combat_out
            .damage_events
            .push(mk_hit(p_dps, boss, 20202006, 30_000_000.0));
        // p_behit_healer heals via Behit damage_events (e.g. 婴母 heal target with 20602103)
        combat_out
            .damage_events
            .push(mk_hit(p_behit_healer, p_dps, 20602103, 1_500_000.0));
        // p_healer heals with 明川药典 (20301126), p_dps does small heal, p_pure_healer uses 千香引魂蛊 (20602103)
        combat_out.number_tips.push(NumberTipEvent {
            kind: "hp-heal-number-tip".to_string(),
            source_actor_hash: Some(p_healer),
            target_actor_hash: Some(p_dps),
            amount: 4_400_000.0,
            raw_skill_id: Some("20301126".to_string()),
            reason: None,
            sync_id: 880_462_235,
            sync_sub_index: Some(0),
        });
        combat_out.number_tips.push(NumberTipEvent {
            kind: "hp-heal-number-tip".to_string(),
            source_actor_hash: Some(p_dps),
            target_actor_hash: Some(p_dps),
            amount: 300_000.0,
            raw_skill_id: Some("20301126".to_string()),
            reason: None,
            sync_id: 880_462_235,
            sync_sub_index: Some(1),
        });
        combat_out.number_tips.push(NumberTipEvent {
            kind: "hp-heal-number-tip".to_string(),
            source_actor_hash: Some(p_pure_healer),
            target_actor_hash: Some(p_dps),
            amount: 2_000_000.0,
            raw_skill_id: Some("20602103".to_string()),
            reason: None,
            sync_id: 880_462_235,
            sync_sub_index: Some(2),
        });
        combat_out
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 157,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![
                    ActorStatisticRow {
                        id_hash: p_healer,
                        damage: 950_000.0,
                        heal: 4_400_000.0,
                        absorb_dmg: 0.0,
                    },
                    ActorStatisticRow {
                        id_hash: p_dps,
                        damage: 30_000_000.0,
                        heal: 300_000.0,
                        absorb_dmg: 0.0,
                    },
                    ActorStatisticRow {
                        id_hash: p_pure_healer,
                        damage: 0.0,
                        heal: 2_000_000.0,
                        absorb_dmg: 0.0,
                    },
                    ActorStatisticRow {
                        id_hash: p_behit_healer,
                        damage: 0.0,
                        heal: 1_500_000.0,
                        absorb_dmg: 0.0,
                    },
                ],
            }));
        engine.ingest_decoded(2, 20_000, "2026-12-25T10:00:20.000Z", combat_out);

        assert_eq!(engine.primary_school_for(p_healer).0, "明川药典");
        assert_eq!(engine.primary_school_for(p_dps).0, "积矩九剑");
        assert_eq!(engine.primary_school_for(p_pure_healer).0, "千香引魂蛊");
        assert_eq!(engine.primary_school_for(p_behit_healer).0, "千香引魂蛊");

        let dps_snap = engine.snapshot_dps(20_000);
        let cur = dps_snap.current.expect("current fight");
        let row_healer = cur.rows.iter().find(|r| r.actor_id == Some(p_healer)).unwrap();
        let row_dps = cur.rows.iter().find(|r| r.actor_id == Some(p_dps)).unwrap();
        let row_pure = cur
            .rows
            .iter()
            .find(|r| r.actor_id == Some(p_pure_healer))
            .unwrap();
        assert_eq!(row_healer.school_name, "明川药典");
        assert_eq!(row_dps.school_name, "积矩九剑");
        assert_eq!(row_pure.school_name, "千香引魂蛊");

        // End fight -> verify battle.json coverage.encounterSchools maps to upstream Liupai records
        // (p_healer 10301 -> 牵丝·霖, p_dps 10101 -> 鸣金·影, p_pure_healer 20602 -> 牵丝·霖)!
        let mut end = DecodedRpcOutput::default();
        end.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: space,
            context: ctx,
        });
        engine.ingest_decoded(3, 25_000, "2026-12-25T10:00:25.000Z", end);
        let _ = engine.ledger.close();

        let battle_doc: Value = serde_json::from_slice(
            &fs::read(cap_dir.join("battles/sess-hd-20261225-001/battle.json")).unwrap(),
        )
        .unwrap();
        let healer_school = battle_doc
            .pointer(&format!(
                "/attribution/coverage/encounterSchools/{}",
                p_healer.to_hex_16()
            ))
            .expect("healer encounterSchool");
        assert_eq!(
            healer_school.get("liupaiId").and_then(Value::as_u64),
            Some(8)
        );
        assert_eq!(
            healer_school.get("liupaiName").and_then(Value::as_str),
            Some("牵丝·霖")
        );
        assert_eq!(
            healer_school.get("channel").and_then(Value::as_str),
            Some("C")
        );
        assert_eq!(
            healer_school.get("attributeName").and_then(Value::as_str),
            Some("牵丝")
        );
        assert_eq!(
            healer_school.get("basis").and_then(Value::as_str),
            Some("fixed-encounter-school")
        );
        assert_eq!(healer_school.get("kungfuIds"), Some(&json!([10301])));

        let dps_school = battle_doc
            .pointer(&format!(
                "/attribution/coverage/encounterSchools/{}",
                p_dps.to_hex_16()
            ))
            .expect("dps encounterSchool");
        assert_eq!(dps_school.get("liupaiId").and_then(Value::as_u64), Some(6));
        assert_eq!(
            dps_school.get("liupaiName").and_then(Value::as_str),
            Some("鸣金·影")
        );
        assert_eq!(dps_school.get("channel").and_then(Value::as_str), Some("A"));
        assert_eq!(
            dps_school.get("attributeName").and_then(Value::as_str),
            Some("鸣金")
        );
        assert_eq!(dps_school.get("kungfuIds"), Some(&json!([10101])));

        let pure_school = battle_doc
            .pointer(&format!(
                "/attribution/coverage/encounterSchools/{}",
                p_pure_healer.to_hex_16()
            ))
            .expect("pure healer encounterSchool");
        assert_eq!(pure_school.get("liupaiId").and_then(Value::as_u64), Some(8));
        assert_eq!(
            pure_school.get("liupaiName").and_then(Value::as_str),
            Some("牵丝·霖")
        );
        assert_eq!(pure_school.get("kungfuIds"), Some(&json!([20602])));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_5_same_space_boss2_pull_ignores_dead_boss1_and_preserves_kill_zero_display() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, LiveStatisticPayload};
        use yysls_proto::streams::{AttributeEvent, NpcIdentityRow};

        let (mut engine, tmp) = new_test_engine("bug5_same_space_pull_dead_boss1");
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.capture_live = true;

        let shared_space = ActorId(0x6500);
        let boss1 = ActorId(0xB101);
        let boss2 = ActorId(0xB102);
        let p1 = ActorId(0x1001);

        let mk_attr = |actor: ActorId, name: &str, val: f64| AttributeEvent {
            target_actor_hash: Some(actor),
            target_class: Some("Npc".to_string()),
            attribute: Some(name.to_string()),
            initial: false,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(val),
            reason: None,
        };

        let npc_boss1 = NpcIdentityRow {
            actor_hash: boss1,
            entity_class: "Npc".to_string(),
            npc_template_no: Some(24800009),
            custom_value_id: Some(248000099),
            serial_id: Some(2),
            dungeon_serial_id: 2,
        };
        let npc_boss2_uncat = NpcIdentityRow {
            actor_hash: boss2,
            entity_class: "Npc".to_string(),
            npc_template_no: Some(99887766),
            custom_value_id: None,
            serial_id: Some(3),
            dungeon_serial_id: 3,
        };

        // 1. Pull Boss 1 (茧中老人, npc_no=148, 200M HP) while Boss 2 (uncatalogued, 100M HP) is also in space.
        let ctx_both = EncounterIdentityContext {
            space_hash: shared_space,
            dungeon_sid: Some(317),
            dungeon_game_id: Some(648),
            npcs: vec![npc_boss1.clone(), npc_boss2_uncat.clone()],
            preset: 10487,
            decoder_proof: None,
        };
        let mut pull1 = DecodedRpcOutput::default();
        pull1.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: shared_space,
            context: ctx_both.clone(),
        });
        pull1
            .attribute_events
            .push(mk_attr(boss1, "HP_MAX", 200_000_000.0));
        pull1
            .attribute_events
            .push(mk_attr(boss1, "HP", 50_000_000.0));
        pull1
            .attribute_events
            .push(mk_attr(boss2, "HP_MAX", 100_000_000.0));
        pull1
            .attribute_events
            .push(mk_attr(boss2, "HP", 100_000_000.0));
        pull1
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 148,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![ActorStatisticRow {
                    id_hash: p1,
                    damage: 150_000_000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                }],
            }));
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull1);

        // 2. Boss 1 dies (HP=0) while battle_active is STILL true & stat_npc=148:
        // exact stat_npc match preserves Boss 1's 0% HP display on kill!
        let mut boss1_die = DecodedRpcOutput::default();
        boss1_die.attribute_events.push(mk_attr(boss1, "HP", 0.0));
        engine.ingest_decoded(2, 15_000, "2026-12-25T10:00:15.000Z", boss1_die);
        let kill_snap = engine.snapshot_boss_hp(15_000);
        assert!(engine.battle_active);
        assert!(kill_snap.boss_name.contains("茧中老人"));
        assert!((kill_snap.real_pct - 0.0).abs() < 1e-4);

        // 3. Boss 1 fight ends, then party pulls uncatalogued Boss 2 (HP_MAX 100M < dead Boss 1 200M)
        // in the SAME space while dead Boss 1 remains in ctx.npcs!
        let mut end1 = DecodedRpcOutput::default();
        end1.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: shared_space,
            context: ctx_both.clone(),
        });
        engine.ingest_decoded(3, 16_000, "2026-12-25T10:00:16.000Z", end1);

        let mut pull2 = DecodedRpcOutput::default();
        pull2.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: shared_space,
            context: ctx_both.clone(),
        });
        engine.ingest_decoded(4, 25_000, "2026-12-25T10:00:25.000Z", pull2);

        // Must lock onto alive Boss 2 (100% HP, 100M max), NOT dead Boss 1 (0% HP, 200M max)!
        let pull2_snap = engine.snapshot_boss_hp(25_000);
        assert!(pull2_snap.has_live_boss);
        assert!((pull2_snap.real_pct - 100.0).abs() < 0.05);
        assert_eq!(pull2_snap.real_hp_max, Some(100_000_000.0));
        assert!(engine.is_current_boss(boss2));
        assert!(!engine.is_current_boss(boss1));

        // 4. Even directly invoking resolve_boss_in_context with allow_dead_fallback=true on two
        // uncatalogued bosses (dead 200M vs alive 100M) sorts alive before dead!
        let ctx_two_uncat = EncounterIdentityContext {
            space_hash: shared_space,
            dungeon_sid: Some(999),
            dungeon_game_id: Some(999),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: boss1,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(99887765),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                },
                npc_boss2_uncat,
            ],
            preset: 10487,
            decoder_proof: None,
        };
        let resolved = engine
            .resolve_boss_in_context(&ctx_two_uncat, None, None, true)
            .expect("alive boss beats higher-HP dead boss");
        assert_eq!(resolved.1, boss2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_6_per_actor_boss_qi_isolates_split_hp_peer_and_non_boss_actors() {
        use yysls_proto::streams::{AttributeEvent, NpcIdentityRow};

        let (mut engine, tmp) = new_test_engine("bug6_per_actor_boss_qi");
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.capture_live = true;

        let space = ActorId(0x3181);
        let real_boss = ActorId(0xA101);
        let fake_boss = ActorId(0xA102);
        let add = ActorId(0xA103);

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(318),
            dungeon_game_id: Some(648),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: real_boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(22800004),
                    custom_value_id: Some(228000049),
                    serial_id: Some(2),
                    dungeon_serial_id: 2,
                },
                NpcIdentityRow {
                    actor_hash: fake_boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(22800007),
                    custom_value_id: Some(228000079),
                    serial_id: Some(4),
                    dungeon_serial_id: 4,
                },
            ],
            preset: 10487,
            decoder_proof: None,
        };

        let mk_attr = |actor: ActorId, name: &str, val: f64| AttributeEvent {
            target_actor_hash: Some(actor),
            target_class: Some("Npc".to_string()),
            attribute: Some(name.to_string()),
            initial: false,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(val),
            reason: None,
        };

        // 1. Pull Choulingke split-HP encounter
        let mut pull = DecodedRpcOutput::default();
        pull.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: space,
            context: ctx,
        });
        for a in [real_boss, fake_boss] {
            pull.attribute_events.push(mk_attr(a, "HP_MAX", 100_000_000.0));
            pull.attribute_events.push(mk_attr(a, "HP", 80_000_000.0));
        }
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull);

        // 2. Same-packet arrival: extension buff 200172 (5 stacks -> +1.0s) arrives in monitor_events
        // BEFORE TargetQiState(weak=true) at the exact same obs_ms (11_000)!
        let mut ext = mk_buff_ev(
            "apply_candidate",
            real_boss,
            "inst_ext_real",
            200172,
            Some(100.0),
            Some(100.0),
            None,
        );
        ext.charge_level = Some(5);
        let mut weak_pkt = DecodedRpcOutput::default();
        weak_pkt
            .monitor_events
            .push(MonitorControlEvent::Buff(ext));
        weak_pkt.encounter_events.push(EncounterEvent::TargetQiState {
            target_actor_hash: real_boss,
            current_qi: Some(0.0),
            weak: Some(true),
            initial: false,
        });
        engine.ingest_decoded(2, 11_000, "2026-12-25T10:00:11.000Z", weak_pkt);

        // 3. fake_boss reports weak=false with current_qi=500 AND an add reports weak=true/qi=123:
        // neither must abort real_boss's active 11.0s exhaustion countdown or overwrite qi_current!
        let mut peer_pkt = DecodedRpcOutput::default();
        peer_pkt.encounter_events.push(EncounterEvent::TargetQiState {
            target_actor_hash: fake_boss,
            current_qi: Some(500.0),
            weak: Some(false),
            initial: false,
        });
        peer_pkt.encounter_events.push(EncounterEvent::TargetQiState {
            target_actor_hash: add,
            current_qi: Some(123.0),
            weak: Some(true),
            initial: false,
        });
        engine.ingest_decoded(3, 12_000, "2026-12-25T10:00:12.000Z", peer_pkt);

        let snap = engine.snapshot_boss_hp(12_000);
        assert!(snap.split_mode);
        assert!(snap.qi_weak);
        assert_eq!(snap.qi_current, Some(0.0));
        assert!((snap.qi_extra_secs - 1.0).abs() < 0.05);
        assert!((snap.qi_remaining_secs - 10.0).abs() < 0.15);

        // 4. AOI leave on add prunes add's tracker without touching real_boss!
        let mut aoi_leave = DecodedRpcOutput::default();
        aoi_leave.monitor_events.push(MonitorControlEvent::Invalidate {
            target_actor_hash: Some(add),
            bag: None,
            reason: "observed_aoi_leave".to_string(),
        });
        engine.ingest_decoded(4, 12_500, "2026-12-25T10:00:12.500Z", aoi_leave);
        assert!(!engine.boss_qi.contains_key(&add));
        assert!(engine.boss_qi.contains_key(&real_boss));
        assert!(engine.snapshot_boss_hp(12_500).qi_weak);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_7_live_buffs_bag_scoped_key_prevents_ac_oc_collision_and_cross_delete() {
        let (mut engine, tmp) = new_test_engine("bug7_bag_scoped_live_buffs");
        let player = ActorId(0x7001);
        engine.pin_self_actor(player);
        engine.set_monitor_selection(vec![MonitorTargetItem {
            key: "group:shuogu".to_string(),
            target: "self".to_string(),
            own_only: None,
        }]);

        // Same instance hash arrives in BOTH oc_buffs (15s) and ac_buffs (12s)
        let mut oc_ev = mk_buff_ev(
            "apply_candidate",
            player,
            "shared_inst_01",
            200228,
            Some(150.0),
            Some(100.0),
            None,
        );
        oc_ev.bag = Some("oc_buffs".to_string());

        let mut ac_ev = mk_buff_ev(
            "apply_candidate",
            player,
            "shared_inst_01",
            200228,
            Some(120.0),
            Some(100.0),
            None,
        );
        ac_ev.bag = Some("ac_buffs".to_string());

        let mut apply_out = DecodedRpcOutput::default();
        apply_out
            .monitor_events
            .push(MonitorControlEvent::Buff(oc_ev));
        apply_out
            .monitor_events
            .push(MonitorControlEvent::Buff(ac_ev));
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", apply_out);
        assert_eq!(engine.live_buffs.len(), 2);

        // 1. Invalidating ac_buffs must remove ONLY ac_buffs, preserving oc_buffs!
        let mut inv_ac = DecodedRpcOutput::default();
        inv_ac.monitor_events.push(MonitorControlEvent::Invalidate {
            target_actor_hash: Some(player),
            bag: Some("ac_buffs".to_string()),
            reason: "bag_snapshot".to_string(),
        });
        engine.ingest_decoded(2, 11_000, "2026-12-25T10:00:11.000Z", inv_ac);
        assert_eq!(engine.live_buffs.len(), 1);
        let snap1 = engine.snapshot_buffs(11_000);
        assert_eq!(snap1.cards.len(), 1);
        assert!((snap1.cards[0].remaining_secs - 14.0).abs() < 0.05);

        // 2. Removing the same instance in ac_buffs must NOT remove the oc_buffs entry!
        let mut ac_rem = mk_buff_ev(
            "remove_candidate",
            player,
            "shared_inst_01",
            200228,
            None,
            None,
            None,
        );
        ac_rem.bag = Some("ac_buffs".to_string());
        let mut rem_out = DecodedRpcOutput::default();
        rem_out
            .monitor_events
            .push(MonitorControlEvent::Buff(ac_rem));
        engine.ingest_decoded(3, 12_000, "2026-12-25T10:00:12.000Z", rem_out);
        assert_eq!(engine.live_buffs.len(), 1);
        let snap2 = engine.snapshot_buffs(12_000);
        assert_eq!(snap2.cards.len(), 1);
        assert!((snap2.cards[0].remaining_secs - 13.0).abs() < 0.05);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_8_zero_reset_clears_unclosed_prior_rdps_so_reanchor_never_merges_pulls() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("bug8_zero_reset_unclosed_rdps");
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.rdps = SimpleRdpsStream::new(Arc::clone(&engine.domain), None);
        engine.rdps.set_initial_schema_preset(Some(10487));
        engine.capture_live = true;

        let s1 = ActorId(0xE801);
        let boss = ActorId(0x9801);
        let p1 = ActorId(0x3801);
        let healer = ActorId(0x3802);
        let ctx = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(262),
            dungeon_game_id: Some(603),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(117000001),
                custom_value_id: None,
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let mk_row = |id: ActorId, damage: f64| ActorStatisticRow {
            id_hash: id,
            damage,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // 1. Pull 1 opens via mid-fight fallback (NO BossBattleState(false) ever arrives -> rdps.current remains unclosed!)
        let mut ev_lin = mk_buff_ev(
            "apply_candidate",
            p1,
            "inst_lin_pull1",
            1058032,
            Some(150.0),
            Some(100.0),
            None,
        );
        ev_lin.source_actor_hash = Some(healer);
        let mut pull1 = DecodedRpcOutput::default();
        pull1.encounter_events.push(EncounterEvent::Identity(ctx.clone()));
        pull1.monitor_events.push(MonitorControlEvent::Buff(ev_lin));
        pull1.damage_events.push(DamageHitEvent {
            source_actor_hash: p1,
            target_actor_hash: boss,
            amount: 1_000_000.0,
            hurt: 1_000_000.0,
            raw_skill_id: Some(20802001),
            raw_calcpoint_id: Some(2080200101),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        });
        pull1.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 158,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![mk_row(p1, 1_000_000.0), mk_row(healer, 0.0)],
        }));
        engine.ingest_decoded(1, 10_000, "2026-12-25T12:00:10.000Z", pull1);
        assert!(engine.rdps.has_active_encounter());
        assert!(
            engine
                .last_rdps_snapshot
                .as_ref()
                .unwrap()
                .actors
                .iter()
                .find(|a| a.id == p1)
                .unwrap()
                .external_gain
                > 0.0
        );

        // 2. Pull 2 begins with a 0-damage reset StatisticRpc (still NO BossBattleState(false)!)
        let mut zero_reset = DecodedRpcOutput::default();
        zero_reset
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 0.0), mk_row(healer, 0.0)],
            }));
        engine.ingest_decoded(2, 30_000, "2026-12-25T12:00:30.000Z", zero_reset);
        assert!(engine.last_rdps_snapshot.is_none());
        assert!(!engine.rdps.has_active_encounter());
        assert!(!engine.rdps.has_encounter_for(158));

        // 3. Unbuffed Pull 2 opener (150k) arrives right before BossBattleState(true)
        let mut pull2_early = DecodedRpcOutput::default();
        pull2_early.damage_events.push(DamageHitEvent {
            source_actor_hash: p1,
            target_actor_hash: boss,
            amount: 150_000.0,
            hurt: 150_000.0,
            raw_skill_id: Some(20802001),
            raw_calcpoint_id: Some(2080200101),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        });
        pull2_early
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(p1, 150_000.0)],
            }));
        engine.ingest_decoded(3, 50_000, "2026-12-25T12:00:50.000Z", pull2_early);

        let mut pull2_bbs = DecodedRpcOutput::default();
        pull2_bbs
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: s1,
                context: ctx,
            });
        engine.ingest_decoded(4, 50_060, "2026-12-25T12:00:50.060Z", pull2_bbs);

        let snap2 = engine.last_rdps_snapshot.as_ref().expect("pull 2 rdps");
        assert_eq!(snap2.actors.len(), 1);
        assert!((snap2.actors[0].damage - 150_000.0).abs() < 1e-6);
        assert!(snap2.actors[0].external_gain.abs() < 1e-6);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug_19_battle_json_emits_upstream_liupai_schema_and_transport_gaps() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("bug19_battle_json_liupai_gaps");
        let cap_dir = tmp.join("session_bug19").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());
        let hd_gd =
            GameDataIdentity::from_live_manifest(Some(RDPS_20261225_MANIFEST_SHA256.to_string()));
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.rdps = SimpleRdpsStream::with_game_data_identity(Arc::clone(&engine.domain), hd_gd);
        engine.rdps.set_initial_schema_preset(Some(10487));
        engine.capture_live = true;

        let space = ActorId(0x9190);
        let boss = ActorId(0x9191);
        let p1 = ActorId(0x9192);
        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(284),
            dungeon_game_id: Some(623),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800014),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        // 1. Start fight
        let mut pull = DecodedRpcOutput::default();
        pull.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: space,
            context: ctx.clone(),
        });
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull);

        // 2. Mid-fight TransportGap occurs -> must increment active_battle_ledger.transport_gaps!
        engine.handle_capture_event(CaptureServiceEvent::TransportGap {
            bytes: 512,
            observed_at_ms: 15_000,
        });

        // 3. Resync & deal damage with 20802 (苍江忽渺 -> 2026-12-25 Liupai 16 裂石·霄, channel B)
        let mut combat = DecodedRpcOutput::default();
        combat.encounter_events.push(EncounterEvent::Identity(ctx.clone()));
        combat.damage_events.push(DamageHitEvent {
            source_actor_hash: p1,
            target_actor_hash: boss,
            amount: 5_000_000.0,
            hurt: 5_000_000.0,
            raw_skill_id: Some(20802001),
            raw_calcpoint_id: Some(2080200101),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        });
        combat.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 157,
            stat_type: 1,
            time_cost_seconds: 12.5,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 5_000_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(2, 22_500, "2026-12-25T10:00:22.500Z", combat);

        // 4. End fight -> verify battle.json clock.transportGaps, attribution.coverage.transportGaps,
        //    and upstream Liupai object for 20802 (裂石·霄)
        let mut end = DecodedRpcOutput::default();
        end.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: space,
            context: ctx,
        });
        engine.ingest_decoded(3, 25_000, "2026-12-25T10:00:25.000Z", end);
        let _ = engine.ledger.close();

        let battle_doc: Value = serde_json::from_slice(
            &fs::read(cap_dir.join("battles/sess-hd-20261225-001/battle.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            battle_doc.pointer("/clock/transportGaps").and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            battle_doc
                .pointer("/attribution/coverage/transportGaps")
                .and_then(Value::as_u64),
            Some(1)
        );
        let p1_school = battle_doc
            .pointer(&format!(
                "/attribution/coverage/encounterSchools/{}",
                p1.to_hex_16()
            ))
            .expect("p1 encounterSchool");
        assert_eq!(p1_school.get("liupaiId").and_then(Value::as_u64), Some(16));
        assert_eq!(
            p1_school.get("liupaiName").and_then(Value::as_str),
            Some("裂石·霄")
        );
        assert_eq!(p1_school.get("channel").and_then(Value::as_str), Some("B"));
        assert_eq!(
            p1_school.get("attributeName").and_then(Value::as_str),
            Some("裂石")
        );
        assert_eq!(
            p1_school.get("basis").and_then(Value::as_str),
            Some("fixed-encounter-school")
        );
        assert_eq!(p1_school.get("kungfuIds"), Some(&json!([20802])));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn app_1_persists_encounter_identity_and_refreshes_active_battle_ledger_identity_context() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, LiveStatisticPayload};
        use yysls_proto::schema_dict::DecoderProof;
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("app1_identity_persist_refresh");
        let cap_dir = tmp.join("session_app1").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());
        engine.session_meta = Some(mk_hd_20261225_session_meta());

        let space = ActorId(0xA100);
        let boss1 = ActorId(0xA101);
        let boss2 = ActorId(0xA102);
        let p1 = ActorId(0xA103);
        let proof = DecoderProof {
            payload: "{\"format\":1,\"preset\":10487}".to_string(),
            signature: "sig-ed25519".to_string(),
        };

        // 1. Pull starts before NPCs have spawned into SpaceData (`npcs = []`)
        let empty_ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(284),
            dungeon_game_id: Some(623),
            npcs: Vec::new(),
            preset: 10487,
            decoder_proof: None,
        };
        let mut pull = DecodedRpcOutput::default();
        pull.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: space,
            context: empty_ctx,
        });
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull);
        assert!(
            engine
                .active_battle_ledger
                .as_ref()
                .unwrap()
                .identity_ctx
                .as_ref()
                .unwrap()
                .npcs
                .is_empty()
        );

        // 2. Sentinel space_hash == ActorId(0) must NOT write a sentinel encounter-identity row
        let npc1 = NpcIdentityRow {
            actor_hash: boss1,
            entity_class: "Npc".to_string(),
            npc_template_no: Some(22800014),
            custom_value_id: None,
            serial_id: Some(1),
            dungeon_serial_id: 1,
        };
        let mut sentinel_id = DecodedRpcOutput::default();
        sentinel_id
            .encounter_events
            .push(EncounterEvent::Identity(EncounterIdentityContext {
                space_hash: ActorId(0),
                dungeon_sid: None,
                dungeon_game_id: None,
                npcs: vec![npc1.clone()],
                preset: 10487,
                decoder_proof: None,
            }));
        engine.ingest_decoded(2, 10_500, "2026-12-25T10:00:10.500Z", sentinel_id);

        // 3. Same-space EncounterEvent::Identity arrives mid-fight with non-zero space_hash + proof
        let mid_ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(284),
            dungeon_game_id: Some(623),
            npcs: vec![npc1.clone()],
            preset: 10487,
            decoder_proof: Some(proof),
        };
        let mut mid_out = DecodedRpcOutput::default();
        mid_out
            .encounter_events
            .push(EncounterEvent::Identity(mid_ctx));
        mid_out
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 157,
                stat_type: 1,
                time_cost_seconds: 12.0,
                actors: vec![ActorStatisticRow {
                    id_hash: p1,
                    damage: 4_200_000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                }],
            }));
        engine.ingest_decoded(3, 12_000, "2026-12-25T10:00:12.000Z", mid_out);

        assert_eq!(
            engine
                .active_battle_ledger
                .as_ref()
                .unwrap()
                .identity_ctx
                .as_ref()
                .unwrap()
                .npcs
                .len(),
            1
        );

        // 4. Phase-2 / peer NPC arrives in same-space BossBattleState(false) right at fight end
        let npc2 = NpcIdentityRow {
            actor_hash: boss2,
            entity_class: "Npc".to_string(),
            npc_template_no: Some(22800015),
            custom_value_id: None,
            serial_id: Some(2),
            dungeon_serial_id: 2,
        };
        let end_ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(284),
            dungeon_game_id: Some(623),
            npcs: vec![npc1, npc2],
            preset: 10487,
            decoder_proof: None,
        };
        let mut end_out = DecodedRpcOutput::default();
        end_out
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: false,
                initial: false,
                previous_active: Some(true),
                state_changed: true,
                space_hash: space,
                context: end_ctx,
            });
        engine.ingest_decoded(4, 22_000, "2026-12-25T10:00:22.000Z", end_out);
        let _ = engine.ledger.close();

        // Verify encounter-events.jsonl has the exact non-zero encounter-identity row (and no sentinel row)
        let enc_rows: Vec<Value> = fs::read_to_string(cap_dir.join("encounter-events.jsonl"))
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let id_rows: Vec<&Value> = enc_rows
            .iter()
            .filter(|r| r.get("kind").and_then(Value::as_str) == Some("encounter-identity"))
            .collect();
        assert_eq!(id_rows.len(), 1);
        assert_eq!(
            id_rows[0].get("spaceHash").and_then(Value::as_str),
            Some(space.to_hex_16().as_str())
        );
        assert_eq!(
            id_rows[0]
                .get("transportRecordOrdinal")
                .and_then(Value::as_u64),
            Some(3)
        );
        assert_eq!(id_rows[0].get("dungeonSid").and_then(Value::as_i64), Some(284));
        assert_eq!(
            id_rows[0].get("dungeonGameId").and_then(Value::as_i64),
            Some(623)
        );
        assert_eq!(id_rows[0].get("preset").and_then(Value::as_u64), Some(10487));
        assert_eq!(id_rows[0].get("nameSource"), Some(&Value::Null));
        assert_eq!(
            id_rows[0]
                .pointer("/decoderProof/signature")
                .and_then(Value::as_str),
            Some("sig-ed25519")
        );

        // Verify battle.json received the refreshed identityContext (both NPCs) before freeze_open_fight
        let battle_doc: Value = serde_json::from_slice(
            &fs::read(cap_dir.join("battles/sess-hd-20261225-001/battle.json")).unwrap(),
        )
        .unwrap();
        let persisted_npcs = battle_doc
            .pointer("/clock/identityContext/npcs")
            .and_then(Value::as_array)
            .expect("battle.json identityContext.npcs");
        assert_eq!(persisted_npcs.len(), 2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn app_2_monitor_bag_snapshot_preserves_remaining_timers_and_initial_snapshot_never_fabricates_expiry() {
        let (mut engine, tmp) = new_test_engine("app2_bag_snapshot_priors");
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        let self_actor = ActorId(0xA201);
        engine.pin_self_actor(self_actor);
        engine.set_monitor_selection(vec![
            MonitorTargetItem {
                key: "group:shuogu".to_string(),
                target: "self".to_string(),
                own_only: None,
            },
            MonitorTargetItem {
                key: "1870156".to_string(),
                target: "self".to_string(),
                own_only: None,
            },
        ]);

        // 1. Apply 烁鼓 (200228, 15.0s) and 血祭 (1870156, 18.0s, resource_change_success=true) at t=10_000
        let ev_shuogu = mk_buff_ev(
            "apply_candidate",
            self_actor,
            "inst_sg",
            200228,
            Some(150.0),
            Some(500.0),
            None,
        );
        let ev_xueji = mk_buff_ev(
            "apply_candidate",
            self_actor,
            "inst_xj",
            1870156,
            Some(180.0),
            Some(500.0),
            Some(true),
        );
        let mut apply_out = DecodedRpcOutput::default();
        apply_out
            .monitor_events
            .push(MonitorControlEvent::Buff(ev_shuogu));
        apply_out
            .monitor_events
            .push(MonitorControlEvent::Buff(ev_xueji));
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", apply_out);

        // 2. At t=22_500 (2.5s left on 烁鼓, 5.5s left on 血祭): nested buffs_data + ac_buffs/oc_buffs
        // bag_snapshot invalidations followed by oper=11 apply_candidate AND oper=49 snapshot with unchanged clocks!
        let snap_shuogu_op11 = mk_buff_ev(
            "apply_candidate",
            self_actor,
            "inst_sg",
            200228,
            Some(150.0),
            Some(500.0),
            None,
        );
        let mut snap_xueji_op49 = mk_buff_ev(
            "snapshot",
            self_actor,
            "inst_xj",
            1870156,
            Some(180.0),
            Some(500.0),
            None,
        );
        snap_xueji_op49.start_ts_changed = Some(true);

        let mut bag_snap_out = DecodedRpcOutput::default();
        bag_snap_out
            .monitor_events
            .push(MonitorControlEvent::Invalidate {
                target_actor_hash: Some(self_actor),
                bag: None,
                reason: "bag_snapshot".to_string(),
            });
        bag_snap_out
            .monitor_events
            .push(MonitorControlEvent::Invalidate {
                target_actor_hash: Some(self_actor),
                bag: Some("ac_buffs".to_string()),
                reason: "bag_snapshot".to_string(),
            });
        bag_snap_out
            .monitor_events
            .push(MonitorControlEvent::Invalidate {
                target_actor_hash: Some(self_actor),
                bag: Some("oc_buffs".to_string()),
                reason: "bag_snapshot".to_string(),
            });
        bag_snap_out
            .monitor_events
            .push(MonitorControlEvent::Buff(snap_shuogu_op11));
        bag_snap_out
            .monitor_events
            .push(MonitorControlEvent::Buff(snap_xueji_op49));
        engine.ingest_decoded(2, 22_500, "2026-12-25T10:00:22.500Z", bag_snap_out);

        let hud = engine.snapshot_buffs(22_500);
        assert_eq!(hud.cards.len(), 2);
        let sg_card = hud.cards.iter().find(|c| c.title == "烁鼓").unwrap();
        assert!(sg_card.remaining_known);
        assert!((sg_card.remaining_secs - 2.5).abs() < 0.05);
        let xj_card = hud.cards.iter().find(|c| c.title == "血祭").unwrap();
        assert!(xj_card.remaining_known);
        assert!((xj_card.remaining_secs - 5.5).abs() < 0.05);

        // 3. Initial AOI snapshot buff (`prior.is_none()`, `kind == "snapshot"`) must NOT fabricate full timer!
        engine.live_buffs.clear();
        engine.monitor_snapshot_priors.clear();
        let mut init_snap = mk_buff_ev(
            "snapshot",
            self_actor,
            "inst_unseen_snap",
            200228,
            Some(150.0),
            Some(900.0),
            None,
        );
        init_snap.start_ts_changed = Some(true);
        let mut init_out = DecodedRpcOutput::default();
        init_out
            .monitor_events
            .push(MonitorControlEvent::Buff(init_snap));
        engine.ingest_decoded(3, 30_000, "2026-12-25T10:00:30.000Z", init_out);

        assert!(!engine.has_active_countdowns(30_000));
        let untimed_hud = engine.snapshot_buffs(30_000);
        assert_eq!(untimed_hud.cards.len(), 1);
        assert!(!untimed_hud.cards[0].remaining_known);

        // 4. Non-bag_snapshot invalidation clears stashed priors
        engine.observe_monitor_buff(
            &mk_buff_ev(
                "apply_candidate",
                self_actor,
                "inst_clear_test",
                200228,
                Some(150.0),
                Some(950.0),
                None,
            ),
            40_000,
        );
        let mut clear_out = DecodedRpcOutput::default();
        clear_out
            .monitor_events
            .push(MonitorControlEvent::Invalidate {
                target_actor_hash: Some(self_actor),
                bag: Some("ac_buffs".to_string()),
                reason: "bag_snapshot".to_string(),
            });
        clear_out
            .monitor_events
            .push(MonitorControlEvent::Invalidate {
                target_actor_hash: Some(self_actor),
                bag: Some("ac_buffs".to_string()),
                reason: "bag_clear".to_string(),
            });
        clear_out.monitor_events.push(MonitorControlEvent::Buff(mk_buff_ev(
            "snapshot",
            self_actor,
            "inst_clear_test",
            200228,
            Some(150.0),
            Some(950.0),
            None,
        )));
        engine.ingest_decoded(4, 45_000, "2026-12-25T10:00:45.000Z", clear_out);
        let after_clear_hud = engine.snapshot_buffs(45_000);
        assert_eq!(after_clear_hud.cards.len(), 1);
        assert!(!after_clear_hud.cards[0].remaining_known);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn app_3_new_pull_exceeding_ended_pull_damage_resets_cleanly_without_dropping_packets() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("app3_non_regressing_new_pull");
        engine.session_meta = Some(mk_hd_20261225_session_meta());
        engine.capture_live = true;

        let s1 = ActorId(0xA301);
        let boss = ActorId(0xA302);
        let p1 = ActorId(0xA303);
        let ctx = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(286),
            dungeon_game_id: Some(623),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(18500041),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let mk_row = |dmg: f64| ActorStatisticRow {
            id_hash: p1,
            damage: dmg,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // 1. Pull 1 starts and wipes early at 80k damage
        let mut pull1 = DecodedRpcOutput::default();
        pull1.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s1,
            context: ctx.clone(),
        });
        pull1.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 158,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![mk_row(80_000.0)],
        }));
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull1);

        let mut wipe1 = DecodedRpcOutput::default();
        wipe1.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: s1,
            context: ctx.clone(),
        });
        engine.ingest_decoded(2, 15_000, "2026-12-25T10:00:15.000Z", wipe1);
        assert!(!engine.battle_active);
        assert_eq!(engine.archived_fights.len(), 1);

        // 2. Stale carry-over heartbeat (80k unchanged) past grace IS dropped
        let mut stale_tick = DecodedRpcOutput::default();
        stale_tick
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(80_000.0)],
            }));
        engine.ingest_decoded(3, 20_000, "2026-12-25T10:00:20.000Z", stale_tick);
        assert!(engine.combat.current.as_ref().unwrap().finalized);
        assert!(engine.combat.history.is_empty());

        // 3. Pull 2 early-pull opener arrives 50ms BEFORE BossBattleState(true) with 150k > 80k!
        let mut pull2_early = DecodedRpcOutput::default();
        pull2_early
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(150_000.0)],
            }));
        engine.ingest_decoded(4, 25_000, "2026-12-25T10:00:25.000Z", pull2_early);

        assert_eq!(engine.combat.history.len(), 1);
        let cur2 = engine.combat.current.as_ref().expect("clean Pull 2 started");
        assert!(!cur2.finalized);
        assert_eq!(cur2.first_observed_ms, 25_000);
        assert!((cur2.actors[&p1].damage - 150_000.0).abs() < 1e-6);

        let mut pull2_bbs = DecodedRpcOutput::default();
        pull2_bbs
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: s1,
                context: ctx.clone(),
            });
        engine.ingest_decoded(5, 25_050, "2026-12-25T10:00:25.050Z", pull2_bbs);
        assert_eq!(
            engine
                .combat
                .current
                .as_ref()
                .unwrap()
                .clock
                .as_ref()
                .unwrap()
                .start_ms,
            25_050
        );

        // 4. Pull 2 ends at 150k, then Pull 3 runs WITHOUT BossBattleState(true) at 300k -> 500k
        let mut wipe2 = DecodedRpcOutput::default();
        wipe2.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: s1,
            context: ctx,
        });
        engine.ingest_decoded(6, 30_050, "2026-12-25T10:00:30.050Z", wipe2);

        let mut pull3_t1 = DecodedRpcOutput::default();
        pull3_t1
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(300_000.0)],
            }));
        engine.ingest_decoded(7, 40_000, "2026-12-25T10:00:40.000Z", pull3_t1);

        let mut pull3_t2 = DecodedRpcOutput::default();
        pull3_t2
            .statistics
            .push(StatisticRpc::Live(LiveStatisticPayload {
                npc_no: 158,
                stat_type: 1,
                time_cost_seconds: 0.0,
                actors: vec![mk_row(500_000.0)],
            }));
        engine.ingest_decoded(8, 45_000, "2026-12-25T10:00:45.000Z", pull3_t2);

        assert_eq!(engine.combat.history.len(), 2);
        let dps_snap = engine.snapshot_dps(45_000);
        let cur3 = dps_snap.current.expect("Pull 3 live snapshot");
        assert!((cur3.rows[0].total_damage - 500_000.0).abs() < 1e-6);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn app_4_buff_events_ledger_persists_skill_id_and_complete_fields() {
        let (mut engine, tmp) = new_test_engine("app4_buff_skill_complete");
        let cap_dir = tmp.join("session_app4").join("capture");
        fs::create_dir_all(&cap_dir).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());

        let actor = ActorId(0xA401);
        let mut full_ev = mk_buff_ev(
            "apply_candidate",
            actor,
            "inst_full",
            1058032,
            Some(150.0),
            Some(1000.0),
            None,
        );
        full_ev.skill_id = Some(20802001);
        full_ev.complete_fields = true;

        let mut partial_ev = mk_buff_ev(
            "field_patch",
            actor,
            "inst_partial",
            1058032,
            None,
            None,
            None,
        );
        partial_ev.skill_id = None;
        partial_ev.complete_fields = false;

        let mut out = DecodedRpcOutput::default();
        out.buff_events.push(full_ev);
        out.buff_events.push(partial_ev);
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", out);
        let _ = engine.ledger.close();

        let rows: Vec<Value> = fs::read_to_string(cap_dir.join("buff-events.jsonl"))
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get("skill_id").and_then(Value::as_i64), Some(20802001));
        assert_eq!(
            rows[0].get("completeFields").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(rows[1].get("skill_id"), Some(&Value::Null));
        assert_eq!(
            rows[1].get("completeFields").and_then(Value::as_bool),
            Some(false)
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn app_5_pinned_self_actor_clears_across_sessions_and_conflict_never_guesses_unpinned_candidate() {
        let (mut engine, tmp) = new_test_engine("app5_identity_conflict_pin");
        let char_a = ActorId(0xA501);
        let char_b = ActorId(0xA502);
        let char_c = ActorId(0xA503);
        engine.set_monitor_selection(vec![MonitorTargetItem {
            key: "group:shuogu".to_string(),
            target: "self".to_string(),
            own_only: None,
        }]);

        // 1. Two candidates in Session 1 -> identity_conflict == true; unpinned active_self_actor MUST be None!
        let mut out1 = DecodedRpcOutput::default();
        out1.monitor_events.push(MonitorControlEvent::Identity {
            target_actor_hash: char_a,
            identity_basis: "buffs_data.oc_buffs".to_string(),
        });
        out1.monitor_events.push(MonitorControlEvent::Identity {
            target_actor_hash: char_b,
            identity_basis: "buffs_data.oc_buffs".to_string(),
        });
        out1.monitor_events.push(MonitorControlEvent::Buff(mk_buff_ev(
            "apply_candidate",
            char_a,
            "inst_a",
            200228,
            Some(150.0),
            Some(100.0),
            None,
        )));
        out1.monitor_events.push(MonitorControlEvent::Buff(mk_buff_ev(
            "apply_candidate",
            char_b,
            "inst_b",
            200228,
            Some(120.0),
            Some(100.0),
            None,
        )));
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", out1);

        let unpinned = engine.snapshot_buffs(10_000);
        assert!(unpinned.identity_conflict);
        assert_eq!(unpinned.active_self_actor, None);
        assert_eq!(unpinned.pinned_self_actor, None);
        assert!(unpinned.cards.is_empty());

        // 2. User pins char_b -> char_b's buff appears; user unpins -> back to None
        engine.set_pinned_self_actor(Some(char_b));
        let pinned_b = engine.snapshot_buffs(10_000);
        assert_eq!(pinned_b.active_self_actor, Some(char_b));
        assert_eq!(pinned_b.pinned_self_actor, Some(char_b));
        assert_eq!(pinned_b.cards.len(), 1);
        assert!((pinned_b.cards[0].remaining_secs - 12.0).abs() < 0.05);

        engine.set_pinned_self_actor(None);
        assert_eq!(engine.snapshot_buffs(10_000).active_self_actor, None);

        // 3. Re-pin char_a, then rotate into Session 2 where char_c is sole candidate -> pin cleared!
        engine.pin_self_actor(char_a);
        engine.handle_capture_event(CaptureServiceEvent::SessionStarted(
            mk_hd_20261225_session_meta(),
        ));
        let rotated_dir = engine
            .session_capture_dir
            .as_ref()
            .and_then(|d| d.parent().map(Path::to_path_buf));
        assert_eq!(engine.pinned_self_actor, None);

        let mut out2 = DecodedRpcOutput::default();
        out2.monitor_events.push(MonitorControlEvent::Identity {
            target_actor_hash: char_c,
            identity_basis: "buffs_data.oc_buffs".to_string(),
        });
        engine.ingest_decoded(1, 20_000, "2026-12-25T10:00:20.000Z", out2);
        let sess2 = engine.snapshot_buffs(20_000);
        assert!(!sess2.identity_conflict);
        assert_eq!(sess2.pinned_self_actor, None);
        assert_eq!(sess2.active_self_actor, Some(char_c));

        // 4. SessionEnded also clears pinned_self_actor and candidates
        engine.pin_self_actor(char_c);
        engine.handle_capture_event(CaptureServiceEvent::SessionEnded {
            reason: "logout".to_string(),
        });
        assert_eq!(engine.pinned_self_actor, None);
        assert!(engine.self_actor_candidates.is_empty());

        if let Some(d) = rotated_dir {
            let _ = fs::remove_dir_all(d);
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn app_6_boss_hp_hides_defeated_boss_and_qi_countdown_handles_zero_stack_ext_and_clears_on_gap() {
        use yysls_proto::msgpack_rpc::DamageHitEvent;
        use yysls_proto::streams::{AttributeEvent, NpcIdentityRow};

        let (mut engine, tmp) = new_test_engine("app6_boss_hp_qi_lifecycle");
        engine.session_meta = Some(mk_hd_20261225_session_meta());

        let space = ActorId(0xA600);
        let boss = ActorId(0xA601);
        let add = ActorId(0xA602);
        let p1 = ActorId(0xA603);
        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(284),
            dungeon_game_id: Some(623),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800014),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let mk_attr = |actor: ActorId, name: &str, val: f64| AttributeEvent {
            target_actor_hash: Some(actor),
            target_class: Some("Npc".to_string()),
            attribute: Some(name.to_string()),
            initial: false,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(val),
            reason: None,
        };

        // 1. Start fight with Boss alive, Qi exhausted, secondary add, and yellow shield
        let mut pull = DecodedRpcOutput::default();
        pull.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: space,
            context: ctx.clone(),
        });
        pull.attribute_events
            .push(mk_attr(boss, "HP_MAX", 50_000_000.0));
        pull.attribute_events
            .push(mk_attr(boss, "HP", 30_000_000.0));
        pull.attribute_events
            .push(mk_attr(boss, "SELF_HP_SHIELD", 2_000_000.0));
        pull.dynamic_npc_spawns.push(NpcIdentityRow {
            actor_hash: add,
            entity_class: "Npc".to_string(),
            npc_template_no: Some(8880001),
            custom_value_id: None,
            serial_id: Some(9),
            dungeon_serial_id: -1,
        });
        pull.attribute_events
            .push(mk_attr(add, "HP_MAX", 1_000_000.0));
        pull.attribute_events.push(mk_attr(add, "HP", 800_000.0));
        pull.damage_events.push(DamageHitEvent {
            source_actor_hash: p1,
            target_actor_hash: add,
            amount: 200_000.0,
            hurt: 200_000.0,
            raw_skill_id: None,
            raw_calcpoint_id: None,
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        });
        pull.encounter_events.push(EncounterEvent::TargetQiState {
            target_actor_hash: boss,
            current_qi: Some(0.0),
            weak: Some(true),
            initial: false,
        });
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull);

        // 2. 0-stack 200172 (charge_level = Some(0)) must keep 10.0s base countdown alive (0 extra),
        // while negative or > max_stacks marks unknown!
        let mut ext_zero = mk_buff_ev(
            "apply_candidate",
            boss,
            "inst_qi_ext",
            200172,
            Some(100.0),
            Some(100.0),
            None,
        );
        ext_zero.charge_level = Some(0);
        let mut zero_out = DecodedRpcOutput::default();
        zero_out
            .monitor_events
            .push(MonitorControlEvent::Buff(ext_zero));
        engine.ingest_decoded(2, 11_000, "2026-12-25T10:00:11.000Z", zero_out);

        let snap_zero = engine.snapshot_boss_hp(11_000);
        assert!(snap_zero.has_live_boss);
        assert!(snap_zero.qi_weak);
        assert!((snap_zero.qi_extra_secs - 0.0).abs() < 1e-4);
        assert!((snap_zero.qi_remaining_secs - 9.0).abs() < 0.15);
        assert_eq!(snap_zero.secondary_bars.len(), 1);

        let mut ext_neg = mk_buff_ev(
            "update",
            boss,
            "inst_qi_ext",
            200172,
            Some(100.0),
            Some(100.0),
            None,
        );
        ext_neg.charge_level = Some(-1);
        let mut neg_out = DecodedRpcOutput::default();
        neg_out
            .monitor_events
            .push(MonitorControlEvent::Buff(ext_neg));
        engine.ingest_decoded(3, 11_500, "2026-12-25T10:00:11.500Z", neg_out);
        assert!(!engine.snapshot_boss_hp(11_500).qi_weak);

        // 3. TransportGap clears actor_hp, dynamic_npcs, actor_dmg_received, and boss_qi
        engine.handle_capture_event(CaptureServiceEvent::TransportGap {
            bytes: 256,
            observed_at_ms: 12_000,
        });
        assert!(engine.actor_hp.is_empty());
        assert!(engine.dynamic_npcs.is_empty());
        assert!(engine.actor_dmg_received.is_empty());
        assert!(engine.boss_qi.is_empty());
        assert!(!engine.snapshot_boss_hp(12_000).has_live_boss);

        // 4. Boss reaches 0.0 HP mid-气竭: while battle_active == true, 0% HP bar shows without qi_weak;
        // once BossBattleState(false) or DungeonCompleted arrives, dead boss bar disappears completely!
        let mut post_gap = DecodedRpcOutput::default();
        post_gap
            .attribute_events
            .push(mk_attr(boss, "HP_MAX", 50_000_000.0));
        post_gap.attribute_events.push(mk_attr(boss, "HP", 0.0));
        post_gap.encounter_events.push(EncounterEvent::TargetQiState {
            target_actor_hash: boss,
            current_qi: Some(0.0),
            weak: Some(true),
            initial: false,
        });
        engine.ingest_decoded(4, 13_000, "2026-12-25T10:00:13.000Z", post_gap);
        let kill_moment = engine.snapshot_boss_hp(13_000);
        assert!(kill_moment.has_live_boss);
        assert!(!kill_moment.qi_weak);

        let mut bbs_end = DecodedRpcOutput::default();
        bbs_end
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: false,
                initial: false,
                previous_active: Some(true),
                state_changed: true,
                space_hash: space,
                context: ctx.clone(),
            });
        engine.ingest_decoded(5, 13_200, "2026-12-25T10:00:13.200Z", bbs_end);
        assert!(engine.boss_qi.is_empty());
        assert!(!engine.snapshot_boss_hp(13_200).has_live_boss);

        // 5. DungeonCompleted hides Boss HP even if last observed HP was > 0, and resets on next pull
        let mut revive = DecodedRpcOutput::default();
        revive
            .attribute_events
            .push(mk_attr(boss, "HP", 10_000_000.0));
        revive
            .encounter_events
            .push(EncounterEvent::DungeonCompleted {
                space_hash: space,
                context: ctx.clone(),
            });
        engine.ingest_decoded(6, 14_000, "2026-12-25T10:00:14.000Z", revive);
        assert!(engine.dungeon_completed);
        assert!(!engine.battle_active);
        assert!(!engine.snapshot_boss_hp(14_000).has_live_boss);

        let mut next_pull = DecodedRpcOutput::default();
        next_pull
            .encounter_events
            .push(EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx,
            });
        engine.ingest_decoded(7, 20_000, "2026-12-25T10:00:20.000Z", next_pull);
        assert!(!engine.dungeon_completed);
        assert!(engine.snapshot_boss_hp(20_000).has_live_boss);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn app_7_closes_per_battle_ledger_handles_on_rollover_and_clears_rdps_on_identity_space_change() {
        use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent, LiveStatisticPayload};
        use yysls_proto::streams::NpcIdentityRow;

        let (mut engine, tmp) = new_test_engine("app7_handle_close_and_rdps_clear");
        let cap_dir = tmp.join("session_app7").join("capture");
        fs::create_dir_all(cap_dir.join("battles")).unwrap();
        engine.session_capture_dir = Some(cap_dir.clone());
        engine.session_meta = Some(mk_hd_20261225_session_meta());

        let s1 = ActorId(0xA701);
        let s2 = ActorId(0xA702);
        let boss = ActorId(0xA703);
        let p1 = ActorId(0xA704);
        let ctx_s1 = EncounterIdentityContext {
            space_hash: s1,
            dungeon_sid: Some(284),
            dungeon_game_id: Some(623),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800014),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        // 1. Pull 1 opens, writes statistics/snapshots, and completes into last_finalized_battle
        let mut pull1 = DecodedRpcOutput::default();
        pull1.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s1,
            context: ctx_s1.clone(),
        });
        pull1.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 157,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 2_000_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", pull1);

        let mut end1 = DecodedRpcOutput::default();
        end1.encounter_events.push(EncounterEvent::BossBattleState {
            active: false,
            initial: false,
            previous_active: Some(true),
            state_changed: true,
            space_hash: s1,
            context: ctx_s1.clone(),
        });
        engine.ingest_decoded(2, 15_000, "2026-12-25T10:00:15.000Z", end1);

        // 2. Pull 2 starts (>3s later so not post-wipe bounce), rolling over last_finalized_battle -> closes Pull 1 handles!
        let mut pull2 = DecodedRpcOutput::default();
        pull2.encounter_events.push(EncounterEvent::BossBattleState {
            active: true,
            initial: false,
            previous_active: Some(false),
            state_changed: true,
            space_hash: s1,
            context: ctx_s1,
        });
        pull2.damage_events.push(DamageHitEvent {
            source_actor_hash: p1,
            target_actor_hash: boss,
            amount: 500_000.0,
            hurt: 500_000.0,
            raw_skill_id: Some(20802001),
            raw_calcpoint_id: Some(2080200101),
            strength: None,
            absorbed_heal: None,
            damage_flags: 0,
            behit_param: String::new(),
            sync_sub_index: None,
            envelope_method: 0,
        });
        pull2.statistics.push(StatisticRpc::Live(LiveStatisticPayload {
            npc_no: 157,
            stat_type: 1,
            time_cost_seconds: 0.0,
            actors: vec![ActorStatisticRow {
                id_hash: p1,
                damage: 500_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
        }));
        engine.ingest_decoded(3, 20_000, "2026-12-25T10:00:20.000Z", pull2);
        assert!(engine.rdps.has_active_encounter());
        assert!(engine.last_rdps_snapshot.is_some());

        // 3. Teleport out via EncounterEvent::Identity(S2) (interrupted fight: bl.end_iso.is_none()):
        // MUST close Pull 2 handles immediately AND clear active rDPS encounter + last_rdps_snapshot!
        let mut to_s2 = DecodedRpcOutput::default();
        to_s2
            .encounter_events
            .push(EncounterEvent::Identity(EncounterIdentityContext {
                space_hash: s2,
                dungeon_sid: None,
                dungeon_game_id: None,
                npcs: Vec::new(),
                preset: 10487,
                decoder_proof: None,
            }));
        engine.ingest_decoded(4, 25_000, "2026-12-25T10:00:25.000Z", to_s2);

        assert!(!engine.rdps.has_active_encounter());
        assert!(engine.last_rdps_snapshot.is_none());

        // Without calling `engine.ledger.close()`, all 4 per-battle files for Pull 1 & Pull 2 must
        // already be flushed & closed (verifiable on Windows via exclusive share_mode(0) open)!
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            for bkey in ["sess-hd-20261225-001", "sess-hd-20261225-002"] {
                for fname in ["statistics.jsonl", "snapshots.jsonl"] {
                    let p = cap_dir.join("battles").join(bkey).join(fname);
                    let exclusive = fs::OpenOptions::new()
                        .read(true)
                        .share_mode(0)
                        .open(&p);
                    assert!(
                        exclusive.is_ok(),
                        "expected closed handle for {}, got {:?}",
                        p.display(),
                        exclusive.err()
                    );
                }
            }
        }

        let _ = engine.ledger.close();
        let _ = fs::remove_dir_all(&tmp);
    }

    fn setup_boss_context(engine: &mut LiveOverlayEngine, space: ActorId, boss: ActorId) {
        use yysls_proto::streams::NpcIdentityRow;
        engine.current_context = Some(EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(286),
            dungeon_game_id: Some(623),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(18500041),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        });
        engine.actor_hp.insert(
            boss,
            ActorHpState {
                hp: Some(100_000_000.0),
                hp_max: Some(100_000_000.0),
                initial_hp: Some(100_000_000.0),
                spawn_seq: 1,
                is_avatar: false,
                shield_total: None,
                shield_self: None,
                shield_max: None,
            },
        );
        assert_eq!(
            engine.resolve_current_boss().map(|(_, main, _, _)| main),
            Some(boss)
        );
    }

    fn mk_boss_debuff_ev(
        kind: &str,
        boss: ActorId,
        source: Option<ActorId>,
        inst: &str,
        buff_no: u32,
        raw_duration: Option<f64>,
        raw_start_ts: Option<f64>,
    ) -> BuffEvent {
        let mut ev = mk_buff_ev(kind, boss, inst, buff_no, raw_duration, raw_start_ts, None);
        ev.target_class = Some("Npc".to_string());
        ev.source_actor_hash = source;
        ev
    }

    #[test]
    fn boss_own_debuff_smart_default_filters_to_self_and_toggle_switches_to_team() {
        let (mut engine, tmp) = new_test_engine("boss_own_zhigu");
        let space = ActorId(0xF100);
        let boss = ActorId(0xF101);
        let self_actor = ActorId(0xF102);
        let teammate = ActorId(0xF103);

        setup_boss_context(&mut engine, space, boss);
        engine.pin_self_actor(self_actor);

        // Legacy upstream entry without ownOnly -> smart default resolves 431307 (滞骨) to own_only=true
        engine.set_monitor_selection(vec![MonitorTargetItem {
            key: "431307".to_string(),
            target: "boss".to_string(),
            own_only: None,
        }]);
        assert!(engine.effective_boss_own_only(&engine.monitor_selection[0]));

        // Both teammate (longer 20s) and self (shorter 10s) apply 431307 on the same Boss
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                Some(teammate),
                "inst_tm_zhigu",
                431307,
                Some(200.0),
                Some(100.0),
            ),
            10_000,
        );
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                Some(self_actor),
                "inst_self_zhigu",
                431307,
                Some(100.0),
                Some(100.0),
            ),
            10_000,
        );

        // At t=12_000: must display ONLY self's 8.0s timer (NOT teammate's 18.0s!)
        let snap1 = engine.snapshot_buffs(12_000);
        assert_eq!(snap1.selection_own_only, vec![true]);
        assert_eq!(snap1.cards.len(), 1);
        assert!(snap1.cards[0].is_boss);
        assert!(snap1.cards[0].own_only);
        assert_eq!(snap1.cards[0].title, "滞骨");
        assert!((snap1.cards[0].remaining_secs - 8.0).abs() < 0.05);

        // Removing self's 431307 hides the card immediately even though teammate's is still active!
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "remove_candidate",
                boss,
                Some(self_actor),
                "inst_self_zhigu",
                431307,
                None,
                None,
            ),
            14_000,
        );
        assert!(engine.snapshot_buffs(14_000).cards.is_empty());

        // Re-apply self's 431307 for 5.0s -> expires at 20_000 while teammate's runs until 30_000
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                Some(self_actor),
                "inst_self_zhigu_2",
                431307,
                Some(50.0),
                Some(150.0),
            ),
            15_000,
        );
        let snap_mid = engine.snapshot_buffs(18_000);
        assert_eq!(snap_mid.cards.len(), 1);
        assert!((snap_mid.cards[0].remaining_secs - 2.0).abs() < 0.05);
        assert!(engine.snapshot_buffs(21_000).cards.is_empty());

        // Toggle 431307 -> own_only: Some(false) (全队): teammate's 9.0s timer appears immediately
        // and monitor-targets.json persists `"target": "boss"` + `"ownOnly": false`!
        engine.toggle_monitor_target_own_only("431307", "boss");
        assert_eq!(engine.monitor_selection[0].own_only, Some(false));
        let snap_team = engine.snapshot_buffs(21_000);
        assert_eq!(snap_team.selection_own_only, vec![false]);
        assert_eq!(snap_team.cards.len(), 1);
        assert!(snap_team.cards[0].is_boss);
        assert!(!snap_team.cards[0].own_only);
        assert!((snap_team.cards[0].remaining_secs - 9.0).abs() < 0.05);

        let persisted: Value =
            serde_json::from_str(&fs::read_to_string(tmp.join("monitor-targets.json")).unwrap())
                .unwrap();
        let first = &persisted["selection"][0];
        assert_eq!(first["key"], json!("431307"));
        assert_eq!(first["target"], json!("boss"));
        assert_eq!(first["ownOnly"], json!(false));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn team_shared_boss_debuffs_default_to_team_before_attach_and_can_toggle_to_own_only() {
        let (mut engine, tmp) = new_test_engine("boss_team_shared");
        let space = ActorId(0xF200);
        let boss = ActorId(0xF201);
        let self_actor = ActorId(0xF202);
        let teammate = ActorId(0xF203);

        // Even BEFORE any HD session attaches (ExplicitUnknown), both v48 (10245461 疏防)
        // and v49 (21000281 迷津, 404017 泉威, 10250136 幻鸣·固) team-shared Boss debuffs
        // must smart-default to own_only == false!
        assert!(!engine.is_current_hd());
        for team_key in ["10245461", "21000281", "404017", "10250136", "name:青衣魅"] {
            let item = MonitorTargetItem {
                key: team_key.to_string(),
                target: "boss".to_string(),
                own_only: None,
            };
            assert!(
                !engine.effective_boss_own_only(&item),
                "expected {team_key} to default to team-shared (own_only=false)"
            );
        }

        setup_boss_context(&mut engine, space, boss);
        engine.pin_self_actor(self_actor);
        engine.set_monitor_selection(vec![
            MonitorTargetItem {
                key: "10245461".to_string(),
                target: "boss".to_string(),
                own_only: None,
            },
            MonitorTargetItem {
                key: "21000281".to_string(),
                target: "boss".to_string(),
                own_only: None,
            },
        ]);

        // Teammate applies 疏防 (10245461, 12s) and 迷津 (21000281, 15s) on Boss
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                Some(teammate),
                "inst_tm_sf",
                10245461,
                Some(120.0),
                Some(100.0),
            ),
            10_000,
        );
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                Some(teammate),
                "inst_tm_mj",
                21000281,
                Some(150.0),
                Some(100.0),
            ),
            10_000,
        );

        let snap_team = engine.snapshot_buffs(12_000);
        assert_eq!(snap_team.selection_own_only, vec![false, false]);
        assert_eq!(snap_team.cards.len(), 2);
        assert!(snap_team.cards.iter().all(|c| c.is_boss && !c.own_only));

        // Toggling both to Some(true) filters out teammate's debuffs immediately
        engine.toggle_monitor_target_own_only("10245461", "boss");
        engine.toggle_monitor_target_own_only("21000281", "boss");
        let snap_own_empty = engine.snapshot_buffs(12_500);
        assert_eq!(snap_own_empty.selection_own_only, vec![true, true]);
        assert!(snap_own_empty.cards.is_empty());

        // Self applies 10245461 (8s at t=13_000) -> only self's 10245461 appears with own_only=true
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                Some(self_actor),
                "inst_self_sf",
                10245461,
                Some(80.0),
                Some(130.0),
            ),
            13_000,
        );
        let snap_self_sf = engine.snapshot_buffs(14_000);
        assert_eq!(snap_self_sf.cards.len(), 1);
        assert_eq!(snap_self_sf.cards[0].key, "boss:10245461");
        assert!(snap_self_sf.cards[0].own_only);
        assert!((snap_self_sf.cards[0].remaining_secs - 7.0).abs() < 0.05);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn observe_monitor_buff_preserves_prior_source_actor_on_partial_patch() {
        let (mut engine, tmp) = new_test_engine("boss_preserve_source");
        let space = ActorId(0xF300);
        let boss = ActorId(0xF301);
        let self_actor = ActorId(0xF302);

        setup_boss_context(&mut engine, space, boss);
        engine.pin_self_actor(self_actor);
        engine.set_monitor_selection(vec![MonitorTargetItem {
            key: "431307".to_string(),
            target: "boss".to_string(),
            own_only: None,
        }]);

        // Initial apply with source_actor_hash = Some(self_actor)
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                Some(self_actor),
                "inst_patch_src",
                431307,
                Some(100.0),
                Some(100.0),
            ),
            10_000,
        );

        // Partial field_patch omitting source_actor_hash (None) must preserve prior source_actor!
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "field_patch",
                boss,
                None,
                "inst_patch_src",
                431307,
                Some(100.0),
                Some(100.0),
            ),
            12_000,
        );
        let tracked = engine
            .live_buffs
            .get(&(boss, "ac_buffs".to_string(), "inst_patch_src".to_string()))
            .expect("tracked buff instance");
        assert_eq!(tracked.source_actor, Some(self_actor));

        let snap = engine.snapshot_buffs(12_000);
        assert_eq!(snap.cards.len(), 1);
        assert!(snap.cards[0].own_only);
        assert!((snap.cards[0].remaining_secs - 8.0).abs() < 0.05);

        // A brand-new instance with unknown source (None) must NOT match own_only=true
        engine.live_buffs.clear();
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                None,
                "inst_unknown_src",
                431307,
                Some(100.0),
                Some(200.0),
            ),
            13_000,
        );
        assert!(engine.snapshot_buffs(13_500).cards.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unpinned_identity_conflict_hides_own_only_boss_debuffs_without_leaking_teammates() {
        let (mut engine, tmp) = new_test_engine("boss_own_conflict");
        let space = ActorId(0xF400);
        let boss = ActorId(0xF401);
        let char_a = ActorId(0xF402);
        let char_b = ActorId(0xF403);

        setup_boss_context(&mut engine, space, boss);
        engine.set_monitor_selection(vec![
            MonitorTargetItem {
                key: "431307".to_string(),
                target: "boss".to_string(),
                own_only: None,
            },
            MonitorTargetItem {
                key: "10245461".to_string(),
                target: "boss".to_string(),
                own_only: None,
            },
        ]);

        // Two self candidates without a pin -> active_self == None
        let mut id_out = DecodedRpcOutput::default();
        id_out.monitor_events.push(MonitorControlEvent::Identity {
            target_actor_hash: char_a,
            identity_basis: "buffs_data.oc_buffs".to_string(),
        });
        id_out.monitor_events.push(MonitorControlEvent::Identity {
            target_actor_hash: char_b,
            identity_basis: "buffs_data.oc_buffs".to_string(),
        });
        engine.ingest_decoded(1, 10_000, "2026-12-25T10:00:10.000Z", id_out);

        // Apply 431307 from char_a AND from unknown source (None) plus team-shared 10245461
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                Some(char_a),
                "inst_zhigu_a",
                431307,
                Some(120.0),
                Some(100.0),
            ),
            10_000,
        );
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                None,
                "inst_zhigu_none",
                431307,
                Some(150.0),
                Some(100.0),
            ),
            10_000,
        );
        engine.observe_monitor_buff(
            &mk_boss_debuff_ev(
                "apply_candidate",
                boss,
                Some(char_a),
                "inst_sf_a",
                10245461,
                Some(120.0),
                Some(100.0),
            ),
            10_000,
        );

        // While unpinned: own_only 431307 MUST be hidden (even None != None), while team 10245461 stays visible!
        let unpinned = engine.snapshot_buffs(11_000);
        assert!(unpinned.identity_conflict);
        assert_eq!(unpinned.active_self_actor, None);
        assert_eq!(unpinned.cards.len(), 1);
        assert_eq!(unpinned.cards[0].key, "boss:10245461");
        assert!(!unpinned.cards[0].own_only);

        // Pinning char_a immediately unlocks char_a's own 431307 (11.0s, NOT unknown's 14.0s!)
        engine.set_pinned_self_actor(Some(char_a));
        let pinned_a = engine.snapshot_buffs(11_000);
        assert_eq!(pinned_a.cards.len(), 2);
        let zhigu_a = pinned_a
            .cards
            .iter()
            .find(|c| c.key == "boss:431307")
            .expect("char_a 431307 visible");
        assert!(zhigu_a.own_only);
        assert!((zhigu_a.remaining_secs - 11.0).abs() < 0.05);

        // Pinning char_b hides char_a's 431307 again
        engine.set_pinned_self_actor(Some(char_b));
        let pinned_b = engine.snapshot_buffs(11_000);
        assert_eq!(pinned_b.cards.len(), 1);
        assert_eq!(pinned_b.cards[0].key, "boss:10245461");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn monitor_targets_json_roundtrip_and_default_bengjie_is_self() {
        let (mut engine, tmp) = new_test_engine("monitor_targets_json");

        // 1. Fresh default selection maps group:bengjie to "self" (NOT "boss")
        let fresh_dir = tmp.join("fresh");
        fs::create_dir_all(&fresh_dir).unwrap();
        let defaults = read_monitor_selection(&fresh_dir);
        let bengjie = defaults
            .iter()
            .find(|m| m.key == "group:bengjie")
            .expect("default group:bengjie entry");
        assert_eq!(bengjie.target, "self");
        assert_eq!(bengjie.own_only, None);

        // 2. Upstream v0.5.11 JSON without ownOnly deserializes cleanly with own_only == None
        let legacy_json = json!({
            "schemaVersion": 3,
            "selection": [
                { "key": "431307", "target": "boss" },
                { "key": "10245461", "target": "boss" },
                { "key": "group:shuogu", "target": "self" }
            ]
        });
        fs::write(
            tmp.join("monitor-targets.json"),
            serde_json::to_string_pretty(&legacy_json).unwrap(),
        )
        .unwrap();
        let loaded_legacy = read_monitor_selection(&tmp);
        assert_eq!(loaded_legacy.len(), 3);
        assert!(loaded_legacy.iter().all(|m| m.own_only.is_none()));

        // 3. Roundtrip with None, Some(true), Some(false): None omits "ownOnly", target stays "self"|"boss"
        let mixed = vec![
            MonitorTargetItem {
                key: "431307".to_string(),
                target: "boss".to_string(),
                own_only: None,
            },
            MonitorTargetItem {
                key: "10245461".to_string(),
                target: "boss".to_string(),
                own_only: Some(true),
            },
            MonitorTargetItem {
                key: "21000281".to_string(),
                target: "boss".to_string(),
                own_only: Some(false),
            },
            MonitorTargetItem {
                key: "group:bengjie".to_string(),
                target: "self".to_string(),
                own_only: None,
            },
        ];
        save_monitor_selection(&tmp, &mixed).unwrap();
        let raw_doc: Value =
            serde_json::from_str(&fs::read_to_string(tmp.join("monitor-targets.json")).unwrap())
                .unwrap();
        let arr = raw_doc["selection"].as_array().unwrap();
        assert_eq!(arr[0].get("ownOnly"), None);
        assert_eq!(arr[0]["target"], json!("boss"));
        assert_eq!(arr[1]["ownOnly"], json!(true));
        assert_eq!(arr[1]["target"], json!("boss"));
        assert_eq!(arr[2]["ownOnly"], json!(false));
        assert_eq!(arr[2]["target"], json!("boss"));
        assert_eq!(arr[3].get("ownOnly"), None);
        assert_eq!(arr[3]["target"], json!("self"));
        assert_eq!(read_monitor_selection(&tmp), mixed);

        // 4. add_monitor_target updates existing (key, target) own_only in-place & normalizes self to None
        engine.set_monitor_selection(Vec::new());
        engine.add_monitor_target("431307".to_string(), "boss", Some(true));
        engine.add_monitor_target("431307".to_string(), "boss", Some(false));
        engine.add_monitor_target("group:bengjie".to_string(), "self", Some(true));
        assert_eq!(engine.monitor_selection.len(), 2);
        assert_eq!(engine.monitor_selection[0].own_only, Some(false));
        assert_eq!(engine.monitor_selection[1].target, "self");
        assert_eq!(engine.monitor_selection[1].own_only, None);

        let _ = fs::remove_dir_all(&tmp);
    }
}
