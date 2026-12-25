//! Local report preparser building compact `.parsed.yylogs` (`mode: "parsed-v1"`) packages.
//!
//! 1:1 Rust port of `resources/modules/parsing/local-report-preparser.cjs` with disk-spilled
//! bounded-memory section buffers (`<=256` items & `<=256 KiB` per JSONL chunk) and 6-way
//! ordinal-sorted historical rDPS replay.

use crate::battle_selection::{
    LoadedBattle, inspect_reader_battles, parse_identity_context, parse_iso_ms, resolve_battle_name,
};
use crate::yylogs_pack::{
    PARSED_META_FILE, PARSED_MODE, PackageBuildResult, REPORT_SCHEMA_VERSION, RecoveryWarning,
    SourceReader, YylogsPackageBuilder, assert_upload_eligible_manifest, strip_utf8_bom,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use yysls_domain::GameDataIdentity;
use yysls_domain::policy::{DomainContext, format_difficulty_name};
use yysls_domain::rdps_stream::{BuffInterval, SimpleRdpsStream};
use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent};
use yysls_proto::streams::{AttributeEvent, BuffEvent, EncounterEvent};
use yysls_types::ActorId;

const PRE_START_MS: i64 = 5_000;
const POST_END_MS: i64 = 1_500;
const SECTION_CHUNK_SIZE: usize = 256;
const MAX_SECTION_LINE_BYTES: usize = 256 * 1024;
const MAX_REPLAY_LINE_BYTES: usize = 8 * 1024 * 1024;

pub const SPILL_FIELDS: [&str; 8] = [
    "series",
    "attributionSeries",
    "hits",
    "heals",
    "buffRows",
    "qi",
    "resources",
    "attributes",
];

#[derive(Debug, Clone, Deserialize)]
pub struct ActivityLeadInsConfig {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "hitWindowMs")]
    pub hit_window_ms: i64,
    pub rules: Vec<ActivityRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActivityRule {
    pub id: String,
    #[serde(rename = "buffNo")]
    pub buff_no: u32,
    #[serde(rename = "sourceSkillId")]
    pub source_skill_id: i64,
    #[serde(rename = "hitSkillIds")]
    pub hit_skill_ids: Vec<i64>,
}

impl ActivityLeadInsConfig {
    pub fn load(resources_dir: &Path) -> Result<Self> {
        let p = resources_dir.join("config/activity-lead-ins.json");
        let bytes = fs::read(&p).with_context(|| format!("missing {}", p.display()))?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

#[derive(Debug, Clone, Serialize)]
struct ActivityPair {
    actor: String,
    #[serde(rename = "ruleId")]
    rule_id: String,
    #[serde(rename = "skillId")]
    skill_id: i64,
    #[serde(rename = "hitSkillIds")]
    hit_skill_ids: Vec<i64>,
    start: i64,
    end: i64,
    #[serde(rename = "startOrdinal")]
    start_ordinal: u64,
    #[serde(rename = "endOrdinal")]
    end_ordinal: u64,
    #[serde(rename = "durationSeconds")]
    duration_seconds: f64,
}

#[derive(Debug, Clone)]
struct OpenActivity {
    buff_no: u32,
    skill_id: i64,
    target_actor_hash: String,
    source_actor_hash: String,
    start_timestamp_seconds: f64,
    duration_seconds: f64,
    observed_ms: i64,
    ordinal: u64,
    rule_id: String,
    hit_skill_ids: Vec<i64>,
}

struct ActivityTracker {
    index: HashMap<(u32, i64), ActivityRule>,
    open: HashMap<String, OpenActivity>,
    pairs: Vec<ActivityPair>,
}

impl ActivityTracker {
    fn new(cfg: &ActivityLeadInsConfig) -> Self {
        let mut index = HashMap::new();
        for r in &cfg.rules {
            index.insert((r.buff_no, r.source_skill_id), r.clone());
        }
        Self {
            index,
            open: HashMap::new(),
            pairs: Vec::new(),
        }
    }

    fn observe(&mut self, r: &Value, resolved_target: Option<&str>) {
        let kind = r.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let inst = r
            .get("buffInstanceHash")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("");
        if kind.contains("clear")
            || kind.contains("aoi")
            || kind.contains("leave")
            || kind.contains("gap")
            || (kind == "unknown_operation" && inst.is_empty())
        {
            let actor = resolved_target.filter(|s| !s.is_empty()).or_else(|| {
                r.get("targetActorHash")
                    .or_else(|| r.get("actorHash"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            });
            self.open
                .retain(|_, v| actor.is_some_and(|a| v.target_actor_hash != a));
            return;
        }
        let target = resolved_target
            .filter(|s| !s.is_empty())
            .or_else(|| {
                r.get("targetActorHash")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("");
        let bag = r.get("bag").and_then(|v| v.as_str()).unwrap_or("");
        if kind == "unknown_operation" && bag.is_empty() {
            self.open.retain(|k, v| {
                !((target.is_empty() || v.target_actor_hash == target)
                    && k.rsplit_once(':').is_some_and(|(_, k_inst)| k_inst == inst))
            });
            return;
        }
        let key = format!("{target}:{bag}:{inst}");
        let ord = r.get("transportRecordOrdinal").and_then(|v| v.as_u64());

        if kind == "apply_candidate" {
            self.open.remove(&key);
            let Some(buff_no) = r.get("buffNo").and_then(|v| v.as_u64()).map(|n| n as u32) else {
                return;
            };
            let Some(skill_id) = r.get("skill_id").and_then(json_as_i64) else {
                return;
            };
            let Some(rule) = self.index.get(&(buff_no, skill_id)) else {
                return;
            };
            if r.get("initial").and_then(|v| v.as_bool()) == Some(true)
                || r.get("completeFields").and_then(|v| v.as_bool()) != Some(true)
                || target.is_empty()
                || inst.is_empty()
                || r.get("sourceActorHash").and_then(|v| v.as_str()) != Some(target)
                || !matches!(bag, "ac_buffs" | "oc_buffs")
            {
                return;
            }
            let Some(obs_ms) = r
                .get("observedAt")
                .and_then(|v| v.as_str())
                .and_then(parse_iso_ms)
            else {
                return;
            };
            let Some(o) = ord else { return };
            let Some(st) = r
                .get("startTimestampSeconds")
                .and_then(|v| v.as_f64())
                .filter(|v| v.is_finite())
            else {
                return;
            };
            let Some(dur) = r
                .get("durationSeconds")
                .and_then(|v| v.as_f64())
                .filter(|v| v.is_finite())
            else {
                return;
            };
            self.open.insert(
                key,
                OpenActivity {
                    buff_no,
                    skill_id,
                    target_actor_hash: target.to_string(),
                    source_actor_hash: target.to_string(),
                    start_timestamp_seconds: st,
                    duration_seconds: dur,
                    observed_ms: obs_ms,
                    ordinal: o,
                    rule_id: rule.id.clone(),
                    hit_skill_ids: rule.hit_skill_ids.clone(),
                },
            );
            return;
        }

        let Some(before) = self.open.get(&key).cloned() else {
            return;
        };
        let same_state = r.get("buffNo").and_then(|v| v.as_u64()) == Some(before.buff_no as u64)
            && r.get("skill_id").and_then(json_as_i64) == Some(before.skill_id)
            && target == before.target_actor_hash
            && r.get("sourceActorHash").and_then(|v| v.as_str())
                == Some(before.source_actor_hash.as_str());
        let st_changed = kind != "remove_candidate"
            && r.get("startTimestampSeconds").and_then(|v| v.as_f64())
                != Some(before.start_timestamp_seconds);
        let src_changed = r.get("sourceChanged").and_then(|v| v.as_bool()) == Some(true);
        if kind == "snapshot"
            || !same_state
            || src_changed
            || st_changed
            || !matches!(kind, "update" | "field_patch" | "remove_candidate")
        {
            self.open.remove(&key);
            return;
        }
        if kind != "remove_candidate" {
            return;
        }
        self.open.remove(&key);
        let Some(end_ms) = r
            .get("observedAt")
            .and_then(|v| v.as_str())
            .and_then(parse_iso_ms)
        else {
            return;
        };
        let Some(end_ord) = ord else { return };
        if end_ms <= before.observed_ms || end_ord < before.ordinal {
            return;
        }
        self.pairs.push(ActivityPair {
            actor: before.target_actor_hash,
            rule_id: before.rule_id,
            skill_id: before.skill_id,
            hit_skill_ids: before.hit_skill_ids,
            start: before.observed_ms,
            end: end_ms,
            start_ordinal: before.ordinal,
            end_ordinal: end_ord,
            duration_seconds: before.duration_seconds,
        });
    }
}

fn json_as_i64(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| {
            v.as_f64().and_then(|f| {
                if f.is_finite()
                    && f.fract() == 0.0
                    && (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&f)
                {
                    Some(f as i64)
                } else {
                    None
                }
            })
        })
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn hit_type_label(flags: Option<i64>) -> &'static str {
    let Some(f) = flags else { return "unknown" };
    match f.div_euclid(16_777_216) {
        0 => "normal",
        1 => "abrasion",
        2 => "bash",
        4 => "crit",
        8 => "critHeal",
        16 => "evade",
        _ => "unknown",
    }
}

fn extract_ordinal(r: &Value) -> Option<u64> {
    r.get("transportRecordOrdinal")
        .or_else(|| r.pointer("/transport/recordOrdinal"))
        .and_then(|v| v.as_u64())
}

fn has_known_gap(r: &Value) -> bool {
    r.pointer("/health/gap")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || r.pointer("/health/lastGap")
            .is_some_and(|v| !v.is_null())
        || r.pointer("/health/recoveredGaps")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            > 0
        || r.pointer("/clock/transportGaps")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            > 0
        || r.pointer("/encounterClock/transportGaps")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            > 0
        || r.pointer("/attribution/coverage/transportGaps")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            > 0
        || r.pointer("/attribution/reasons")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| {
                arr.iter().any(|x| {
                    x.as_str()
                        .is_some_and(|s| s.contains("buff_state_unknown_after_transport_gap"))
                })
            })
}

fn settled_candidate(battle: &Value, row: &Value) -> Option<Value> {
    let a = battle.get("attribution")?;
    let end = battle
        .pointer("/clock/endObservedAt")
        .and_then(|v| v.as_str())
        .and_then(parse_iso_ms)?;
    let at = row
        .get("observedAt")
        .and_then(|v| v.as_str())
        .and_then(parse_iso_ms)?;
    let orig_obs = battle
        .pointer("/statistics/observedAt")
        .and_then(|v| v.as_str())
        .and_then(parse_iso_ms)?;
    let through = a
        .get("throughObservedAt")
        .and_then(|v| v.as_str())
        .and_then(parse_iso_ms)?;
    if at < end || at > orig_obs || at > through {
        return None;
    }
    if a.get("status").and_then(|v| v.as_str()) != Some("estimated")
        || a.get("encounterAnchor") != battle.pointer("/clock/startObservedAt")
        || a.get("npcNo") != battle.pointer("/clock/npcNo")
        || a.pointer("/source/sessionId") != battle.pointer("/source/sessionId")
        || row.get("npcNo") != battle.pointer("/clock/npcNo")
    {
        return None;
    }
    let tc = row.get("timeCostSeconds").and_then(|v| v.as_f64())?;
    if !(tc.is_finite() && tc > 0.0)
        || row.get("timeCostSeconds") != battle.pointer("/statistics/timeCostSeconds")
    {
        return None;
    }
    let exp_actors = a.get("actors").and_then(|v| v.as_array())?;
    let row_actors = row.get("actors").and_then(|v| v.as_array())?;
    if exp_actors.is_empty() || row_actors.len() != exp_actors.len() {
        return None;
    }
    let mut expected: HashMap<&str, f64> = HashMap::new();
    for x in exp_actors {
        expected.insert(x.get("id")?.as_str()?, x.get("damage")?.as_f64()?);
    }
    let mut seen = HashSet::new();
    for x in row_actors {
        let id = x.get("idHash")?.as_str()?;
        let dmg = x.get("damage")?.as_f64()?;
        if !seen.insert(id) || expected.get(id).copied() != Some(dmg) {
            return None;
        }
    }
    Some(json!({
        "observedAt": row.get("observedAt").cloned().unwrap_or(Value::Null),
        "npcNo": row.get("npcNo").cloned().unwrap_or(Value::Null),
        "timeCostSeconds": row.get("timeCostSeconds").cloned().unwrap_or(Value::Null),
        "actors": row.get("actors").cloned().unwrap_or(Value::Null),
        "sequence": row.get("sequence").cloned().unwrap_or(Value::Null),
    }))
}

fn observed_settlement_candidate(
    battle: &Value,
    row: &Value,
    domain: &DomainContext,
) -> Option<Value> {
    let original = battle.get("statistics")?;
    let clock = row.get("encounterClock")?;
    let at = row.get("observedAt")?.as_str().and_then(parse_iso_ms)?;
    let last = original.get("observedAt")?.as_str().and_then(parse_iso_ms)?;
    let start = battle
        .pointer("/clock/startObservedAt")?
        .as_str()
        .and_then(parse_iso_ms)?;
    if at < start || at > last {
        return None;
    }
    let b_space = battle.pointer("/clock/spaceHash")?.as_str()?;
    if clock.get("spaceHash").and_then(|v| v.as_str()) != Some(b_space) {
        return None;
    }
    let gd_sha = battle
        .pointer("/source/gameData/manifestSha256")
        .and_then(|v| v.as_str())?;
    let preset = battle
        .pointer("/clock/identityContext/preset")
        .and_then(|v| v.as_u64())? as usize;
    if !domain.is_verified_preset_for_game_data(gd_sha, preset)
        || row
            .pointer("/source/gameData/manifestSha256")
            .and_then(|v| v.as_str())
            != Some(gd_sha)
    {
        return None;
    }
    if original.get("timeCostSeconds").and_then(|v| v.as_f64()) != Some(0.0) {
        return None;
    }
    let tc = row.get("timeCostSeconds").and_then(|v| v.as_f64())?;
    if !(tc.is_finite() && tc > 0.0)
        || row.get("npcNo") != battle.pointer("/clock/npcNo")
        || clock.get("startObservedAt") != battle.pointer("/clock/startObservedAt")
        || clock.pointer("/source/sessionId") != battle.pointer("/source/sessionId")
        || row.pointer("/source/sessionId") != battle.pointer("/source/sessionId")
    {
        return None;
    }
    let orig_actors = original.get("actors")?.as_array()?;
    let row_actors = row.get("actors")?.as_array()?;
    if orig_actors.is_empty() || row_actors.len() != orig_actors.len() {
        return None;
    }
    let mut expected: HashMap<&str, (f64, f64)> = HashMap::new();
    for a in orig_actors {
        expected.insert(
            a.get("idHash")?.as_str()?,
            (
                a.get("damage").and_then(|v| v.as_f64()).unwrap_or(0.0),
                a.get("heal").and_then(|v| v.as_f64()).unwrap_or(0.0),
            ),
        );
    }
    let mut seen = HashSet::new();
    for a in row_actors {
        let id = a.get("idHash")?.as_str()?;
        let dmg = a.get("damage").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let heal = a.get("heal").and_then(|v| v.as_f64()).unwrap_or(0.0);
        if !seen.insert(id) || expected.get(id).copied() != Some((dmg, heal)) {
            return None;
        }
    }
    Some(json!({
        "observedAt": row.get("observedAt").cloned().unwrap_or(Value::Null),
        "npcNo": row.get("npcNo").cloned().unwrap_or(Value::Null),
        "timeCostSeconds": row.get("timeCostSeconds").cloned().unwrap_or(Value::Null),
        "actors": row.get("actors").cloned().unwrap_or(Value::Null),
        "sequence": row.get("sequence").cloned().unwrap_or(Value::Null),
    }))
}

fn select_settled_statistics(
    battle: &Value,
    candidate: Option<Value>,
    observed_settlement: Option<Value>,
) -> (Value, Option<Value>) {
    let original = battle.get("statistics").cloned().unwrap_or(Value::Null);
    if let Some(obs) = observed_settlement {
        if original.get("timeCostSeconds").and_then(|v| v.as_f64()) == Some(0.0) {
            let sel_at = obs.get("observedAt").cloned().unwrap_or(Value::Null);
            return (
                obs,
                Some(json!({
                    "kind": "observed-server-settlement",
                    "selectedAt": sel_at,
                    "counterBasis": "single-received-snapshot"
                })),
            );
        }
    }
    let Some(cand) = candidate else {
        return (original, None);
    };
    let cand_ms = cand
        .get("observedAt")
        .and_then(|v| v.as_str())
        .and_then(parse_iso_ms);
    let orig_ms = original
        .get("observedAt")
        .and_then(|v| v.as_str())
        .and_then(parse_iso_ms);
    if cand_ms.unwrap_or(i64::MAX) >= orig_ms.unwrap_or(i64::MIN) {
        return (original, None);
    }
    let (Some(prev_arr), Some(orig_arr)) = (
        cand.get("actors").and_then(|v| v.as_array()),
        original.get("actors").and_then(|v| v.as_array()),
    ) else {
        return (original, None);
    };
    if orig_arr.is_empty() {
        return (original, None);
    }
    let mut prev_map: HashMap<&str, &Value> = HashMap::new();
    for a in prev_arr {
        if let Some(id) = a.get("idHash").and_then(|v| v.as_str()) {
            prev_map.insert(id, a);
        }
    }
    let mut any_decreased = orig_arr.len() < prev_arr.len();
    for a in orig_arr {
        let Some(id) = a.get("idHash").and_then(|v| v.as_str()) else {
            return (original, None);
        };
        let Some(&prev) = prev_map.get(id) else {
            return (original, None);
        };
        for k in ["damage", "heal", "absorbDmg"] {
            let cur = a.get(k).and_then(|v| v.as_f64()).unwrap_or(0.0);
            let old = prev.get(k).and_then(|v| v.as_f64()).unwrap_or(0.0);
            if cur > old {
                return (original, None);
            }
            if cur < old {
                any_decreased = true;
            }
        }
    }
    if any_decreased {
        let rec = json!({
            "kind": "post-fight-statistics-reset",
            "selectedAt": cand.get("observedAt").cloned().unwrap_or(Value::Null),
            "discardedAt": original.get("observedAt").cloned().unwrap_or(Value::Null),
        });
        (cand, Some(rec))
    } else {
        (original, None)
    }
}

fn observed_difficulty_from_intervals(
    intervals: &[BuffInterval],
    start_ms: i64,
    end_ms: i64,
    players: &[String],
    domain: &DomainContext,
) -> Value {
    if end_ms < start_ms {
        return json!({ "mode": "normal", "basis": "user-default-without-blood-sacrifice" });
    }
    let roster: HashSet<ActorId> = players
        .iter()
        .filter_map(|s| ActorId::from_hex_16(s))
        .collect();
    if let Some(found) = intervals.iter().find(|iv| {
        domain.challenge_buff_ids.contains(&iv.buff_no)
            && roster.contains(&iv.target_actor_hash)
            && iv.start_ms <= end_ms
            && iv.end_ms > start_ms
    }) {
        json!({
            "mode": "challenge",
            "basis": "observed-blood-sacrifice",
            "buffNo": found.buff_no
        })
    } else {
        json!({ "mode": "normal", "basis": "user-default-without-blood-sacrifice" })
    }
}

/// Disk-backed JSONL spill manager per fight & field (bounded memory even for 4+ hour raids).
struct FightSpillStore {
    dir: PathBuf,
    writers: HashMap<(usize, &'static str), BufWriter<File>>,
}

impl FightSpillStore {
    fn new(work_dir: &Path) -> Result<Self> {
        let dir = work_dir.join("spills");
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            writers: HashMap::new(),
        })
    }

    fn path_for(&self, fight_id: usize, field: &str) -> PathBuf {
        self.dir.join(format!("f{fight_id}_{field}.jsonl"))
    }

    fn push(&mut self, fight_id: usize, field: &'static str, item: &Value) -> Result<()> {
        let key = (fight_id, field);
        if !self.writers.contains_key(&key) {
            let p = self.path_for(fight_id, field);
            let f = File::create(p)?;
            self.writers.insert(key, BufWriter::with_capacity(32 * 1024, f));
        }
        let w = self.writers.get_mut(&key).unwrap();
        serde_json::to_writer(&mut *w, item)?;
        w.write_all(b"\n")?;
        Ok(())
    }

    fn flush_all(&mut self) -> Result<()> {
        for w in self.writers.values_mut() {
            w.flush()?;
        }
        self.writers.clear();
        Ok(())
    }

    fn write_chunked_section(
        &self,
        fight_id: usize,
        field: &str,
        mw: &mut crate::yylogs_pack::MemberStreamWriter<'_>,
    ) -> Result<()> {
        let p = self.path_for(fight_id, field);
        if !p.is_file() {
            return Ok(());
        }
        let prefix = format!("{{\"section\":{},\"items\":[", serde_json::to_string(field)?);
        let base_bytes = prefix.len() + 3; // "]}\n"
        let mut batch: Vec<String> = Vec::with_capacity(SECTION_CHUNK_SIZE);
        let mut batch_bytes = base_bytes;

        let flush_batch = |batch: &mut Vec<String>,
                           batch_bytes: &mut usize,
                           mw: &mut crate::yylogs_pack::MemberStreamWriter<'_>|
         -> Result<()> {
            if batch.is_empty() {
                return Ok(());
            }
            mw.write_bytes(prefix.as_bytes())?;
            for (idx, item) in batch.iter().enumerate() {
                if idx > 0 {
                    mw.write_bytes(b",")?;
                }
                mw.write_bytes(item.as_bytes())?;
            }
            mw.write_bytes(b"]}\n")?;
            batch.clear();
            *batch_bytes = base_bytes;
            Ok(())
        };

        let f = File::open(p)?;
        let mut br = BufReader::with_capacity(64 * 1024, f);
        let mut line = String::new();
        loop {
            line.clear();
            let n = br.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let item_len = trimmed.len();
            let needed = item_len + usize::from(!batch.is_empty());
            if !batch.is_empty()
                && (batch.len() >= SECTION_CHUNK_SIZE
                    || batch_bytes + needed > MAX_SECTION_LINE_BYTES)
            {
                flush_batch(&mut batch, &mut batch_bytes, mw)?;
            }
            batch.push(trimmed.to_string());
            batch_bytes += item_len + usize::from(batch.len() > 1);
        }
        flush_batch(&mut batch, &mut batch_bytes, mw)?;
        Ok(())
    }
}

/// Convert JSON ledger rows back to typed `yysls-proto` events for `SimpleRdpsStream` replay.
fn json_to_attribute_event(r: &Value) -> AttributeEvent {
    AttributeEvent {
        target_actor_hash: r
            .get("targetActorHash")
            .and_then(|v| v.as_str())
            .and_then(ActorId::from_hex_16),
        target_class: r
            .get("targetClass")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        attribute: r
            .get("attribute")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        initial: r.get("initial").and_then(|v| v.as_bool()).unwrap_or(false),
        salt_generation: r.get("saltGeneration").and_then(|v| v.as_u64()),
        salt_known: r.get("saltKnown").and_then(|v| v.as_bool()).unwrap_or(true),
        status: r
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("decoded-observation")
            .to_string(),
        value: r.get("value").and_then(|v| v.as_f64()),
        reason: r
            .get("reason")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    }
}

fn json_to_buff_event(r: &Value, is_20261225: bool) -> BuffEvent {
    let raw_start_timestamp = if is_20261225 {
        r.get("rawStartTimestamp").and_then(|v| v.as_f64())
    } else {
        r.get("rawStartTimestamp")
            .or_else(|| r.get("startTimestampSeconds"))
            .and_then(|v| v.as_f64())
    };
    let start_ts_changed = r
        .get("changes")
        .and_then(|c| c.as_object())
        .map(|m| m.contains_key("start_ts"))
        .or_else(|| r.get("startTsChanged").and_then(|v| v.as_bool()));

    BuffEvent {
        kind: r
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        raw_operation: r
            .get("rawOperation")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        target_actor_hash: r
            .get("targetActorHash")
            .and_then(|v| v.as_str())
            .and_then(ActorId::from_hex_16),
        target_class: r
            .get("targetClass")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        initial: r.get("initial").and_then(|v| v.as_bool()).unwrap_or(false),
        bag: r
            .get("bag")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        buff_instance_hash: r
            .get("buffInstanceHash")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        buff_no: r.get("buffNo").and_then(|v| v.as_u64()).map(|n| n as u32),
        level: r.get("level").and_then(|v| v.as_i64()),
        charge_level: r
            .get("charge_level")
            .or_else(|| r.get("chargeLevel"))
            .and_then(|v| v.as_i64()),
        duration: r.get("duration").and_then(|v| v.as_f64()),
        duration_seconds: r.get("durationSeconds").and_then(|v| v.as_f64()),
        raw_start_timestamp,
        start_timestamp_seconds: r.get("startTimestampSeconds").and_then(|v| v.as_f64()),
        source_actor_hash: r
            .get("sourceActorHash")
            .and_then(|v| v.as_str())
            .and_then(ActorId::from_hex_16),
        source_changed: r
            .get("sourceChanged")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        resource_change_remaining: r.get("resourceChangeRemaining").and_then(|v| v.as_f64()),
        resource_change_success: r.get("resourceChangeSuccess").and_then(|v| v.as_bool()),
        start_ts_changed,
        skill_id: r.get("skill_id").and_then(json_as_i64),
        complete_fields: r
            .get("completeFields")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }
}

fn json_to_damage_event(r: &Value) -> Option<DamageHitEvent> {
    Some(DamageHitEvent {
        source_actor_hash: r
            .get("sourceActorHash")
            .and_then(|v| v.as_str())
            .and_then(ActorId::from_hex_16)?,
        target_actor_hash: r
            .get("targetActorHash")
            .and_then(|v| v.as_str())
            .and_then(ActorId::from_hex_16)?,
        amount: r.get("amount").and_then(|v| v.as_f64())?,
        hurt: r.get("hurt").and_then(|v| v.as_f64()).unwrap_or(0.0),
        raw_skill_id: r.get("rawSkillId").and_then(json_as_i64),
        raw_calcpoint_id: r.get("rawCalcpointId").and_then(json_as_i64),
        strength: r.get("strength").and_then(|v| v.as_f64()),
        absorbed_heal: r.get("absorbedHeal").and_then(|v| v.as_f64()),
        damage_flags: r.get("damageFlags").and_then(json_as_i64).unwrap_or(0),
        behit_param: r
            .get("behitParam")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        sync_sub_index: r
            .get("syncSubIndex")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize),
        envelope_method: r
            .get("envelopeMethod")
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32,
    })
}

fn json_to_encounter_event(r: &Value) -> Option<EncounterEvent> {
    let kind = r.get("kind").and_then(|v| v.as_str())?;
    match kind {
        "encounter-identity" => parse_identity_context(r).map(EncounterEvent::Identity),
        "boss-battle-state" => {
            let space_hash = r
                .get("spaceHash")
                .and_then(|v| v.as_str())
                .and_then(ActorId::from_hex_16)
                .unwrap_or_default();
            let context = r
                .get("identityContext")
                .and_then(parse_identity_context)
                .unwrap_or(yysls_proto::streams::EncounterIdentityContext {
                    space_hash,
                    dungeon_sid: None,
                    dungeon_game_id: None,
                    npcs: Vec::new(),
                    preset: 0,
                    decoder_proof: None,
                });
            Some(EncounterEvent::BossBattleState {
                active: r.get("active").and_then(|v| v.as_bool()).unwrap_or(false),
                initial: r.get("initial").and_then(|v| v.as_bool()).unwrap_or(false),
                previous_active: r.get("previousActive").and_then(|v| v.as_bool()),
                state_changed: r
                    .get("stateChanged")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                space_hash,
                context,
            })
        }
        "target-qi-state" => {
            let target = r
                .get("targetActorHash")
                .and_then(|v| v.as_str())
                .and_then(ActorId::from_hex_16)?;
            Some(EncounterEvent::TargetQiState {
                target_actor_hash: target,
                current_qi: r.get("currentQi").and_then(|v| v.as_f64()),
                weak: r.get("weak").and_then(|v| v.as_bool()),
                initial: r.get("initial").and_then(|v| v.as_bool()).unwrap_or(false),
            })
        }
        "dungeon-completed" => {
            let space_hash = r
                .get("spaceHash")
                .and_then(|v| v.as_str())
                .and_then(ActorId::from_hex_16)
                .unwrap_or_default();
            let context = r
                .get("identityContext")
                .and_then(parse_identity_context)
                .unwrap_or(yysls_proto::streams::EncounterIdentityContext {
                    space_hash,
                    dungeon_sid: None,
                    dungeon_game_id: None,
                    npcs: Vec::new(),
                    preset: 0,
                    decoder_proof: None,
                });
            Some(EncounterEvent::DungeonCompleted {
                space_hash,
                context,
            })
        }
        _ => None,
    }
}

fn json_to_stat_actors(r: &Value) -> Vec<ActorStatisticRow> {
    let Some(arr) = r.get("actors").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|a| {
            let id_hash = a
                .get("idHash")
                .and_then(|v| v.as_str())
                .and_then(ActorId::from_hex_16)?;
            Some(ActorStatisticRow {
                id_hash,
                damage: a.get("damage").and_then(|v| v.as_f64()).unwrap_or(0.0),
                heal: a.get("heal").and_then(|v| v.as_f64()).unwrap_or(0.0),
                absorb_dmg: a.get("absorbDmg").and_then(|v| v.as_f64()).unwrap_or(0.0),
            })
        })
        .collect()
}

/// Streaming cursor over a JSONL sidecar with optional `target-qi-state` deduplication.
struct JsonlMergeCursor {
    rank: u8,
    session_id: String,
    domain: Arc<DomainContext>,
    expected_is_20261225: bool,
    dedup_qi: bool,
    last_weak: HashMap<String, bool>,
    previous_ord: Option<u64>,
    readers: Vec<BufReader<Box<dyn Read>>>,
    reader_idx: usize,
    line_buf: Vec<u8>,
    current: Option<(u64, Value)>,
}

impl JsonlMergeCursor {
    fn open_single(
        reader: &SourceReader,
        rel: &str,
        rank: u8,
        session_id: &str,
        domain: Arc<DomainContext>,
        expected_is_20261225: bool,
        dedup_qi: bool,
    ) -> Result<Option<Self>> {
        let Some((stream, _)) = reader.open_stream(rel)? else {
            return Ok(None);
        };
        let mut cursor = Self {
            rank,
            session_id: session_id.to_string(),
            domain,
            expected_is_20261225,
            dedup_qi,
            last_weak: HashMap::new(),
            previous_ord: None,
            readers: vec![BufReader::with_capacity(64 * 1024, stream)],
            reader_idx: 0,
            line_buf: Vec::with_capacity(4096),
            current: None,
        };
        cursor.advance()?;
        Ok(Some(cursor))
    }

    fn open_multi(
        reader: &SourceReader,
        rels: &[String],
        rank: u8,
        session_id: &str,
        domain: Arc<DomainContext>,
        expected_is_20261225: bool,
    ) -> Result<Option<Self>> {
        let mut readers = Vec::new();
        for rel in rels {
            if let Some((stream, _)) = reader.open_stream(rel)? {
                readers.push(BufReader::with_capacity(64 * 1024, stream));
            }
        }
        if readers.is_empty() {
            return Ok(None);
        }
        let mut cursor = Self {
            rank,
            session_id: session_id.to_string(),
            domain,
            expected_is_20261225,
            dedup_qi: false,
            last_weak: HashMap::new(),
            previous_ord: None,
            readers,
            reader_idx: 0,
            line_buf: Vec::with_capacity(4096),
            current: None,
        };
        cursor.advance()?;
        Ok(Some(cursor))
    }

    fn advance(&mut self) -> Result<()> {
        self.current = None;
        let cap = (MAX_REPLAY_LINE_BYTES as u64).saturating_add(2);
        while self.reader_idx < self.readers.len() {
            self.line_buf.clear();
            let n = (&mut self.readers[self.reader_idx])
                .take(cap)
                .read_until(b'\n', &mut self.line_buf)?;
            if n == 0 {
                self.reader_idx += 1;
                continue;
            }
            let has_nl = self.line_buf.last() == Some(&b'\n');
            if !has_nl && (self.line_buf.len() as u64) == cap {
                let mut found_nl = false;
                loop {
                    let chunk = self.readers[self.reader_idx].fill_buf()?;
                    if chunk.is_empty() {
                        break;
                    }
                    if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                        self.readers[self.reader_idx].consume(pos + 1);
                        found_nl = true;
                        break;
                    }
                    let len = chunk.len();
                    self.readers[self.reader_idx].consume(len);
                }
                if found_nl {
                    bail!("invalid-projection-order: line exceeds cap");
                }
                self.reader_idx += 1;
                continue;
            }
            let mut slice = self.line_buf.as_slice();
            if slice.ends_with(b"\n") {
                slice = &slice[..slice.len() - 1];
            }
            if slice.ends_with(b"\r") {
                slice = &slice[..slice.len() - 1];
            }
            if slice.len() > MAX_REPLAY_LINE_BYTES {
                if !has_nl {
                    self.reader_idx += 1;
                    continue;
                }
                bail!("invalid-projection-order: line exceeds cap");
            }
            while let Some(&b) = slice.first() {
                if b <= 32 {
                    slice = &slice[1..];
                } else {
                    break;
                }
            }
            while let Some(&b) = slice.last() {
                if b <= 32 {
                    slice = &slice[..slice.len() - 1];
                } else {
                    break;
                }
            }
            if slice.is_empty() {
                continue;
            }
            let text = match std::str::from_utf8(slice) {
                Ok(s) => s,
                Err(_) if !has_nl => {
                    self.reader_idx += 1;
                    continue;
                }
                Err(e) => bail!("invalid-projection-order: invalid UTF-8: {e}"),
            };
            let row: Value = match serde_json::from_str(text) {
                Ok(v) => v,
                Err(_) if !has_nl => {
                    self.reader_idx += 1;
                    continue;
                }
                Err(e) => bail!("invalid-projection-order: corrupt JSON: {e}"),
            };
            let Some(ord) = extract_ordinal(&row) else {
                bail!("invalid-projection-order: missing ordinal");
            };
            if self.previous_ord.is_some_and(|p| ord < p) {
                bail!("invalid-projection-order: non-monotonic ordinal");
            }
            if row.pointer("/source/sessionId").and_then(|v| v.as_str())
                != Some(self.session_id.as_str())
            {
                bail!("invalid-projection-order: mismatched sessionId");
            }
            if let Some(gd_val) = row.pointer("/source/gameData") {
                let row_gd = GameDataIdentity::from_manifest_json(Some(gd_val));
                if self.domain.is_20261225(&row_gd) != self.expected_is_20261225 {
                    bail!("invalid-projection-order: mismatched gameData version");
                }
            }
            self.previous_ord = Some(ord);

            if self.dedup_qi {
                if row.get("kind").and_then(|v| v.as_str()) == Some("target-qi-state") {
                    if let (Some(t), Some(w)) = (
                        row.get("targetActorHash").and_then(|v| v.as_str()),
                        row.get("weak").and_then(|v| v.as_bool()),
                    ) {
                        if self.last_weak.get(t).copied() == Some(w) {
                            continue;
                        }
                        self.last_weak.insert(t.to_string(), w);
                    }
                } else {
                    self.last_weak.clear();
                }
            }

            self.current = Some((ord, row));
            return Ok(());
        }
        Ok(())
    }
}

pub(crate) fn resolve_game_data_identity(
    battle: &Value,
    manifest: Option<&Value>,
) -> GameDataIdentity {
    if let Some(gd) = battle.pointer("/source/gameData") {
        return GameDataIdentity::from_manifest_json(Some(gd));
    }
    if let Some(m) = manifest {
        let m_sid = m.get("sessionId").and_then(|v| v.as_str());
        let b_sid = battle.pointer("/source/sessionId").and_then(|v| v.as_str());
        if m_sid.is_none() || m_sid == b_sid {
            return GameDataIdentity::from_manifest_json(m.get("gameData"));
        }
    }
    GameDataIdentity::LegacyUnversioned
}

/// Check whether an attribution snapshot is compatible with the battle's game-data version.
///
/// Mirrors `resources/modules/domain/rdps-versions.cjs::compatible`:
/// - For `20261225`: `model == v49.id && policySha256 == v49.sha && is_20261225(source.gameData)`.
/// - For legacy: `model != v49.id && policySha256 != v49.sha && !is_20261225(source.gameData)`.
pub fn is_compatible_attribution(
    domain: &DomainContext,
    gd: &GameDataIdentity,
    attr_val: &Value,
) -> bool {
    if attr_val.is_null() {
        return true;
    }
    let Some(obj) = attr_val.as_object() else {
        return false;
    };
    let v49 = domain.rdps_20261225();
    let model = obj.get("model").and_then(|v| v.as_str());
    let sha = obj.get("policySha256").and_then(|v| v.as_str());
    let snap_gd = GameDataIdentity::from_manifest_json(
        obj.get("source").and_then(|s| s.get("gameData")),
    );
    let snap_is_20261225 = domain.is_20261225(&snap_gd);
    if domain.is_20261225(gd) {
        model == Some(v49.policy.id.as_str())
            && sha == Some(v49.policy_sha256.as_str())
            && snap_is_20261225
    } else {
        model != Some(v49.policy.id.as_str())
            && sha != Some(v49.policy_sha256.as_str())
            && !snap_is_20261225
    }
}

struct HistoricalAttributionOutcome {
    meta: Value,
    revisions: HashMap<String, Value>,
}

/// Re-evaluate historical rDPS attribution via 6-way ordinal-sorted replay when `policySha256` differs.
fn compute_historical_attribution(
    reader: &SourceReader,
    domain: &Arc<DomainContext>,
    chosen: &[&LoadedBattle],
    warnings: &mut Vec<RecoveryWarning>,
) -> Result<HistoricalAttributionOutcome> {
    if chosen.is_empty() {
        return Ok(HistoricalAttributionOutcome {
            meta: json!({ "status": "not-needed" }),
            revisions: HashMap::new(),
        });
    }

    let manifest_doc = reader.read_json("manifest.json").ok().flatten();
    let gd_identity = resolve_game_data_identity(&chosen[0].battle, manifest_doc.as_ref());
    if chosen
        .iter()
        .any(|x| resolve_game_data_identity(&x.battle, manifest_doc.as_ref()) != gd_identity)
    {
        return Ok(HistoricalAttributionOutcome {
            meta: json!({ "status": "unavailable", "message": "记录存在游戏数据版本不一致，保留原伤害。" }),
            revisions: HashMap::new(),
        });
    }

    let rs = domain.ruleset_for(&gd_identity);
    let expected_is_20261225 = domain.is_20261225(&gd_identity);

    let mut candidates: Vec<&LoadedBattle> = Vec::new();
    for x in chosen {
        let attr = x.battle.get("attribution");
        let compatible = attr.is_none_or(|a| is_compatible_attribution(domain, &gd_identity, a));
        let sha = attr
            .and_then(|a| a.get("policySha256"))
            .and_then(|v| v.as_str());
        if !compatible || sha != Some(rs.policy_sha256.as_str()) {
            candidates.push(*x);
        }
    }
    if candidates.is_empty() {
        return Ok(HistoricalAttributionOutcome {
            meta: json!({ "status": "not-needed" }),
            revisions: HashMap::new(),
        });
    }

    let mut unmatched: HashSet<String> = candidates
        .iter()
        .filter_map(|x| x.battle.get("id").and_then(|v| v.as_str()))
        .map(|s| s.to_string())
        .collect();
    let mut any_observed = false;

    if reader.has("buff-events.jsonl") {
        reader.each_jsonl("buff-events.jsonl", None, warnings, |r, _| {
            if r.get("kind").and_then(|v| v.as_str()) == Some("remove_candidate") {
                return Ok(true);
            }
            let Some(buff_no) = r.get("buffNo").and_then(|v| v.as_u64()).map(|n| n as u32) else {
                return Ok(true);
            };
            let is_personal = rs.personal_buff_ids.contains(&buff_no);
            let is_shared = rs.rules_by_id.contains_key(&buff_no);
            let is_context = rs.context_buff_ids.contains(&buff_no);
            let is_registry = rs.registry_selected_ids.contains(&buff_no);
            if !is_personal && !is_shared && !is_context && !is_registry {
                return Ok(true);
            }
            let Some(start) = r
                .get("observedAt")
                .and_then(|v| v.as_str())
                .and_then(parse_iso_ms)
            else {
                return Ok(true);
            };
            let dur = r.get("durationSeconds").and_then(|v| v.as_f64());
            let valid_dur = dur.is_some_and(|d| d.is_finite() && d > 0.0)
                || (dur == Some(-1.0) && (is_personal || is_context));
            if valid_dur {
                any_observed = true;
                let end = if dur == Some(-1.0) {
                    i64::MAX
                } else {
                    let dur_ms = dur
                        .map(|d| (d * 1000.0).round())
                        .filter(|m| m.is_finite())
                        .map(|m| if m >= i64::MAX as f64 { i64::MAX } else { m as i64 })
                        .unwrap_or(i64::MAX);
                    start.saturating_add(dur_ms)
                };
                for c in &candidates {
                    let id = c.battle.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let bs = c
                        .battle
                        .pointer("/clock/startObservedAt")
                        .and_then(|v| v.as_str())
                        .and_then(parse_iso_ms)
                        .unwrap_or(0);
                    let be = c
                        .battle
                        .pointer("/statistics/observedAt")
                        .and_then(|v| v.as_str())
                        .and_then(parse_iso_ms)
                        .unwrap_or(i64::MAX);
                    if start <= be && end >= bs {
                        unmatched.remove(id);
                    }
                }
            }
            Ok(true)
        })?;
    }

    if !any_observed {
        return Ok(HistoricalAttributionOutcome {
            meta: json!({ "status": "not-needed" }),
            revisions: HashMap::new(),
        });
    }

    let affected: Vec<&LoadedBattle> = candidates
        .into_iter()
        .filter(|x| {
            let id = x.battle.get("id").and_then(|v| v.as_str()).unwrap_or("");
            !unmatched.contains(id)
        })
        .collect();
    if affected.is_empty() {
        return Ok(HistoricalAttributionOutcome {
            meta: json!({ "status": "not-needed" }),
            revisions: HashMap::new(),
        });
    }

    let Some(session_id) = chosen[0]
        .battle
        .pointer("/source/sessionId")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
    else {
        return Ok(HistoricalAttributionOutcome {
            meta: json!({ "status": "unavailable", "message": "缺少会话标识，保留原伤害。" }),
            revisions: HashMap::new(),
        });
    };

    if chosen.iter().any(|x| {
        x.battle
            .pointer("/source/sessionId")
            .and_then(|v| v.as_str())
            != Some(session_id.as_str())
            || has_known_gap(&x.battle)
    }) {
        return Ok(HistoricalAttributionOutcome {
            meta: json!({ "status": "unavailable", "message": "记录存在断流或跨会话，保留原伤害。" }),
            revisions: HashMap::new(),
        });
    }

    let mut final_stats: HashMap<String, (Value, Option<Value>)> = HashMap::new();
    for x in chosen {
        let mut cand = None;
        reader.each_jsonl(
            &format!("battles/{}/statistics.jsonl", x.path_key),
            None,
            warnings,
            |row, _| {
                if let Some(next) = settled_candidate(&x.battle, &row) {
                    cand = Some(next);
                }
                Ok(true)
            },
        )?;
        let id = x
            .battle
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        final_stats.insert(id, select_settled_statistics(&x.battle, cand, None));
    }

    let mut targets_by_anchor: HashMap<String, &LoadedBattle> = HashMap::new();
    for x in &affected {
        if let Some(a) = x
            .battle
            .pointer("/clock/startObservedAt")
            .and_then(|v| v.as_str())
        {
            targets_by_anchor.insert(a.to_string(), *x);
        }
    }

    let mut sorted_stat_rels: Vec<(i64, String)> = chosen
        .iter()
        .map(|x| {
            let s = x
                .battle
                .pointer("/clock/startObservedAt")
                .and_then(|v| v.as_str())
                .and_then(parse_iso_ms)
                .unwrap_or(0);
            (s, format!("battles/{}/statistics.jsonl", x.path_key))
        })
        .collect();
    sorted_stat_rels.sort_by_key(|(s, _)| *s);
    let stat_rels: Vec<String> = sorted_stat_rels.into_iter().map(|(_, p)| p).collect();

    let replay_result: Result<(HashMap<String, Value>, HashMap<String, Vec<Value>>)> = (|| {
        let mut cursors: Vec<JsonlMergeCursor> = Vec::new();
        for (rel, rank, dedup) in [
            ("attribute-events.jsonl", 0u8, false),
            ("buff-events.jsonl", 1u8, false),
            ("damage-events.jsonl", 2u8, false),
            ("encounter-events.jsonl", 3u8, true),
        ] {
            if let Some(c) = JsonlMergeCursor::open_single(
                reader,
                rel,
                rank,
                &session_id,
                Arc::clone(domain),
                expected_is_20261225,
                dedup,
            )? {
                cursors.push(c);
            }
        }
        if let Some(c) = JsonlMergeCursor::open_multi(
            reader,
            &stat_rels,
            5,
            &session_id,
            Arc::clone(domain),
            expected_is_20261225,
        )? {
            cursors.push(c);
        }

        let mut stream =
            SimpleRdpsStream::with_game_data_identity(Arc::clone(domain), gd_identity.clone());
        let mut last_target: HashMap<String, ActorId> = HashMap::new();
        let mut results: HashMap<String, Value> = HashMap::new();
        let mut series: HashMap<String, Vec<Value>> = HashMap::new();

        loop {
            let best_idx = cursors
                .iter()
                .enumerate()
                .filter_map(|(idx, c)| c.current.as_ref().map(|(ord, _)| (idx, *ord, c.rank)))
                .min_by_key(|&(_, ord, rank)| (ord, rank))
                .map(|(idx, _, _)| idx);

            let Some(idx) = best_idx else {
                break;
            };
            let (ord, row) = cursors[idx].current.take().unwrap();
            let rank = cursors[idx].rank;
            let obs_iso = row
                .get("observedAt")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let obs_ms = parse_iso_ms(obs_iso).unwrap_or(0);

            match rank {
                0 => {
                    let ev = json_to_attribute_event(&row);
                    stream.observe_attribute(&ev);
                }
                1 => {
                    let mut ev = json_to_buff_event(&row, expected_is_20261225);
                    if let Some(inst) = ev
                        .buff_instance_hash
                        .as_deref()
                        .filter(|s| !s.is_empty())
                    {
                        if let Some(target_id) = ev.target_actor_hash {
                            last_target.insert(inst.to_string(), target_id);
                        } else {
                            ev.target_actor_hash = last_target.get(inst).copied();
                        }
                    }
                    stream.observe_buff_with_ordinal(&ev, obs_ms, Some(ord));
                }
                2 => {
                    if let Some(ev) = json_to_damage_event(&row) {
                        stream.observe_damage(&ev, obs_ms, Some(ord));
                    }
                }
                3 => {
                    if let Some(ev) = json_to_encounter_event(&row) {
                        stream.observe_encounter(&ev, obs_iso, obs_ms);
                    }
                }
                5 => {
                    if has_known_gap(&row) {
                        bail!("incomplete-projection");
                    }
                    let npc_no = row.get("npcNo").and_then(|v| v.as_i64()).unwrap_or(0);
                    let actors = json_to_stat_actors(&row);
                    stream.observe_statistic(npc_no, &actors, obs_iso, obs_ms, Some(ord));

                    if let Some(anchor) = stream.current_encounter_anchor() {
                        if let Some(target_b) = targets_by_anchor.get(anchor) {
                            let bid = target_b
                                .battle
                                .get("id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if let Some((final_st, _)) = final_stats.get(bid) {
                                let final_obs_iso = final_st
                                    .get("observedAt")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let final_obs_ms = parse_iso_ms(final_obs_iso).unwrap_or(0);
                                if obs_ms <= final_obs_ms
                                    && (stream.current_encounter_ended()
                                        || obs_iso == final_obs_iso)
                                {
                                    let snap = stream.snapshot();
                                    if snap.status == "estimated" {
                                        let mut snap_val = serde_json::to_value(&snap)?;
                                        if let Some(obj) = snap_val.as_object_mut() {
                                            let mut src_val = target_b
                                                .battle
                                                .get("source")
                                                .cloned()
                                                .unwrap_or_else(|| json!({ "sessionId": session_id }));
                                            if let Some(src_obj) = src_val.as_object_mut() {
                                                if !src_obj.contains_key("gameData") {
                                                    match &gd_identity {
                                                        GameDataIdentity::Manifest(sha) => {
                                                            src_obj.insert(
                                                                "gameData".to_string(),
                                                                json!({ "manifestSha256": sha }),
                                                            );
                                                        }
                                                        GameDataIdentity::ExplicitUnknown => {
                                                            src_obj.insert(
                                                                "gameData".to_string(),
                                                                json!({ "manifestSha256": Value::Null }),
                                                            );
                                                        }
                                                        GameDataIdentity::LegacyUnversioned => {}
                                                    }
                                                }
                                            }
                                            obj.insert("source".to_string(), src_val);
                                            let diff_obj = if snap.difficulty == "challenge" {
                                                let b_start = target_b
                                                    .battle
                                                    .pointer("/clock/startObservedAt")
                                                    .and_then(|v| v.as_str())
                                                    .and_then(parse_iso_ms)
                                                    .unwrap_or(0);
                                                let roster: Vec<String> = snap
                                                    .actors
                                                    .iter()
                                                    .map(|a| a.id.to_string())
                                                    .collect();
                                                let obs = observed_difficulty_from_intervals(
                                                    stream.buff_history(),
                                                    b_start,
                                                    obs_ms,
                                                    &roster,
                                                    domain,
                                                );
                                                if obs.get("mode").and_then(|v| v.as_str())
                                                    == Some("challenge")
                                                {
                                                    obs
                                                } else {
                                                    json!({
                                                        "mode": "challenge",
                                                        "basis": "observed-blood-sacrifice"
                                                    })
                                                }
                                            } else {
                                                json!({
                                                    "mode": "normal",
                                                    "basis": "user-default-without-blood-sacrifice"
                                                })
                                            };
                                            obj.insert("difficulty".to_string(), diff_obj);
                                        }
                                        let point = json!({
                                            "observedAt": snap.through_observed_at,
                                            "status": snap.status,
                                            "actors": snap.actors,
                                            "mechanics": snap.mechanics,
                                            "transfers": snap.transfers,
                                            "model": snap.model,
                                            "policySha256": snap.policy_sha256,
                                        });
                                        series.entry(bid.to_string()).or_default().push(point);
                                        if snap.through_observed_at.as_deref()
                                            == Some(final_obs_iso)
                                        {
                                            results.insert(bid.to_string(), snap_val);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            cursors[idx].advance()?;
        }

        Ok((results, series))
    })();

    match replay_result {
        Ok((results, series)) => {
            let mut revisions = HashMap::new();
            let mut rejected = Vec::new();
            for item in &affected {
                let bid = item
                    .battle
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if let Some(res) = results
                    .get(&bid)
                    .filter(|r| is_compatible_attribution(domain, &gd_identity, r))
                {
                    let battle_rel = format!("battles/{}/battle.json", item.path_key);
                    let digest = if let Ok(Some(raw)) = reader.read_raw_json_bytes(&battle_rel) {
                        hex::encode(Sha256::digest(strip_utf8_bom(&raw)))
                    } else {
                        hex::encode(Sha256::digest(
                            serde_json::to_string(&item.battle)?.as_bytes(),
                        ))
                    };
                    let rev = json!({
                        "kind": "saved-decoded-record-replay",
                        "battleObjectSha256": digest,
                        "result": res,
                        "series": series.get(&bid).cloned().unwrap_or_default(),
                        "statisticsRecovery": final_stats.get(&bid).and_then(|(_, rec)| rec.clone()),
                    });
                    revisions.insert(bid, rev);
                } else {
                    rejected.push(bid);
                }
            }
            let status = if rejected.is_empty() {
                "recovered"
            } else {
                "partial"
            };
            Ok(HistoricalAttributionOutcome {
                meta: json!({
                    "status": status,
                    "recovered": revisions.len(),
                    "message": if rejected.is_empty() { Value::Null } else { json!("部分场次缺少完整归因截止证据，保留原记录。") }
                }),
                revisions,
            })
        }
        Err(_) => Ok(HistoricalAttributionOutcome {
            meta: json!({
                "status": "unavailable",
                "message": "破核解算缺少完整、有序的保存记录，保留原伤害；未补造机制贡献。"
            }),
            revisions: HashMap::new(),
        }),
    }
}

#[derive(Debug, Clone)]
pub struct PreparseResult {
    pub package: PackageBuildResult,
    pub selected_fights: usize,
    pub total_fights: usize,
}

/// Build a compact `.parsed.yylogs` (`mode: "parsed-v1"`) report archive from a capture dir or raw `.yylogs`.
pub fn build_parsed_package_from_reader<F>(
    reader: &SourceReader,
    destination: &Path,
    domain: &Arc<DomainContext>,
    activity_cfg: &ActivityLeadInsConfig,
    selected_paths: Option<&[String]>,
    mut on_progress: F,
) -> Result<PreparseResult>
where
    F: FnMut(usize, usize, &str),
{
    if reader.mode() == PARSED_MODE {
        bail!("所选文件已经是预解析报告包，可直接上传。");
    }
    if destination.exists() {
        bail!("Destination already exists: {}", destination.display());
    }
    let manifest_check = reader.read_json("manifest.json")?;
    assert_upload_eligible_manifest(manifest_check.as_ref())?;

    let mut warnings = Vec::new();
    on_progress(1, 10, "正在读取战斗索引与首领结果…");
    let inspected = inspect_reader_battles(reader, domain, &mut warnings)?;
    if inspected.loaded.is_empty() {
        bail!("没有找到可解析的战斗场次");
    }

    let chosen: Vec<&LoadedBattle> = if let Some(sel) = selected_paths {
        if sel.is_empty() {
            inspected.loaded.iter().collect()
        } else {
            let wanted: HashSet<&str> = sel.iter().map(|s| s.as_str()).collect();
            let list: Vec<&LoadedBattle> = inspected
                .loaded
                .iter()
                .filter(|x| wanted.contains(x.path_key.as_str()))
                .collect();
            if list.is_empty() {
                bail!("请至少勾选一场战斗");
            }
            if list.len() != wanted.len() {
                bail!("部分所选战斗不存在，请刷新场次列表");
            }
            list
        }
    } else {
        inspected.loaded.iter().collect()
    };

    let starts: Vec<i64> = chosen
        .iter()
        .filter_map(|x| {
            x.battle
                .pointer("/clock/startObservedAt")
                .and_then(|v| v.as_str())
                .and_then(parse_iso_ms)
        })
        .collect();
    if starts.is_empty() {
        bail!("战斗缺少有效开始时间");
    }
    let ends: Vec<i64> = chosen
        .iter()
        .filter_map(|x| {
            x.battle
                .pointer("/clock/endObservedAt")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    x.battle
                        .pointer("/statistics/observedAt")
                        .and_then(|v| v.as_str())
                })
                .and_then(parse_iso_ms)
        })
        .collect();
    let t0 = *starts.iter().min().unwrap();
    let end_time_report = ends
        .iter()
        .chain(starts.iter())
        .copied()
        .max()
        .unwrap_or(t0);
    let rel_ms = |iso: &str| -> Option<i64> { parse_iso_ms(iso).map(|ms| ms.saturating_sub(t0)) };

    let timeline_gd_identity =
        resolve_game_data_identity(&chosen[0].battle, manifest_check.as_ref());
    let current_hd = domain.is_20261225(&timeline_gd_identity);

    on_progress(2, 10, "正在本地核算团辅与破核归因…");
    let hist = compute_historical_attribution(reader, domain, &chosen, &mut warnings)?;
    let saved_revs = reader.read_json("attribution-revisions.json")?;
    let mut merged_revs: HashMap<String, Value> = HashMap::new();
    let chosen_by_id: HashMap<&str, &LoadedBattle> = chosen
        .iter()
        .filter_map(|x| x.battle.get("id").and_then(|v| v.as_str()).map(|id| (id, *x)))
        .collect();
    if let Some(doc) = saved_revs.as_ref() {
        if doc.get("schemaVersion").and_then(|v| v.as_u64()) == Some(1) {
            if let Some(revs) = doc.get("revisions").and_then(|v| v.as_object()) {
                for (k, v) in revs {
                    let Some(loaded) = chosen_by_id.get(k.as_str()) else {
                        continue;
                    };
                    let Some(res_val) = v.get("result") else {
                        continue;
                    };
                    let Some(res_obj) = res_val.as_object().filter(|m| !m.is_empty()) else {
                        continue;
                    };
                    let battle_gd =
                        resolve_game_data_identity(&loaded.battle, manifest_check.as_ref());
                    if !is_compatible_attribution(domain, &battle_gd, res_val) {
                        continue;
                    }
                    if res_obj.get("status").and_then(|s| s.as_str()) != Some("estimated") {
                        continue;
                    }
                    if let Some(sha_val) = v.get("battleObjectSha256").filter(|s| !s.is_null()) {
                        let Some(expected_sha) = sha_val.as_str() else {
                            continue;
                        };
                        let canonical_sha = serde_json::to_string(&loaded.battle)
                            .ok()
                            .map(|s| hex::encode(Sha256::digest(s.as_bytes())));
                        let raw_sha = reader
                            .read_raw_json_bytes(&format!("battles/{}/battle.json", loaded.path_key))
                            .ok()
                            .flatten()
                            .map(|b| hex::encode(Sha256::digest(strip_utf8_bom(&b))));
                        let sha_ok = canonical_sha
                            .as_deref()
                            .is_some_and(|c| c.eq_ignore_ascii_case(expected_sha))
                            || raw_sha
                                .as_deref()
                                .is_some_and(|r| r.eq_ignore_ascii_case(expected_sha));
                        if !sha_ok {
                            continue;
                        }
                    }
                    if let Some(rev_npc) = res_obj.get("npcNo").filter(|n| !n.is_null()) {
                        if loaded.battle.pointer("/clock/npcNo") != Some(rev_npc) {
                            continue;
                        }
                    }
                    if let Some(rev_anchor) =
                        res_obj.get("encounterAnchor").filter(|a| !a.is_null())
                    {
                        if loaded.battle.pointer("/clock/startObservedAt") != Some(rev_anchor) {
                            continue;
                        }
                    }
                    if let Some(rev_sid) = res_obj
                        .get("source")
                        .and_then(|s| s.get("sessionId"))
                        .filter(|s| !s.is_null())
                    {
                        if loaded.battle.pointer("/source/sessionId") != Some(rev_sid) {
                            continue;
                        }
                    }
                    if let Some(rev_src) = res_obj.get("source").filter(|s| s.is_object()) {
                        let rev_gd =
                            GameDataIdentity::from_manifest_json(rev_src.get("gameData"));
                        if rev_gd != battle_gd {
                            continue;
                        }
                    }
                    merged_revs.insert(k.clone(), v.clone());
                }
            }
        }
    }
    for (k, v) in hist.revisions {
        merged_revs.insert(k, v);
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let spill_work = destination.with_extension(format!("parse-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&spill_work)?;
    let _cleanup = TempDirGuard(spill_work.clone());
    let mut spill = FightSpillStore::new(&spill_work)?;

    on_progress(3, 10, &format!("正在解析 {} 场战斗统计曲线…", chosen.len()));

    struct FightBuild {
        id: usize,
        battle_path: String,
        battle_id: String,
        status: Value,
        outcome: Value,
        npc_no: Value,
        dungeon_sid: Value,
        dungeon_game_id: Value,
        difficulty: Value,
        name: String,
        start_time: i64,
        end_time: i64,
        reception_duration_ms: i64,
        server_duration_sec: Option<f64>,
        timing_basis: Value,
        ended: bool,
        start_iso: String,
        npcs: Vec<Value>,
        npc_hashes: HashSet<String>,
        players: Vec<String>,
        final_statistics: Value,
        statistics_recovery: Option<Value>,
        final_attribution: Value,
        settlement: Value,
        activity_states: Vec<Value>,
        rdps_buff_intervals: Vec<Value>,
        pre_start_hits: u64,
    }

    let mut fights: Vec<FightBuild> = Vec::with_capacity(chosen.len());
    let mut chosen_completion_events: Vec<Value> = Vec::new();

    for x in &chosen {
        let b = &x.battle;
        let bid = b
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or(&x.path_key)
            .to_string();
        if let Some(comp) = inspected
            .outcomes
            .get(&bid)
            .and_then(|o| o.completion_event.as_ref())
        {
            chosen_completion_events.push(comp.clone());
        }
        let fight_id = fights.len() + 1;

        let mut sealed_cand: Option<Value> = None;
        let mut observed_settlement: Option<Value> = None;
        let mut observed_durations: HashSet<u64> = HashSet::new();
        let mut last_series_t: Option<i64> = None;

        reader.each_jsonl(
            &format!("battles/{}/statistics.jsonl", x.path_key),
            None,
            &mut warnings,
            |r, _| {
                if let Some(c) = settled_candidate(b, &r) {
                    sealed_cand = Some(c);
                }
                if let Some(obs) = observed_settlement_candidate(b, &r, domain) {
                    if let Some(tc) = obs.get("timeCostSeconds").and_then(|v| v.as_f64()) {
                        observed_durations.insert(tc.to_bits());
                    }
                    observed_settlement = Some(obs);
                }
                let t = r
                    .get("observedAt")
                    .and_then(|v| v.as_str())
                    .and_then(rel_ms)
                    .unwrap_or(0);
                last_series_t = Some(t);
                let auth_tc = r.get("lastAuthoritativeTimeCost").and_then(|lat| {
                    if lat.get("npcNo") == r.get("npcNo") {
                        lat.get("seconds").cloned()
                    } else {
                        None
                    }
                });
                let mut actors_map = Map::new();
                if let Some(arr) = r.get("actors").and_then(|v| v.as_array()) {
                    for a in arr {
                        if let Some(id_hash) = a.get("idHash").and_then(|v| v.as_str()) {
                            actors_map.insert(
                                id_hash.to_string(),
                                json!([
                                    a.get("damage").and_then(|v| v.as_f64()).unwrap_or(0.0),
                                    a.get("heal").and_then(|v| v.as_f64()).unwrap_or(0.0),
                                    a.get("absorbDmg").and_then(|v| v.as_f64()).unwrap_or(0.0)
                                ]),
                            );
                        }
                    }
                }
                let pt = json!({
                    "t": t,
                    "timeCost": r.get("timeCostSeconds").cloned().unwrap_or(Value::Null),
                    "authoritativeTimeCost": auth_tc.unwrap_or(Value::Null),
                    "actors": actors_map,
                });
                spill.push(fight_id, "series", &pt)?;
                Ok(true)
            },
        )?;

        let obs_sel = if observed_durations.len() == 1 {
            observed_settlement
        } else {
            None
        };
        let (final_stats, stats_recovery) = select_settled_statistics(b, sealed_cand, obs_sel);

        let battle_gd = resolve_game_data_identity(b, manifest_check.as_ref());
        let rev = merged_revs.get(&bid);
        if let Some(rev_series) = rev
            .and_then(|rv| rv.get("series"))
            .and_then(|v| v.as_array())
        {
            for pt in rev_series {
                let mut obj = pt.clone();
                if let Some(map) = obj.as_object_mut() {
                    if let Some(t) = map
                        .get("observedAt")
                        .and_then(|v| v.as_str())
                        .and_then(rel_ms)
                    {
                        map.insert("t".to_string(), json!(t));
                    }
                }
                spill.push(fight_id, "attributionSeries", &obj)?;
            }
        } else {
            let snap_rel = format!("battles/{}/snapshots.jsonl", x.path_key);
            if reader.has(&snap_rel) {
                reader.each_jsonl(&snap_rel, None, &mut warnings, |r, _| {
                    let Some(a) = r.get("attribution").filter(|a| !a.is_null()) else {
                        return Ok(true);
                    };
                    if !is_compatible_attribution(domain, &battle_gd, a) {
                        return Ok(true);
                    }
                    let t = r
                        .pointer("/statistics/observedAt")
                        .or_else(|| a.get("publishedAt"))
                        .and_then(|v| v.as_str())
                        .and_then(rel_ms)
                        .unwrap_or(0);
                    let pt = json!({
                        "t": t,
                        "status": a.get("status").cloned().unwrap_or(Value::Null),
                        "reasons": a.get("reasons").cloned().unwrap_or_else(|| json!([])),
                        "actors": a.get("actors").cloned().unwrap_or(Value::Null),
                        "transfers": a.get("transfers").cloned().unwrap_or(Value::Null),
                        "mechanics": a.get("mechanics").cloned().unwrap_or_else(|| json!([])),
                    });
                    spill.push(fight_id, "attributionSeries", &pt)?;
                    Ok(true)
                })?;
            }
        }

        let start_iso = b
            .pointer("/clock/startObservedAt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let start_time = rel_ms(&start_iso).unwrap_or(0);
        let last_seen = last_series_t.unwrap_or(start_time);
        let end_time = b
            .pointer("/clock/endObservedAt")
            .and_then(|v| v.as_str())
            .and_then(rel_ms)
            .unwrap_or(last_seen);
        let (preview_name, _, resolved_diff) = resolve_battle_name(b, domain);

        let mut npcs = Vec::new();
        let mut npc_hashes = HashSet::new();
        if let Some(arr) = b
            .pointer("/clock/identityContext/npcs")
            .and_then(|v| v.as_array())
        {
            for n in arr {
                if let Some(h) = n.get("actorHash").and_then(|v| v.as_str()) {
                    npc_hashes.insert(h.to_string());
                }
                npcs.push(json!({
                    "hash": n.get("actorHash").cloned().unwrap_or(Value::Null),
                    "npcTemplateNo": n.get("npcTemplateNo").cloned().unwrap_or(Value::Null),
                    "serialId": n.get("serialId").or_else(|| n.get("dungeonSerialId")).cloned().unwrap_or(Value::Null),
                }));
            }
        }
        let players: Vec<String> = final_stats
            .get("actors")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|a| a.get("idHash").and_then(|v| v.as_str()).map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let server_duration_sec = final_stats
            .get("timeCostSeconds")
            .and_then(|v| v.as_f64())
            .filter(|&s| s.is_finite() && s > 0.0);

        let final_attr = rev
            .and_then(|rv| rv.get("result"))
            .cloned()
            .or_else(|| {
                b.get("attribution")
                    .filter(|a| !a.is_null() && is_compatible_attribution(domain, &battle_gd, a))
                    .cloned()
            })
            .unwrap_or(Value::Null);

        let outcome = inspected
            .outcomes
            .get(&bid)
            .map(|o| o.outcome.clone())
            .unwrap_or_else(|| json!({ "result": "wipe", "basis": "no-kill-evidence-binary-policy" }));

        fights.push(FightBuild {
            id: fight_id,
            battle_path: x.path_key.clone(),
            battle_id: bid,
            status: b.get("status").cloned().unwrap_or(Value::Null),
            outcome,
            npc_no: b.pointer("/clock/npcNo").cloned().unwrap_or(Value::Null),
            dungeon_sid: b
                .pointer("/clock/identityContext/dungeonSid")
                .cloned()
                .unwrap_or(Value::Null),
            dungeon_game_id: b
                .pointer("/clock/identityContext/dungeonGameId")
                .cloned()
                .unwrap_or(Value::Null),
            difficulty: resolved_diff,
            name: preview_name,
            start_time,
            end_time,
            reception_duration_ms: end_time.saturating_sub(start_time),
            server_duration_sec,
            timing_basis: b
                .pointer("/clock/timingBasis")
                .cloned()
                .unwrap_or(Value::Null),
            ended: b
                .pointer("/clock/endObservedAt")
                .is_some_and(|v| !v.is_null()),
            start_iso,
            npcs,
            npc_hashes,
            players,
            final_statistics: final_stats,
            statistics_recovery: stats_recovery,
            final_attribution: final_attr,
            settlement: Value::Null,
            activity_states: Vec::new(),
            rdps_buff_intervals: Vec::new(),
            pre_start_hits: 0,
        });
    }

    // Build fast fightAt lookup matching upstream maxEndBefore + hintIdx
    let mut max_end_before = vec![i64::MIN; fights.len()];
    for i in 1..fights.len() {
        max_end_before[i] = max_end_before[i - 1].max(fights[i - 1].end_time);
    }
    let find_fight_idx = |fights: &[FightBuild], hint: &mut usize, t: i64, pre: i64| -> Option<usize> {
        if !fights.is_empty() {
            let h = *hint;
            if h < fights.len()
                && t >= fights[h].start_time.saturating_sub(pre)
                && t <= fights[h].end_time.saturating_add(POST_END_MS)
                && max_end_before[h].saturating_add(POST_END_MS) < t
            {
                return Some(h);
            }
            if h + 1 < fights.len()
                && t >= fights[h + 1].start_time.saturating_sub(pre)
                && t <= fights[h + 1].end_time.saturating_add(POST_END_MS)
                && max_end_before[h + 1].saturating_add(POST_END_MS) < t
            {
                *hint = h + 1;
                return Some(h + 1);
            }
        }
        for (i, f) in fights.iter().enumerate() {
            if t >= f.start_time.saturating_sub(pre) && t <= f.end_time.saturating_add(POST_END_MS)
            {
                *hint = i;
                return Some(i);
            }
        }
        None
    };

    if reader.has("settlement-details.jsonl") {
        reader.each_jsonl("settlement-details.jsonl", None, &mut warnings, |r, _| {
            if r.get("kind").and_then(|v| v.as_str()) != Some("server-detailed-settlement") {
                return Ok(true);
            }
            let anchor = r
                .pointer("/encounterContext/startObservedAt")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let npc = r.pointer("/encounterContext/npcNo");
            if let Some(f) = fights
                .iter_mut()
                .find(|x| x.start_iso == anchor && Some(&x.npc_no) == npc)
            {
                f.settlement = json!({
                    "observedAt": r.get("observedAt").and_then(|v| v.as_str()).and_then(rel_ms),
                    "timeCostSeconds": r.get("timeCostSeconds").cloned().unwrap_or(Value::Null),
                    "actors": r.get("actors").cloned().unwrap_or(Value::Null),
                    "limits": r.get("limits").cloned().unwrap_or(Value::Null),
                    "association": r.pointer("/encounterContext/association").cloned().unwrap_or(Value::Null),
                    "payloadSha256": r.get("payloadSha256").cloned().unwrap_or(Value::Null),
                });
            }
            Ok(true)
        })?;
    }

    on_progress(5, 10, "正在本地聚合逐击伤害与治疗事件…");
    let mut hint = 0usize;
    if reader.has("damage-events.jsonl") {
        reader.each_jsonl("damage-events.jsonl", None, &mut warnings, |r, _| {
            let Some(t) = r
                .get("observedAt")
                .and_then(|v| v.as_str())
                .and_then(rel_ms)
            else {
                return Ok(true);
            };
            let Some(fi) = find_fight_idx(&fights, &mut hint, t, PRE_START_MS) else {
                return Ok(true);
            };
            let f = &mut fights[fi];
            if t < f.start_time {
                f.pre_start_hits += 1;
                let s = r
                    .get("sourceActorHash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let d = r
                    .get("targetActorHash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !f.npc_hashes.contains(s) && !f.npc_hashes.contains(d) {
                    return Ok(true);
                }
            }
            let flags = match r.get("damageFlags") {
                Some(Value::Null) => Some(0),
                Some(v) => json_as_i64(v),
                None => None,
            };
            let mut hit = json!({
                "t": t,
                "s": r.get("sourceActorHash").cloned().unwrap_or(Value::Null),
                "d": r.get("targetActorHash").cloned().unwrap_or(Value::Null),
                "a": r.get("rawSkillId").and_then(json_as_i64).unwrap_or(0),
                "cp": r.get("rawCalcpointId").and_then(json_as_i64),
                "amt": r.get("amount").cloned().unwrap_or(Value::Null),
                "hurt": r.get("hurt").cloned().unwrap_or(Value::Null),
                "ht": hit_type_label(flags),
                "buffDmg": flags.map(|fl| (fl & 524_288) != 0),
                "seq": r.get("sequence").cloned().unwrap_or(Value::Null),
                "ord": r.get("transportRecordOrdinal").cloned().unwrap_or(Value::Null),
            });
            if current_hd {
                if let Some(ck) = r.get("currentKungfu").and_then(json_as_i64) {
                    if let Some(obj) = hit.as_object_mut() {
                        obj.insert("currentKungfu".to_string(), json!(ck));
                    }
                }
            }
            spill.push(f.id, "hits", &hit)?;
            Ok(true)
        })?;
    }

    hint = 0;
    if reader.has("auxiliary-number-tips.jsonl") {
        reader.each_jsonl(
            "auxiliary-number-tips.jsonl",
            Some("heal"),
            &mut warnings,
            |r, _| {
                if r.get("resource").and_then(|v| v.as_str()) != Some("hp")
                    || !r
                        .get("kind")
                        .and_then(|v| v.as_str())
                        .is_some_and(|k| k.contains("heal"))
                {
                    return Ok(true);
                }
                let Some(t) = r
                    .get("observedAt")
                    .and_then(|v| v.as_str())
                    .and_then(rel_ms)
                else {
                    return Ok(true);
                };
                let Some(fi) = find_fight_idx(&fights, &mut hint, t, 0) else {
                    return Ok(true);
                };
                let heal = json!({
                    "t": t,
                    "s": r.get("sourceActorHash").cloned().unwrap_or(Value::Null),
                    "d": r.get("targetActorHash").cloned().unwrap_or(Value::Null),
                    "a": r.get("rawSkillId").and_then(json_as_i64).unwrap_or(0),
                    "amt": r.get("amount").cloned().unwrap_or(Value::Null),
                });
                spill.push(fights[fi].id, "heals", &heal)?;
                Ok(true)
            },
        )?;
    }

    on_progress(7, 10, "正在本地计算增益覆盖与活跃区间…");
    let mut last_target: HashMap<String, String> = HashMap::new();
    let timeline_rs = domain.ruleset_for(&timeline_gd_identity);
    let mut rdps_timeline =
        SimpleRdpsStream::with_game_data_identity(Arc::clone(domain), timeline_gd_identity);
    let mut activity_tracker = ActivityTracker::new(activity_cfg);
    hint = 0;
    if reader.has("buff-events.jsonl") {
        reader.each_jsonl("buff-events.jsonl", None, &mut warnings, |r, _| {
            let kind = r.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let buff_no = r.get("buffNo").and_then(|v| v.as_u64()).map(|n| n as u32);
            let inst = r
                .get("buffInstanceHash")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let target = if let Some(t) = r
                .get("targetActorHash")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                if let Some(ref i) = inst {
                    last_target.insert(i.clone(), t.to_string());
                }
                Some(t.to_string())
            } else {
                inst.as_ref().and_then(|i| last_target.get(i).cloned())
            };
            activity_tracker.observe(&r, target.as_deref());
            if buff_no.is_some_and(|b| timeline_rs.rules_by_id.contains_key(&b))
                || kind == "remove_candidate"
                || kind == "unknown_operation"
                || kind.contains("clear")
                || kind.contains("aoi")
                || kind.contains("leave")
            {
                if let Some(obs_ms) = r
                    .get("observedAt")
                    .and_then(|v| v.as_str())
                    .and_then(parse_iso_ms)
                {
                    let mut bev = json_to_buff_event(&r, current_hd);
                    if bev.target_actor_hash.is_none() {
                        bev.target_actor_hash =
                            target.as_deref().and_then(ActorId::from_hex_16);
                    }
                    let ord = extract_ordinal(&r);
                    rdps_timeline.observe_buff_with_ordinal(&bev, obs_ms, ord);
                }
            }
            let Some(target) = target else {
                return Ok(true);
            };
            let Some(t) = r
                .get("observedAt")
                .and_then(|v| v.as_str())
                .and_then(rel_ms)
            else {
                return Ok(true);
            };
            let Some(fi) = find_fight_idx(&fights, &mut hint, t, 60_000) else {
                return Ok(true);
            };
            let mut row = json!({
                "t": t,
                "k": kind,
                "i": inst,
                "d": target,
                "dc": r.get("targetClass").cloned().unwrap_or(Value::Null),
                "n": r.get("buffNo").cloned().unwrap_or(Value::Null),
                "lv": r.get("level").cloned().unwrap_or(Value::Null),
                "s": r.get("sourceActorHash").cloned().unwrap_or(Value::Null),
                "dur": r.get("durationSeconds").cloned().unwrap_or(Value::Null),
                "st": r.get("startTimestampSeconds").cloned().unwrap_or(Value::Null),
                "ord": r.get("transportRecordOrdinal").cloned().unwrap_or(Value::Null),
                "sk": r.get("skill_id").cloned().unwrap_or(Value::Null),
            });
            if current_hd {
                if let Some(n) = r
                    .get("charge_level")
                    .and_then(|v| v.as_i64())
                    .filter(|&n| n > 0)
                {
                    if let Some(obj) = row.as_object_mut() {
                        obj.insert("stacks".to_string(), json!(n));
                    }
                }
            }
            spill.push(fights[fi].id, "buffRows", &row)?;
            Ok(true)
        })?;
    }

    let bh = rdps_timeline.buff_history();
    for f in &mut fights {
        let abs_start = t0.saturating_add(f.start_time);
        let abs_end = t0.saturating_add(f.end_time);
        let obs_diff = observed_difficulty_from_intervals(
            bh,
            abs_start,
            abs_end,
            &f.players,
            domain,
        );
        if obs_diff.get("mode").and_then(|v| v.as_str()) == Some("challenge") {
            f.difficulty = obs_diff;
        }
        let mode = f
            .difficulty
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("normal");
        f.name = format_difficulty_name(&f.name, mode);

        f.activity_states = activity_tracker
            .pairs
            .iter()
            .filter(|p| p.start >= abs_start && p.end <= abs_end)
            .map(|p| {
                let mut rel_p = p.clone();
                rel_p.start = rel_p.start.saturating_sub(t0);
                rel_p.end = rel_p.end.saturating_sub(t0);
                serde_json::to_value(rel_p).unwrap_or(Value::Null)
            })
            .collect();

        f.rdps_buff_intervals = bh
            .iter()
            .filter(|iv| iv.start_ms < abs_end && iv.end_ms > abs_start)
            .map(|iv| {
                let mut val = serde_json::to_value(iv).unwrap_or(Value::Null);
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "start".to_string(),
                        json!(f.start_time.max(iv.start_ms.saturating_sub(t0))),
                    );
                    obj.insert(
                        "end".to_string(),
                        json!(f.end_time.min(iv.end_ms.saturating_sub(t0))),
                    );
                }
                val
            })
            .collect();
    }

    on_progress(8, 10, "正在本地聚合真气、精元与属性状态…");
    if reader.has("resource-states.jsonl") {
        reader.each_jsonl(
            "resource-states.jsonl",
            Some("observed-resource-state"),
            &mut warnings,
            |r, _| {
                if r.get("kind").and_then(|v| v.as_str()) != Some("observed-resource-state") {
                    return Ok(true);
                }
                let res_id = r.get("resourceId").and_then(|v| v.as_i64());
                let val = r.get("value").and_then(|v| v.as_f64());
                let mstat = r.get("mappingStatus").and_then(|v| v.as_str());
                if !matches!(res_id, Some(2) | Some(16))
                    || !val.is_some_and(|v| v.is_finite() && v >= 0.0)
                    || !matches!(mstat, Some("confirmed") | Some("candidate"))
                {
                    return Ok(true);
                }
                let Some(t) = r
                    .get("observedAt")
                    .and_then(|v| v.as_str())
                    .and_then(rel_ms)
                else {
                    return Ok(true);
                };
                if let Some(f) = fights.iter().find(|x| t >= x.start_time && t <= x.end_time) {
                    let mut obj = r.clone();
                    if let Some(m) = obj.as_object_mut() {
                        m.insert("t".to_string(), json!(t));
                    }
                    spill.push(f.id, "resources", &obj)?;
                }
                Ok(true)
            },
        )?;
    }

    hint = 0;
    if reader.has("encounter-events.jsonl") {
        reader.each_jsonl(
            "encounter-events.jsonl",
            Some("target-qi-state"),
            &mut warnings,
            |r, _| {
                if r.get("kind").and_then(|v| v.as_str()) != Some("target-qi-state") {
                    return Ok(true);
                }
                let Some(t) = r
                    .get("observedAt")
                    .and_then(|v| v.as_str())
                    .and_then(rel_ms)
                else {
                    return Ok(true);
                };
                if let Some(fi) = find_fight_idx(&fights, &mut hint, t, 0) {
                    let qi = json!({
                        "t": t,
                        "d": r.get("targetActorHash").cloned().unwrap_or(Value::Null),
                        "qi": r.get("currentQi").cloned().unwrap_or(Value::Null),
                        "weak": r.get("weak").and_then(|v| v.as_bool()).unwrap_or(false),
                    });
                    spill.push(fights[fi].id, "qi", &qi)?;
                }
                Ok(true)
            },
        )?;
    }

    hint = 0;
    if reader.has("attribute-events.jsonl") {
        reader.each_jsonl(
            "attribute-events.jsonl",
            Some("decoded-observation"),
            &mut warnings,
            |r, _| {
                if r.get("status").and_then(|v| v.as_str()) != Some("decoded-observation") {
                    return Ok(true);
                }
                let Some(t) = r
                    .get("observedAt")
                    .and_then(|v| v.as_str())
                    .and_then(rel_ms)
                else {
                    return Ok(true);
                };
                if let Some(fi) = find_fight_idx(&fights, &mut hint, t, 0) {
                    let attr = json!({
                        "t": t,
                        "d": r.get("targetActorHash").cloned().unwrap_or(Value::Null),
                        "attr": r.get("attribute").cloned().unwrap_or(Value::Null),
                        "v": r.get("value").cloned().unwrap_or(Value::Null),
                        "initial": r.get("initial").and_then(|v| v.as_bool()).unwrap_or(false),
                    });
                    spill.push(fights[fi].id, "attributes", &attr)?;
                }
                Ok(true)
            },
        )?;
    }

    spill.flush_all()?;

    on_progress(9, 10, "正在封装轻量预解析报告包…");
    let session_id = chosen[0]
        .battle
        .pointer("/source/sessionId")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let mut plan: Vec<String> = Vec::new();
    plan.push("battles/index.jsonl".to_string());
    for x in &chosen {
        plan.push(format!("battles/{}/battle.json", x.path_key));
    }
    if reader.has("identities.json") {
        plan.push("identities.json".to_string());
    }
    if !chosen_completion_events.is_empty() {
        plan.push("fight-outcome-events.jsonl".to_string());
    }
    plan.push(PARSED_META_FILE.to_string());
    for f in &fights {
        plan.push(format!("parsed/fights/{}.jsonl", f.id));
    }
    plan.sort();

    let mut builder = YylogsPackageBuilder::create(
        destination,
        Some(PARSED_MODE),
        Some(1),
        reader.limits().clone(),
    )?;

    for member_rel in &plan {
        builder.write_member(member_rel, |mw| {
            if member_rel == "battles/index.jsonl" {
                for x in &chosen {
                    mw.write_line(&serde_json::to_string(&x.entry)?)?;
                }
                return Ok(());
            }
            if member_rel.starts_with("battles/") && member_rel.ends_with("/battle.json") {
                if let Some(raw) = reader.read_raw_json_bytes(member_rel)? {
                    let stripped = strip_utf8_bom(&raw);
                    let _: Value = serde_json::from_slice(stripped)
                        .with_context(|| format!("invalid json in {member_rel}"))?;
                    mw.write_bytes(stripped)?;
                }
                return Ok(());
            }
            if member_rel == "identities.json" {
                let obj = reader
                    .read_json("identities.json")?
                    .unwrap_or_else(|| json!({ "names": [] }));
                mw.write_bytes(serde_json::to_string(&obj)?.as_bytes())?;
                return Ok(());
            }
            if member_rel == "fight-outcome-events.jsonl" {
                let mut sorted = chosen_completion_events.clone();
                sorted.sort_by_key(|ev| {
                    (
                        ev.get("transportRecordOrdinal")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0),
                        ev.get("observedAt")
                            .and_then(|v| v.as_str())
                            .and_then(parse_iso_ms)
                            .unwrap_or(0),
                    )
                });
                for ev in sorted {
                    mw.write_line(&serde_json::to_string(&ev)?)?;
                }
                return Ok(());
            }
            if member_rel == PARSED_META_FILE {
                let meta_fights: Vec<Value> = fights
                    .iter()
                    .map(|f| {
                        json!({
                            "id": f.id,
                            "battlePath": f.battle_path,
                            "battleId": f.battle_id,
                            "name": f.name,
                            "difficulty": f.difficulty,
                            "outcome": f.outcome,
                            "npcNo": f.npc_no,
                            "dungeonSid": f.dungeon_sid,
                            "dungeonGameId": f.dungeon_game_id,
                            "startTime": f.start_time,
                            "endTime": f.end_time,
                            "serverDurationSec": f.server_duration_sec,
                            "ended": f.ended,
                            "startIso": f.start_iso,
                            "players": f.players,
                        })
                    })
                    .collect();
                let doc = json!({
                    "schemaVersion": REPORT_SCHEMA_VERSION,
                    "parserVersion": 1,
                    "sessionId": session_id,
                    "startTime": t0,
                    "endTime": end_time_report,
                    "fightCount": fights.len(),
                    "historicalAttribution": hist.meta,
                    "fights": meta_fights,
                });
                mw.write_bytes(serde_json::to_string(&doc)?.as_bytes())?;
                return Ok(());
            }
            if let Some(rest) = member_rel.strip_prefix("parsed/fights/") {
                if let Some(num) = rest.strip_suffix(".jsonl") {
                    if let Ok(fid) = num.parse::<usize>() {
                        let f = &fights[fid - 1];
                        let head = json!({
                            "section": "head",
                            "fight": {
                                "id": f.id,
                                "battleId": f.battle_id,
                                "status": f.status,
                                "outcome": f.outcome,
                                "npcNo": f.npc_no,
                                "dungeonSid": f.dungeon_sid,
                                "dungeonGameId": f.dungeon_game_id,
                                "difficulty": f.difficulty,
                                "name": f.name,
                                "startTime": f.start_time,
                                "endTime": f.end_time,
                                "receptionDurationMs": f.reception_duration_ms,
                                "serverDurationSec": f.server_duration_sec,
                                "timingBasis": f.timing_basis,
                                "ended": f.ended,
                                "startIso": f.start_iso,
                                "npcs": f.npcs,
                                "players": f.players,
                                "finalStatistics": f.final_statistics,
                                "statisticsRecovery": f.statistics_recovery,
                                "finalAttribution": f.final_attribution,
                                "settlement": f.settlement,
                                "activityStates": f.activity_states,
                                "rdpsBuffIntervals": f.rdps_buff_intervals,
                                "preStartHits": f.pre_start_hits,
                            }
                        });
                        mw.write_line(&serde_json::to_string(&head)?)?;
                        for field in SPILL_FIELDS {
                            spill.write_chunked_section(fid, field, mw)?;
                        }
                    }
                }
            }
            Ok(())
        })?;
    }

    reader.assert_unchanged()?;
    let package = builder.finish(warnings)?;
    on_progress(10, 10, "本地预解析完成");
    Ok(PreparseResult {
        package,
        selected_fights: chosen.len(),
        total_fights: inspected.loaded.len(),
    })
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_to_buff_and_encounter_events_populate_skill_complete_fields_and_identity() {
        let default_ev = BuffEvent::default();
        assert_eq!(default_ev.skill_id, None);
        assert!(!default_ev.complete_fields);

        let row = json!({
            "kind": "apply_candidate",
            "bag": "ac_buffs",
            "targetActorHash": "aaaa000000000001",
            "sourceActorHash": "aaaa000000000001",
            "buffInstanceHash": "inst-act-1",
            "buffNo": 431000,
            "skill_id": 20401004.0,
            "completeFields": true,
            "durationSeconds": 4.0,
            "startTimestampSeconds": 100.0
        });
        let ev = json_to_buff_event(&row, true);
        assert_eq!(ev.skill_id, Some(20401004));
        assert!(ev.complete_fields);

        let id_row = json!({
            "kind": "encounter-identity",
            "spaceHash": "dddd000000000001",
            "dungeonSid": 278,
            "dungeonGameId": 620,
            "preset": 10487,
            "npcs": [{
                "actorHash": "cccc000000000009",
                "entityClass": "Npc",
                "npcTemplateNo": 24800015,
                "serialId": 6,
                "dungeonSerialId": 6
            }]
        });
        match json_to_encounter_event(&id_row) {
            Some(EncounterEvent::Identity(ctx)) => {
                assert_eq!(ctx.preset, 10487);
                assert_eq!(ctx.npcs.len(), 1);
                assert_eq!(ctx.npcs[0].npc_template_no, Some(24800015));
            }
            other => panic!("expected EncounterEvent::Identity, got {other:?}"),
        }
    }
}
