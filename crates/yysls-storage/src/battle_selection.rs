//! Fight inspection, outcome correlation, and time-windowed fight-selection filtering.
//!
//! 1:1 Rust port of `resources/modules/storage/battle-selection.cjs`.

use crate::yylogs_pack::{
    PARSED_META_FILE, PARSED_MODE, PackageBuildResult, RecoveryWarning, SIDECARS, SourceReader,
    YylogsPackageBuilder, assert_upload_eligible_manifest, is_valid_battle_key, scan_jsonl_reader,
    strip_utf8_bom,
};
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Local, TimeZone};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::path::Path;
use yysls_domain::policy::{
    DomainContext, ResolvedBossIdentity, format_difficulty_name,
};
use yysls_proto::streams::{EncounterIdentityContext, NpcIdentityRow};
use yysls_types::ActorId;

pub fn parse_iso_ms(iso: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(iso)
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn duration_sec_to_ms_saturated(dur_sec: f64) -> Option<i64> {
    if !dur_sec.is_finite() || dur_sec < 0.0 {
        return None;
    }
    let ms = (dur_sec * 1000.0).round();
    if !ms.is_finite() || ms >= i64::MAX as f64 {
        Some(i64::MAX)
    } else {
        Some(ms as i64)
    }
}

pub fn format_local_clock(ms: i64) -> String {
    match Local.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%H:%M:%S").to_string(),
        None => "--:--:--".to_string(),
    }
}

pub fn normal_difficulty_json() -> Value {
    json!({
        "mode": "normal",
        "basis": "user-default-without-blood-sacrifice"
    })
}

pub fn identity_difficulty_json(identity: Option<&ResolvedBossIdentity>) -> Value {
    if let Some(id) = identity {
        if let Some(diff) = &id.difficulty {
            if diff.mode == "normal" || diff.mode == "challenge" {
                return serde_json::to_value(diff).unwrap_or_else(|_| normal_difficulty_json());
            }
        }
        if id.boss_name.ends_with("（挑战模式）") {
            return json!({
                "mode": "challenge",
                "basis": "confirmed-identity"
            });
        }
    }
    normal_difficulty_json()
}

pub fn battle_difficulty_json(
    battle: &Value,
    identity: Option<&ResolvedBossIdentity>,
    domain: &DomainContext,
) -> Value {
    let attr = battle.get("attribution");
    let clock = battle.get("clock");
    let start_iso = clock
        .and_then(|c| c.get("startObservedAt"))
        .and_then(|v| v.as_str());
    let cutoff_iso = attr
        .and_then(|a| a.get("throughObservedAt"))
        .and_then(|v| v.as_str());
    let stats_cutoff_iso = battle
        .get("statistics")
        .and_then(|s| s.get("observedAt"))
        .and_then(|v| v.as_str());

    let same_session = attr
        .and_then(|a| a.pointer("/source/sessionId"))
        .and_then(|v| v.as_str())
        .is_some_and(|sid| {
            !sid.is_empty()
                && battle.pointer("/source/sessionId").and_then(|v| v.as_str()) == Some(sid)
        });
    let same_anchor = attr
        .and_then(|a| a.get("encounterAnchor"))
        .and_then(|v| v.as_str())
        == start_iso;
    let same_npc = attr.and_then(|a| a.get("npcNo")) == clock.and_then(|c| c.get("npcNo"));

    if let (Some(a), Some(start_ms), Some(cutoff_ms)) = (
        attr,
        start_iso.and_then(parse_iso_ms),
        cutoff_iso.and_then(parse_iso_ms),
    ) {
        let stats_ok = stats_cutoff_iso
            .and_then(parse_iso_ms)
            .map(|sc| cutoff_ms <= sc)
            .unwrap_or(true);
        if same_session && same_anchor && same_npc && cutoff_ms >= start_ms && stats_ok {
            if let Some(d) = a.get("difficulty") {
                let mode = d.get("mode").and_then(|v| v.as_str());
                let basis = d.get("basis").and_then(|v| v.as_str());
                let buff_no = d.get("buffNo").and_then(|v| v.as_u64()).map(|n| n as u32);
                if mode == Some("challenge")
                    && basis == Some("observed-blood-sacrifice")
                    && buff_no.is_some_and(|b| domain.challenge_buff_ids.contains(&b))
                {
                    return d.clone();
                }
            }
            if let Some(transfers) = a.get("transfers").and_then(|v| v.as_array()) {
                let has_xueji = transfers.iter().any(|t| {
                    let rule_id = t
                        .get("ruleId")
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                        })
                        .map(|n| n as u32);
                    let prov = t.get("providerId").and_then(|v| v.as_str());
                    let dmg = t.get("creditedDamage").and_then(|v| v.as_f64());
                    rule_id.is_some_and(|r| domain.challenge_buff_ids.contains(&r))
                        && prov == Some("mechanic:xueji")
                        && dmg.is_some_and(|x| x.is_finite() && x > 0.0)
                });
                if has_xueji {
                    return json!({
                        "mode": "challenge",
                        "basis": "observed-blood-sacrifice-transfer"
                    });
                }
            }
        }
    }

    identity_difficulty_json(identity)
}

pub fn parse_identity_context(val: &Value) -> Option<EncounterIdentityContext> {
    let space_hash = val
        .get("spaceHash")
        .and_then(|v| v.as_str())
        .and_then(ActorId::from_hex_16)
        .unwrap_or_default();
    let preset = val.get("preset").and_then(|v| v.as_u64())? as usize;
    let dungeon_sid = val.get("dungeonSid").and_then(|v| v.as_i64());
    let dungeon_game_id = val.get("dungeonGameId").and_then(|v| v.as_i64());
    let mut npcs = Vec::new();
    if let Some(arr) = val.get("npcs").and_then(|v| v.as_array()) {
        for n in arr {
            let Some(actor_hash) = n
                .get("actorHash")
                .and_then(|v| v.as_str())
                .and_then(ActorId::from_hex_16)
            else {
                continue;
            };
            let entity_class = n
                .get("entityClass")
                .and_then(|v| v.as_str())
                .unwrap_or("Npc")
                .to_string();
            let npc_template_no = n.get("npcTemplateNo").and_then(|v| v.as_i64());
            let custom_value_id = n.get("customValueId").and_then(|v| v.as_i64());
            let serial_id = n.get("serialId").and_then(|v| v.as_i64());
            let dungeon_serial_id = n
                .get("dungeonSerialId")
                .and_then(|v| v.as_i64())
                .or(serial_id)
                .unwrap_or(-1);
            npcs.push(NpcIdentityRow {
                actor_hash,
                entity_class,
                npc_template_no,
                custom_value_id,
                serial_id,
                dungeon_serial_id,
            });
        }
    }
    let decoder_proof = val
        .get("decoderProof")
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value::<yysls_proto::DecoderProof>(v.clone()).ok());
    Some(EncounterIdentityContext {
        space_hash,
        dungeon_sid,
        dungeon_game_id,
        npcs,
        preset,
        decoder_proof,
    })
}

pub fn resolve_battle_name(battle: &Value, domain: &DomainContext) -> (String, String, Value) {
    let npc_no = battle
        .pointer("/clock/npcNo")
        .and_then(|v| v.as_i64())
        .or_else(|| battle.pointer("/statistics/npcNo").and_then(|v| v.as_i64()));
    let game_data_sha = battle
        .pointer("/source/gameData/manifestSha256")
        .and_then(|v| v.as_str());

    let identity = battle
        .pointer("/clock/identityContext")
        .and_then(parse_identity_context)
        .and_then(|ctx| {
            if !domain.is_preset_validated(ctx.preset) {
                return None;
            }
            npc_no.and_then(|n| domain.resolve_display_identity(&ctx, n, game_data_sha))
        });

    let diff = battle_difficulty_json(battle, identity.as_ref(), domain);
    let mode = if diff.get("mode").and_then(|v| v.as_str()) == Some("challenge") {
        "challenge"
    } else {
        "normal"
    };
    let raw_name = identity
        .as_ref()
        .map(|i| i.boss_name.clone())
        .unwrap_or_else(|| match npc_no {
            Some(n) => format!("未命名首领 · npcNo {n}"),
            None => "未命名首领".to_string(),
        });
    (
        format_difficulty_name(&raw_name, mode),
        mode.to_string(),
        diff,
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BattleSummary {
    pub index: usize,
    pub id: String,
    pub path: String,
    pub name: String,
    #[serde(rename = "difficultyMode")]
    pub difficulty_mode: String,
    pub outcome: String,
    #[serde(rename = "durationSec")]
    pub duration_sec: u64,
    #[serde(rename = "startObservedAt")]
    pub start_observed_at: Option<String>,
    #[serde(rename = "startTimeText")]
    pub start_time_text: String,
    pub players: usize,
}

#[derive(Debug, Clone)]
pub struct LoadedBattle {
    pub entry: Value,
    pub path_key: String,
    pub battle: Value,
}

#[derive(Debug, Clone)]
pub struct OutcomeResolution {
    pub outcome: Value,
    pub completion_event: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct InspectedBattles {
    pub mode: String,
    pub total_battles: usize,
    pub battles: Vec<BattleSummary>,
    pub loaded: Vec<LoadedBattle>,
    pub outcomes: BTreeMap<String, OutcomeResolution>,
}

pub fn compute_outcomes(
    battles: &[Value],
    outcome_events: &[Value],
) -> BTreeMap<String, OutcomeResolution> {
    let mut map = BTreeMap::new();
    for battle in battles {
        let Some(battle_id) = battle.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let space_hash = battle.pointer("/clock/spaceHash").and_then(|v| v.as_str());
        let session_id = battle.pointer("/source/sessionId").and_then(|v| v.as_str());
        let dungeon_sid = battle.pointer("/clock/identityContext/dungeonSid");
        let dungeon_game_id = battle.pointer("/clock/identityContext/dungeonGameId");
        let start_ms = battle
            .pointer("/clock/startObservedAt")
            .and_then(|v| v.as_str())
            .and_then(parse_iso_ms);

        let next_ms = if let Some(s) = start_ms {
            battles
                .iter()
                .filter(|b| b.pointer("/clock/spaceHash").and_then(|v| v.as_str()) == space_hash)
                .filter_map(|b| {
                    b.pointer("/clock/startObservedAt")
                        .and_then(|v| v.as_str())
                        .and_then(parse_iso_ms)
                })
                .filter(|&t| t > s)
                .min()
                .unwrap_or(i64::MAX)
        } else {
            i64::MAX
        };

        let completion = if let Some(s) = start_ms {
            outcome_events.iter().find(|e| {
                e.pointer("/source/sessionId").and_then(|v| v.as_str()) == session_id
                    && e.get("spaceHash").and_then(|v| v.as_str()) == space_hash
                    && e.pointer("/identityContext/dungeonSid") == dungeon_sid
                    && e.pointer("/identityContext/dungeonGameId") == dungeon_game_id
                    && e.get("observedAt")
                        .and_then(|v| v.as_str())
                        .and_then(parse_iso_ms)
                        .is_some_and(|t| t >= s && t < next_ms)
            })
        } else {
            None
        };

        if let Some(comp) = completion {
            map.insert(
                battle_id.to_string(),
                OutcomeResolution {
                    outcome: json!({
                        "result": "kill",
                        "basis": "server-dungeon-completed",
                        "observedAt": comp.get("observedAt").cloned().unwrap_or(Value::Null),
                        "transportRecordOrdinal": comp.get("transportRecordOrdinal").cloned().unwrap_or(Value::Null),
                    }),
                    completion_event: Some(comp.clone()),
                },
            );
        } else {
            map.insert(
                battle_id.to_string(),
                OutcomeResolution {
                    outcome: json!({
                        "result": "wipe",
                        "basis": "no-kill-evidence-binary-policy"
                    }),
                    completion_event: None,
                },
            );
        }
    }
    map
}

pub fn summarize_battle(
    battle: &Value,
    path_key: &str,
    idx: usize,
    outcome_info: Option<&OutcomeResolution>,
    domain: &DomainContext,
) -> BattleSummary {
    let (name, difficulty_mode, _) = resolve_battle_name(battle, domain);
    let start_iso = battle
        .pointer("/clock/startObservedAt")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let start_ms = start_iso.as_deref().and_then(parse_iso_ms);
    let end_ms = battle
        .pointer("/clock/endObservedAt")
        .and_then(|v| v.as_str())
        .or_else(|| {
            battle
                .pointer("/statistics/observedAt")
                .and_then(|v| v.as_str())
        })
        .and_then(parse_iso_ms);
    let server_sec = battle
        .pointer("/statistics/timeCostSeconds")
        .and_then(|v| v.as_f64())
        .filter(|&s| s.is_finite() && s > 0.0);
    let reception_sec = match (start_ms, end_ms) {
        (Some(s), Some(e)) if e >= s => e.saturating_sub(s) as f64 / 1000.0,
        _ => 0.0,
    };
    let raw_dur = server_sec.unwrap_or(reception_sec);
    let duration_sec = if raw_dur.is_finite() && raw_dur > 0.0 {
        raw_dur.round().clamp(0.0, u64::MAX as f64) as u64
    } else {
        0
    };
    let players = battle
        .pointer("/statistics/actors")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let start_time_text = start_ms
        .map(format_local_clock)
        .unwrap_or_else(|| "--:--:--".to_string());
    let outcome = if outcome_info
        .and_then(|o| o.outcome.get("result"))
        .and_then(|v| v.as_str())
        == Some("kill")
    {
        "kill"
    } else {
        "wipe"
    };

    BattleSummary {
        index: idx + 1,
        id: battle
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or(path_key)
            .to_string(),
        path: path_key.to_string(),
        name,
        difficulty_mode,
        outcome: outcome.to_string(),
        duration_sec,
        start_observed_at: start_iso,
        start_time_text,
        players,
    }
}

pub fn inspect_reader_battles(
    reader: &SourceReader,
    domain: &DomainContext,
    warnings: &mut Vec<RecoveryWarning>,
) -> Result<InspectedBattles> {
    if reader.mode() == PARSED_MODE && reader.has(PARSED_META_FILE) {
        let meta = reader.read_json(PARSED_META_FILE)?.unwrap_or(Value::Null);
        let mut entries = Vec::new();
        reader.each_jsonl("battles/index.jsonl", None, warnings, |r, _| {
            entries.push(r);
            Ok(true)
        })?;
        let mut battles = Vec::new();
        if let Some(fights) = meta.get("fights").and_then(|v| v.as_array()) {
            for (i, f) in fights.iter().enumerate() {
                let start_iso = f
                    .get("startIso")
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        entries
                            .get(i)
                            .and_then(|e| e.get("startObservedAt"))
                            .and_then(|v| v.as_str())
                    })
                    .map(|s| s.to_string());
                let server_sec = f
                    .get("serverDurationSec")
                    .and_then(|v| v.as_f64())
                    .filter(|&s| s.is_finite() && s > 0.0);
                let fallback_sec = match (
                    f.get("startTime")
                        .and_then(|v| v.as_f64())
                        .filter(|v| v.is_finite()),
                    f.get("endTime")
                        .and_then(|v| v.as_f64())
                        .filter(|v| v.is_finite()),
                ) {
                    (Some(s), Some(e)) if e >= s => (e - s) / 1000.0,
                    _ => 0.0,
                };
                let raw_dur = server_sec.unwrap_or(fallback_sec);
                let duration_sec = if raw_dur.is_finite() && raw_dur > 0.0 {
                    raw_dur.round().clamp(0.0, u64::MAX as f64) as u64
                } else {
                    0
                };
                let players = match f.get("players") {
                    Some(Value::Array(a)) => a.len(),
                    Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as usize,
                    _ => 0,
                };
                battles.push(BattleSummary {
                    index: i + 1,
                    id: f
                        .get("battleId")
                        .and_then(|v| v.as_str())
                        .or_else(|| {
                            entries
                                .get(i)
                                .and_then(|e| e.get("id"))
                                .and_then(|v| v.as_str())
                        })
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| (i + 1).to_string()),
                    path: entries
                        .get(i)
                        .and_then(|e| e.get("path"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| (i + 1).to_string()),
                    name: f
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("未命名首领")
                        .to_string(),
                    difficulty_mode: if f.pointer("/difficulty/mode").and_then(|v| v.as_str())
                        == Some("challenge")
                    {
                        "challenge".to_string()
                    } else {
                        "normal".to_string()
                    },
                    outcome: if f.pointer("/outcome/result").and_then(|v| v.as_str())
                        == Some("kill")
                    {
                        "kill".to_string()
                    } else {
                        "wipe".to_string()
                    },
                    duration_sec,
                    start_time_text: start_iso
                        .as_deref()
                        .and_then(parse_iso_ms)
                        .map(format_local_clock)
                        .unwrap_or_else(|| "--:--:--".to_string()),
                    start_observed_at: start_iso,
                    players,
                });
            }
        }
        return Ok(InspectedBattles {
            mode: PARSED_MODE.to_string(),
            total_battles: battles.len(),
            battles,
            loaded: Vec::new(),
            outcomes: BTreeMap::new(),
        });
    }

    let mut entries = Vec::new();
    reader.each_jsonl("battles/index.jsonl", None, warnings, |r, _| {
        entries.push(r);
        Ok(true)
    })?;

    let mut loaded: Vec<LoadedBattle> = Vec::new();
    let mut path_to_idx: HashMap<String, usize> = HashMap::new();
    for entry in entries {
        let Some(path_key) = entry
            .get("path")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
        else {
            continue;
        };
        if !is_valid_battle_key(&path_key) {
            continue;
        }
        if let Some(battle) = reader.read_json(&format!("battles/{path_key}/battle.json"))? {
            if battle.get("clock").is_some() {
                let norm_key = path_key.to_ascii_lowercase();
                let item = LoadedBattle {
                    entry,
                    path_key,
                    battle,
                };
                if let Some(&prev_idx) = path_to_idx.get(&norm_key) {
                    loaded[prev_idx] = item;
                } else {
                    path_to_idx.insert(norm_key, loaded.len());
                    loaded.push(item);
                }
            }
        }
    }

    let mut outcome_events = Vec::new();
    for file in ["fight-outcome-events.jsonl", "encounter-events.jsonl"] {
        if !reader.has(file) {
            continue;
        }
        reader.each_jsonl(file, Some("dungeon-completed"), warnings, |e, _| {
            if e.get("kind").and_then(|v| v.as_str()) == Some("dungeon-completed")
                && e.get("initial").and_then(|v| v.as_bool()) == Some(false)
                && e.get("spaceHash").and_then(|v| v.as_str()).is_some()
                && e.get("observedAt").and_then(|v| v.as_str()).is_some()
            {
                outcome_events.push(e);
            }
            Ok(true)
        })?;
    }

    let all_battles: Vec<Value> = loaded.iter().map(|x| x.battle.clone()).collect();
    let outcomes = compute_outcomes(&all_battles, &outcome_events);
    let battles: Vec<BattleSummary> = loaded
        .iter()
        .enumerate()
        .map(|(idx, x)| {
            let id = x.battle.get("id").and_then(|v| v.as_str()).unwrap_or("");
            summarize_battle(&x.battle, &x.path_key, idx, outcomes.get(id), domain)
        })
        .collect();

    Ok(InspectedBattles {
        mode: reader.mode().to_string(),
        total_battles: battles.len(),
        battles,
        loaded,
        outcomes,
    })
}

/// Statistics-only fallback inspection when `battles/index.jsonl` does not exist.
pub fn inspect_recovered_statistics_battles(
    capture_dir: &Path,
    domain: &DomainContext,
    limits: &crate::yylogs_pack::UploadFormatLimits,
) -> Result<InspectedBattles> {
    let input = capture_dir.join("statistics.jsonl");
    if !input.is_file() {
        return Ok(InspectedBattles {
            mode: "statistics-only".to_string(),
            total_battles: 0,
            battles: Vec::new(),
            loaded: Vec::new(),
            outcomes: BTreeMap::new(),
        });
    }

    let mut rows: Vec<Value> = Vec::new();
    let mut pending: Option<(Value, Value)> = None;
    let flush = |pending: &mut Option<(Value, Value)>, rows: &mut Vec<Value>| {
        if let Some((first, last)) = pending.take() {
            let seq = first.get("sequence").and_then(|v| v.as_i64()).unwrap_or(0);
            let id = format!("statistics-{seq}");
            let obs_ms = first
                .get("observedAt")
                .and_then(|v| v.as_str())
                .and_then(parse_iso_ms)
                .unwrap_or(0);
            let tc_ms = first
                .get("timeCostSeconds")
                .and_then(|v| v.as_f64())
                .and_then(duration_sec_to_ms_saturated)
                .unwrap_or(0);
            let start_ms = obs_ms.saturating_sub(tc_ms);
            let start_iso = chrono::DateTime::from_timestamp_millis(start_ms)
                .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                .unwrap_or_default();
            let npc_no = last.get("npcNo").cloned().unwrap_or(Value::Null);
            rows.push(json!({
                "schemaVersion": 1,
                "id": id,
                "source": last.get("source").cloned().unwrap_or(Value::Null),
                "clock": {
                    "startObservedAt": start_iso,
                    "endObservedAt": Value::Null,
                    "npcNo": npc_no,
                    "timingBasis": "estimated-from-settled-statistics"
                },
                "statistics": {
                    "observedAt": last.get("observedAt").cloned().unwrap_or(Value::Null),
                    "npcNo": npc_no,
                    "timeCostSeconds": last.get("timeCostSeconds").cloned().unwrap_or(Value::Null),
                    "actors": last.get("actors").cloned().unwrap_or(Value::Null),
                    "sequence": last.get("sequence").cloned().unwrap_or(Value::Null),
                },
                "status": "interrupted"
            }));
        }
    };

    let mut warnings = Vec::new();
    scan_jsonl_reader(
        File::open(&input)?,
        None,
        true,
        "statistics.jsonl",
        limits,
        &mut warnings,
        |row, _| {
            let seq = row.get("sequence").and_then(|v| v.as_i64());
            let npc = row.get("npcNo").and_then(|v| v.as_i64()).filter(|&n| n > 0);
            let obs = row
                .get("observedAt")
                .and_then(|v| v.as_str())
                .and_then(parse_iso_ms);
            let tc = row
                .get("timeCostSeconds")
                .and_then(|v| v.as_f64())
                .filter(|&x| x.is_finite() && x > 0.0);
            let sid = row.pointer("/source/sessionId").and_then(|v| v.as_str());
            let has_dmg = row
                .get("actors")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|a| a.get("damage").and_then(|v| v.as_f64()).unwrap_or(0.0) > 0.0)
                });
            if seq.is_none() || npc.is_none() || obs.is_none() || tc.is_none() || sid.is_none() || !has_dmg {
                flush(&mut pending, &mut rows);
                return Ok(true);
            }
            if let Some((first, prev)) = &pending {
                let same_sid = sid == first.pointer("/source/sessionId").and_then(|v| v.as_str());
                let same_npc = npc == first.get("npcNo").and_then(|v| v.as_i64());
                let same_tc = tc == first.get("timeCostSeconds").and_then(|v| v.as_f64());
                let next_seq = seq
                    == prev
                        .get("sequence")
                        .and_then(|v| v.as_i64())
                        .and_then(|n| n.checked_add(1));
                if !(same_sid && same_npc && same_tc && next_seq) {
                    flush(&mut pending, &mut rows);
                }
            }
            let first_row = pending
                .as_ref()
                .map(|(f, _)| f.clone())
                .unwrap_or_else(|| row.clone());
            pending = Some((first_row, row));
            Ok(true)
        },
    )?;
    flush(&mut pending, &mut rows);

    let wipe = OutcomeResolution {
        outcome: json!({ "result": "wipe", "basis": "no-kill-evidence-binary-policy" }),
        completion_event: None,
    };
    let battles: Vec<BattleSummary> = rows
        .iter()
        .enumerate()
        .map(|(idx, b)| {
            let id = b.get("id").and_then(|v| v.as_str()).unwrap_or("");
            summarize_battle(b, id, idx, Some(&wipe), domain)
        })
        .collect();
    Ok(InspectedBattles {
        mode: "statistics-only".to_string(),
        total_battles: battles.len(),
        battles,
        loaded: Vec::new(),
        outcomes: BTreeMap::new(),
    })
}

pub fn merge_intervals(mut intervals: Vec<(i64, i64)>) -> Vec<(i64, i64)> {
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort_by_key(|&(s, _)| s);
    let mut out = vec![intervals[0]];
    for (s, e) in intervals.into_iter().skip(1) {
        let last = out.last_mut().unwrap();
        if s <= last.1 {
            last.1 = last.1.max(e);
        } else {
            out.push((s, e));
        }
    }
    out
}

pub fn in_ranges(ms: i64, ranges: &[(i64, i64)]) -> bool {
    ranges.iter().any(|&(s, e)| ms >= s && ms <= e)
}

pub fn overlaps_ranges(start_ms: i64, end_ms: i64, ranges: &[(i64, i64)]) -> bool {
    ranges.iter().any(|&(s, e)| start_ms <= e && end_ms >= s)
}

#[derive(Debug, Clone)]
pub struct FilteredExportResult {
    pub package: PackageBuildResult,
    pub selected_fights: usize,
    pub total_fights: usize,
}

/// Filter selected fights from a capture dir or raw `.yylogs` package into a compact raw `.yylogs`.
pub fn export_filtered_reader_to_package<F>(
    reader: &SourceReader,
    destination: &Path,
    domain: &DomainContext,
    selected_paths: Option<&[String]>,
    mut on_progress: F,
) -> Result<FilteredExportResult>
where
    F: FnMut(usize, usize, &str),
{
    if reader.mode() == PARSED_MODE {
        bail!("预解析报告包已完成打包，可直接上传；如需重选场次请从原始记录或原始 .yylogs 包生成。");
    }
    if destination.exists() {
        bail!("Destination already exists: {}", destination.display());
    }
    let manifest = reader.read_json("manifest.json")?;
    assert_upload_eligible_manifest(manifest.as_ref())?;

    let mut warnings = Vec::new();
    let inspected = inspect_reader_battles(reader, domain, &mut warnings)?;
    if inspected.loaded.is_empty() {
        bail!("没有找到可导出的战斗场次");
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

    let mut chosen_battle_ids = HashSet::new();
    let mut chosen_start_anchors = HashSet::new();
    let mut chosen_start_isos = HashSet::new();
    let mut chosen_completion_events = Vec::new();
    let mut chosen_completion_keys = HashSet::new();

    for x in &chosen {
        if let Some(id) = x.battle.get("id").and_then(|v| v.as_str()) {
            chosen_battle_ids.insert(id.to_string());
            if let Some(comp) = inspected
                .outcomes
                .get(id)
                .and_then(|o| o.completion_event.as_ref())
            {
                chosen_completion_events.push(comp.clone());
                let key = format!(
                    "{}|{}|{}",
                    comp.get("observedAt").and_then(|v| v.as_str()).unwrap_or(""),
                    comp.get("spaceHash").and_then(|v| v.as_str()).unwrap_or(""),
                    comp.get("transportRecordOrdinal")
                        .and_then(|v| v.as_i64())
                        .map(|n| n.to_string())
                        .unwrap_or_default()
                );
                chosen_completion_keys.insert(key);
            }
        }
        if let Some(start_iso) = x
            .battle
            .pointer("/clock/startObservedAt")
            .and_then(|v| v.as_str())
        {
            chosen_start_isos.insert(start_iso.to_string());
            let npc = x
                .battle
                .pointer("/clock/npcNo")
                .and_then(|v| v.as_i64())
                .map(|n| n.to_string())
                .unwrap_or_default();
            chosen_start_anchors.insert(format!("{start_iso}|{npc}"));
        }
    }

    // Compute merged time windows per chosen fight
    let mut raw_hit_windows = Vec::new();
    let mut raw_buff_windows = Vec::new();
    for x in &chosen {
        let start_ms = x
            .battle
            .pointer("/clock/startObservedAt")
            .and_then(|v| v.as_str())
            .and_then(parse_iso_ms)
            .unwrap_or(0);
        let mut max_end_ms = start_ms
            .max(
                x.battle
                    .pointer("/clock/endObservedAt")
                    .and_then(|v| v.as_str())
                    .and_then(parse_iso_ms)
                    .unwrap_or(0),
            )
            .max(
                x.battle
                    .pointer("/statistics/observedAt")
                    .and_then(|v| v.as_str())
                    .and_then(parse_iso_ms)
                    .unwrap_or(0),
            );
        let stats_rel = format!("battles/{}/statistics.jsonl", x.path_key);
        reader.each_jsonl(&stats_rel, None, &mut warnings, |r, _| {
            if let Some(t) = r
                .get("observedAt")
                .and_then(|v| v.as_str())
                .and_then(parse_iso_ms)
            {
                if t > max_end_ms {
                    max_end_ms = t;
                }
            }
            Ok(true)
        })?;
        raw_hit_windows.push((
            start_ms.saturating_sub(10_000),
            max_end_ms.saturating_add(5_000),
        ));
        raw_buff_windows.push((
            start_ms.saturating_sub(65_000),
            max_end_ms.saturating_add(5_000),
        ));
    }
    let hit_windows = merge_intervals(raw_hit_windows);
    let buff_windows = merge_intervals(raw_buff_windows);

    let mut member_plan: Vec<String> = Vec::new();
    member_plan.push("battles/index.jsonl".to_string());
    for x in &chosen {
        for sub in ["battle.json", "snapshots.jsonl", "statistics.jsonl"] {
            let rel = format!("battles/{}/{sub}", x.path_key);
            if reader.has(&rel) {
                member_plan.push(rel);
            }
        }
    }
    for &side in SIDECARS {
        if side == "fight-outcome-events.jsonl" {
            if !chosen_completion_events.is_empty() || reader.has(side) {
                member_plan.push(side.to_string());
            }
        } else if reader.has(side) {
            member_plan.push(side.to_string());
        }
    }
    member_plan.sort();

    let limits = reader.limits().clone();
    if member_plan.len() > limits.file_count {
        bail!("分析文件数量超过上传包上限。");
    }

    let mut builder = YylogsPackageBuilder::create(destination, None, None, limits)?;
    let total = member_plan.len();

    for (idx, rel) in member_plan.iter().enumerate() {
        builder.write_member(rel, |mw| {
            if rel == "battles/index.jsonl" {
                for x in &chosen {
                    mw.write_line(&serde_json::to_string(&x.entry)?)?;
                }
                return Ok(());
            }
            if rel.starts_with("battles/") {
                if rel.ends_with(".json") {
                    if let Some(raw) = reader.read_raw_json_bytes(rel)? {
                        let stripped = strip_utf8_bom(&raw);
                        let _: Value = serde_json::from_slice(stripped)
                            .with_context(|| format!("invalid json in {rel}"))?;
                        mw.write_bytes(stripped)?;
                    }
                } else {
                    reader.each_jsonl(rel, None, &mut warnings, |_, text| {
                        mw.write_line(text)?;
                        Ok(true)
                    })?;
                }
                return Ok(());
            }
            if rel == "identities.json" {
                let obj = reader
                    .read_json(rel)?
                    .unwrap_or_else(|| json!({ "names": [] }));
                mw.write_bytes(serde_json::to_string(&obj)?.as_bytes())?;
                return Ok(());
            }
            if rel == "attribution-revisions.json" {
                let obj = reader
                    .read_json(rel)?
                    .unwrap_or_else(|| json!({ "schemaVersion": 1, "revisions": {} }));
                let mut filtered_revs = Map::new();
                if let Some(revs) = obj.get("revisions").and_then(|v| v.as_object()) {
                    for (id, val) in revs {
                        if chosen_battle_ids.contains(id) {
                            filtered_revs.insert(id.clone(), val.clone());
                        }
                    }
                }
                let out = json!({ "schemaVersion": 1, "revisions": filtered_revs });
                mw.write_bytes(serde_json::to_string(&out)?.as_bytes())?;
                return Ok(());
            }
            if rel == "fight-outcome-events.jsonl" {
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
            if rel == "settlement-details.jsonl" {
                reader.each_jsonl(rel, None, &mut warnings, |r, text| {
                    if r.get("kind").and_then(|v| v.as_str()) != Some("server-detailed-settlement")
                    {
                        return Ok(true);
                    }
                    let key = format!(
                        "{}|{}",
                        r.pointer("/encounterContext/startObservedAt")
                            .and_then(|v| v.as_str())
                            .unwrap_or(""),
                        r.pointer("/encounterContext/npcNo")
                            .and_then(|v| v.as_i64())
                            .map(|n| n.to_string())
                            .unwrap_or_default()
                    );
                    if chosen_start_anchors.contains(&key) {
                        mw.write_line(text)?;
                    }
                    Ok(true)
                })?;
                return Ok(());
            }
            if matches!(
                rel.as_str(),
                "damage-events.jsonl" | "auxiliary-number-tips.jsonl" | "resource-states.jsonl"
            ) {
                reader.each_jsonl(rel, None, &mut warnings, |r, text| {
                    if let Some(t) = r
                        .get("observedAt")
                        .and_then(|v| v.as_str())
                        .and_then(parse_iso_ms)
                    {
                        if in_ranges(t, &hit_windows) {
                            mw.write_line(text)?;
                        }
                    }
                    Ok(true)
                })?;
                return Ok(());
            }
            if rel == "attribute-events.jsonl" {
                let mut pending_attrs: HashMap<String, (i64, String)> = HashMap::new();
                let flush_pending = |pending: &mut HashMap<String, (i64, String)>,
                                     mw: &mut crate::yylogs_pack::MemberStreamWriter<'_>|
                 -> Result<()> {
                    if pending.is_empty() {
                        return Ok(());
                    }
                    let mut items: Vec<(i64, String)> = pending.drain().map(|(_, v)| v).collect();
                    items.sort_by_key(|(ord, _)| *ord);
                    for (_, line) in items {
                        mw.write_line(&line)?;
                    }
                    Ok(())
                };
                reader.each_jsonl(rel, None, &mut warnings, |r, text| {
                    if r.get("initial").and_then(|v| v.as_bool()) == Some(true)
                        || r.get("status").and_then(|v| v.as_str()) == Some("invalidated")
                    {
                        flush_pending(&mut pending_attrs, mw)?;
                        mw.write_line(text)?;
                        return Ok(true);
                    }
                    let in_win = r
                        .get("observedAt")
                        .and_then(|v| v.as_str())
                        .and_then(parse_iso_ms)
                        .is_some_and(|t| in_ranges(t, &hit_windows));
                    if in_win {
                        flush_pending(&mut pending_attrs, mw)?;
                        mw.write_line(text)?;
                    } else if let (Some(target), Some(attr)) = (
                        r.get("targetActorHash").and_then(|v| v.as_str()),
                        r.get("attribute").and_then(|v| v.as_str()),
                    ) {
                        let ord = r
                            .get("transportRecordOrdinal")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        pending_attrs.insert(format!("{target}:{attr}"), (ord, text.to_string()));
                    }
                    Ok(true)
                })?;
                return Ok(());
            }
            if rel == "encounter-events.jsonl" {
                let mut pending_qi: HashMap<String, (i64, String)> = HashMap::new();
                let flush_qi = |pending: &mut HashMap<String, (i64, String)>,
                                mw: &mut crate::yylogs_pack::MemberStreamWriter<'_>|
                 -> Result<()> {
                    if pending.is_empty() {
                        return Ok(());
                    }
                    let mut items: Vec<(i64, String)> = pending.drain().map(|(_, v)| v).collect();
                    items.sort_by_key(|(ord, _)| *ord);
                    for (_, line) in items {
                        mw.write_line(&line)?;
                    }
                    Ok(())
                };
                // None = inactive, Some("") = active without specific spaceHash, Some(space) = active space
                let mut active_selected_space: Option<String> = None;
                reader.each_jsonl(rel, None, &mut warnings, |r, text| {
                    let kind = r.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    if kind == "dungeon-completed" {
                        let key = format!(
                            "{}|{}|{}",
                            r.get("observedAt").and_then(|v| v.as_str()).unwrap_or(""),
                            r.get("spaceHash").and_then(|v| v.as_str()).unwrap_or(""),
                            r.get("transportRecordOrdinal")
                                .and_then(|v| v.as_i64())
                                .map(|n| n.to_string())
                                .unwrap_or_default()
                        );
                        if chosen_completion_keys.contains(&key) {
                            flush_qi(&mut pending_qi, mw)?;
                            mw.write_line(text)?;
                        }
                        return Ok(true);
                    }
                    if kind == "boss-battle-state" {
                        let active = r.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
                        let initial = r.get("initial").and_then(|v| v.as_bool()).unwrap_or(false);
                        let prev_active = r.get("previousActive").and_then(|v| v.as_bool());
                        let space = r.get("spaceHash").and_then(|v| v.as_str());
                        if initial {
                            active_selected_space = None;
                            flush_qi(&mut pending_qi, mw)?;
                            mw.write_line(text)?;
                            return Ok(true);
                        }
                        if active && prev_active == Some(false) {
                            let obs = r.get("observedAt").and_then(|v| v.as_str()).unwrap_or("");
                            if chosen_start_isos.contains(obs) {
                                active_selected_space =
                                    Some(space.unwrap_or("").to_string());
                                flush_qi(&mut pending_qi, mw)?;
                                mw.write_line(text)?;
                            } else {
                                active_selected_space = None;
                            }
                            return Ok(true);
                        }
                        if !active {
                            if let Some(ref active_sp) = active_selected_space {
                                let matches_space = space.is_none()
                                    || active_sp.is_empty()
                                    || space == Some(active_sp.as_str());
                                if matches_space {
                                    active_selected_space = None;
                                    flush_qi(&mut pending_qi, mw)?;
                                    mw.write_line(text)?;
                                }
                            }
                        }
                        return Ok(true);
                    }
                    if kind == "target-qi-state" {
                        let in_win = r
                            .get("observedAt")
                            .and_then(|v| v.as_str())
                            .and_then(parse_iso_ms)
                            .is_some_and(|t| in_ranges(t, &hit_windows));
                        if in_win {
                            flush_qi(&mut pending_qi, mw)?;
                            mw.write_line(text)?;
                        } else if let Some(target) =
                            r.get("targetActorHash").and_then(|v| v.as_str())
                        {
                            let ord = r
                                .get("transportRecordOrdinal")
                                .and_then(|v| v.as_i64())
                                .unwrap_or(0);
                            pending_qi.insert(target.to_string(), (ord, text.to_string()));
                        }
                        return Ok(true);
                    }
                    flush_qi(&mut pending_qi, mw)?;
                    mw.write_line(text)?;
                    Ok(true)
                })?;
                return Ok(());
            }
            if rel == "buff-events.jsonl" {
                let mut last_target: HashMap<String, String> = HashMap::new();
                let mut emitted_instances: HashSet<String> = HashSet::new();
                reader.each_jsonl(rel, None, &mut warnings, |r, text| {
                    let inst = r.get("buffInstanceHash").and_then(|v| v.as_str());
                    let target = r.get("targetActorHash").and_then(|v| v.as_str());
                    if let (Some(i), Some(t)) = (inst, target) {
                        last_target.insert(i.to_string(), t.to_string());
                    }
                    let t_ms = r
                        .get("observedAt")
                        .and_then(|v| v.as_str())
                        .and_then(parse_iso_ms);
                    let dur = r.get("durationSeconds").and_then(|v| v.as_f64());
                    let was_emitted = inst.is_some_and(|i| emitted_instances.contains(i));
                    let keep_by_window = t_ms.is_some_and(|t| in_ranges(t, &buff_windows));
                    let keep_by_span = t_ms.is_some_and(|t| match dur {
                        Some(d) if d == -1.0 => true,
                        Some(d) if d.is_finite() && d > 0.0 => {
                            let dur_ms = duration_sec_to_ms_saturated(d).unwrap_or(0);
                            overlaps_ranges(t, t.saturating_add(dur_ms), &buff_windows)
                        }
                        _ => false,
                    });
                    let kind = r.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    let keep_by_clear = kind.contains("clear")
                        || kind.contains("aoi")
                        || kind.contains("leave")
                        || kind == "unknown_operation"
                        || (kind == "remove_candidate" && was_emitted);

                    if keep_by_window || keep_by_span || keep_by_clear {
                        if let Some(i) = inst {
                            emitted_instances.insert(i.to_string());
                        }
                        if !was_emitted && target.is_none() {
                            if let Some(patched_target) = inst.and_then(|i| last_target.get(i)) {
                                let mut patched = r.clone();
                                if let Some(obj) = patched.as_object_mut() {
                                    obj.insert(
                                        "targetActorHash".to_string(),
                                        Value::String(patched_target.clone()),
                                    );
                                }
                                mw.write_line(&serde_json::to_string(&patched)?)?;
                                return Ok(true);
                            }
                        }
                        mw.write_line(text)?;
                    }
                    Ok(true)
                })?;
                return Ok(());
            }
            Ok(())
        })?;
        on_progress(idx + 1, total, rel);
    }

    reader.assert_unchanged()?;
    let selected_fights = chosen.len();
    let total_fights = inspected.loaded.len();
    let package = builder.finish(warnings)?;
    Ok(FilteredExportResult {
        package,
        selected_fights,
        total_fights,
    })
}
