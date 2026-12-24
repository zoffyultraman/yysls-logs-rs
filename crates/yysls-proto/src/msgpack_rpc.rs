//! MsgPack RPC decoders for `AreaMessage` methods:
//! - `0x2e77db68` (779606888): Live cumulative statistics (`stat_type != 2`) & detailed settlement (`stat_type == 2`)
//! - `1164740750` / `1000155338`: Single/batch AreaSync envelopes (`1792714907` BehitWithoutAnim, `1480632566` HARM, `880462235` HEAL)
//! - `1376711304`: Match roster nicknames (`wire.match.players_data.nickname`)

use anyhow::{Result, bail};
use rmpv::Value;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Cursor;
use yysls_types::ActorId;

pub const METHOD_STATISTIC: i32 = 0x2e77_db68;
pub const METHOD_SINGLE_SYNC: i32 = 1_164_740_750;
pub const METHOD_BATCH_SYNC: i32 = 1_000_155_338;
pub const METHOD_MATCH_ROSTER: i32 = 1_376_711_304;

pub const SYNC_BEHIT_WITHOUT_ANIM: i64 = 1_792_714_907;
pub const SYNC_HARM_TIP: i64 = 1_480_632_566;
pub const SYNC_HEAL_TIP: i64 = 880_462_235;

/// Hash raw entity ID bytes into YyslsLogs' canonical 64-bit `ActorId` (first 8 bytes = 16 hex chars of SHA-256).
pub fn hash_actor_id(bytes: &[u8]) -> ActorId {
    let digest = Sha256::digest(bytes);
    ActorId(u64::from_be_bytes(digest[0..8].try_into().unwrap()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorStatisticRow {
    #[serde(rename = "idHash")]
    pub id_hash: ActorId,
    pub damage: f64,
    pub heal: f64,
    #[serde(rename = "absorbDmg")]
    pub absorb_dmg: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveStatisticPayload {
    #[serde(rename = "npcNo")]
    pub npc_no: i64,
    #[serde(rename = "statType")]
    pub stat_type: i64,
    #[serde(rename = "timeCostSeconds")]
    pub time_cost_seconds: f64,
    pub actors: Vec<ActorStatisticRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementSkillRow {
    #[serde(rename = "skillId")]
    pub skill_id: String,
    pub amount: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementCategory {
    pub skills: Vec<SettlementSkillRow>,
    #[serde(rename = "skillTotal")]
    pub skill_total: f64,
    pub breakdown: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnSkillStat {
    #[serde(rename = "skillId")]
    pub skill_id: String,
    pub count: u64,
    pub min: f64,
    pub max: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementTarget {
    #[serde(rename = "targetActorHash")]
    pub target_actor_hash: ActorId,
    pub categories: BTreeMap<String, SettlementCategory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnSkillTarget {
    #[serde(rename = "targetActorHash")]
    pub target_actor_hash: ActorId,
    pub categories: BTreeMap<String, Vec<OwnSkillStat>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementActor {
    #[serde(rename = "actorHash")]
    pub actor_hash: ActorId,
    pub damage: f64,
    pub heal: f64,
    pub absorb_dmg: f64,
    pub targets: Vec<SettlementTarget>,
    pub own_skill_targets: Vec<OwnSkillTarget>,
    pub own_skill_counters: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementDetailPayload {
    #[serde(rename = "statType")]
    pub stat_type: i64,
    #[serde(rename = "timeCostSeconds")]
    pub time_cost_seconds: f64,
    pub actors: Vec<SettlementActor>,
}

#[derive(Debug, Clone)]
pub enum StatisticRpc {
    Live(LiveStatisticPayload),
    DetailedSettlement(SettlementDetailPayload),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DamageHitEvent {
    #[serde(rename = "sourceActorHash")]
    pub source_actor_hash: ActorId,
    #[serde(rename = "targetActorHash")]
    pub target_actor_hash: ActorId,
    pub amount: f64,
    pub hurt: f64,
    #[serde(rename = "rawSkillId")]
    pub raw_skill_id: Option<i64>,
    #[serde(rename = "rawCalcpointId")]
    pub raw_calcpoint_id: Option<i64>,
    pub strength: Option<f64>,
    #[serde(rename = "absorbedHeal")]
    pub absorbed_heal: Option<f64>,
    #[serde(rename = "damageFlags")]
    pub damage_flags: i64,
    #[serde(rename = "behitParam")]
    pub behit_param: String,
    #[serde(rename = "syncSubIndex")]
    pub sync_sub_index: Option<usize>,
    #[serde(rename = "envelopeMethod")]
    pub envelope_method: i32,
}

impl DamageHitEvent {
    /// Extract hit result code (`damageFlags >> 24` for non-negative flags):
    /// `0=normal, 1=abrasion, 2=bash, 4=crit, 8=critHeal, 16=evade`.
    pub fn hit_result_code(&self) -> Option<u8> {
        if self.damage_flags < 0 {
            return None;
        }
        u8::try_from((self.damage_flags as u64) >> 24).ok()
    }

    pub fn is_buff_dmg(&self) -> bool {
        self.damage_flags >= 0 && ((self.damage_flags as u64) & 524_288) != 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NumberTipEvent {
    pub kind: String,
    #[serde(rename = "sourceActorHash")]
    pub source_actor_hash: Option<ActorId>,
    #[serde(rename = "targetActorHash")]
    pub target_actor_hash: Option<ActorId>,
    pub amount: f64,
    #[serde(rename = "rawSkillId")]
    pub raw_skill_id: Option<String>,
    pub reason: Option<i64>,
    #[serde(rename = "syncId")]
    pub sync_id: i64,
    #[serde(rename = "syncSubIndex")]
    pub sync_sub_index: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireIdentityEvent {
    #[serde(rename = "idHash")]
    pub id_hash: ActorId,
    pub name: String,
    #[serde(rename = "nameSource")]
    pub name_source: String,
}

#[derive(Debug, Default)]
pub struct AreaSyncBatch {
    pub damage_events: Vec<DamageHitEvent>,
    pub number_tips: Vec<NumberTipEvent>,
    pub rejected: usize,
}

fn read_msgpack(bytes: &[u8]) -> Result<Value> {
    let mut cur = Cursor::new(bytes);
    Ok(rmpv::decode::read_value(&mut cur)?)
}

fn val_as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::F64(n) if n.is_finite() => Some(*n),
        Value::F32(n) if n.is_finite() => Some(*n as f64),
        Value::Integer(i) => i.as_f64(),
        _ => None,
    }
}

fn val_as_nonneg_f64(v: &Value) -> Option<f64> {
    val_as_f64(v).filter(|&n| n >= 0.0 && n <= 9_007_199_254_740_991.0)
}

fn val_as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Integer(i) => i.as_i64().or_else(|| i.as_u64().and_then(|u| i64::try_from(u).ok())),
        _ => None,
    }
}

fn val_as_bytes(v: &Value) -> Option<&[u8]> {
    match v {
        Value::Binary(b) => Some(b.as_slice()),
        Value::String(s) => Some(s.as_bytes()),
        _ => None,
    }
}

fn map_get<'a>(entries: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    entries.iter().find_map(|(k, v)| match k {
        Value::String(s) if s.as_str() == Some(key) => Some(v),
        _ => None,
    })
}

fn key_as_string(k: &Value) -> Option<String> {
    match k {
        Value::String(s) => s.as_str().map(|x| x.to_string()),
        Value::Integer(i) => Some(i.to_string()),
        _ => None,
    }
}

pub fn decode_statistic_or_settlement(bytes: &[u8]) -> Result<StatisticRpc> {
    let root = read_msgpack(bytes)?;
    let Value::Array(arr) = root else {
        bail!("expected 1-element MsgPack array for statistic RPC");
    };
    if arr.len() != 1 {
        bail!("unexpected statistic args length {}", arr.len());
    }
    let Value::Map(ref map) = arr[0] else {
        bail!("expected MsgPack map inside statistic RPC");
    };
    let stat_type = map_get(map, "stat_type")
        .and_then(val_as_i64)
        .ok_or_else(|| anyhow::anyhow!("missing stat_type"))?;
    let time_cost = map_get(map, "time_cost")
        .and_then(val_as_nonneg_f64)
        .ok_or_else(|| anyhow::anyhow!("invalid time_cost"))?;

    if stat_type == 2 {
        let Some(Value::Map(combat_stat)) = map_get(map, "combat_stat") else {
            bail!("missing combat_stat in stat_type==2 settlement");
        };
        let mut actors = Vec::new();
        for (actor_key, actor_val) in combat_stat {
            let Some(actor_bytes) = val_as_bytes(actor_key) else {
                bail!("invalid settlement actor id");
            };
            if actor_bytes.is_empty() {
                bail!("empty settlement actor id");
            }
            let Value::Map(actor_map) = actor_val else {
                bail!("invalid settlement actor object");
            };
            let Some(Value::Map(totals)) = map_get(actor_map, "combat_stat") else {
                bail!("missing actor totals in settlement");
            };
            let damage = map_get(totals, "damage")
                .and_then(val_as_nonneg_f64)
                .ok_or_else(|| anyhow::anyhow!("invalid settlement damage"))?;
            let heal = map_get(totals, "heal")
                .and_then(val_as_nonneg_f64)
                .ok_or_else(|| anyhow::anyhow!("invalid settlement heal"))?;
            let absorb_dmg = map_get(totals, "absorb_dmg")
                .and_then(val_as_nonneg_f64)
                .ok_or_else(|| anyhow::anyhow!("invalid settlement absorb_dmg"))?;

            let Some(Value::Map(detail_map)) = map_get(actor_map, "combat_stat_detail") else {
                bail!("missing combat_stat_detail");
            };
            let mut targets = Vec::new();
            for (t_key, t_val) in detail_map {
                let Some(t_bytes) = val_as_bytes(t_key) else {
                    bail!("invalid settlement target key");
                };
                let Value::Map(t_map) = t_val else {
                    bail!("invalid settlement target object");
                };
                let mut categories = BTreeMap::new();
                for kind in ["damage", "heal", "absorb_dmg"] {
                    if let Some(Value::Map(cat_map)) = map_get(t_map, kind) {
                        let mut skills = Vec::new();
                        let mut breakdown = BTreeMap::new();
                        let mut skill_total = 0.0;
                        for (ck, cv) in cat_map {
                            let Some(kstr) = key_as_string(ck) else {
                                bail!("unsupported settlement category key");
                            };
                            let amt = val_as_nonneg_f64(cv)
                                .ok_or_else(|| anyhow::anyhow!("invalid category amount"))?;
                            if !kstr.is_empty() && kstr.bytes().all(|b| b.is_ascii_digit()) {
                                skill_total += amt;
                                skills.push(SettlementSkillRow {
                                    skill_id: kstr,
                                    amount: amt,
                                });
                            } else {
                                breakdown.insert(kstr, amt);
                            }
                        }
                        categories.insert(
                            kind.to_string(),
                            SettlementCategory {
                                skills,
                                skill_total,
                                breakdown,
                            },
                        );
                    }
                }
                targets.push(SettlementTarget {
                    target_actor_hash: hash_actor_id(t_bytes),
                    categories,
                });
            }

            let mut own_skill_targets = Vec::new();
            if let Some(Value::Map(own_map)) = map_get(actor_map, "own_skill_detail") {
                for (t_key, t_val) in own_map {
                    let Some(t_bytes) = val_as_bytes(t_key) else {
                        continue;
                    };
                    let Value::Map(t_map) = t_val else {
                        continue;
                    };
                    let mut categories = BTreeMap::new();
                    for kind in ["damage", "heal", "absorb_dmg"] {
                        if let Some(Value::Map(sk_map)) = map_get(t_map, kind) {
                            let mut list = Vec::new();
                            for (sk_k, sk_v) in sk_map {
                                let Some(sk_id) = key_as_string(sk_k) else {
                                    continue;
                                };
                                let Value::Map(stat_m) = sk_v else {
                                    continue;
                                };
                                let count = map_get(stat_m, "count")
                                    .and_then(val_as_i64)
                                    .filter(|&c| c >= 0)
                                    .map(|c| c as u64);
                                let min = map_get(stat_m, "min").and_then(val_as_nonneg_f64);
                                let max = map_get(stat_m, "max").and_then(val_as_nonneg_f64);
                                if let (Some(count), Some(min), Some(max)) = (count, min, max) {
                                    if min <= max {
                                        list.push(OwnSkillStat {
                                            skill_id: sk_id,
                                            count,
                                            min,
                                            max,
                                        });
                                    }
                                }
                            }
                            categories.insert(kind.to_string(), list);
                        }
                    }
                    own_skill_targets.push(OwnSkillTarget {
                        target_actor_hash: hash_actor_id(t_bytes),
                        categories,
                    });
                }
            }

            let mut own_skill_counters = BTreeMap::new();
            if let Some(Value::Map(cnt_map)) = map_get(actor_map, "own_skill_counter") {
                for (sk_k, sk_v) in cnt_map {
                    if let (Some(sk_id), Some(c)) = (key_as_string(sk_k), val_as_i64(sk_v)) {
                        if c >= 0 {
                            own_skill_counters.insert(sk_id, c as u64);
                        }
                    }
                }
            }

            actors.push(SettlementActor {
                actor_hash: hash_actor_id(actor_bytes),
                damage,
                heal,
                absorb_dmg,
                targets,
                own_skill_targets,
                own_skill_counters,
            });
        }
        if actors.is_empty() {
            bail!("empty detailed settlement");
        }
        return Ok(StatisticRpc::DetailedSettlement(SettlementDetailPayload {
            stat_type,
            time_cost_seconds: time_cost,
            actors,
        }));
    }

    let npc_no = map_get(map, "npc_no")
        .and_then(val_as_i64)
        .ok_or_else(|| anyhow::anyhow!("missing npc_no"))?;
    let Some(Value::Map(stat_map)) = map_get(map, "statistic") else {
        bail!("missing statistic map");
    };
    let mut actors = Vec::with_capacity(stat_map.len());
    for (k, v) in stat_map {
        let Some(id_bytes) = val_as_bytes(k) else {
            bail!("invalid actor key in statistic map");
        };
        let Value::Map(am) = v else {
            bail!("invalid actor stat object");
        };
        let damage = map_get(am, "damage")
            .and_then(val_as_nonneg_f64)
            .ok_or_else(|| anyhow::anyhow!("invalid damage"))?;
        let heal = map_get(am, "heal")
            .and_then(val_as_nonneg_f64)
            .ok_or_else(|| anyhow::anyhow!("invalid heal"))?;
        let absorb_dmg = map_get(am, "absorb_dmg")
            .and_then(val_as_nonneg_f64)
            .ok_or_else(|| anyhow::anyhow!("invalid absorb_dmg"))?;
        actors.push(ActorStatisticRow {
            id_hash: hash_actor_id(id_bytes),
            damage,
            heal,
            absorb_dmg,
        });
    }

    Ok(StatisticRpc::Live(LiveStatisticPayload {
        npc_no,
        stat_type,
        time_cost_seconds: time_cost,
        actors,
    }))
}

pub fn decode_area_sync_events(
    bytes: &[u8],
    target_actor_hash: Option<ActorId>,
    method_index: i32,
) -> AreaSyncBatch {
    let mut batch = AreaSyncBatch::default();
    if method_index != METHOD_SINGLE_SYNC && method_index != METHOD_BATCH_SYNC {
        return batch;
    }
    let Ok(outer) = read_msgpack(bytes) else {
        batch.rejected += 1;
        return batch;
    };

    let items: Vec<Value> = if method_index == METHOD_SINGLE_SYNC {
        vec![outer]
    } else {
        match outer {
            Value::Array(mut top) if top.len() == 1 => match top.pop().unwrap() {
                Value::Array(inner) if inner.len() <= 4096 => inner,
                _ => {
                    batch.rejected += 1;
                    return batch;
                }
            },
            _ => {
                batch.rejected += 1;
                return batch;
            }
        }
    };

    for (idx, item) in items.into_iter().enumerate() {
        let sub_idx = if method_index == METHOD_BATCH_SYNC {
            Some(idx)
        } else {
            None
        };
        let Value::Array(parts) = item else {
            batch.rejected += 1;
            continue;
        };
        if parts.len() < 2 || parts.len() > 3 {
            batch.rejected += 1;
            continue;
        }
        let Some(sync_id) = val_as_i64(&parts[0]) else {
            batch.rejected += 1;
            continue;
        };
        let Some(inner_bytes) = val_as_bytes(&parts[1]) else {
            batch.rejected += 1;
            continue;
        };
        let extra_bytes = parts.get(2).and_then(val_as_bytes);
        if method_index == METHOD_BATCH_SYNC && extra_bytes.is_none() {
            batch.rejected += 1;
            continue;
        }

        match sync_id {
            SYNC_BEHIT_WITHOUT_ANIM => {
                let Some(target) = target_actor_hash else {
                    batch.rejected += 1;
                    continue;
                };
                match decode_behit_inner(inner_bytes, target, sub_idx, method_index) {
                    Ok(ev) => batch.damage_events.push(ev),
                    Err(_) => batch.rejected += 1,
                }
            }
            SYNC_HARM_TIP | SYNC_HEAL_TIP => {
                match decode_number_tip(sync_id, inner_bytes, extra_bytes, target_actor_hash, sub_idx)
                {
                    Ok(ev) => batch.number_tips.push(ev),
                    Err(_) => batch.rejected += 1,
                }
            }
            _ => {}
        }
    }

    batch
}

fn decode_behit_inner(
    inner: &[u8],
    target: ActorId,
    sync_sub_index: Option<usize>,
    envelope_method: i32,
) -> Result<DamageHitEvent> {
    let Value::Array(d) = read_msgpack(inner)? else {
        bail!("expected 17-element BehitWithoutAnim array");
    };
    if d.len() != 17 {
        bail!("expected 17 BehitWithoutAnim fields, got {}", d.len());
    }
    let amount = val_as_nonneg_f64(&d[0]).ok_or_else(|| anyhow::anyhow!("invalid amount"))?;
    let hurt = val_as_nonneg_f64(&d[1]).ok_or_else(|| anyhow::anyhow!("invalid hurt"))?;
    let src_bytes = val_as_bytes(&d[2]).ok_or_else(|| anyhow::anyhow!("missing source bytes"))?;
    if src_bytes.is_empty() {
        bail!("empty source actor bytes");
    }
    let raw_skill_id = val_as_i64(&d[3]);
    let raw_calcpoint_id = val_as_i64(&d[4]);
    let strength = val_as_f64(&d[8]);
    let absorbed_heal = val_as_f64(&d[11]);
    let behit_param = format!("{}", d[13]);
    let damage_flags = val_as_i64(&d[14]).unwrap_or(-1);

    Ok(DamageHitEvent {
        source_actor_hash: hash_actor_id(src_bytes),
        target_actor_hash: target,
        amount,
        hurt,
        raw_skill_id,
        raw_calcpoint_id,
        strength,
        absorbed_heal,
        damage_flags,
        behit_param,
        sync_sub_index,
        envelope_method,
    })
}

fn decode_number_tip(
    sync_id: i64,
    inner: &[u8],
    extra: Option<&[u8]>,
    target: Option<ActorId>,
    sync_sub_index: Option<usize>,
) -> Result<NumberTipEvent> {
    let Value::Array(args) = read_msgpack(inner)? else {
        bail!("expected array for number tip");
    };
    if args.len() != 2 && args.len() != 3 {
        bail!("invalid number tip args len {}", args.len());
    }
    let amount = val_as_nonneg_f64(&args[0]).ok_or_else(|| anyhow::anyhow!("invalid tip amount"))?;
    let source_actor_hash = match &args[1] {
        Value::Nil => None,
        v => val_as_bytes(v).filter(|b| !b.is_empty()).map(hash_actor_id),
    };
    let raw_skill_id = if args.len() == 3 {
        Some(
            val_as_i64(&args[2])
                .ok_or_else(|| anyhow::anyhow!("non-integer tip skill id"))?
                .to_string(),
        )
    } else {
        None
    };
    let reason = extra
        .filter(|b| !b.is_empty())
        .and_then(|b| read_msgpack(b).ok())
        .and_then(|v| match v {
            Value::Map(m) => map_get(&m, "reason").and_then(val_as_i64),
            _ => None,
        });

    Ok(NumberTipEvent {
        kind: if sync_id == SYNC_HARM_TIP {
            "hp-harm-number-tip".to_string()
        } else {
            "hp-heal-number-tip".to_string()
        },
        source_actor_hash,
        target_actor_hash: target,
        amount,
        raw_skill_id,
        reason,
        sync_id,
        sync_sub_index,
    })
}

pub fn decode_match_identities(bytes: &[u8]) -> Vec<WireIdentityEvent> {
    let Ok(Value::Array(arr)) = read_msgpack(bytes) else {
        return Vec::new();
    };
    if arr.len() != 3 || val_as_i64(&arr[0]) != Some(3) || val_as_i64(&arr[1]) != Some(0) {
        return Vec::new();
    }
    let Value::Map(ref top) = arr[2] else {
        return Vec::new();
    };
    let Some(Value::Map(players)) = map_get(top, "players_data") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in players {
        let Some(id_str) = k.as_str() else { continue };
        if id_str.is_empty() {
            continue;
        }
        let Value::Map(pm) = v else { continue };
        if map_get(pm, "pid").and_then(|x| x.as_str()) != Some(id_str) {
            continue;
        }
        let Some(nick) = map_get(pm, "nickname").and_then(|x| x.as_str()) else {
            continue;
        };
        if valid_nickname(nick) {
            out.push(WireIdentityEvent {
                id_hash: hash_actor_id(id_str.as_bytes()),
                name: nick.to_string(),
                name_source: "wire.match.players_data.nickname".to_string(),
            });
        }
    }
    out
}

pub fn valid_nickname(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 256
        && !name.chars().any(|c| (c as u32) < 32 || (c as u32) == 127)
}
