//! Stateful Protobuf property stream decoders:
//! 1. Salted XOR-float64 `AttributeStream` (25 tracked attributes + atomic initial snapshots)
//! 2. `BuffStream` (`ac_buffs`/`oc_buffs` lifecycle + `monitor_identity` + `res_changed_record`)
//! 3. `EncounterStream` (Npc 7-tuple + `dungeon.is_in_boss_battle` + `dungeon_finish`)
//! 4. `TargetResourceStream` (`Npc.attr.dynamic_attr['2']` Qi & weak state)
//! 5. `IdentityStream` (`Avatar.base.nickname`, `team.players_base`, `loading_data.player_data`, `SpaceData.combat_stat`)
//! Plus unified `ProtoDecoderWorker`.

use crate::descriptor::GateClientSchema;
use crate::msgpack_rpc::{
    DamageHitEvent, METHOD_BATCH_SYNC, METHOD_MATCH_ROSTER, METHOD_SINGLE_SYNC, METHOD_STATISTIC,
    NumberTipEvent, StatisticRpc, WireIdentityEvent, decode_area_sync_events,
    decode_match_identities, decode_statistic_or_settlement, hash_actor_id, valid_nickname,
};
use crate::schema_dict::{DecoderProof, SchemaDictionary, SchemaSource};
use anyhow::{Result, bail};
use prost_reflect::{DynamicMessage, ReflectMessage, Value};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use yysls_types::ActorId;

pub const TRACKED_ATTRIBUTES: &[&str] = &[
    "W_DEF",
    "W_ATK_PEN_RDC",
    "W_ATK_PEN",
    "CORRECTABLE_W_ATK_PEN_RDC",
    "CORRECTABLE_W_ATK_PEN",
    "ATK_PEN_CORRECT_PARA",
    "MIN_W_ATK",
    "MAX_W_ATK",
    "W_ATK_IGR",
    "W_ATK_IGR_RDC",
    "W_ATK_SCALE",
    "W_DEF_SCALE",
    "PRO_DEF_A",
    "PRO_DEF_B",
    "PRO_DEF_C",
    "PRO_DEF_D",
    "PRO_DEF_E",
    "HP",
    "HP_MAX",
    "SELF_HP_SHIELD",
    "TOTAL_HP_SHIELD",
    "COMBAT_RESOURCE_53",
    "CONTROLLED",
    "FINAL_EFFECTIVE_CRI_PROB",
    "FINAL_EFFECTIVE_BASH_PROB",
];

/// Exact native `rm_salt` XOR-float64 codec from `p1_attribute_stream.py` & `physical-resistance.cjs`.
pub fn decode_salted_float64(encoded: i64, salt: i64) -> Result<f64> {
    if encoded == 0 {
        return Ok(0.0);
    }
    let bits = (encoded as u64) ^ (salt as u64);
    let val = f64::from_bits(bits);
    if !val.is_finite() {
        bail!("nonfinite decoded salted float64");
    }
    Ok(val)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributeEvent {
    #[serde(rename = "targetActorHash")]
    pub target_actor_hash: Option<ActorId>,
    #[serde(rename = "targetClass")]
    pub target_class: Option<String>,
    pub attribute: Option<String>,
    pub initial: bool,
    #[serde(rename = "saltGeneration")]
    pub salt_generation: Option<u64>,
    #[serde(rename = "saltKnown")]
    pub salt_known: bool,
    pub status: String,
    pub value: Option<f64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BuffEvent {
    pub kind: String,
    #[serde(rename = "rawOperation")]
    pub raw_operation: Option<u32>,
    #[serde(rename = "targetActorHash")]
    pub target_actor_hash: Option<ActorId>,
    #[serde(rename = "targetClass")]
    pub target_class: Option<String>,
    pub initial: bool,
    pub bag: Option<String>,
    #[serde(rename = "buffInstanceHash")]
    pub buff_instance_hash: Option<String>,
    #[serde(rename = "buffNo")]
    pub buff_no: Option<u32>,
    pub level: Option<i64>,
    pub charge_level: Option<i64>,
    pub duration: Option<f64>,
    #[serde(rename = "durationSeconds")]
    pub duration_seconds: Option<f64>,
    #[serde(rename = "rawStartTimestamp")]
    pub raw_start_timestamp: Option<f64>,
    #[serde(rename = "startTimestampSeconds")]
    pub start_timestamp_seconds: Option<f64>,
    #[serde(
        rename = "startTsChanged",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub start_ts_changed: Option<bool>,
    #[serde(rename = "skill_id", default, skip_serializing_if = "Option::is_none")]
    pub skill_id: Option<i64>,
    #[serde(rename = "completeFields", default)]
    pub complete_fields: bool,
    #[serde(rename = "sourceActorHash")]
    pub source_actor_hash: Option<ActorId>,
    #[serde(rename = "sourceChanged")]
    pub source_changed: bool,
    #[serde(rename = "resourceChangeRemaining")]
    pub resource_change_remaining: Option<f64>,
    #[serde(rename = "resourceChangeSuccess")]
    pub resource_change_success: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NpcIdentityRow {
    #[serde(rename = "actorHash")]
    pub actor_hash: ActorId,
    #[serde(rename = "entityClass")]
    pub entity_class: String,
    #[serde(rename = "npcTemplateNo")]
    pub npc_template_no: Option<i64>,
    #[serde(rename = "customValueId")]
    pub custom_value_id: Option<i64>,
    #[serde(rename = "serialId")]
    pub serial_id: Option<i64>,
    #[serde(rename = "dungeonSerialId")]
    pub dungeon_serial_id: i64,
}

/// Alias for encounter NPC rows used in `EncounterIdentityContext.npcs` and
/// `DecodedRpcOutput.dynamic_npc_spawns`.
pub type EncounterNpc = NpcIdentityRow;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncounterIdentityContext {
    #[serde(rename = "spaceHash")]
    pub space_hash: ActorId,
    #[serde(rename = "dungeonSid")]
    pub dungeon_sid: Option<i64>,
    #[serde(rename = "dungeonGameId")]
    pub dungeon_game_id: Option<i64>,
    pub npcs: Vec<NpcIdentityRow>,
    pub preset: usize,
    #[serde(rename = "decoderProof", default, skip_serializing_if = "Option::is_none")]
    pub decoder_proof: Option<DecoderProof>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EncounterEvent {
    Identity(EncounterIdentityContext),
    BossBattleState {
        active: bool,
        initial: bool,
        previous_active: Option<bool>,
        state_changed: bool,
        space_hash: ActorId,
        context: EncounterIdentityContext,
    },
    DungeonCompleted {
        space_hash: ActorId,
        context: EncounterIdentityContext,
    },
    TargetQiState {
        target_actor_hash: ActorId,
        current_qi: Option<f64>,
        weak: Option<bool>,
        initial: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MonitorControlEvent {
    Identity {
        target_actor_hash: ActorId,
        identity_basis: String,
    },
    Invalidate {
        target_actor_hash: Option<ActorId>,
        bag: Option<String>,
        reason: String,
    },
    Buff(BuffEvent),
}

#[derive(Debug, Clone, Default)]
pub struct DecodedRpcOutput {
    pub method_index: u16,
    pub statistics: Vec<StatisticRpc>,
    pub damage_events: Vec<DamageHitEvent>,
    pub number_tips: Vec<NumberTipEvent>,
    pub identities: Vec<WireIdentityEvent>,
    pub encounter_events: Vec<EncounterEvent>,
    pub dynamic_npc_spawns: Vec<EncounterNpc>,
    pub buff_events: Vec<BuffEvent>,
    pub monitor_events: Vec<MonitorControlEvent>,
    pub attribute_events: Vec<AttributeEvent>,
}

#[derive(Debug, Clone)]
enum PropScalar {
    Key(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Bytes(Vec<u8>),
}

impl PropScalar {
    fn as_key_str(&self) -> Option<&str> {
        match self {
            PropScalar::Key(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            PropScalar::Float(f) if f.is_finite() => Some(*f),
            PropScalar::Int(i) => Some(*i as f64),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            PropScalar::Int(i) => Some(*i),
            _ => None,
        }
    }
}

fn decode_prop_value(msg: &DynamicMessage, dict: &SchemaDictionary) -> Option<(PropScalar, &'static str)> {
    for (field, val) in msg.fields() {
        match (field.name(), val) {
            ("sindex", Value::U32(idx)) => {
                let s = dict
                    .name_of(*idx)
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| format!("sindex:{idx}"));
                return Some((PropScalar::Key(s), "sindex"));
            }
            ("ivalue", Value::I64(i)) => return Some((PropScalar::Int(*i), "ivalue")),
            ("fvalue", Value::F32(f)) => return Some((PropScalar::Float(*f as f64), "fvalue")),
            ("dvalue", Value::F64(d)) => return Some((PropScalar::Float(*d), "dvalue")),
            ("bvalue", Value::Bool(b)) => return Some((PropScalar::Bool(*b), "bvalue")),
            ("svalue", Value::Bytes(b)) => return Some((PropScalar::Bytes(b.to_vec()), "svalue")),
            _ => {}
        }
    }
    None
}

fn msg_bytes(msg: &DynamicMessage, field: &str) -> Option<Vec<u8>> {
    match msg.get_field_by_name(field)?.as_ref() {
        Value::Bytes(b) if !b.is_empty() => Some(b.to_vec()),
        _ => None,
    }
}

fn msg_u64(msg: &DynamicMessage, field: &str) -> Option<u64> {
    if !msg.has_field_by_name(field) {
        return None;
    }
    match msg.get_field_by_name(field)?.as_ref() {
        Value::U64(n) => Some(*n),
        Value::U32(n) => Some(*n as u64),
        Value::I64(n) => Some(*n as u64),
        Value::I32(n) => Some(*n as u64),
        _ => None,
    }
}

fn msg_u32(msg: &DynamicMessage, field: &str) -> Option<u32> {
    if !msg.has_field_by_name(field) {
        return None;
    }
    match msg.get_field_by_name(field)?.as_ref() {
        Value::U32(n) => Some(*n),
        Value::I32(n) => Some(*n as u32),
        _ => None,
    }
}

fn msg_i32(msg: &DynamicMessage, field: &str) -> Option<i32> {
    if !msg.has_field_by_name(field) {
        return None;
    }
    match msg.get_field_by_name(field)?.as_ref() {
        Value::I32(n) => Some(*n),
        Value::U32(n) => Some(*n as i32),
        _ => None,
    }
}

struct ActorAttrState {
    salt: Option<i64>,
    generation: u64,
}

#[derive(Default, Clone)]
struct BuffInstanceState {
    buff_no: Option<u32>,
    level: Option<i64>,
    charge_level: Option<i64>,
    duration: Option<f64>,
    raw_start_ts: Option<f64>,
    skill_id: Option<i64>,
    source: Option<ActorId>,
    has_fromid: bool,
    resource_change_remaining: Option<f64>,
}

impl BuffInstanceState {
    fn complete_fields(&self) -> bool {
        self.buff_no.is_some()
            && self.has_fromid
            && self.duration.is_some()
            && self.raw_start_ts.is_some()
    }
}

struct SpaceState {
    space_hash: ActorId,
    raw_id: Option<Vec<u8>>,
    dungeon_sid: Option<i64>,
    dungeon_game_id: Option<i64>,
    npc_serials: BTreeMap<ActorId, i64>,
}

struct NpcMeta {
    actor_hash: ActorId,
    npc_template_no: Option<i64>,
    custom_value_id: Option<i64>,
    serial_id: Option<i64>,
}

/// Complete single-process Rust replacement for `p1-live-proto.py` + `events.cjs` +
/// `p1-rdps-damage-batch.cjs` + `p1-hp-text-evidence.cjs` + `p1-identity-names.cjs` + `p1-settlement-details.cjs`.
pub struct ProtoDecoderWorker {
    schema: GateClientSchema,
    dict: SchemaDictionary,
    decoder_proof: Option<DecoderProof>,
    // Shared entity tracking
    guids: FxHashMap<u64, ActorId>,
    classes: FxHashMap<ActorId, String>,
    // Identities
    known_names: FxHashMap<ActorId, String>,
    // Encounter tracking
    npcs: FxHashMap<ActorId, NpcMeta>,
    spaces: FxHashMap<ActorId, SpaceState>,
    guid_spaces: FxHashMap<u64, ActorId>,
    battle_states: FxHashMap<ActorId, bool>,
    // Target Qi
    qi_positive: FxHashSet<ActorId>,
    // Attributes
    attr_states: FxHashMap<ActorId, ActorAttrState>,
    attr_generation: u64,
    // Buffs & Monitor
    buff_states: FxHashMap<(ActorId, String, String), BuffInstanceState>,
    resource_rules: FxHashMap<u32, i64>,
    monitor_identity: Option<ActorId>,
}

impl ProtoDecoderWorker {
    pub fn new(
        schema: GateClientSchema,
        dict: SchemaDictionary,
        resource_rules: FxHashMap<u32, i64>,
    ) -> Self {
        Self {
            schema,
            dict,
            decoder_proof: None,
            guids: FxHashMap::default(),
            classes: FxHashMap::default(),
            known_names: FxHashMap::default(),
            npcs: FxHashMap::default(),
            spaces: FxHashMap::default(),
            guid_spaces: FxHashMap::default(),
            battle_states: FxHashMap::default(),
            qi_positive: FxHashSet::default(),
            attr_states: FxHashMap::default(),
            attr_generation: 0,
            buff_states: FxHashMap::default(),
            resource_rules,
            monitor_identity: None,
        }
    }

    /// Attach an optional Ed25519 remote decoder proof to emitted `EncounterIdentityContext`s.
    ///
    /// Defense-in-depth: strictly strips any proof unless `self.dict.source == SchemaSource::RemoteSigned`,
    /// making it impossible for `Builtin` or `LocalRuntime` dictionaries to emit `decoderProof`.
    pub fn with_decoder_proof(mut self, proof: Option<DecoderProof>) -> Self {
        self.decoder_proof = proof.filter(|_| self.dict.source == SchemaSource::RemoteSigned);
        self
    }

    pub fn schema(&self) -> &GateClientSchema {
        &self.schema
    }

    pub fn handle_transport_gap(&mut self) -> DecodedRpcOutput {
        self.attr_generation += 1;
        self.attr_states.clear();
        self.buff_states.clear();
        self.qi_positive.clear();
        self.battle_states.clear();
        self.spaces.clear();
        self.guid_spaces.clear();
        self.npcs.clear();
        self.monitor_identity = None;
        DecodedRpcOutput {
            monitor_events: vec![MonitorControlEvent::Invalidate {
                target_actor_hash: None,
                bag: None,
                reason: "transport_gap".to_string(),
            }],
            attribute_events: vec![AttributeEvent {
                target_actor_hash: None,
                target_class: None,
                attribute: None,
                initial: false,
                salt_generation: None,
                salt_known: false,
                status: "invalidated".to_string(),
                value: None,
                reason: Some("transport_gap".to_string()),
            }],
            ..Default::default()
        }
    }

    pub fn decode_body(&mut self, body: &[u8]) -> Result<DecodedRpcOutput> {
        let (mi, msg) = self.schema.decode_rpc_body(body)?;
        let mut out = DecodedRpcOutput {
            method_index: mi,
            ..Default::default()
        };

        // 1. Update entity GUID / class / AOI leave invalidations
        self.scan_entity_ids(&msg, &mut out, 0);

        // 2. Walk embedded AreaMessage MsgPack RPCs (stats, behit, tips, match names)
        self.walk_area_messages(&msg, &mut out, 0)?;

        // 3. Extract Identity / Encounter / Target Qi / Attribute / Buff streams
        self.extract_encounter_and_identity(&msg, &mut out);
        self.extract_attributes(&msg, &mut out);
        self.extract_buffs(&msg, &mut out);

        Ok(out)
    }

    fn invalidate_actor_state(
        &mut self,
        actor: ActorId,
        reason: String,
        out: &mut DecodedRpcOutput,
    ) {
        self.guids.retain(|_, a| *a != actor);
        self.classes.remove(&actor);
        self.attr_states.remove(&actor);
        self.attr_generation += 1;
        self.buff_states.retain(|(a, _, _), _| *a != actor);
        self.npcs.remove(&actor);
        self.spaces.remove(&actor);
        self.battle_states.remove(&actor);
        self.guid_spaces.retain(|_, sh| *sh != actor);
        if self.monitor_identity == Some(actor) {
            self.monitor_identity = None;
        }
        if self.qi_positive.remove(&actor) {
            out.encounter_events.push(EncounterEvent::TargetQiState {
                target_actor_hash: actor,
                current_qi: None,
                weak: None,
                initial: false,
            });
        }
        out.attribute_events.push(AttributeEvent {
            target_actor_hash: Some(actor),
            target_class: None,
            attribute: None,
            initial: false,
            salt_generation: None,
            salt_known: false,
            status: "invalidated".to_string(),
            value: None,
            reason: Some(reason.clone()),
        });
        out.monitor_events.push(MonitorControlEvent::Invalidate {
            target_actor_hash: Some(actor),
            bag: None,
            reason,
        });
    }

    fn scan_entity_ids(&mut self, msg: &DynamicMessage, out: &mut DecodedRpcOutput, depth: usize) {
        if depth > 30 {
            return;
        }
        let desc = msg.descriptor();
        let name = desc.name();
        if name == "AoiGuid" {
            for field in ["leave", "remove"] {
                if let Some(val) = msg.get_field_by_name(field) {
                    if let Value::List(list) = val.as_ref() {
                        for item in list {
                            let guid = match item {
                                Value::U64(g) => *g,
                                Value::U32(g) => *g as u64,
                                _ => continue,
                            };
                            let removed_space = self.guid_spaces.remove(&guid);
                            if let Some(actor) = self.guids.remove(&guid) {
                                if !self.guids.values().any(|&a| a == actor) {
                                    self.invalidate_actor_state(
                                        actor,
                                        format!("observed_aoi_{field}"),
                                        out,
                                    );
                                }
                            }
                            if let Some(sh) = removed_space {
                                if !self.guid_spaces.values().any(|&s| s == sh) {
                                    self.spaces.remove(&sh);
                                    self.battle_states.remove(&sh);
                                }
                            }
                        }
                    }
                }
            }
        }

        if let (Some(guid), Some(id_bytes)) = (msg_u64(msg, "guid"), msg_bytes(msg, "id")) {
            let actor = hash_actor_id(&id_bytes);
            if let Some(prev_space) = self.guid_spaces.get(&guid).copied() {
                if prev_space != actor {
                    self.guid_spaces.remove(&guid);
                    if !self.guid_spaces.values().any(|&s| s == prev_space) {
                        self.spaces.remove(&prev_space);
                        self.battle_states.remove(&prev_space);
                    }
                }
            }
            if let Some(prev) = self.guids.insert(guid, actor) {
                if prev != actor && !self.guids.values().any(|&a| a == prev) {
                    self.invalidate_actor_state(prev, "guid_rebound".to_string(), out);
                }
            }
            if name == "AreaCreateEntityMsg" {
                if let Some(cls_bytes) = msg_bytes(msg, "name") {
                    self.classes
                        .insert(actor, String::from_utf8_lossy(&cls_bytes).into_owned());
                }
            }
        }

        for (_, val) in msg.fields() {
            match val {
                Value::Message(sub) => self.scan_entity_ids(sub, out, depth + 1),
                Value::List(items) => {
                    for it in items {
                        if let Value::Message(sub) = it {
                            self.scan_entity_ids(sub, out, depth + 1);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn walk_area_messages(
        &mut self,
        msg: &DynamicMessage,
        out: &mut DecodedRpcOutput,
        depth: usize,
    ) -> Result<()> {
        if depth > 30 {
            bail!("protobuf message nesting exceeds limit (30)");
        }
        if msg.descriptor().name() == "AreaMessage" {
            let method_idx = msg
                .get_field_by_name("method")
                .and_then(|v| match v.as_ref() {
                    Value::Message(m) => msg_i32(m, "index"),
                    _ => None,
                });
            if let (Some(idx), Some(smsgpack)) = (method_idx, msg_bytes(msg, "smsgpack")) {
                if idx == METHOD_STATISTIC {
                    if let Ok(stat) = decode_statistic_or_settlement(&smsgpack) {
                        out.statistics.push(stat);
                    }
                } else if idx == METHOD_SINGLE_SYNC || idx == METHOD_BATCH_SYNC {
                    let target = msg_bytes(msg, "id").map(|b| hash_actor_id(&b));
                    let batch = decode_area_sync_events(&smsgpack, target, idx);
                    out.damage_events.extend(batch.damage_events);
                    out.number_tips.extend(batch.number_tips);
                } else if idx == METHOD_MATCH_ROSTER {
                    for id_ev in decode_match_identities(&smsgpack) {
                        if self.known_names.get(&id_ev.id_hash).map(|s| s.as_str())
                            != Some(id_ev.name.as_str())
                        {
                            self.known_names.insert(id_ev.id_hash, id_ev.name.clone());
                            out.identities.push(id_ev);
                        }
                    }
                }
            }
        }

        for (_, val) in msg.fields() {
            match val {
                Value::Message(sub) => self.walk_area_messages(sub, out, depth + 1)?,
                Value::List(items) => {
                    for it in items {
                        if let Value::Message(sub) = it {
                            self.walk_area_messages(sub, out, depth + 1)?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn extract_space_combat_names(
        &mut self,
        msg: &DynamicMessage,
        parent: &[PropScalar],
        out: &mut DecodedRpcOutput,
        depth: usize,
    ) {
        if depth > 30 {
            return;
        }
        let desc = msg.descriptor();
        let mut path: Vec<PropScalar> = parent.to_vec();
        if desc.name() == "PropItem" {
            if let Some(pv) = msg.get_field_by_name("path") {
                if let Value::List(list) = pv.as_ref() {
                    if !list.is_empty() {
                        path.clear();
                        for it in list {
                            if let Value::Message(pm) = it {
                                if let Some((sc, _)) = decode_prop_value(pm, &self.dict) {
                                    path.push(sc);
                                }
                            }
                        }
                    }
                }
            }
            if msg.has_field_by_name("name") {
                if let Some(nv) = msg.get_field_by_name("name") {
                    if let Value::Message(nm) = nv.as_ref() {
                        if let Some((sc, _)) = decode_prop_value(nm, &self.dict) {
                            path.push(sc);
                        }
                    }
                }
            }
            if path.len() == 5 && msg.has_field_by_name("value") {
                let p0_ok = matches!(&path[0], PropScalar::Bytes(b) if b == b"combat_stat")
                    || path[0].as_key_str() == Some("combat_stat");
                let p2_ok = matches!(
                    &path[2],
                    PropScalar::Bytes(b) if b == b"combat_stat_detail" || b == b"own_skill_detail"
                ) || matches!(
                    path[2].as_key_str(),
                    Some("combat_stat_detail" | "own_skill_detail")
                );
                let p4_ok = path[4].as_key_str() == Some("name");
                if p0_ok && p2_ok && p4_ok {
                    if let PropScalar::Bytes(actor_bytes) = &path[3] {
                        if !actor_bytes.is_empty() && actor_bytes.len() <= 256 {
                            let val = msg.get_field_by_name("value").and_then(|v| match v.as_ref() {
                                Value::Message(vm) => {
                                    decode_prop_value(vm, &self.dict).map(|(s, _)| s)
                                }
                                _ => None,
                            });
                            if let Some(PropScalar::Bytes(name_bytes)) = val {
                                if let Ok(name) = std::str::from_utf8(&name_bytes) {
                                    if valid_nickname(name) {
                                        let actor = hash_actor_id(actor_bytes);
                                        if self.known_names.get(&actor).map(|s| s.as_str())
                                            != Some(name)
                                        {
                                            self.known_names.insert(actor, name.to_string());
                                            out.identities.push(WireIdentityEvent {
                                                id_hash: actor,
                                                name: name.to_string(),
                                                name_source: "wire.combat_stat_detail.name"
                                                    .to_string(),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for (_, val) in msg.fields() {
            match val {
                Value::Message(sub) => {
                    self.extract_space_combat_names(sub, &path, out, depth + 1);
                }
                Value::List(items) => {
                    for it in items {
                        if let Value::Message(sub) = it {
                            self.extract_space_combat_names(sub, &path, out, depth + 1);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn extract_encounter_and_identity(&mut self, msg: &DynamicMessage, out: &mut DecodedRpcOutput) {
        let desc = msg.descriptor();
        let typ = desc.name();
        if typ == "SpaceData" {
            self.extract_space_combat_names(msg, &[], out, 0);
            return;
        }
        let initial = typ == "AreaCreateEntityMsg";

        // Collect flattened (path, value, oper, eid) from props if present
        let prop_items: Vec<DynamicMessage> = if typ == "AreaCreateEntityMsg" {
            msg.get_field_by_name("props")
                .and_then(|v| match v.as_ref() {
                    Value::Message(ap) => ap.get_field_by_name("props").and_then(|pv| match pv.as_ref() {
                        Value::List(l) => Some(
                            l.iter()
                                .filter_map(|x| match x {
                                    Value::Message(m) => Some(m.clone()),
                                    _ => None,
                                })
                                .collect(),
                        ),
                        _ => None,
                    }),
                    _ => None,
                })
                .unwrap_or_default()
        } else if typ == "AoiProp" {
            msg.get_field_by_name("props")
                .and_then(|v| match v.as_ref() {
                    Value::List(l) => Some(
                        l.iter()
                            .filter_map(|x| match x {
                                Value::Message(m) => Some(m.clone()),
                                _ => None,
                            })
                            .collect(),
                    ),
                    _ => None,
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut flat = Vec::new();
        for item in &prop_items {
            collect_prop_leaves(item, &[], None, &self.dict, &mut flat);
        }

        // Identity: roster team.players_base / loading_data.player_data
        for leaf in &flat {
            if leaf.path.len() == 4
                && matches!(
                    (leaf.path[0].as_key_str(), leaf.path[1].as_key_str(), leaf.path[3].as_key_str()),
                    (Some("team"), Some("players_base"), Some("nickname"))
                        | (Some("loading_data"), Some("player_data"), Some("nickname"))
                )
            {
                if let (PropScalar::Bytes(actor_bytes), Some(PropScalar::Bytes(name_bytes))) =
                    (&leaf.path[2], &leaf.value)
                {
                    if !actor_bytes.is_empty() && actor_bytes.len() <= 256 {
                        if let Ok(name) = std::str::from_utf8(name_bytes) {
                            if valid_nickname(name) {
                                let actor = hash_actor_id(actor_bytes);
                                if self.known_names.get(&actor).map(|s| s.as_str()) != Some(name) {
                                    self.known_names.insert(actor, name.to_string());
                                    let src = format!(
                                        "wire.{}.{}.nickname",
                                        leaf.path[0].as_key_str().unwrap_or(""),
                                        leaf.path[1].as_key_str().unwrap_or("")
                                    );
                                    out.identities.push(WireIdentityEvent {
                                        id_hash: actor,
                                        name: name.to_string(),
                                        name_source: src,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        // Identity: Avatar / MainPlayer base.nickname
        let avatar_actor = if typ == "AreaCreateEntityMsg"
            && matches!(
                msg_bytes(msg, "name").as_deref(),
                Some(b"Avatar" | b"MainPlayer")
            )
        {
            msg_bytes(msg, "id").map(|b| hash_actor_id(&b))
        } else if typ == "AoiProp" {
            msg_u64(msg, "guid").and_then(|g| {
                let a = self.guids.get(&g).copied()?;
                matches!(
                    self.classes.get(&a).map(|s| s.as_str()),
                    Some("Avatar" | "MainPlayer")
                )
                .then_some(a)
            })
        } else {
            None
        };
        if let Some(actor) = avatar_actor {
            for leaf in &flat {
                if leaf.path.len() == 2
                    && leaf.path[0].as_key_str() == Some("base")
                    && leaf.path[1].as_key_str() == Some("nickname")
                {
                    if let Some(PropScalar::Bytes(name_bytes)) = &leaf.value {
                        if let Ok(name) = std::str::from_utf8(name_bytes) {
                            if valid_nickname(name)
                                && self.known_names.get(&actor).map(|s| s.as_str()) != Some(name)
                            {
                                self.known_names.insert(actor, name.to_string());
                                out.identities.push(WireIdentityEvent {
                                    id_hash: actor,
                                    name: name.to_string(),
                                    name_source: "wire.avatar.base.nickname".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }

        // Target Qi state on Npc (`attr.dynamic_attr['2']`)
        let cur_actor = msg_bytes(msg, "id")
            .map(|b| hash_actor_id(&b))
            .or_else(|| msg_u64(msg, "guid").and_then(|g| self.guids.get(&g).copied()));
        for leaf in &flat {
            let actor = leaf.eid.as_deref().map(hash_actor_id).or(cur_actor);
            let Some(actor) = actor else { continue };
            if self.classes.get(&actor).map(|s| s.as_str()) != Some("Npc") {
                continue;
            }
            if leaf.path.len() == 3
                && leaf.path[0].as_key_str() == Some("attr")
                && leaf.path[1].as_key_str() == Some("dynamic_attr")
                && (matches!(&leaf.path[2], PropScalar::Bytes(b) if b == b"2")
                    || matches!(&leaf.path[2], PropScalar::Int(2)))
            {
                if initial {
                    self.qi_positive.remove(&actor);
                }
                if let Some(val) = leaf.value.as_ref().and_then(PropScalar::as_f64) {
                    if val >= 0.0 {
                        if val > 0.0 {
                            self.qi_positive.insert(actor);
                        }
                        let weak = if val > 0.0 {
                            Some(false)
                        } else if self.qi_positive.contains(&actor) {
                            Some(true)
                        } else {
                            None
                        };
                        out.encounter_events.push(EncounterEvent::TargetQiState {
                            target_actor_hash: actor,
                            current_qi: Some(val),
                            weak,
                            initial,
                        });
                    }
                }
            }
        }

        // Encounter NPC creation
        if typ == "AreaCreateEntityMsg" && msg_bytes(msg, "name").as_deref() == Some(b"Npc") {
            if let Some(id_bytes) = msg_bytes(msg, "id") {
                let actor = hash_actor_id(&id_bytes);
                let mut meta = NpcMeta {
                    actor_hash: actor,
                    npc_template_no: None,
                    custom_value_id: None,
                    serial_id: None,
                };
                for leaf in &flat {
                    if leaf.path.len() == 1 {
                        match (leaf.path[0].as_key_str(), leaf.value.as_ref().and_then(PropScalar::as_i64)) {
                            (Some("No"), Some(v)) => meta.npc_template_no = Some(v),
                            (Some("custom_value_id"), Some(v)) => meta.custom_value_id = Some(v),
                            (Some("serial_id"), Some(v)) => meta.serial_id = Some(v),
                            _ => {}
                        }
                    }
                }
                let dungeon_serial_id = self
                    .spaces
                    .values()
                    .find_map(|sp| sp.npc_serials.get(&actor).copied())
                    .unwrap_or_else(|| meta.serial_id.unwrap_or(-1));
                out.dynamic_npc_spawns.push(NpcIdentityRow {
                    actor_hash: actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: meta.npc_template_no,
                    custom_value_id: meta.custom_value_id,
                    serial_id: meta.serial_id,
                    dungeon_serial_id,
                });
                self.npcs.insert(actor, meta);
                let mut emitted = false;
                for sp in self.spaces.values() {
                    if sp.npc_serials.contains_key(&actor)
                        || (sp.npc_serials.is_empty()
                            && sp.dungeon_sid.is_none()
                            && sp.dungeon_game_id.is_none())
                    {
                        out.encounter_events
                            .push(EncounterEvent::Identity(self.build_space_context(sp)));
                        emitted = true;
                    }
                }
                // Mid-instance attach fallback: when attached after `SpaceData` creation,
                // newly spawned/respawned NPCs (e.g. Boss after wipe/reset) still populate
                // `npcs` so display-identity (`customValueId`) and damage target tracking work.
                if !emitted && self.spaces.is_empty() {
                    let npcs: Vec<NpcIdentityRow> = self
                        .npcs
                        .values()
                        .map(|m| NpcIdentityRow {
                            actor_hash: m.actor_hash,
                            entity_class: "Npc".to_string(),
                            npc_template_no: m.npc_template_no,
                            custom_value_id: m.custom_value_id,
                            serial_id: m.serial_id,
                            dungeon_serial_id: m.serial_id.unwrap_or(-1),
                        })
                        .collect();
                    out.encounter_events
                        .push(EncounterEvent::Identity(EncounterIdentityContext {
                            space_hash: ActorId(0),
                            dungeon_sid: None,
                            dungeon_game_id: None,
                            npcs,
                            preset: self.dict.preset_count,
                            decoder_proof: self.decoder_proof.clone(),
                        }));
                }
            }
            return;
        }

        // Encounter SpaceData / Boss Battle State / Dungeon Finish
        let space_hash = if typ == "AreaCreateEntityMsg"
            && msg_bytes(msg, "name").as_deref() == Some(b"SpaceData")
        {
            if let (Some(guid), Some(id_bytes)) = (msg_u64(msg, "guid"), msg_bytes(msg, "id")) {
                let sh = hash_actor_id(&id_bytes);
                self.guid_spaces.insert(guid, sh);
                self.spaces.insert(
                    sh,
                    SpaceState {
                        space_hash: sh,
                        raw_id: Some(id_bytes),
                        dungeon_sid: None,
                        dungeon_game_id: None,
                        npc_serials: BTreeMap::new(),
                    },
                );
                Some(sh)
            } else {
                None
            }
        } else if typ == "AoiProp" {
            let guid_opt = msg_u64(msg, "guid");
            if let Some(sh) = guid_opt.and_then(|g| self.guid_spaces.get(&g).copied()) {
                Some(sh)
            } else {
                // Mid-instance attach recovery: only `SpaceData` carries `dungeon.*` / `dungeon_sid`.
                let has_dungeon_prop = flat.iter().any(|leaf| {
                    (leaf.path.len() == 1 && leaf.path[0].as_key_str() == Some("dungeon_sid"))
                        || (leaf.path.len() >= 2 && leaf.path[0].as_key_str() == Some("dungeon"))
                });
                if has_dungeon_prop {
                    let real_eid = flat.iter().find_map(|leaf| leaf.eid.clone());
                    let sh = match &real_eid {
                        Some(id) => hash_actor_id(id),
                        None => hash_actor_id(&guid_opt.unwrap_or(0).to_le_bytes()),
                    };
                    if let Some(g) = guid_opt {
                        self.guid_spaces.insert(g, sh);
                    }
                    self.spaces.entry(sh).or_insert_with(|| SpaceState {
                        space_hash: sh,
                        raw_id: real_eid,
                        dungeon_sid: None,
                        dungeon_game_id: None,
                        npc_serials: BTreeMap::new(),
                    });
                    Some(sh)
                } else {
                    None
                }
            }
        } else {
            None
        };

        let Some(sh) = space_hash else { return };
        let mut space_changed = false;
        let mut finished = false;
        let mut boss_active_update: Option<bool> = None;

        if let Some(sp) = self.spaces.get_mut(&sh) {
            for leaf in &flat {
                if let Some(eid) = &leaf.eid {
                    if let Some(known_raw_id) = &sp.raw_id {
                        if eid != known_raw_id {
                            continue;
                        }
                    } else {
                        sp.raw_id = Some(eid.clone());
                    }
                }
                if leaf.path.len() == 1 && leaf.path[0].as_key_str() == Some("dungeon_sid") {
                    if let Some(v) = leaf.value.as_ref().and_then(PropScalar::as_i64) {
                        sp.dungeon_sid = Some(v);
                        space_changed = true;
                    }
                } else if leaf.path.len() == 2
                    && leaf.path[0].as_key_str() == Some("dungeon")
                    && leaf.path[1].as_key_str() == Some("dungeon_game_id")
                {
                    if let Some(v) = leaf.value.as_ref().and_then(PropScalar::as_i64) {
                        sp.dungeon_game_id = Some(v);
                        space_changed = true;
                    }
                } else if leaf.path.len() == 3
                    && leaf.path[0].as_key_str() == Some("dungeon")
                    && leaf.path[1].as_key_str() == Some("npcs")
                {
                    if let (PropScalar::Bytes(npc_bytes), Some(v)) =
                        (&leaf.path[2], leaf.value.as_ref().and_then(PropScalar::as_i64))
                    {
                        sp.npc_serials.insert(hash_actor_id(npc_bytes), v);
                        space_changed = true;
                    }
                } else if !initial
                    && leaf.path.len() == 2
                    && leaf.path[0].as_key_str() == Some("dungeon")
                    && leaf.path[1].as_key_str() == Some("dungeon_finish")
                {
                    if matches!(
                        &leaf.value,
                        Some(PropScalar::Int(1)) | Some(PropScalar::Bool(true))
                    ) {
                        finished = true;
                    }
                } else if leaf.path.len() == 2
                    && leaf.path[0].as_key_str() == Some("dungeon")
                    && leaf.path[1].as_key_str() == Some("is_in_boss_battle")
                {
                    boss_active_update = match &leaf.value {
                        Some(PropScalar::Bool(b)) => Some(*b),
                        Some(PropScalar::Int(0)) => Some(false),
                        Some(PropScalar::Int(1)) => Some(true),
                        _ => None,
                    };
                }
            }
        }

        if let Some(sp) = self.spaces.get(&sh) {
            let ctx = self.build_space_context(sp);
            if space_changed {
                out.encounter_events.push(EncounterEvent::Identity(ctx.clone()));
            }
            if finished {
                out.encounter_events.push(EncounterEvent::DungeonCompleted {
                    space_hash: sh,
                    context: ctx.clone(),
                });
            }
            if let Some(active) = boss_active_update {
                let prev = self.battle_states.get(&sh).copied();
                // On a delta `AoiProp` (`!initial`) after mid-instance attach where `prev` was
                // unseen, receiving `is_in_boss_battle = true/false` represents a real state flip.
                let effective_prev = if !initial && prev.is_none() {
                    Some(!active)
                } else {
                    prev
                };
                if initial || prev.is_none() || prev != Some(active) {
                    out.encounter_events.push(EncounterEvent::BossBattleState {
                        active,
                        initial,
                        previous_active: effective_prev,
                        state_changed: effective_prev.is_some() && effective_prev != Some(active),
                        space_hash: sh,
                        context: ctx,
                    });
                }
                self.battle_states.insert(sh, active);
            }
        }
    }

    fn build_space_context(&self, sp: &SpaceState) -> EncounterIdentityContext {
        let mut npcs = Vec::new();
        for (&actor, &dungeon_serial_id) in &sp.npc_serials {
            if let Some(meta) = self.npcs.get(&actor) {
                npcs.push(NpcIdentityRow {
                    actor_hash: meta.actor_hash,
                    entity_class: "Npc".to_string(),
                    npc_template_no: meta.npc_template_no,
                    custom_value_id: meta.custom_value_id,
                    serial_id: meta.serial_id,
                    dungeon_serial_id,
                });
            }
        }
        if npcs.is_empty()
            && sp.npc_serials.is_empty()
            && sp.dungeon_sid.is_none()
            && sp.dungeon_game_id.is_none()
        {
            for meta in self.npcs.values() {
                npcs.push(NpcIdentityRow {
                    actor_hash: meta.actor_hash,
                    entity_class: "Npc".to_string(),
                    npc_template_no: meta.npc_template_no,
                    custom_value_id: meta.custom_value_id,
                    serial_id: meta.serial_id,
                    dungeon_serial_id: meta.serial_id.unwrap_or(-1),
                });
            }
        }
        EncounterIdentityContext {
            space_hash: sp.space_hash,
            dungeon_sid: sp.dungeon_sid,
            dungeon_game_id: sp.dungeon_game_id,
            npcs,
            preset: self.dict.preset_count,
            decoder_proof: self.decoder_proof.clone(),
        }
    }

    fn extract_attributes(&mut self, msg: &DynamicMessage, out: &mut DecodedRpcOutput) {
        let mut rows = Vec::new();
        self.walk_attr_rows(msg, &[], None, false, &mut rows);
        if rows.is_empty() {
            return;
        }

        // Atomic initial snapshot salt collection
        let mut initial_actors_seen = FxHashSet::default();
        let mut initial_actors = Vec::new();
        for r in &rows {
            if r.initial {
                if let Some(actor) = r.actor {
                    if initial_actors_seen.insert(actor) {
                        initial_actors.push(actor);
                    }
                }
            }
        }
        for actor in initial_actors {
            self.attr_generation += 1;
            let salt_gen = self.attr_generation;
            let mut salts = FxHashSet::default();
            for r in &rows {
                if r.initial && r.actor == Some(actor) && r.field.as_deref() == Some("salt") {
                    if let Some(PropScalar::Int(v)) = &r.value {
                        salts.insert(*v);
                    }
                }
            }
            let salt = if salts.len() == 1 {
                salts.into_iter().next()
            } else {
                None
            };
            self.attr_states.insert(
                actor,
                ActorAttrState {
                    salt,
                    generation: salt_gen,
                },
            );
            out.attribute_events.push(AttributeEvent {
                target_actor_hash: Some(actor),
                target_class: self.classes.get(&actor).cloned(),
                attribute: None,
                initial: true,
                salt_generation: Some(salt_gen),
                salt_known: salt.is_some(),
                status: "invalidated".to_string(),
                value: None,
                reason: Some("initial_snapshot".to_string()),
            });
        }

        for r in rows {
            if r.container_invalidate {
                let Some(actor) = r.actor else { continue };
                self.attr_generation += 1;
                let salt_gen = self.attr_generation;
                self.attr_states.remove(&actor);
                out.attribute_events.push(AttributeEvent {
                    target_actor_hash: Some(actor),
                    target_class: self.classes.get(&actor).cloned(),
                    attribute: None,
                    initial: false,
                    salt_generation: Some(salt_gen),
                    salt_known: false,
                    status: "invalidated".to_string(),
                    value: None,
                    reason: Some("unresolved_attribute_container_operation".to_string()),
                });
                continue;
            }
            let Some(field) = r.field else { continue };
            let Some(actor) = r.actor else { continue };
            if field == "salt" {
                if r.initial {
                    continue;
                }
                self.attr_generation += 1;
                let salt_gen = self.attr_generation;
                let new_salt = if r.oper == 7 {
                    r.value.as_ref().and_then(PropScalar::as_i64)
                } else {
                    None
                };
                self.attr_states.insert(
                    actor,
                    ActorAttrState {
                        salt: new_salt,
                        generation: salt_gen,
                    },
                );
                out.attribute_events.push(AttributeEvent {
                    target_actor_hash: Some(actor),
                    target_class: self.classes.get(&actor).cloned(),
                    attribute: None,
                    initial: false,
                    salt_generation: Some(salt_gen),
                    salt_known: new_salt.is_some(),
                    status: "invalidated".to_string(),
                    value: None,
                    reason: Some("salt_update".to_string()),
                });
                continue;
            }

            let state = self.attr_states.entry(actor).or_insert(ActorAttrState {
                salt: None,
                generation: self.attr_generation,
            });
            let salt_gen = state.generation;
            let salt = state.salt;

            let op_ok = if r.initial {
                matches!(r.oper, 45 | 46)
            } else if r.direct_resource
                && matches!(field.as_str(), "SELF_HP_SHIELD" | "TOTAL_HP_SHIELD")
                && matches!(r.wire_kind, Some("fvalue") | Some("dvalue"))
            {
                matches!(r.oper, 7 | 8)
            } else {
                r.oper == 7
            };

            let decoded: Result<f64> = if r.value.is_none() {
                Err(anyhow::anyhow!("missing_property_value"))
            } else if !op_ok {
                Err(anyhow::anyhow!("unvalidated_property_operation"))
            } else if field == "CONTROLLED" && r.direct_resource {
                match &r.value {
                    Some(PropScalar::Bytes(b)) => Ok(if b.is_empty() { 0.0 } else { 1.0 }),
                    _ => Err(anyhow::anyhow!("invalid_control_bid")),
                }
            } else if r.direct_resource
                && matches!(
                    field.as_str(),
                    "SELF_HP_SHIELD" | "TOTAL_HP_SHIELD" | "COMBAT_RESOURCE_53"
                )
            {
                r.value
                    .as_ref()
                    .and_then(PropScalar::as_f64)
                    .filter(|&v| v >= 0.0)
                    .ok_or_else(|| anyhow::anyhow!("invalid_direct_resource"))
            } else if matches!(r.wire_kind, Some("fvalue") | Some("dvalue")) {
                r.value
                    .as_ref()
                    .and_then(PropScalar::as_f64)
                    .ok_or_else(|| anyhow::anyhow!("invalid_direct_float"))
            } else if matches!(r.wire_kind, None | Some("ivalue")) {
                match (r.value.as_ref().and_then(PropScalar::as_i64), salt) {
                    (Some(raw), Some(s)) => decode_salted_float64(raw, s),
                    (_, None) => Err(anyhow::anyhow!("salt_unknown")),
                    _ => Err(anyhow::anyhow!("missing_property_value")),
                }
            } else {
                Err(anyhow::anyhow!("unsupported_wire_value_kind"))
            };

            match decoded {
                Ok(val) => out.attribute_events.push(AttributeEvent {
                    target_actor_hash: Some(actor),
                    target_class: self.classes.get(&actor).cloned(),
                    attribute: Some(field),
                    initial: r.initial,
                    salt_generation: Some(salt_gen),
                    salt_known: salt.is_some(),
                    status: "decoded-observation".to_string(),
                    value: Some(val),
                    reason: None,
                }),
                Err(e) => out.attribute_events.push(AttributeEvent {
                    target_actor_hash: Some(actor),
                    target_class: self.classes.get(&actor).cloned(),
                    attribute: Some(field),
                    initial: r.initial,
                    salt_generation: Some(salt_gen),
                    salt_known: salt.is_some(),
                    status: "unavailable".to_string(),
                    value: None,
                    reason: Some(e.to_string()),
                }),
            }
        }
    }

    fn walk_attr_rows(
        &self,
        msg: &DynamicMessage,
        parent_path: &[PropScalar],
        mut actor: Option<ActorId>,
        mut initial: bool,
        rows: &mut Vec<RawAttrRow>,
    ) {
        if let Some(g) = msg_u64(msg, "guid") {
            if let Some(a) = self.guids.get(&g).copied() {
                actor = Some(a);
            }
        }
        if msg.descriptor().name() == "AreaCreateEntityMsg" {
            if let Some(id_bytes) = msg_bytes(msg, "id") {
                actor = Some(hash_actor_id(&id_bytes));
            }
            initial = true;
            if let Some(a) = actor {
                rows.push(RawAttrRow {
                    actor: Some(a),
                    initial: true,
                    field: None,
                    oper: 0,
                    value: None,
                    wire_kind: None,
                    direct_resource: false,
                    container_invalidate: false,
                });
            }
        }

        let mut cur_path: Vec<PropScalar> = parent_path.to_vec();
        if msg.descriptor().name() == "PropItem" {
            if let Some(eid) = msg_bytes(msg, "eid") {
                actor = Some(hash_actor_id(&eid));
            }
            if let Some(pv) = msg.get_field_by_name("path") {
                if let Value::List(list) = pv.as_ref() {
                    if !list.is_empty() {
                        cur_path.clear();
                        for it in list {
                            if let Value::Message(pm) = it {
                                if let Some((sc, _)) = decode_prop_value(pm, &self.dict) {
                                    cur_path.push(sc);
                                }
                            }
                        }
                    }
                }
            }
            if msg.has_field_by_name("name") {
                if let Some(nv) = msg.get_field_by_name("name") {
                    if let Value::Message(nm) = nv.as_ref() {
                        if let Some((sc, _)) = decode_prop_value(nm, &self.dict) {
                            cur_path.push(sc);
                        }
                    }
                }
            }

            let has_dict = msg.has_field_by_name("dict");
            let oper = msg_u32(msg, "oper").unwrap_or(0);
            if !initial && !has_dict {
                if cur_path.len() == 1 && cur_path[0].as_key_str() == Some("attr") {
                    rows.push(RawAttrRow {
                        actor,
                        initial: false,
                        field: None,
                        oper,
                        value: None,
                        wire_kind: None,
                        direct_resource: false,
                        container_invalidate: true,
                    });
                } else if cur_path.len() == 1 && cur_path[0].as_key_str() == Some("buffs_data") {
                    for field_name in ["SELF_HP_SHIELD", "TOTAL_HP_SHIELD", "CONTROLLED"] {
                        rows.push(RawAttrRow {
                            actor,
                            initial: false,
                            field: Some(field_name.to_string()),
                            oper,
                            value: None,
                            wire_kind: None,
                            direct_resource: true,
                            container_invalidate: false,
                        });
                    }
                } else if cur_path.len() == 2
                    && cur_path[0].as_key_str() == Some("attr")
                    && cur_path[1].as_key_str() == Some("dynamic_attr")
                {
                    rows.push(RawAttrRow {
                        actor,
                        initial: false,
                        field: Some("COMBAT_RESOURCE_53".to_string()),
                        oper,
                        value: None,
                        wire_kind: None,
                        direct_resource: true,
                        container_invalidate: false,
                    });
                } else if cur_path.len() == 2
                    && cur_path[0].as_key_str() == Some("buffs_data")
                    && cur_path[1].as_key_str() == Some("buff_ctrl")
                {
                    rows.push(RawAttrRow {
                        actor,
                        initial: false,
                        field: Some("CONTROLLED".to_string()),
                        oper,
                        value: None,
                        wire_kind: None,
                        direct_resource: true,
                        container_invalidate: false,
                    });
                }
            }

            let direct_field = if cur_path.len() == 2
                && cur_path[0].as_key_str() == Some("buffs_data")
                && (cur_path[1].as_key_str() == Some("self_hp_shield")
                    || matches!(&cur_path[1], PropScalar::Bytes(b) if b == b"self_hp_shield"))
            {
                Some("SELF_HP_SHIELD")
            } else if cur_path.len() == 2
                && cur_path[0].as_key_str() == Some("buffs_data")
                && (cur_path[1].as_key_str() == Some("hp_shield")
                    || matches!(&cur_path[1], PropScalar::Bytes(b) if b == b"hp_shield"))
            {
                Some("TOTAL_HP_SHIELD")
            } else if cur_path.len() == 3
                && cur_path[0].as_key_str() == Some("attr")
                && cur_path[1].as_key_str() == Some("dynamic_attr")
                && (matches!(&cur_path[2], PropScalar::Bytes(b) if b == b"53")
                    || matches!(&cur_path[2], PropScalar::Int(53)))
            {
                Some("COMBAT_RESOURCE_53")
            } else if cur_path.len() == 3
                && cur_path[0].as_key_str() == Some("buffs_data")
                && cur_path[1].as_key_str() == Some("buff_ctrl")
                && cur_path[2].as_key_str() == Some("bid")
            {
                Some("CONTROLLED")
            } else {
                None
            };

            let target_field = if let Some(df) = direct_field {
                Some((df.to_string(), true))
            } else if cur_path.len() == 2 && cur_path[0].as_key_str() == Some("attr") {
                cur_path[1].as_key_str().and_then(|f| {
                    if f == "salt" || TRACKED_ATTRIBUTES.contains(&f) {
                        Some((f.to_string(), false))
                    } else {
                        None
                    }
                })
            } else {
                None
            };

            if let Some((field_name, direct_resource)) = target_field {
                let (value, wire_kind) = if msg.has_field_by_name("value") {
                    msg.get_field_by_name("value")
                        .and_then(|v| match v.as_ref() {
                            Value::Message(vm) => decode_prop_value(vm, &self.dict),
                            _ => None,
                        })
                        .map(|(s, k)| (Some(s), Some(k)))
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                rows.push(RawAttrRow {
                    actor,
                    initial,
                    field: Some(field_name),
                    oper,
                    value,
                    wire_kind,
                    direct_resource,
                    container_invalidate: false,
                });
            }
        }

        for (_, val) in msg.fields() {
            match val {
                Value::Message(sub) => {
                    self.walk_attr_rows(sub, &cur_path, actor, initial, rows);
                }
                Value::List(items) => {
                    for it in items {
                        if let Value::Message(sub) = it {
                            self.walk_attr_rows(sub, &cur_path, actor, initial, rows);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn extract_buffs(&mut self, msg: &DynamicMessage, out: &mut DecodedRpcOutput) {
        let mut items = Vec::new();
        self.walk_buff_rows(msg, &[], None, false, &mut items);

        let mut pending_group: Option<(RawBuffRow, Vec<RawBuffRow>)> = None;
        let mut pending_res: BTreeMap<(ActorId, i64), Option<f64>> = BTreeMap::new();
        let mut bag_snapshot_priors: FxHashMap<(ActorId, String, String), BuffInstanceState> =
            FxHashMap::default();

        for item in items {
            match item {
                BuffWalkItem::MonitorIdentity {
                    actor,
                    identity_basis,
                } => {
                    if self.monitor_identity != Some(actor) {
                        if let Some((root, children)) = pending_group.take() {
                            self.process_buff_group(
                                root,
                                children,
                                &mut pending_res,
                                &mut bag_snapshot_priors,
                                out,
                            );
                        }
                        self.monitor_identity = Some(actor);
                        out.monitor_events.push(MonitorControlEvent::Identity {
                            target_actor_hash: actor,
                            identity_basis,
                        });
                    }
                }
                BuffWalkItem::InvalidateBag { actor, bag, reason } => {
                    if let Some((root, children)) = pending_group.take() {
                        self.process_buff_group(
                            root,
                            children,
                            &mut pending_res,
                            &mut bag_snapshot_priors,
                            out,
                        );
                    }
                    if reason == "bag_snapshot" {
                        let removed_keys: Vec<(ActorId, String, String)> = self
                            .buff_states
                            .keys()
                            .filter(|(act, b, _)| *act == actor && b == &bag)
                            .cloned()
                            .collect();
                        if !removed_keys.is_empty() {
                            bag_snapshot_priors
                                .retain(|(act, b, _), _| !(*act == actor && b == &bag));
                            for k in removed_keys {
                                if let Some(st) = self.buff_states.remove(&k) {
                                    bag_snapshot_priors.insert(k, st);
                                }
                            }
                        }
                    } else {
                        self.buff_states
                            .retain(|(act, b, _), _| !(*act == actor && b == &bag));
                        bag_snapshot_priors
                            .retain(|(act, b, _), _| !(*act == actor && b == &bag));
                    }
                    out.monitor_events.push(MonitorControlEvent::Invalidate {
                        target_actor_hash: Some(actor),
                        bag: Some(bag),
                        reason,
                    });
                }
                BuffWalkItem::InvalidateBuffsData { actor, reason } => {
                    if let Some((root, children)) = pending_group.take() {
                        self.process_buff_group(
                            root,
                            children,
                            &mut pending_res,
                            &mut bag_snapshot_priors,
                            out,
                        );
                    }
                    pending_res.retain(|(act, _), _| *act != actor);
                    self.buff_states.retain(|(act, _, _), _| *act != actor);
                    bag_snapshot_priors.retain(|(act, _, _), _| *act != actor);
                    for bag_name in ["ac_buffs", "oc_buffs"] {
                        out.monitor_events.push(MonitorControlEvent::Invalidate {
                            target_actor_hash: Some(actor),
                            bag: Some(bag_name.to_string()),
                            reason: reason.clone(),
                        });
                    }
                }
                BuffWalkItem::BuffRow(r) => {
                    if r.path_len < 3 {
                        continue;
                    }
                    if r.path_len == 3 {
                        if let Some((root, children)) = pending_group.take() {
                            self.process_buff_group(
                                root,
                                children,
                                &mut pending_res,
                                &mut bag_snapshot_priors,
                                out,
                            );
                        }
                        pending_group = Some((r, Vec::new()));
                    } else {
                        let same_group = pending_group.as_ref().is_some_and(|(root, _)| {
                            root.actor == r.actor
                                && root.bag == r.bag
                                && root.instance_key == r.instance_key
                        });
                        if same_group {
                            if let Some((_, children)) = pending_group.as_mut() {
                                children.push(r);
                            }
                        } else {
                            if let Some((old_root, old_children)) = pending_group.take() {
                                self.process_buff_group(
                                    old_root,
                                    old_children,
                                    &mut pending_res,
                                    &mut bag_snapshot_priors,
                                    out,
                                );
                            }
                            let mut synth = r.clone();
                            synth.path_len = 3;
                            synth.oper = None;
                            pending_group = Some((synth, vec![r]));
                        }
                    }
                }
                BuffWalkItem::ResourceRow(rr) => {
                    if let Some((root, children)) = pending_group.take() {
                        self.process_buff_group(
                            root,
                            children,
                            &mut pending_res,
                            &mut bag_snapshot_priors,
                            out,
                        );
                    }
                    if let Some(actor) = rr.actor {
                        pending_res.insert((actor, rr.resource_code), rr.remaining);
                    }
                }
            }
        }

        if let Some((root, children)) = pending_group.take() {
            self.process_buff_group(
                root,
                children,
                &mut pending_res,
                &mut bag_snapshot_priors,
                out,
            );
        }

        // If >1 distinct active buff instances on the same actor share a `resource_code`,
        // `res_changed_record` is ambiguous and any preserved `resource_change_remaining` must clear.
        let mut active_res_instances: BTreeMap<(ActorId, i64), (FxHashSet<String>, bool)> =
            BTreeMap::new();
        for ((act, _, inst), st) in &self.buff_states {
            if let Some(res_code) = st
                .buff_no
                .and_then(|no| self.resource_rules.get(&no).copied())
            {
                let entry = active_res_instances
                    .entry((*act, res_code))
                    .or_insert_with(|| (FxHashSet::default(), false));
                entry.0.insert(inst.clone());
                if st.resource_change_remaining.is_some() {
                    entry.1 = true;
                }
            }
        }
        for ((act, res_code), (insts, any_has_rem)) in active_res_instances {
            if insts.len() > 1 && any_has_rem {
                pending_res.entry((act, res_code)).or_insert(None);
            }
        }

        // Apply coalesced `res_changed_record` updates (e.g. resource -2 for Blood Sacrifice 1870156)
        // so container resets (`oper in {2, 11, 49}`) clear absent resource codes while child
        // entries in the same message overwrite them cleanly.
        for ((actor, resource_code), remaining) in pending_res {
            let matching_keys: Vec<(ActorId, String, String)> = self
                .buff_states
                .iter()
                .filter(|((a, _, _), st)| {
                    *a == actor
                        && st
                            .buff_no
                            .and_then(|no| self.resource_rules.get(&no).copied())
                            == Some(resource_code)
                })
                .map(|(k, _)| k.clone())
                .collect();
            let unique_instances: FxHashSet<&str> = matching_keys
                .iter()
                .map(|(_, _, inst)| inst.as_str())
                .collect();
            let effective_rem = if unique_instances.len() == 1 {
                remaining
            } else {
                None
            };
            for key in matching_keys {
                if let Some(st) = self.buff_states.get_mut(&key) {
                    st.resource_change_remaining = effective_rem;
                    let ev = BuffEvent {
                        kind: "field_patch".to_string(),
                        raw_operation: None,
                        target_actor_hash: Some(actor),
                        target_class: self.classes.get(&actor).cloned(),
                        initial: false,
                        bag: Some(key.1.clone()),
                        buff_instance_hash: Some(key.2.clone()),
                        buff_no: st.buff_no,
                        level: st.level,
                        charge_level: st.charge_level,
                        duration: st.duration,
                        duration_seconds: st.duration.map(|d| d * 0.1),
                        raw_start_timestamp: st.raw_start_ts,
                        start_timestamp_seconds: st
                            .raw_start_ts
                            .map(|s| s * 0.1 + 1_576_080_000.0),
                        start_ts_changed: Some(false),
                        skill_id: st.skill_id,
                        complete_fields: st.complete_fields(),
                        source_actor_hash: st.source,
                        source_changed: false,
                        resource_change_remaining: effective_rem,
                        resource_change_success: effective_rem.map(|v| v == 0.0),
                    };
                    out.buff_events.push(ev.clone());
                    out.monitor_events.push(MonitorControlEvent::Buff(ev));
                }
            }
        }
    }

    fn process_buff_group(
        &mut self,
        root: RawBuffRow,
        children: Vec<RawBuffRow>,
        pending_res: &mut BTreeMap<(ActorId, i64), Option<f64>>,
        bag_snapshot_priors: &mut FxHashMap<(ActorId, String, String), BuffInstanceState>,
        out: &mut DecodedRpcOutput,
    ) {
        let Some(actor) = root.actor else { return };
        let key = (actor, root.bag.clone(), root.instance_key.clone());
        let op = root.oper;
        let before = self
            .buff_states
            .get(&key)
            .cloned()
            .or_else(|| {
                matches!(op, Some(11) | Some(49) | Some(4))
                    .then(|| bag_snapshot_priors.get(&key).cloned())
                    .flatten()
            })
            .unwrap_or_default();
        let mut next = if matches!(op, Some(11) | Some(49)) {
            BuffInstanceState::default()
        } else {
            before.clone()
        };

        let mut start_ts_changed = false;
        let mut core_changed = false;
        let mut tracked_field_touched = false;
        for ch in children {
            if let (Some(field), Some(val)) = (ch.leaf_field.as_deref(), ch.value) {
                match field {
                    "No" => {
                        tracked_field_touched = true;
                        let v = val.as_i64().and_then(|x| u32::try_from(x).ok());
                        if v != before.buff_no {
                            core_changed = true;
                        }
                        next.buff_no = v;
                    }
                    "level" => {
                        tracked_field_touched = true;
                        next.level = val.as_i64();
                    }
                    "charge_level" => {
                        tracked_field_touched = true;
                        next.charge_level = val.as_i64();
                    }
                    "duration" => {
                        tracked_field_touched = true;
                        let v = val.as_f64();
                        if v != before.duration {
                            core_changed = true;
                        }
                        next.duration = v;
                    }
                    "start_ts" => {
                        tracked_field_touched = true;
                        start_ts_changed = true;
                        let v = val.as_f64();
                        if v != before.raw_start_ts {
                            core_changed = true;
                        }
                        next.raw_start_ts = v;
                    }
                    "skill_id" => {
                        tracked_field_touched = true;
                        next.skill_id = val.as_i64();
                    }
                    "fromid" => {
                        tracked_field_touched = true;
                        next.has_fromid = true;
                        let v = match val {
                            PropScalar::Bytes(b) if !b.is_empty() => Some(hash_actor_id(&b)),
                            _ => None,
                        };
                        if v != before.source {
                            core_changed = true;
                        }
                        next.source = v;
                    }
                    _ => {}
                }
            }
        }
        // Orphan/untracked sub-field patches (e.g. `ex`, `runtimes`, nested `path_len >= 5`,
        // or value-less sub-field deletes emitted right before `oper = 4` removal) do not
        // modify any tracked buff field; skip emitting a redundant `field_patch` and avoid
        // inserting an empty ghost state for unseen instances.
        if op.is_none() && !tracked_field_touched {
            return;
        }
        let same_core_as_before = before.buff_no.is_some()
            && next.buff_no == before.buff_no
            && next.duration == before.duration
            && next.raw_start_ts == before.raw_start_ts
            && next.source == before.source;
        if core_changed {
            next.resource_change_remaining = None;
        } else if matches!(op, Some(11) | Some(49)) && same_core_as_before {
            let res_code = next
                .buff_no
                .and_then(|no| self.resource_rules.get(&no).copied());
            let other_active_shares_res = res_code.is_some_and(|rc| {
                self.buff_states.iter().any(|((a, _, inst), st)| {
                    *a == actor
                        && inst != &root.instance_key
                        && st.buff_no.and_then(|no| self.resource_rules.get(&no).copied())
                            == Some(rc)
                })
            });
            if !other_active_shares_res {
                next.resource_change_remaining = before.resource_change_remaining;
            }
            if next.skill_id.is_none() {
                next.skill_id = before.skill_id;
            }
        }

        let kind = match op {
            Some(11) => "apply_candidate",
            Some(12) => "update",
            Some(49) => "snapshot",
            Some(4) => "remove_candidate",
            None => "field_patch",
            Some(_) => "unknown_operation",
        };

        let view = if op == Some(4) { &before } else { &next };
        let duration_seconds = view.duration.map(|d| d * 0.1);
        let start_timestamp_seconds = view.raw_start_ts.map(|s| s * 0.1 + 1_576_080_000.0);
        let resource_rule = view
            .buff_no
            .and_then(|no| self.resource_rules.get(&no).copied());
        let (rem, succ) = if resource_rule.is_some() {
            (
                view.resource_change_remaining,
                view.resource_change_remaining.map(|v| v == 0.0),
            )
        } else {
            (None, None)
        };

        let ev = BuffEvent {
            kind: kind.to_string(),
            raw_operation: op,
            target_actor_hash: Some(actor),
            target_class: self.classes.get(&actor).cloned(),
            initial: root.initial,
            bag: Some(root.bag.clone()),
            buff_instance_hash: Some(root.instance_key.clone()),
            buff_no: view.buff_no,
            level: view.level,
            charge_level: view.charge_level,
            duration: view.duration,
            duration_seconds,
            raw_start_timestamp: view.raw_start_ts,
            start_timestamp_seconds,
            start_ts_changed: Some(start_ts_changed),
            skill_id: view.skill_id,
            complete_fields: next.complete_fields(),
            source_actor_hash: view.source,
            source_changed: before.source.is_some() && before.source != view.source,
            resource_change_remaining: rem,
            resource_change_success: succ,
        };

        out.buff_events.push(ev.clone());
        out.monitor_events.push(MonitorControlEvent::Buff(ev));

        if op == Some(4) {
            self.buff_states.remove(&key);
            bag_snapshot_priors.remove(&key);
        } else if kind == "unknown_operation" {
            self.buff_states.retain(|(a, _, _), _| *a != actor);
            bag_snapshot_priors.retain(|(a, _, _), _| *a != actor);
            pending_res.retain(|(a, _), _| *a != actor);
            if self.monitor_identity == Some(actor) {
                self.monitor_identity = None;
            }
            let reason = format!("unknown_instance_opcode_{}", op.unwrap_or(0));
            for bag_name in ["ac_buffs", "oc_buffs"] {
                out.monitor_events.push(MonitorControlEvent::Invalidate {
                    target_actor_hash: Some(actor),
                    bag: Some(bag_name.to_string()),
                    reason: reason.clone(),
                });
            }
        } else {
            bag_snapshot_priors.remove(&key);
            self.buff_states.insert(key, next);
        }
    }

    fn walk_buff_rows(
        &self,
        msg: &DynamicMessage,
        parent_path: &[PropScalar],
        mut actor: Option<ActorId>,
        mut initial: bool,
        items: &mut Vec<BuffWalkItem>,
    ) {
        if let Some(g) = msg_u64(msg, "guid") {
            if let Some(a) = self.guids.get(&g).copied() {
                actor = Some(a);
            }
        }
        if msg.descriptor().name() == "AreaCreateEntityMsg" {
            if let Some(id_bytes) = msg_bytes(msg, "id") {
                actor = Some(hash_actor_id(&id_bytes));
            }
            initial = true;
        }

        let mut cur_path: Vec<PropScalar> = parent_path.to_vec();
        if msg.descriptor().name() == "PropItem" {
            if let Some(eid) = msg_bytes(msg, "eid") {
                actor = Some(hash_actor_id(&eid));
            }
            if let Some(pv) = msg.get_field_by_name("path") {
                if let Value::List(list) = pv.as_ref() {
                    if !list.is_empty() {
                        cur_path.clear();
                        for it in list {
                            if let Value::Message(pm) = it {
                                if let Some((sc, _)) = decode_prop_value(pm, &self.dict) {
                                    cur_path.push(sc);
                                }
                            }
                        }
                    }
                }
            }
            if msg.has_field_by_name("name") {
                if let Some(nv) = msg.get_field_by_name("name") {
                    if let Value::Message(nm) = nv.as_ref() {
                        if let Some((sc, _)) = decode_prop_value(nm, &self.dict) {
                            cur_path.push(sc);
                        }
                    }
                }
            }

            let has_dict = msg.has_field_by_name("dict");
            let oper = msg_u32(msg, "oper");
            if let Some(a) = actor {
                if cur_path.len() == 1 && cur_path[0].as_key_str() == Some("buffs_data") {
                    if initial || matches!(oper, Some(11) | Some(49)) {
                        items.push(BuffWalkItem::InvalidateBuffsData {
                            actor: a,
                            reason: "bag_snapshot".to_string(),
                        });
                    } else if !has_dict {
                        items.push(BuffWalkItem::InvalidateBuffsData {
                            actor: a,
                            reason: format!(
                                "unresolved_buffs_data_operation_{}",
                                oper.unwrap_or(0)
                            ),
                        });
                    }
                } else if cur_path.len() >= 2 && cur_path[0].as_key_str() == Some("buffs_data") {
                    if let Some(bag @ ("oc_buffs" | "oc_flags" | "oc_flags_src")) =
                        cur_path[1].as_key_str()
                    {
                        items.push(BuffWalkItem::MonitorIdentity {
                            actor: a,
                            identity_basis: format!("buffs_data.{bag}"),
                        });
                    }
                    if cur_path.len() == 2 {
                        if let Some(bag_name @ ("oc_buffs" | "ac_buffs")) =
                            cur_path[1].as_key_str()
                        {
                            if initial || matches!(oper, Some(11) | Some(49)) {
                                items.push(BuffWalkItem::InvalidateBag {
                                    actor: a,
                                    bag: bag_name.to_string(),
                                    reason: "bag_snapshot".to_string(),
                                });
                            } else if !has_dict {
                                items.push(BuffWalkItem::InvalidateBag {
                                    actor: a,
                                    bag: bag_name.to_string(),
                                    reason: format!(
                                        "unresolved_bag_operation_{}",
                                        oper.unwrap_or(0)
                                    ),
                                });
                            }
                        }
                    }
                }
            }

            if cur_path.len() >= 3
                && cur_path[0].as_key_str() == Some("buffs_data")
                && matches!(cur_path[1].as_key_str(), Some("ac_buffs" | "oc_buffs"))
            {
                let inst_key = match &cur_path[2] {
                    PropScalar::Bytes(b) => hash_actor_id(b).to_hex_16(),
                    PropScalar::Key(s) => s.clone(),
                    PropScalar::Int(i) => i.to_string(),
                    PropScalar::Float(f) => f.to_string(),
                    PropScalar::Bool(b) => b.to_string(),
                };
                let value = if msg.has_field_by_name("value") {
                    msg.get_field_by_name("value")
                        .and_then(|v| match v.as_ref() {
                            Value::Message(vm) => decode_prop_value(vm, &self.dict).map(|(s, _)| s),
                            _ => None,
                        })
                } else {
                    None
                };
                items.push(BuffWalkItem::BuffRow(RawBuffRow {
                    actor,
                    initial,
                    bag: cur_path[1].as_key_str().unwrap_or("").to_string(),
                    instance_key: inst_key,
                    path_len: cur_path.len(),
                    leaf_field: if cur_path.len() == 4 {
                        cur_path[3].as_key_str().map(|s| s.to_string())
                    } else {
                        None
                    },
                    // Proto2 optional `PropItem.oper` defaults to `0` on the wire when omitted;
                    // reserve `None` strictly for synthesized orphan `path_len >= 4` `field_patch`
                    // roots created in `extract_buffs`.
                    oper: Some(oper.unwrap_or(0)),
                    value,
                }));
            } else if cur_path.len() == 2
                && cur_path[0].as_key_str() == Some("buffs_data")
                && cur_path[1].as_key_str() == Some("res_changed_record")
            {
                if matches!(oper.unwrap_or(0), 2 | 11 | 49) {
                    let unique_codes: FxHashSet<i64> =
                        self.resource_rules.values().copied().collect();
                    for res_code in unique_codes {
                        items.push(BuffWalkItem::ResourceRow(RawResourceRow {
                            actor,
                            resource_code: res_code,
                            remaining: None,
                        }));
                    }
                }
            } else if cur_path.len() == 3
                && cur_path[0].as_key_str() == Some("buffs_data")
                && cur_path[1].as_key_str() == Some("res_changed_record")
            {
                if let PropScalar::Int(res_code) = cur_path[2] {
                    let remaining = if matches!(oper.unwrap_or(0), 7 | 8 | 39 | 40 | 45 | 49)
                        && msg.has_field_by_name("value")
                    {
                        msg.get_field_by_name("value")
                            .and_then(|v| match v.as_ref() {
                                Value::Message(vm) => {
                                    decode_prop_value(vm, &self.dict).and_then(|(s, _)| s.as_f64())
                                }
                                _ => None,
                            })
                            .filter(|&v| v >= 0.0)
                    } else {
                        None
                    };
                    items.push(BuffWalkItem::ResourceRow(RawResourceRow {
                        actor,
                        resource_code: res_code,
                        remaining,
                    }));
                }
            }
        }

        for (_, val) in msg.fields() {
            match val {
                Value::Message(sub) => {
                    self.walk_buff_rows(sub, &cur_path, actor, initial, items);
                }
                Value::List(sub_items) => {
                    for it in sub_items {
                        if let Value::Message(sub) = it {
                            self.walk_buff_rows(sub, &cur_path, actor, initial, items);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn space_count(&self) -> usize {
        self.spaces.len()
    }

    #[cfg(test)]
    pub(crate) fn battle_state_count(&self) -> usize {
        self.battle_states.len()
    }

    #[cfg(test)]
    pub(crate) fn buff_state_count(&self) -> usize {
        self.buff_states.len()
    }

    #[cfg(test)]
    pub(crate) fn has_buff_state(&self, actor: ActorId, bag: &str, inst_key: &str) -> bool {
        self.buff_states
            .contains_key(&(actor, bag.to_string(), inst_key.to_string()))
    }
}

struct PropLeaf {
    path: Vec<PropScalar>,
    value: Option<PropScalar>,
    eid: Option<Vec<u8>>,
}

fn collect_prop_leaves(
    item: &DynamicMessage,
    parent: &[PropScalar],
    parent_eid: Option<&[u8]>,
    dict: &SchemaDictionary,
    out: &mut Vec<PropLeaf>,
) {
    let mut path: Vec<PropScalar> = parent.to_vec();
    if let Some(pv) = item.get_field_by_name("path") {
        if let Value::List(list) = pv.as_ref() {
            if !list.is_empty() {
                path.clear();
                for it in list {
                    if let Value::Message(pm) = it {
                        if let Some((sc, _)) = decode_prop_value(pm, dict) {
                            path.push(sc);
                        }
                    }
                }
            }
        }
    }
    if item.has_field_by_name("name") {
        if let Some(nv) = item.get_field_by_name("name") {
            if let Value::Message(nm) = nv.as_ref() {
                if let Some((sc, _)) = decode_prop_value(nm, dict) {
                    path.push(sc);
                }
            }
        }
    }
    let own_eid = msg_bytes(item, "eid");
    let effective_eid = own_eid.as_deref().or(parent_eid);
    if item.has_field_by_name("value") {
        let value = item
            .get_field_by_name("value")
            .and_then(|v| match v.as_ref() {
                Value::Message(vm) => decode_prop_value(vm, dict).map(|(s, _)| s),
                _ => None,
            });
        out.push(PropLeaf {
            path: path.clone(),
            value,
            eid: effective_eid.map(|b| b.to_vec()),
        });
    }
    if item.has_field_by_name("dict") {
        if let Some(dv) = item.get_field_by_name("dict") {
            if let Value::Message(dm) = dv.as_ref() {
                if let Some(iv) = dm.get_field_by_name("item") {
                    if let Value::List(subs) = iv.as_ref() {
                        for s in subs {
                            if let Value::Message(sub_item) = s {
                                collect_prop_leaves(sub_item, &path, effective_eid, dict, out);
                            }
                        }
                    }
                }
            }
        }
    }
}

struct RawAttrRow {
    actor: Option<ActorId>,
    initial: bool,
    field: Option<String>,
    oper: u32,
    value: Option<PropScalar>,
    wire_kind: Option<&'static str>,
    direct_resource: bool,
    container_invalidate: bool,
}

enum BuffWalkItem {
    MonitorIdentity {
        actor: ActorId,
        identity_basis: String,
    },
    InvalidateBag {
        actor: ActorId,
        bag: String,
        reason: String,
    },
    InvalidateBuffsData {
        actor: ActorId,
        reason: String,
    },
    BuffRow(RawBuffRow),
    ResourceRow(RawResourceRow),
}

#[derive(Clone)]
struct RawBuffRow {
    actor: Option<ActorId>,
    initial: bool,
    bag: String,
    instance_key: String,
    path_len: usize,
    leaf_field: Option<String>,
    oper: Option<u32>,
    value: Option<PropScalar>,
}

struct RawResourceRow {
    actor: Option<ActorId>,
    resource_code: i64,
    remaining: Option<f64>,
}
