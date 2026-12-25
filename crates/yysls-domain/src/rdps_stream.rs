//! Stateful live & replay `SimpleRdpsStream` orchestrator.
//!
//! Faithful Rust port of `resources/modules/domain/combat-attribution.cjs`.

use crate::gap_reconstruction::{
    FrozenJumpSnapshot, StatHistoryTick, at_or_before, compute_gap_windows, reconstruct_gap_jump,
};
use crate::hit_credit::{HitCreditInput, HitCreditResult, ProviderId, simple_hit_credit};
use crate::personal_baseline::{ActiveEffect, ActorAttributesSnapshot};
use crate::policy::{DomainContext, GameDataIdentity, LiupaiInfo};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent};
use yysls_proto::streams::{AttributeEvent, BuffEvent, EncounterEvent, EncounterIdentityContext};
use yysls_types::ActorId;

#[derive(Debug, Clone)]
struct LiveBuff {
    effect: ActiveEffect,
    bag: Option<String>,
    duration: Option<f64>,
    duration_seconds: Option<f64>,
    raw_start_ts: Option<f64>,
    expires_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuffInterval {
    pub key: String,
    #[serde(rename = "buffNo")]
    pub buff_no: u32,
    pub level: i64,
    #[serde(rename = "buffInstanceHash")]
    pub buff_instance_hash: String,
    #[serde(rename = "sourceActorHash")]
    pub source_actor_hash: Option<ActorId>,
    #[serde(rename = "targetActorHash")]
    pub target_actor_hash: ActorId,
    #[serde(rename = "charge_level")]
    pub charge_level: i64,
    #[serde(rename = "resourceChangeSuccess")]
    pub resource_change_success: Option<bool>,
    #[serde(rename = "ambiguousStackOwner")]
    pub ambiguous_stack_owner: bool,
    #[serde(
        rename = "chainProviders",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub chain_providers: Option<Vec<ActorId>>,
    #[serde(
        rename = "stackParts",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub stack_parts: Option<Vec<(ActorId, i64)>>,
    #[serde(rename = "startMs")]
    pub start_ms: i64,
    #[serde(rename = "endMs")]
    pub end_ms: i64,
}

#[derive(Debug, Clone)]
struct RecordedHit {
    transport_record_ordinal: Option<u64>,
    timestamp_ms: i64,
    source_actor_hash: ActorId,
    target_actor_hash: ActorId,
    amount: f64,
    raw_skill_id: Option<i64>,
    raw_calcpoint_id: Option<i64>,
    damage_flags: Option<i64>,
    effects: Vec<ActiveEffect>,
    source_attrs: ActorAttributesSnapshot,
    target_attrs: ActorAttributesSnapshot,
    target_weak: Option<bool>,
    target_state_known: bool,
    schema_preset: Option<usize>,
    school_key: Option<u16>,
    result: HitCreditResult,
    context_issues: Vec<String>,
}

struct CurrentEncounter {
    start_observed_at: String,
    start_ms: i64,
    end_ms: Option<i64>,
    space_hash: ActorId,
    schema_preset: Option<usize>,
    npc_no: Option<i64>,
    counters_observed_at: String,
    counters_observed_ms: i64,
    counters_ordinal: Option<u64>,
    counters: Vec<ActorStatisticRow>,
    hits: Vec<RecordedHit>,
    stat_history: Vec<StatHistoryTick>,
    transport_gaps: u64,
    history_incomplete: bool,
    overflow: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdpsActorSummary {
    pub id: ActorId,
    pub damage: f64,
    #[serde(rename = "observedDamage")]
    pub observed_damage: f64,
    #[serde(rename = "reconstructedDamage")]
    pub reconstructed_damage: f64,
    #[serde(rename = "unreconstructedDamage")]
    pub unreconstructed_damage: f64,
    #[serde(rename = "externalGain")]
    pub external_gain: f64,
    #[serde(rename = "externalGiven")]
    pub external_given: f64,
    #[serde(rename = "reconstructedGain")]
    pub reconstructed_gain: f64,
    #[serde(rename = "reconstructedGiven")]
    pub reconstructed_given: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdpsMechanicSummary {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub damage: f64,
    #[serde(rename = "externalGiven")]
    pub external_given: f64,
    #[serde(rename = "reconstructedGiven")]
    pub reconstructed_given: f64,
    #[serde(default)]
    pub partial: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdpsTransferRow {
    #[serde(rename = "providerId")]
    pub provider_id: String,
    #[serde(rename = "beneficiaryId")]
    pub beneficiary_id: ActorId,
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub name: String,
    #[serde(rename = "creditedDamage")]
    pub credited_damage: f64,
    #[serde(default)]
    pub reconstructed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdpsSnapshot {
    pub status: String,
    pub model: String,
    #[serde(rename = "policySha256")]
    pub policy_sha256: String,
    pub difficulty: String,
    #[serde(rename = "npcNo")]
    pub npc_no: Option<i64>,
    #[serde(rename = "encounterAnchor")]
    pub encounter_anchor: Option<String>,
    #[serde(rename = "throughObservedAt")]
    pub through_observed_at: Option<String>,
    pub actors: Vec<RdpsActorSummary>,
    pub mechanics: Vec<RdpsMechanicSummary>,
    pub transfers: Vec<RdpsTransferRow>,
    #[serde(rename = "givenTakenError")]
    pub given_taken_error: f64,
    pub reasons: Vec<String>,
}

type BuffSlotKey = (ActorId, Option<String>, String);

pub struct SimpleRdpsStream {
    domain: Arc<DomainContext>,
    game_data_identity: GameDataIdentity,
    buffs: FxHashMap<BuffSlotKey, LiveBuff>,
    buff_revisions: FxHashMap<ActorId, u64>,
    buff_history: Vec<BuffInterval>,
    open_history: FxHashMap<BuffSlotKey, usize>,
    attrs: FxHashMap<ActorId, ActorAttributesSnapshot>,
    weak: FxHashMap<ActorId, Option<bool>>,
    npcs: FxHashSet<ActorId>,
    identity_context: Option<EncounterIdentityContext>,
    space_hash: Option<ActorId>,
    schema_preset: Option<usize>,
    resynced: Option<FxHashSet<ActorId>>,
    uncertain_targets: FxHashSet<ActorId>,
    just_removed: Option<(i64, Option<u64>, LiveBuff)>,
    snapshot_priors: FxHashMap<BuffSlotKey, (i64, LiveBuff)>,
    current: Option<CurrentEncounter>,
    pending: Vec<RecordedHit>,
    last_time_ms: i64,
}

impl SimpleRdpsStream {
    pub fn new(domain: Arc<DomainContext>, game_data_manifest_sha256: Option<String>) -> Self {
        Self::with_game_data_identity(
            domain,
            GameDataIdentity::from_optional_legacy(game_data_manifest_sha256),
        )
    }

    pub fn with_game_data_identity(
        domain: Arc<DomainContext>,
        game_data_identity: GameDataIdentity,
    ) -> Self {
        Self {
            domain,
            game_data_identity,
            buffs: FxHashMap::default(),
            buff_revisions: FxHashMap::default(),
            buff_history: Vec::new(),
            open_history: FxHashMap::default(),
            attrs: FxHashMap::default(),
            weak: FxHashMap::default(),
            npcs: FxHashSet::default(),
            identity_context: None,
            space_hash: None,
            schema_preset: None,
            resynced: None,
            uncertain_targets: FxHashSet::default(),
            just_removed: None,
            snapshot_priors: FxHashMap::default(),
            current: None,
            pending: Vec::new(),
            last_time_ms: 0,
        }
    }

    pub fn game_data_identity(&self) -> &GameDataIdentity {
        &self.game_data_identity
    }

    /// Seed the session's resolved property schema preset so early hits before the first
    /// `EncounterEvent` (e.g. mid-instance attach) already see the active preset.
    pub fn set_initial_schema_preset(&mut self, preset: Option<usize>) {
        let normalized = preset.filter(|&p| p > 0);
        self.schema_preset = normalized;
        if let Some(c) = self.current.as_mut() {
            if c.schema_preset.is_none() {
                c.schema_preset = normalized;
            }
        }
    }

    pub fn schema_preset(&self) -> Option<usize> {
        self.schema_preset
    }

    pub fn mark_gap(&mut self) {
        self.just_removed = None;
        self.snapshot_priors.clear();
        let t = self.last_time_ms;
        for (_, idx) in self.open_history.drain() {
            if let Some(iv) = self.buff_history.get_mut(idx) {
                iv.end_ms = iv.end_ms.min(t);
            }
        }
        self.buffs.clear();
        self.weak.clear();
        self.pending.clear();
        for a in self.attrs.values_mut() {
            a.attribute_resistance_with_effects = [None; 5];
        }
        self.clear_npc_identity();
        self.resynced = Some(FxHashSet::default());
        if let Some(c) = self.current.as_mut() {
            if c.end_ms.is_none() {
                c.transport_gaps += 1;
            }
        }
    }

    fn clear_npc_identity(&mut self) {
        self.identity_context = None;
        for a in self.attrs.values_mut() {
            a.npc_template_no = None;
            a.is_boss = None;
            a.hp_percent = None;
            a.current_hp = None;
            a.max_hp = None;
            a.self_shield_value = None;
            a.total_shield_value = None;
            a.combat_resource_53 = None;
            a.controlled = None;
            a.final_effective_crit_prob = None;
            a.final_effective_bash_prob = None;
            a.absent_personal_buffs.clear();
            a.absent_own_personal_buffs.clear();
        }
    }

    fn invalidate_boss_identity(&mut self, target: Option<ActorId>) {
        if let Some(ctx) = self.identity_context.as_mut() {
            if let Some(actor) = target {
                ctx.npcs.retain(|n| n.actor_hash != actor);
            } else {
                ctx.npcs.clear();
            }
        }
        for (&actor, a) in self.attrs.iter_mut() {
            if target.is_none() || target == Some(actor) {
                a.is_boss = None;
            }
        }
    }

    pub fn observe_monitor_invalidate(
        &mut self,
        target: Option<ActorId>,
        bag: Option<&str>,
        t_ms: i64,
    ) {
        self.observe_monitor_invalidate_with_reason(target, bag, t_ms, None);
    }

    pub fn observe_monitor_invalidate_with_reason(
        &mut self,
        target: Option<ActorId>,
        bag: Option<&str>,
        obs_ms: i64,
        reason: Option<&str>,
    ) {
        self.last_time_ms = self.last_time_ms.max(obs_ms);
        if reason != Some("bag_snapshot")
            || self
                .just_removed
                .as_ref()
                .is_some_and(|(rem_t, _, _)| *rem_t != obs_ms)
        {
            self.just_removed = None;
        }
        self.snapshot_priors.retain(|_, (st_ms, _)| *st_ms == obs_ms);
        let is_target_bag = bag.is_none() || bag == Some("ac_buffs");
        if reason == Some("bag_snapshot") {
            if let Some(actor) = target {
                if is_target_bag {
                    self.uncertain_targets.remove(&actor);
                    if let Some(rs_set) = self.resynced.as_mut() {
                        rs_set.insert(actor);
                    }
                }
            }
        } else if let Some(actor) = target {
            self.snapshot_priors.retain(|(a, b_bag, _), _| {
                !(*a == actor && (bag.is_none() || b_bag.as_deref() == bag))
            });
            if is_target_bag {
                self.uncertain_targets.insert(actor);
                if let Some(rs_set) = self.resynced.as_mut() {
                    rs_set.remove(&actor);
                }
            }
        } else {
            if let Some(bag_name) = bag {
                self.snapshot_priors
                    .retain(|(_, b_bag, _), _| b_bag.as_deref() != Some(bag_name));
            } else {
                self.snapshot_priors.clear();
            }
            if is_target_bag {
                self.resynced = Some(FxHashSet::default());
                self.uncertain_targets.clear();
            }
        }
        let keys: Vec<BuffSlotKey> = self
            .buffs
            .keys()
            .filter(|(actor, b_bag, _)| {
                (target.is_none() || target == Some(*actor))
                    && (bag.is_none() || b_bag.as_deref() == bag)
            })
            .cloned()
            .collect();
        for k in keys {
            let closed = self.close_history(&k, obs_ms);
            if let Some(b) = self.buffs.remove(&k) {
                if !closed {
                    *self
                        .buff_revisions
                        .entry(b.effect.target_actor_hash)
                        .or_insert(0) += 1;
                }
                if reason == Some("bag_snapshot") {
                    self.snapshot_priors.insert(k, (obs_ms, b));
                }
            }
        }
        let remaining_open: Vec<BuffSlotKey> = self
            .open_history
            .keys()
            .filter(|(actor, b_bag, _)| {
                (target.is_none() || target == Some(*actor))
                    && (bag.is_none() || b_bag.as_deref() == bag)
            })
            .cloned()
            .collect();
        for k in remaining_open {
            self.close_history(&k, obs_ms);
        }
        if bag.is_none() {
            self.invalidate_boss_identity(target);
            if let Some(actor) = target {
                self.weak.remove(&actor);
                if let Some(a) = self.attrs.get_mut(&actor) {
                    a.absent_personal_buffs.clear();
                    a.absent_own_personal_buffs.clear();
                }
            } else {
                self.weak.clear();
                for a in self.attrs.values_mut() {
                    a.absent_personal_buffs.clear();
                    a.absent_own_personal_buffs.clear();
                }
            }
        }
    }

    pub fn observe_attribute(&mut self, e: &AttributeEvent) {
        if e.status == "invalidated" {
            let entity_removed = e.target_actor_hash.is_none()
                || e.reason.as_deref().is_some_and(|r| {
                    r.starts_with("observed_aoi_")
                        || r.starts_with("guid_rebound")
                        || r == "transport_gap"
                });
            if entity_removed {
                self.invalidate_boss_identity(e.target_actor_hash);
            }
            for (&actor, a) in self.attrs.iter_mut() {
                if e.target_actor_hash.is_none() || e.target_actor_hash == Some(actor) {
                    if entity_removed {
                        a.is_boss = None;
                    }
                    a.attribute_resistance_with_effects = [None; 5];
                    a.current_hp = None;
                    a.max_hp = None;
                    a.hp_percent = None;
                    a.self_shield_value = None;
                    a.total_shield_value = None;
                    a.combat_resource_53 = None;
                    a.flying = None;
                    a.controlled = None;
                    a.be_hit = None;
                    a.final_effective_crit_prob = None;
                    a.final_effective_bash_prob = None;
                    a.absent_personal_buffs.clear();
                    a.absent_own_personal_buffs.clear();
                }
            }
            return;
        }
        let Some(actor) = e.target_actor_hash else {
            return;
        };
        let Some(attr_name) = e.attribute.as_deref() else {
            return;
        };
        let a = self.attrs.entry(actor).or_default();
        if e.salt_generation.is_some() && a.salt_generation != e.salt_generation {
            a.attribute_resistance_with_effects = [None; 5];
            a.current_hp = None;
            a.max_hp = None;
            a.hp_percent = None;
            a.self_shield_value = None;
            a.total_shield_value = None;
            a.combat_resource_53 = None;
            a.flying = None;
            a.controlled = None;
            a.be_hit = None;
            a.final_effective_crit_prob = None;
            a.final_effective_bash_prob = None;
            a.absent_own_personal_buffs.clear();
            a.salt_generation = e.salt_generation;
        }
        let decoded = (e.status == "decoded-observation")
            .then_some(e.value)
            .flatten()
            .filter(|v| v.is_finite());

        match attr_name {
            "TOTAL_HP_SHIELD" => a.total_shield_value = decoded.filter(|&v| v >= 0.0),
            "SELF_HP_SHIELD" => a.self_shield_value = decoded.filter(|&v| v >= 0.0),
            "CONTROLLED" => a.controlled = decoded.map(|v| v == 1.0),
            "COMBAT_RESOURCE_53" => a.combat_resource_53 = decoded.filter(|&v| v >= 0.0),
            "FINAL_EFFECTIVE_CRI_PROB" => {
                a.final_effective_crit_prob = decoded.filter(|&v| (0.0..=1.0).contains(&v))
            }
            "FINAL_EFFECTIVE_BASH_PROB" => {
                a.final_effective_bash_prob = decoded.filter(|&v| (0.0..=1.0).contains(&v))
            }
            "HP" | "HP_MAX" => {
                if attr_name == "HP" {
                    a.current_hp = decoded.filter(|&v| v >= 0.0);
                } else {
                    a.max_hp = decoded.filter(|&v| v >= 0.0);
                }
                a.hp_percent = match (a.current_hp, a.max_hp) {
                    (Some(cur), Some(max)) if max > 0.0 && cur <= max => Some(cur / max * 100.0),
                    _ => None,
                };
            }
            "PRO_DEF_A" => a.set_attr_res("A", decoded),
            "PRO_DEF_B" => a.set_attr_res("B", decoded),
            "PRO_DEF_C" => a.set_attr_res("C", decoded),
            "PRO_DEF_D" => a.set_attr_res("D", decoded),
            "PRO_DEF_E" => a.set_attr_res("E", decoded),
            "W_ATK_PEN_RDC" if e.initial => {
                if let Some(v) = decoded {
                    a.base_resistance = Some(v);
                }
            }
            "W_DEF" if e.initial => {
                if let Some(v) = decoded {
                    a.base_defense = Some(v);
                }
            }
            _ => {}
        }
    }

    pub fn observe_buff(&mut self, e: &BuffEvent, t_ms: i64) {
        self.observe_buff_with_ordinal(e, t_ms, None);
    }

    pub fn observe_buff_with_ordinal(&mut self, e: &BuffEvent, t_ms: i64, ordinal: Option<u64>) {
        self.last_time_ms = self.last_time_ms.max(t_ms);
        self.snapshot_priors.retain(|_, (st_ms, _)| *st_ms >= t_ms);
        let domain = Arc::clone(&self.domain);
        let rs = domain.ruleset_for(&self.game_data_identity);

        let is_clear = e.kind.contains("clear") || e.kind.contains("aoi") || e.kind.contains("leave");
        let is_unknown_op = e.kind == "unknown_operation";
        let is_target_bag = e.bag.is_none() || e.bag.as_deref() == Some("ac_buffs");

        if is_clear {
            if e.bag.is_none() {
                self.invalidate_boss_identity(e.target_actor_hash);
            }
            if is_target_bag {
                for (&actor, a) in self.attrs.iter_mut() {
                    if e.target_actor_hash.is_none() || e.target_actor_hash == Some(actor) {
                        a.self_shield_value = None;
                        a.total_shield_value = None;
                        a.combat_resource_53 = None;
                        a.flying = None;
                        a.controlled = None;
                        a.be_hit = None;
                        a.final_effective_crit_prob = None;
                        a.final_effective_bash_prob = None;
                        a.absent_own_personal_buffs.clear();
                        a.absent_personal_buffs.clear();
                    }
                }
            }
        }

        if is_clear || is_unknown_op {
            self.just_removed = None;
            if let Some(actor) = e.target_actor_hash {
                if is_unknown_op || e.bag.is_none() {
                    self.snapshot_priors.retain(|(a, _, _), _| *a != actor);
                } else {
                    self.snapshot_priors.retain(|(a, b_bag, _), _| {
                        !(*a == actor && b_bag.as_deref() == e.bag.as_deref())
                    });
                }
                if is_unknown_op || is_target_bag {
                    self.uncertain_targets.insert(actor);
                    if let Some(resynced) = self.resynced.as_mut() {
                        resynced.remove(&actor);
                    }
                }
            } else {
                if is_unknown_op {
                    self.snapshot_priors.clear();
                } else if let Some(bag_name) = e.bag.as_deref() {
                    self.snapshot_priors
                        .retain(|(_, b_bag, _), _| b_bag.as_deref() != Some(bag_name));
                } else {
                    self.snapshot_priors.clear();
                }
                if is_unknown_op || is_target_bag {
                    self.resynced = Some(FxHashSet::default());
                    self.uncertain_targets.clear();
                }
            }
        }

        if is_unknown_op {
            let keys: Vec<BuffSlotKey> = self
                .buffs
                .keys()
                .filter(|(act, _, _)| e.target_actor_hash.is_none_or(|a| *act == a))
                .cloned()
                .collect();
            for k in keys {
                let closed = self.close_history(&k, t_ms);
                if let Some(b) = self.buffs.remove(&k) {
                    if !closed {
                        *self
                            .buff_revisions
                            .entry(b.effect.target_actor_hash)
                            .or_insert(0) += 1;
                    }
                }
            }
            let remaining_open: Vec<BuffSlotKey> = self
                .open_history
                .keys()
                .filter(|(act, _, _)| e.target_actor_hash.is_none_or(|a| *act == a))
                .cloned()
                .collect();
            for k in remaining_open {
                self.close_history(&k, t_ms);
            }
            for (&act, a) in self.attrs.iter_mut() {
                if e.target_actor_hash.is_none_or(|target| act == target) {
                    a.absent_own_personal_buffs.clear();
                    a.absent_personal_buffs.clear();
                }
            }
            return;
        }

        if let Some(actor) = e.target_actor_hash {
            if (e.initial || e.kind == "snapshot") && is_target_bag {
                self.uncertain_targets.remove(&actor);
                if let Some(resynced) = self.resynced.as_mut() {
                    resynced.insert(actor);
                }
            }
        }

        let Some(inst) = &e.buff_instance_hash else {
            if is_clear {
                let keys: Vec<BuffSlotKey> = self
                    .buffs
                    .keys()
                    .filter(|(act, b_bag, _)| {
                        e.target_actor_hash.is_none_or(|a| *act == a)
                            && (e.bag.is_none() || b_bag.as_deref() == e.bag.as_deref())
                    })
                    .cloned()
                    .collect();
                for k in keys {
                    let closed = self.close_history(&k, t_ms);
                    if let Some(b) = self.buffs.remove(&k) {
                        if !closed {
                            *self
                                .buff_revisions
                                .entry(b.effect.target_actor_hash)
                                .or_insert(0) += 1;
                        }
                    }
                }
                let remaining_open: Vec<BuffSlotKey> = self
                    .open_history
                    .keys()
                    .filter(|(act, b_bag, _)| {
                        e.target_actor_hash.is_none_or(|a| *act == a)
                            && (e.bag.is_none() || b_bag.as_deref() == e.bag.as_deref())
                    })
                    .cloned()
                    .collect();
                for k in remaining_open {
                    self.close_history(&k, t_ms);
                }
                if is_target_bag {
                    for (&act, a) in self.attrs.iter_mut() {
                        if e.target_actor_hash.is_none_or(|target| act == target) {
                            a.absent_own_personal_buffs.clear();
                            a.absent_personal_buffs.clear();
                        }
                    }
                }
            }
            return;
        };

        let Some(actor) = e.target_actor_hash else {
            return;
        };

        if e.kind == "remove_candidate" || is_clear {
            let matching_buff_keys: Vec<BuffSlotKey> = if let Some(bag_name) = e.bag.as_deref() {
                vec![(actor, Some(bag_name.to_string()), inst.clone())]
            } else {
                let mut ks: Vec<BuffSlotKey> = self
                    .buffs
                    .keys()
                    .filter(|(a, _, i)| *a == actor && i == inst)
                    .cloned()
                    .collect();
                ks.sort_by_key(|(_, b_bag, _)| std::cmp::Reverse(live_buff_bag_rank(b_bag.as_deref())));
                if ks.is_empty() {
                    ks.push((actor, None, inst.clone()));
                }
                ks
            };
            let mut prev: Option<LiveBuff> = None;
            for mk in matching_buff_keys {
                let closed = self.close_history(&mk, t_ms);
                if let Some(removed) = self.buffs.remove(&mk) {
                    if !closed {
                        *self
                            .buff_revisions
                            .entry(removed.effect.target_actor_hash)
                            .or_insert(0) += 1;
                    }
                    if prev.is_none() {
                        prev = Some(removed);
                    }
                }
            }
            if e.bag.is_none() {
                let extra_open: Vec<BuffSlotKey> = self
                    .open_history
                    .keys()
                    .filter(|(a, _, i)| *a == actor && i == inst)
                    .cloned()
                    .collect();
                for mk in extra_open {
                    self.close_history(&mk, t_ms);
                }
            }
            if e.kind == "remove_candidate" {
                let stashed_prev = if let Some(bag_name) = e.bag.as_deref() {
                    self.snapshot_priors
                        .remove(&(actor, Some(bag_name.to_string()), inst.clone()))
                } else {
                    let mut matching: Vec<BuffSlotKey> = self
                        .snapshot_priors
                        .keys()
                        .filter(|(a, _, i)| *a == actor && i == inst)
                        .cloned()
                        .collect();
                    matching.sort_by_key(|(_, b_bag, _)| {
                        std::cmp::Reverse(live_buff_bag_rank(b_bag.as_deref()))
                    });
                    let mut found = None;
                    for mk in matching {
                        if let Some(entry) = self.snapshot_priors.remove(&mk) {
                            if found.is_none() {
                                found = Some(entry);
                            }
                        }
                    }
                    found
                };
                if rs.is_20261225 {
                    if let Some(ref p) = prev {
                        if Some(p.effect.buff_no) == rs.huanming_regular_id {
                            self.just_removed = Some((t_ms, ordinal, p.clone()));
                        }
                    } else if let Some((st_ms, st_buff)) = stashed_prev {
                        if st_ms == t_ms
                            && Some(st_buff.effect.buff_no) == rs.huanming_regular_id
                        {
                            self.just_removed = Some((t_ms, ordinal, st_buff));
                        }
                    }
                }
            }
            if e.kind == "remove_candidate" {
                if let Some(b) = prev {
                    self.note_personal_absence(&b.effect, t_ms);
                } else if let Some(bno) = e.buff_no {
                    let synth = ActiveEffect {
                        buff_no: bno,
                        level: e.level.unwrap_or(1),
                        charge_level: e.charge_level.unwrap_or(1),
                        buff_instance_hash: inst.clone(),
                        target_actor_hash: actor,
                        source_actor_hash: e.source_actor_hash,
                        ambiguous_stack_owner: false,
                        resource_change_success: e.resource_change_success,
                        chain_providers: None,
                        stack_parts: None,
                    };
                    self.note_personal_absence(&synth, t_ms);
                }
            }
            return;
        }

        let Some(buff_no) = e.buff_no else { return };
        if !rs.is_buff_relevant(buff_no) {
            return;
        }
        if e.kind != "snapshot" && e.kind != "apply_candidate" {
            self.snapshot_priors.retain(|(a, b_bag, _), _| {
                !(*a == actor && (e.bag.is_none() || b_bag.as_deref() == e.bag.as_deref()))
            });
        }

        let mut key: BuffSlotKey = if let Some(bag_name) = e.bag.as_ref() {
            (actor, Some(bag_name.clone()), inst.clone())
        } else if self.buffs.contains_key(&(actor, None, inst.clone())) {
            (actor, None, inst.clone())
        } else if self
            .buffs
            .contains_key(&(actor, Some("ac_buffs".to_string()), inst.clone()))
        {
            (actor, Some("ac_buffs".to_string()), inst.clone())
        } else {
            self.buffs
                .keys()
                .find(|(a, _, i)| *a == actor && i == inst)
                .cloned()
                .unwrap_or_else(|| (actor, None, inst.clone()))
        };

        let (prior, restored_from_snapshot): (Option<LiveBuff>, bool) =
            if let Some(existing) = self.buffs.get(&key) {
                let p = if rs.is_20261225 {
                    (existing.expires_ms > t_ms).then(|| existing.clone())
                } else {
                    Some(existing.clone())
                };
                (p, false)
            } else if e.kind == "snapshot" || e.kind == "apply_candidate" {
                let p = if let Some(bag_name) = e.bag.as_deref() {
                    let pk = (actor, Some(bag_name.to_string()), inst.clone());
                    self.snapshot_priors
                        .remove(&pk)
                        .filter(|(st_ms, b)| *st_ms == t_ms && b.expires_ms > t_ms)
                        .map(|(_, b)| b)
                } else {
                    let mut matching_keys: Vec<BuffSlotKey> = self
                        .snapshot_priors
                        .iter()
                        .filter(|((a, _, i), (st_ms, b))| {
                            *a == actor && i == inst && *st_ms == t_ms && b.expires_ms > t_ms
                        })
                        .map(|(k, _)| k.clone())
                        .collect();
                    matching_keys.sort_by_key(|(_, b_bag, _)| {
                        std::cmp::Reverse(live_buff_bag_rank(b_bag.as_deref()))
                    });
                    matching_keys.into_iter().next().and_then(|mk| {
                        self.snapshot_priors.remove(&mk).map(|(_, b)| {
                            key = mk;
                            b
                        })
                    })
                };
                let restored = p.is_some();
                (p, restored)
            } else {
                (None, false)
            };

        if rs.is_20261225
            && prior.is_none()
            && (e.kind == "field_patch"
                || (e.kind == "update" && e.start_ts_changed == Some(false)))
        {
            return;
        }

        let dur = e.duration_seconds;
        let permanent = dur == Some(-1.0)
            && (rs.personal_buff_ids.contains(&buff_no) || rs.context_buff_ids.contains(&buff_no));
        if !permanent && !dur.is_some_and(|d| d.is_finite() && d > 0.0) {
            return;
        }

        let same_clock = prior.as_ref().is_some_and(|p| {
            p.effect.buff_no == buff_no
                && e.raw_start_timestamp.is_some_and(|s| s.is_finite())
                && p.raw_start_ts == e.raw_start_timestamp
        });

        let (refresh, expires_ms) = if rs.is_20261225 {
            let refresh = prior.as_ref().is_none_or(|p| {
                p.effect.buff_no != buff_no
                    || p.raw_start_ts != e.raw_start_timestamp
                    || p.duration != e.duration
                    || p.duration_seconds != e.duration_seconds
            });
            let expires_ms = if permanent {
                i64::MAX / 2
            } else if !refresh {
                prior.as_ref().map(|p| p.expires_ms).unwrap_or(t_ms)
            } else if same_clock
                && prior
                    .as_ref()
                    .and_then(|p| p.duration_seconds)
                    .is_some_and(|pd| pd.is_finite() && pd > 0.0)
            {
                let p = prior.as_ref().unwrap();
                let prior_dur = p.duration_seconds.unwrap();
                let delta_ms = ((dur.unwrap_or(0.0) - prior_dur) * 1000.0).round() as i64;
                p.expires_ms.saturating_add(delta_ms).min(i64::MAX / 2)
            } else {
                t_ms.saturating_add((dur.unwrap_or(0.0) * 1000.0).round() as i64)
                    .min(i64::MAX / 2)
            };
            (refresh, expires_ms)
        } else {
            let refresh = prior.is_none()
                || prior.as_ref().and_then(|p| p.raw_start_ts) != e.raw_start_timestamp
                || prior.as_ref().and_then(|p| p.duration) != e.duration;
            let expires_ms = if permanent {
                i64::MAX / 2
            } else if refresh {
                t_ms.saturating_add((dur.unwrap_or(0.0) * 1000.0).round() as i64)
                    .min(i64::MAX / 2)
            } else {
                prior.as_ref().map(|p| p.expires_ms).unwrap_or(t_ms)
            };
            (refresh, expires_ms)
        };

        let multi_stack = rs
            .rules_by_id
            .get(&buff_no)
            .and_then(|r| r.max_stacks)
            .unwrap_or(1)
            > 1
            || rs.source_bound_stack_ids.contains(&buff_no);
        let ambiguous_owner = prior
            .as_ref()
            .map(|p| p.effect.ambiguous_stack_owner)
            .unwrap_or(false)
            || (e.source_changed && multi_stack && e.charge_level.unwrap_or(1) > 1);

        let next_level = e.level.unwrap_or(1);
        let next_charge = e.charge_level.unwrap_or(1);
        let is_res_clear_patch = e.kind == "field_patch"
            && !restored_from_snapshot
            && !refresh
            && prior.as_ref().is_some_and(|p| {
                p.effect.level == next_level && p.effect.charge_level == next_charge
            });
        let resource_change_success = e.resource_change_success.or_else(|| {
            (!is_res_clear_patch)
                .then(|| {
                    prior
                        .as_ref()
                        .filter(|p| {
                            p.effect.buff_no == buff_no
                                && p.effect.source_actor_hash == e.source_actor_hash
                                && (!refresh || same_clock)
                        })
                        .and_then(|p| p.effect.resource_change_success)
                })
                .flatten()
        });

        let mut next_eff = ActiveEffect {
            buff_no,
            level: next_level,
            charge_level: next_charge,
            buff_instance_hash: inst.clone(),
            target_actor_hash: actor,
            source_actor_hash: e.source_actor_hash,
            ambiguous_stack_owner: ambiguous_owner,
            resource_change_success,
            chain_providers: None,
            stack_parts: None,
        };

        // 2026-12-25 `幻鸣 (10250131)` -> `幻鸣·固 (10250136)` stack-chain provenance linking
        if rs.is_20261225 {
            if let Some(rule) = rs.rules_by_id.get(&buff_no) {
                if let Some(stack_chain) = rule.stack_chain.as_deref() {
                    let regular_id = rs.huanming_regular_id;
                    let is_base = |b: &LiveBuff| Some(b.effect.buff_no) == regular_id;
                    let upgraded = stack_chain == "upgraded";
                    let same: Option<LiveBuff> = prior
                        .as_ref()
                        .filter(|p| {
                            p.effect.target_actor_hash == actor
                                && p.expires_ms > t_ms
                                && (p.effect.buff_no == buff_no || (upgraded && is_base(p)))
                        })
                        .cloned();
                    let incoming = next_eff.source_actor_hash;
                    let mut before = same;
                    if upgraded {
                        let mut linked: Vec<LiveBuff> = Vec::new();
                        let mut linked_seen: FxHashSet<(String, u32)> = FxHashSet::default();
                        let mut consumed_keys: Vec<BuffSlotKey> = Vec::new();
                        for (k, b) in &self.buffs {
                            if b.effect.target_actor_hash == actor
                                && b.expires_ms > t_ms
                                && is_base(b)
                                && *k != key
                                && (e.bag.is_none() || k.1.as_deref() == e.bag.as_deref())
                            {
                                if linked_seen.insert((
                                    b.effect.buff_instance_hash.clone(),
                                    b.effect.buff_no,
                                )) {
                                    linked.push(b.clone());
                                }
                                consumed_keys.push(k.clone());
                            }
                        }
                        for ck in consumed_keys {
                            self.close_history(&ck, t_ms);
                            self.buffs.remove(&ck);
                        }
                        let removed = self.just_removed.take();
                        if before.is_none() && linked.is_empty() {
                            if let Some((rem_t, rem_ord, rem_buff)) = removed {
                                if rem_t == t_ms
                                    && rem_ord == ordinal
                                    && rem_buff.effect.target_actor_hash == actor
                                    && (e.bag.is_none()
                                        || rem_buff.bag.as_deref() == e.bag.as_deref())
                                    && rem_buff.expires_ms > t_ms
                                    && is_base(&rem_buff)
                                {
                                    linked.push(rem_buff);
                                }
                            }
                        }
                        if before.is_none() && linked.is_empty() {
                            let mut prior_base_keys: Vec<BuffSlotKey> = self
                                .snapshot_priors
                                .iter()
                                .filter(|((a, b_bag, _), (st_ms, b))| {
                                    *a == actor
                                        && *st_ms == t_ms
                                        && (e.bag.is_none() || b_bag.as_deref() == e.bag.as_deref())
                                        && b.expires_ms > t_ms
                                        && is_base(b)
                                })
                                .map(|(k, _)| k.clone())
                                .collect();
                            prior_base_keys.sort();
                            for pk in prior_base_keys {
                                if let Some((_, b)) = self.snapshot_priors.remove(&pk) {
                                    if linked_seen.insert((
                                        b.effect.buff_instance_hash.clone(),
                                        b.effect.buff_no,
                                    )) {
                                        linked.push(b);
                                    }
                                }
                            }
                        }
                        if before.is_none() && linked.len() == 1 {
                            before = Some(linked[0].clone());
                        }
                        let linked_providers: Vec<ActorId> = linked
                            .iter()
                            .flat_map(|b| live_effect_providers(&b.effect))
                            .collect();
                        next_eff.chain_providers = Some(linked_providers);
                    }

                    let n = next_eff.charge_level;
                    let max_stacks = rule.max_stacks.unwrap_or(1);
                    if n >= 1 && n <= max_stacks {
                        let mut known: Vec<ActorId> = Vec::new();
                        if let Some(ref bef) = before {
                            for id in live_effect_providers(&bef.effect) {
                                if !known.contains(&id) {
                                    known.push(id);
                                }
                            }
                        }
                        if let Some(ref cps) = next_eff.chain_providers {
                            for &id in cps {
                                if !known.contains(&id) {
                                    known.push(id);
                                }
                            }
                        }
                        if let Some(inc) = incoming {
                            if !known.contains(&inc) {
                                known.push(inc);
                            }
                        }

                        let snapshot = e.initial || e.kind == "snapshot";
                        let mut parts: Option<Vec<(ActorId, f64)>> = None;
                        if let Some(ref bef) = before {
                            let previous = bef.effect.charge_level;
                            if previous > 0 {
                                if let Some(ref bef_parts) = bef.effect.stack_parts {
                                    let same_instance = bef.effect.buff_instance_hash
                                        == next_eff.buff_instance_hash
                                        && e.raw_start_timestamp.is_some_and(|s| s.is_finite())
                                        && e.raw_start_timestamp == bef.raw_start_ts;
                                    if (!snapshot || same_instance)
                                        && n == previous
                                        && known
                                            .iter()
                                            .all(|k| bef_parts.iter().any(|(p, _)| p == k))
                                    {
                                        parts = Some(bef_parts.clone());
                                    }
                                    if !snapshot && n == previous + 1 {
                                        if let Some(inc) = incoming {
                                            if known.iter().all(|k| {
                                                *k == inc
                                                    || bef_parts.iter().any(|(p, _)| p == k)
                                            }) {
                                                let mut tally = bef_parts.clone();
                                                if let Some(slot) =
                                                    tally.iter_mut().find(|(p, _)| *p == inc)
                                                {
                                                    slot.1 += 1.0;
                                                } else {
                                                    tally.push((inc, 1.0));
                                                }
                                                parts = Some(tally);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if (!upgraded || n == 1)
                            && incoming.is_some()
                            && (n == 1 || (!next_eff.ambiguous_stack_owner && known.len() == 1))
                        {
                            parts = Some(vec![(incoming.unwrap(), n as f64)]);
                        }
                        if let Some(p) = parts {
                            next_eff.chain_providers =
                                Some(p.iter().map(|(id, _)| *id).collect());
                            next_eff.stack_parts = Some(p);
                        } else {
                            next_eff.stack_parts = None;
                            next_eff.chain_providers = Some(known);
                        }
                        if upgraded
                            && next_eff
                                .chain_providers
                                .as_ref()
                                .is_some_and(|v| !v.is_empty())
                        {
                            next_eff.ambiguous_stack_owner = false;
                        }
                    }
                }
            }
        }

        let chain_changed = next_eff.chain_providers.is_some()
            && prior.as_ref().is_none_or(|p| {
                p.effect.chain_providers != next_eff.chain_providers
                    || p.effect.stack_parts != next_eff.stack_parts
            });

        let changed = refresh
            || chain_changed
            || prior
                .as_ref()
                .map(|p| {
                    p.effect.buff_no != next_eff.buff_no
                        || p.effect.level != next_eff.level
                        || p.effect.source_actor_hash != next_eff.source_actor_hash
                        || p.effect.charge_level != next_eff.charge_level
                        || p.effect.ambiguous_stack_owner != next_eff.ambiguous_stack_owner
                        || p.effect.resource_change_success != next_eff.resource_change_success
                })
                .unwrap_or(true);

        if changed {
            self.close_history(&key, t_ms);
        }

        let hist_key = format!("{actor}:{inst}");
        let hist_level = next_eff.level;
        let hist_source = next_eff.source_actor_hash;
        let hist_charge = next_eff.charge_level;
        let hist_rcs = next_eff.resource_change_success;
        let hist_ambig = next_eff.ambiguous_stack_owner;
        let hist_chain_providers = next_eff.chain_providers.clone();
        let hist_stack_parts = if hist_chain_providers.is_some() {
            next_eff
                .stack_parts
                .as_ref()
                .map(|ps| ps.iter().map(|&(id, c)| (id, c.round() as i64)).collect())
        } else {
            None
        };

        self.buffs.insert(
            key.clone(),
            LiveBuff {
                effect: next_eff,
                bag: key.1.clone(),
                duration: e.duration,
                duration_seconds: e.duration_seconds,
                raw_start_ts: e.raw_start_timestamp,
                expires_ms,
            },
        );

        if let Some(a) = self.attrs.get_mut(&actor) {
            if rs.own_absence_buff_ids.contains(&buff_no)
                && (e.source_actor_hash == Some(actor) || e.source_actor_hash.is_none())
            {
                a.absent_own_personal_buffs.retain(|&id| id != buff_no);
            }
            if rs.absence_buff_ids.contains(&buff_no) {
                a.absent_personal_buffs.retain(|&id| id != buff_no);
            }
        }

        if changed || restored_from_snapshot {
            *self.buff_revisions.entry(actor).or_insert(0) += 1;
            let idx = self.buff_history.len();
            self.buff_history.push(BuffInterval {
                key: hist_key,
                buff_no,
                level: hist_level,
                buff_instance_hash: inst.clone(),
                source_actor_hash: hist_source,
                target_actor_hash: actor,
                charge_level: hist_charge,
                resource_change_success: hist_rcs,
                ambiguous_stack_owner: hist_ambig,
                chain_providers: hist_chain_providers,
                stack_parts: hist_stack_parts,
                start_ms: t_ms,
                end_ms: expires_ms,
            });
            self.open_history.insert(key, idx);
            if self.buff_history.len() > 200_000 {
                let drop_count = 100_000usize;
                self.buff_history.drain(..drop_count);
                self.open_history.retain(|_, idx_ref| {
                    if *idx_ref >= drop_count {
                        *idx_ref -= drop_count;
                        true
                    } else {
                        false
                    }
                });
                if let Some(c) = self.current.as_mut() {
                    if c.end_ms.is_none() {
                        c.history_incomplete = true;
                    }
                }
            }
        }
    }

    fn close_history(&mut self, key: &BuffSlotKey, end_ms: i64) -> bool {
        if let Some(idx) = self.open_history.remove(key) {
            if let Some(iv) = self.buff_history.get_mut(idx) {
                iv.end_ms = iv.end_ms.min(end_ms);
                *self.buff_revisions.entry(iv.target_actor_hash).or_insert(0) += 1;
                return true;
            }
        }
        false
    }

    fn note_personal_absence(&mut self, eff: &ActiveEffect, t_ms: i64) {
        let rs = self.domain.ruleset_for(&self.game_data_identity);
        let actor = eff.target_actor_hash;
        if rs.own_absence_buff_ids.contains(&eff.buff_no)
            && eff.source_actor_hash == Some(actor)
        {
            let still_active = self.buffs.values().any(|b| {
                b.effect.target_actor_hash == actor
                    && b.effect.buff_no == eff.buff_no
                    && b.effect.source_actor_hash == Some(actor)
                    && b.expires_ms > t_ms
            });
            if !still_active {
                let a = self.attrs.entry(actor).or_default();
                if !a.absent_own_personal_buffs.contains(&eff.buff_no) {
                    a.absent_own_personal_buffs.push(eff.buff_no);
                }
            }
        }
        if rs.absence_buff_ids.contains(&eff.buff_no) {
            let still_active = self.buffs.values().any(|b| {
                b.effect.target_actor_hash == actor
                    && b.effect.buff_no == eff.buff_no
                    && b.expires_ms > t_ms
            });
            if !still_active {
                let a = self.attrs.entry(actor).or_default();
                if !a.absent_personal_buffs.contains(&eff.buff_no) {
                    a.absent_personal_buffs.push(eff.buff_no);
                }
            }
        }
    }

    pub fn observe_encounter(&mut self, ev: &EncounterEvent, observed_at: &str, t_ms: i64) {
        self.last_time_ms = self.last_time_ms.max(t_ms);
        self.snapshot_priors.retain(|_, (st_ms, _)| *st_ms >= t_ms);
        match ev {
            EncounterEvent::TargetQiState {
                target_actor_hash,
                weak,
                ..
            } => {
                self.weak.insert(*target_actor_hash, *weak);
            }
            EncounterEvent::Identity(ctx) => {
                self.apply_identity_context(ctx, false, t_ms);
            }
            EncounterEvent::BossBattleState {
                active,
                initial,
                previous_active,
                space_hash,
                context,
                ..
            } => {
                self.apply_identity_context(context, *initial, t_ms);
                if *active && !*initial && *previous_active == Some(false) {
                    self.prune_old_buff_history(t_ms.saturating_sub(60_000));
                    let mut hits = Vec::new();
                    for h in self.pending.drain(..) {
                        if h.timestamp_ms >= t_ms - 1000
                            && (self.npcs.is_empty() || self.npcs.contains(&h.target_actor_hash))
                        {
                            hits.push(h);
                        }
                    }
                    self.current = Some(CurrentEncounter {
                        start_observed_at: observed_at.to_string(),
                        start_ms: t_ms,
                        end_ms: None,
                        space_hash: *space_hash,
                        schema_preset: self.schema_preset,
                        npc_no: None,
                        counters_observed_at: String::new(),
                        counters_observed_ms: t_ms,
                        counters_ordinal: None,
                        counters: Vec::new(),
                        hits,
                        stat_history: Vec::new(),
                        transport_gaps: 0,
                        history_incomplete: false,
                        overflow: false,
                    });
                } else if !*active && !*initial {
                    if let Some(c) = self.current.as_mut() {
                        if c.space_hash == *space_hash {
                            c.end_ms = Some(t_ms);
                        }
                    }
                }
            }
            EncounterEvent::DungeonCompleted { context, .. } => {
                self.apply_identity_context(context, false, t_ms);
            }
        }
    }

    fn apply_identity_context(&mut self, ctx: &EncounterIdentityContext, initial: bool, t_ms: i64) {
        if initial && self.space_hash != Some(ctx.space_hash) {
            self.resynced = None;
            self.uncertain_targets.clear();
            self.just_removed = None;
            self.snapshot_priors.clear();
            if let Some(c) = self.current.as_mut() {
                if c.end_ms.is_none() {
                    c.end_ms = Some(t_ms);
                }
            }
            for (_, idx) in self.open_history.drain() {
                if let Some(iv) = self.buff_history.get_mut(idx) {
                    iv.end_ms = iv.end_ms.min(t_ms);
                }
            }
            self.buffs.clear();
            self.npcs.clear();
            self.weak.clear();
            self.schema_preset = None;
            self.clear_npc_identity();
        }
        self.space_hash = Some(ctx.space_hash);
        for a in self.attrs.values_mut() {
            a.is_boss = None;
        }
        self.identity_context = Some(ctx.clone());
        if ctx.preset > 0 {
            self.schema_preset = Some(ctx.preset);
        }
        for n in &ctx.npcs {
            if n.entity_class == "Npc" {
                self.npcs.insert(n.actor_hash);
                if let Some(tpl) = n.npc_template_no.filter(|&v| v > 0) {
                    self.attrs.entry(n.actor_hash).or_default().npc_template_no = Some(tpl);
                }
            }
        }
    }

    /// Drop closed buff intervals that ended well before the newly started encounter,
    /// preventing unbounded memory/CPU growth across multi-hour raid sessions.
    fn prune_old_buff_history(&mut self, keep_after_ms: i64) {
        let stale_buff_keys: Vec<BuffSlotKey> = self
            .buffs
            .iter()
            .filter(|(_, b)| b.expires_ms < keep_after_ms)
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale_buff_keys {
            if let Some(b) = self.buffs.remove(&k) {
                *self
                    .buff_revisions
                    .entry(b.effect.target_actor_hash)
                    .or_insert(0) += 1;
                self.note_personal_absence(&b.effect, keep_after_ms);
            }
        }
        let buff_history = &self.buff_history;
        let buffs = &self.buffs;
        self.open_history.retain(|k, &mut idx| {
            buff_history
                .get(idx)
                .is_some_and(|iv| iv.end_ms >= keep_after_ms || buffs.contains_key(k))
        });
        if self.buff_history.len() < 512 {
            return;
        }
        let open_indices: FxHashSet<usize> = self.open_history.values().copied().collect();
        let mut new_hist = Vec::with_capacity(self.buff_history.len().min(1024));
        let mut remap: FxHashMap<usize, usize> = FxHashMap::default();
        for (old_idx, iv) in self.buff_history.drain(..).enumerate() {
            if open_indices.contains(&old_idx) || iv.end_ms >= keep_after_ms {
                let new_idx = new_hist.len();
                if open_indices.contains(&old_idx) {
                    remap.insert(old_idx, new_idx);
                }
                new_hist.push(iv);
            }
        }
        self.buff_history = new_hist;
        self.open_history.retain(|_, idx| {
            if let Some(&mapped) = remap.get(idx) {
                *idx = mapped;
                true
            } else {
                false
            }
        });
    }

    pub fn has_active_encounter(&self) -> bool {
        self.current.as_ref().is_some_and(|c| c.end_ms.is_none())
    }

    /// Clear any active/prior encounter ledger (e.g. on a 0-damage pull reset) while
    /// preserving live buffs, attributes, and encounter identity context.
    pub fn clear_active_encounter(&mut self) {
        self.current = None;
        self.pending.clear();
    }

    pub fn reanchor_active_encounter(
        &mut self,
        start_iso: &str,
        start_ms: i64,
        space_hash: ActorId,
    ) -> bool {
        let Some(c) = self.current.as_mut() else {
            return false;
        };
        if c.end_ms.is_some() {
            return false;
        }
        self.last_time_ms = self.last_time_ms.max(start_ms);
        c.start_observed_at = start_iso.to_string();
        c.start_ms = start_ms;
        if space_hash != ActorId(0) {
            c.space_hash = space_hash;
            if self.space_hash.is_none() || self.space_hash == Some(ActorId(0)) {
                self.space_hash = Some(space_hash);
            }
        }
        true
    }

    /// True if an encounter already exists for `npc_no` (including one just closed by
    /// `BossBattleState(false)` so post-kill final settlement `StatisticRpc` packets merge into
    /// the real encounter instead of wiping accumulated rDPS with an empty fallback).
    pub fn has_encounter_for(&self, npc_no: i64) -> bool {
        self.current
            .as_ref()
            .is_some_and(|c| c.npc_no.is_none() || c.npc_no == Some(npc_no))
    }

    /// Fallback live encounter opener when attached mid-instance (no `BossBattleState` seen yet)
    /// or after a statistic counter reset/regression without an intervening `BossBattleState`.
    pub fn start_fallback_encounter(&mut self, npc_no: i64, observed_at: &str, t_ms: i64) {
        self.last_time_ms = self.last_time_ms.max(t_ms);
        self.prune_old_buff_history(t_ms.saturating_sub(60_000));
        let mut hits = Vec::new();
        for h in self.pending.drain(..) {
            if h.timestamp_ms >= t_ms - 1000
                && (self.npcs.is_empty() || self.npcs.contains(&h.target_actor_hash))
            {
                hits.push(h);
            }
        }
        self.current = Some(CurrentEncounter {
            start_observed_at: observed_at.to_string(),
            start_ms: t_ms,
            end_ms: None,
            space_hash: self.space_hash.unwrap_or(ActorId(0)),
            schema_preset: self.schema_preset,
            npc_no: Some(npc_no),
            counters_observed_at: String::new(),
            counters_observed_ms: t_ms,
            counters_ordinal: None,
            counters: Vec::new(),
            hits,
            stat_history: Vec::new(),
            transport_gaps: 0,
            history_incomplete: false,
            overflow: false,
        });
    }

    pub fn observe_damage(
        &mut self,
        hit: &DamageHitEvent,
        t_ms: i64,
        ordinal: Option<u64>,
    ) {
        if !hit.amount.is_finite() || hit.amount <= 0.0 {
            return;
        }
        self.last_time_ms = self.last_time_ms.max(t_ms);
        self.snapshot_priors.retain(|_, (st_ms, _)| *st_ms >= t_ms);
        let allow_mid_instance_target = self.npcs.is_empty();
        if hit.source_actor_hash == hit.target_actor_hash
            || (!allow_mid_instance_target && !self.npcs.contains(&hit.target_actor_hash))
        {
            return;
        }

        // Prune expired buffs and collect deduplicated active effects on source/target
        let mut expired: Vec<BuffSlotKey> = Vec::new();
        for (k, b) in &self.buffs {
            if b.expires_ms <= t_ms {
                expired.push(k.clone());
            }
        }
        for k in expired {
            self.open_history.remove(&k);
            if let Some(b) = self.buffs.remove(&k) {
                *self
                    .buff_revisions
                    .entry(b.effect.target_actor_hash)
                    .or_insert(0) += 1;
                self.note_personal_absence(&b.effect, t_ms);
            }
        }
        let effects = collect_deduped_active_effects(self.buffs.values().filter(|b| {
            b.effect.target_actor_hash == hit.source_actor_hash
                || b.effect.target_actor_hash == hit.target_actor_hash
        }));

        let source_attrs = self
            .attrs
            .get(&hit.source_actor_hash)
            .cloned()
            .unwrap_or_default();
        let target_attrs = self
            .attrs
            .get(&hit.target_actor_hash)
            .cloned()
            .unwrap_or_default();
        let target_weak = self.weak.get(&hit.target_actor_hash).copied().flatten();
        let target_state_known = !self.uncertain_targets.contains(&hit.target_actor_hash)
            && self
                .resynced
                .as_ref()
                .is_none_or(|r| r.contains(&hit.target_actor_hash));

        let Ok(result) = simple_hit_credit(
            &self.domain,
            &HitCreditInput {
                amount: hit.amount,
                source_actor_hash: hit.source_actor_hash,
                target_actor_hash: Some(hit.target_actor_hash),
                effects: &effects,
                source_attrs: &source_attrs,
                target_attrs: &target_attrs,
                target_weak,
                current_kungfu: None,
                encounter_school: None,
                game_data: &self.game_data_identity,
                schema_preset: self.schema_preset,
                raw_calcpoint_id: hit.raw_calcpoint_id,
                raw_skill_id: hit.raw_skill_id,
                damage_flags: Some(hit.damage_flags),
                personal_damage_bonus: None,
                conditional_damage_eligible: None,
                target_state_known,
            },
        ) else {
            return;
        };

        let mut context_issues = Vec::new();
        if let Some(rs_set) = &self.resynced {
            if !rs_set.contains(&hit.source_actor_hash) || !rs_set.contains(&hit.target_actor_hash)
            {
                context_issues.push("buff_state_unknown_after_transport_gap".to_string());
            }
        }

        let rec = RecordedHit {
            transport_record_ordinal: ordinal,
            timestamp_ms: t_ms,
            source_actor_hash: hit.source_actor_hash,
            target_actor_hash: hit.target_actor_hash,
            amount: hit.amount,
            raw_skill_id: hit.raw_skill_id,
            raw_calcpoint_id: hit.raw_calcpoint_id,
            damage_flags: Some(hit.damage_flags),
            effects,
            source_attrs,
            target_attrs,
            target_weak,
            target_state_known,
            schema_preset: self.schema_preset,
            school_key: None,
            result,
            context_issues,
        };

        if let Some(c) = self.current.as_mut() {
            if c.end_ms.is_none() {
                if c.hits.len() < 100_000 {
                    c.hits.push(rec);
                } else {
                    c.overflow = true;
                }
                return;
            }
        }

        self.pending.push(rec);
        self.pending.retain(|x| x.timestamp_ms >= t_ms - 1000);
        if self.pending.len() > 4096 {
            let drain = self.pending.len() - 4096;
            self.pending.drain(..drain);
        }
    }

    pub fn observe_statistic(
        &mut self,
        npc_no: i64,
        actors: &[ActorStatisticRow],
        observed_at: &str,
        t_ms: i64,
        ordinal: Option<u64>,
    ) {
        self.snapshot_priors.retain(|_, (st_ms, _)| *st_ms >= t_ms);
        let Some(c) = self.current.as_mut() else {
            return;
        };
        if let Some(end_ms) = c.end_ms {
            if t_ms > end_ms.saturating_add(10_000) {
                return;
            }
        }
        if c.npc_no.is_some() && c.npc_no != Some(npc_no) {
            return;
        }
        // Reject regressions
        for a in actors {
            if let Some(prev) = c.counters.iter().find(|p| p.id_hash == a.id_hash) {
                if a.damage < prev.damage {
                    return;
                }
            }
        }

        let mut merged: BTreeMap<ActorId, ActorStatisticRow> =
            c.counters.iter().map(|a| (a.id_hash, a.clone())).collect();
        for a in actors {
            merged.insert(a.id_hash, a.clone());
        }
        c.npc_no = Some(npc_no);
        c.counters = merged.into_values().collect();
        c.counters_observed_at = observed_at.to_string();
        c.counters_observed_ms = t_ms;
        c.counters_ordinal = ordinal;

        // Attach validated 7-tuple boss identity if present
        if let Some(ctx) = &self.identity_context {
            if let Some(boss) = self.domain.resolve_attribution_boss(ctx, npc_no) {
                self.attrs.entry(boss.boss_actor_hash).or_default().is_boss = Some(true);
            }
        }

        let live_effects = collect_deduped_active_effects(
            self.buffs.values().filter(|b| b.expires_ms > t_ms),
        );
        let jump = Arc::new(FrozenJumpSnapshot {
            game_data: self.game_data_identity.clone(),
            schema_preset: self.schema_preset,
            uncertain_targets: self.uncertain_targets.clone(),
            resynced: self.resynced.clone(),
            effects: Arc::new(live_effects),
            revisions: Arc::new(self.buff_revisions.clone()),
            attributes: Arc::new(self.attrs.clone()),
            weak: Arc::new(self.weak.clone()),
        });
        let actor_dmg: FxHashMap<ActorId, f64> =
            c.counters.iter().map(|a| (a.id_hash, a.damage)).collect();
        c.stat_history.push(StatHistoryTick {
            t_ms,
            transport_record_ordinal: ordinal,
            actors: actor_dmg,
            jump,
        });
        if c.stat_history.len() > 20_000 {
            c.stat_history.drain(..10_000);
            c.history_incomplete = true;
        }
    }

    pub fn snapshot(&mut self) -> RdpsSnapshot {
        let rs = self.domain.ruleset_for(&self.game_data_identity);
        let base_unavail = |reason: &str| RdpsSnapshot {
            status: "unavailable".to_string(),
            model: rs.policy.id.clone(),
            policy_sha256: rs.policy_sha256.clone(),
            difficulty: "normal".to_string(),
            npc_no: None,
            encounter_anchor: None,
            through_observed_at: None,
            actors: Vec::new(),
            mechanics: Vec::new(),
            transfers: Vec::new(),
            given_taken_error: 0.0,
            reasons: vec![reason.to_string()],
        };

        let Some(c) = self.current.as_mut() else {
            return base_unavail("waiting_for_encounter_and_statistics");
        };
        if !rs.policy.enabled || c.counters.is_empty() || c.npc_no.is_none() || c.overflow {
            return base_unavail("waiting_for_encounter_and_statistics");
        }

        let roster: FxHashSet<ActorId> = c.counters.iter().map(|a| a.id_hash).collect();
        let mut actors: FxHashMap<ActorId, RdpsActorSummary> = c
            .counters
            .iter()
            .map(|a| {
                (
                    a.id_hash,
                    RdpsActorSummary {
                        id: a.id_hash,
                        damage: a.damage,
                        observed_damage: 0.0,
                        reconstructed_damage: 0.0,
                        unreconstructed_damage: 0.0,
                        external_gain: 0.0,
                        external_given: 0.0,
                        reconstructed_gain: 0.0,
                        reconstructed_given: 0.0,
                    },
                )
            })
            .collect();

        let mut mechanics: BTreeMap<String, RdpsMechanicSummary> = rs
            .policy
            .mechanic_providers
            .iter()
            .map(|(id, p)| {
                (
                    id.clone(),
                    RdpsMechanicSummary {
                        id: id.clone(),
                        name: p.name.clone(),
                        damage: 0.0,
                        external_given: 0.0,
                        reconstructed_given: 0.0,
                        partial: false,
                    },
                )
            })
            .collect();

        let mut blocked: FxHashSet<ActorId> = FxHashSet::default();
        let mut admitted_indices: Vec<usize> = Vec::new();
        let mut school_choices: FxHashMap<ActorId, FxHashMap<u16, LiupaiInfo>> =
            FxHashMap::default();
        let mut reasons_set: BTreeMap<String, usize> = BTreeMap::new();

        for (idx, h) in c.hits.iter().enumerate() {
            if !at_or_before(
                h.transport_record_ordinal,
                h.timestamp_ms,
                c.counters_ordinal,
                c.counters_observed_ms,
            ) || !roster.contains(&h.source_actor_hash)
                || roster.contains(&h.target_actor_hash)
            {
                continue;
            }
            let actor = actors.get_mut(&h.source_actor_hash).unwrap();
            if blocked.contains(&actor.id) || actor.observed_damage + h.amount > actor.damage + 0.01 {
                blocked.insert(actor.id);
                *reasons_set
                    .entry("hits_waiting_for_cumulative_confirmation".to_string())
                    .or_insert(0) += 1;
                continue;
            }
            actor.observed_damage += h.amount;
            admitted_indices.push(idx);

            if let Some(sc) =
                rs.resolve_encounter_school(h.raw_skill_id, h.raw_calcpoint_id, None)
            {
                school_choices
                    .entry(actor.id)
                    .or_default()
                    .insert(sc.liupai_id, sc);
            }
        }

        let mut encounter_schools: FxHashMap<ActorId, LiupaiInfo> = FxHashMap::default();
        for (id, choices) in school_choices {
            if choices.len() == 1 {
                encounter_schools.insert(id, choices.into_values().next().unwrap());
            } else {
                reasons_set.insert(format!("conflicting_encounter_school:{id}"), 1);
            }
        }

        let mut transfers: BTreeMap<String, RdpsTransferRow> = BTreeMap::new();

        // Re-evaluate earlier hits when fixed encounter school becomes known
        for idx in admitted_indices {
            let h = &mut c.hits[idx];
            let school = encounter_schools.get(&h.source_actor_hash);
            let desired_key = school.map(|s| s.liupai_id);
            if h.school_key != desired_key {
                if let Ok(res) = simple_hit_credit(
                    &self.domain,
                    &HitCreditInput {
                        amount: h.amount,
                        source_actor_hash: h.source_actor_hash,
                        target_actor_hash: Some(h.target_actor_hash),
                        effects: &h.effects,
                        source_attrs: &h.source_attrs,
                        target_attrs: &h.target_attrs,
                        target_weak: h.target_weak,
                        current_kungfu: None,
                        encounter_school: school,
                        game_data: &self.game_data_identity,
                        schema_preset: h.schema_preset,
                        raw_calcpoint_id: h.raw_calcpoint_id,
                        raw_skill_id: h.raw_skill_id,
                        damage_flags: h.damage_flags,
                        personal_damage_bonus: None,
                        conditional_damage_eligible: None,
                        target_state_known: h.target_state_known,
                    },
                ) {
                    h.result = res;
                    h.school_key = desired_key;
                }
            }

            for iss in h.result.issues.iter().chain(h.context_issues.iter()) {
                *reasons_set.entry(iss.clone()).or_insert(0) += 1;
            }
            for cr in &h.result.credit {
                match &cr.provider_id {
                    ProviderId::Actor(pid) => {
                        if let Some(p_act) = actors.get_mut(pid) {
                            p_act.external_given += cr.credited_damage;
                        } else {
                            *reasons_set
                                .entry("provider_not_in_roster".to_string())
                                .or_insert(0) += 1;
                            continue;
                        }
                    }
                    ProviderId::Mechanic(mid) => {
                        if let Some(m) = mechanics.get_mut(mid) {
                            m.external_given += cr.credited_damage;
                        } else {
                            continue;
                        }
                    }
                }
                actors.get_mut(&h.source_actor_hash).unwrap().external_gain += cr.credited_damage;
                let tkey = format!(
                    "{}:{}:{}",
                    cr.provider_id.as_key(),
                    cr.beneficiary_id,
                    cr.rule_id
                );
                let row = transfers.entry(tkey).or_insert_with(|| RdpsTransferRow {
                    provider_id: cr.provider_id.as_key(),
                    beneficiary_id: cr.beneficiary_id,
                    rule_id: cr.rule_id.clone(),
                    name: cr.name.clone(),
                    credited_damage: 0.0,
                    reconstructed: false,
                });
                row.credited_damage += cr.credited_damage;
            }
        }

        // Gap reconstruction
        let history_unsafe = c.transport_gaps > 0 || c.history_incomplete;
        if history_unsafe {
            reasons_set.insert("gap_reconstruction_history_incomplete".to_string(), 1);
        } else {
            let hist_filtered: Vec<StatHistoryTick> = c
                .stat_history
                .iter()
                .filter(|tk| {
                    at_or_before(
                        tk.transport_record_ordinal,
                        tk.t_ms,
                        c.counters_ordinal,
                        c.counters_observed_ms,
                    )
                })
                .cloned()
                .collect();

            let actor_ids: Vec<ActorId> = actors.keys().copied().collect();
            for aid in actor_ids {
                let shortfall = {
                    let a = &actors[&aid];
                    (a.damage - a.observed_damage).max(0.0)
                };
                if shortfall <= 0.01 {
                    continue;
                }
                let mine: Vec<(Option<u64>, i64, f64, ActorId)> = c
                    .hits
                    .iter()
                    .filter(|h| {
                        h.source_actor_hash == aid
                            && !roster.contains(&h.target_actor_hash)
                            && at_or_before(
                                h.transport_record_ordinal,
                                h.timestamp_ms,
                                c.counters_ordinal,
                                c.counters_observed_ms,
                            )
                    })
                    .map(|h| {
                        (
                            h.transport_record_ordinal,
                            h.timestamp_ms,
                            h.amount,
                            h.target_actor_hash,
                        )
                    })
                    .collect();
                let mine_triples: Vec<(Option<u64>, i64, f64)> =
                    mine.iter().map(|(o, t, a, _)| (*o, *t, *a)).collect();
                let windows = compute_gap_windows(&hist_filtered, &mine_triples, aid);

                for w in windows {
                    let Some(from_ms) = w.from_ms else {
                        continue;
                    };
                    if w.to_ms < from_ms {
                        continue;
                    }
                    let already_rec = actors[&aid].reconstructed_damage;
                    let take = w.missing.min(shortfall - already_rec);
                    if take <= 0.01 {
                        continue;
                    }
                    let targets: FxHashSet<ActorId> = mine
                        .iter()
                        .filter(|(o, t, _, _)| {
                            *t > from_ms
                                && at_or_before(*o, *t, w.transport_record_ordinal, w.to_ms)
                        })
                        .map(|(_, _, _, tgt)| *tgt)
                        .collect();
                    let target = (targets.len() == 1).then(|| *targets.iter().next().unwrap());
                    let school = encounter_schools.get(&aid);

                    match reconstruct_gap_jump(&self.domain, &w, aid, target, take, school) {
                        Ok((res, _)) => {
                            for reason in &res.issues {
                                *reasons_set.entry(format!("gap:{reason}")).or_insert(0) += 1;
                            }
                            if target.is_none() {
                                *reasons_set
                                    .entry("gap_target_unknown".to_string())
                                    .or_insert(0) += 1;
                            }
                            let mut gain = 0.0;
                            for cr in &res.credit {
                                match &cr.provider_id {
                                    ProviderId::Actor(pid) => {
                                        if let Some(p_act) = actors.get_mut(pid) {
                                            p_act.external_given += cr.credited_damage;
                                            p_act.reconstructed_given += cr.credited_damage;
                                        } else {
                                            *reasons_set
                                                .entry("gap:provider_not_in_roster".to_string())
                                                .or_insert(0) += 1;
                                            continue;
                                        }
                                    }
                                    ProviderId::Mechanic(mid) => {
                                        if let Some(m) = mechanics.get_mut(mid) {
                                            m.external_given += cr.credited_damage;
                                            m.reconstructed_given += cr.credited_damage;
                                        } else {
                                            *reasons_set
                                                .entry("gap:provider_not_in_roster".to_string())
                                                .or_insert(0) += 1;
                                            continue;
                                        }
                                    }
                                }
                                gain += cr.credited_damage;
                                let tkey = format!(
                                    "reconstructed:{}:{}:{}",
                                    cr.provider_id.as_key(),
                                    cr.beneficiary_id,
                                    cr.rule_id
                                );
                                let row =
                                    transfers.entry(tkey).or_insert_with(|| RdpsTransferRow {
                                        provider_id: cr.provider_id.as_key(),
                                        beneficiary_id: cr.beneficiary_id,
                                        rule_id: cr.rule_id.clone(),
                                        name: cr.name.clone(),
                                        credited_damage: 0.0,
                                        reconstructed: true,
                                    });
                                row.credited_damage += cr.credited_damage;
                            }
                            let a = actors.get_mut(&aid).unwrap();
                            a.external_gain += gain;
                            a.reconstructed_gain += gain;
                            a.reconstructed_damage += take;
                        }
                        Err(err) => {
                            *reasons_set
                                .entry(format!("gap_reconstruction_error:{err}"))
                                .or_insert(0) += 1;
                        }
                    }
                }
            }
        }

        for a in actors.values_mut() {
            a.unreconstructed_damage = (a.damage - a.observed_damage - a.reconstructed_damage).max(0.0);
        }

        let mechanic_given: f64 = mechanics.values().map(|m| m.external_given).sum();
        let total_given: f64 =
            actors.values().map(|a| a.external_given).sum::<f64>() + mechanic_given;
        let total_taken: f64 = actors.values().map(|a| a.external_gain).sum();
        let given_taken_error = total_given - total_taken;
        if !given_taken_error.is_finite()
            || given_taken_error.abs() > 1e-9 * total_given.max(total_taken).max(1.0)
        {
            return base_unavail("estimate_not_conserved");
        }

        let difficulty = if self.buff_history.iter().any(|iv| {
            rs.challenge_buff_ids.contains(&iv.buff_no)
                && roster.contains(&iv.target_actor_hash)
                && iv.start_ms <= c.counters_observed_ms
                && iv.end_ms > c.start_ms
        }) {
            "challenge".to_string()
        } else {
            "normal".to_string()
        };

        let mut actor_list: Vec<RdpsActorSummary> = actors.into_values().collect();
        actor_list.sort_by(|a, b| b.damage.total_cmp(&a.damage));

        let mech_list: Vec<RdpsMechanicSummary> = mechanics
            .into_values()
            .filter_map(|mut m| {
                let rule_ids = rs
                    .policy
                    .mechanic_providers
                    .get(&m.id)
                    .map(|p| p.rule_ids.as_slice())
                    .unwrap_or(&[]);
                let rule_buff_nos: Vec<u32> = rule_ids
                    .iter()
                    .filter_map(|rid| rid.parse::<u32>().ok())
                    .collect();
                let observed_on_roster = !rule_buff_nos.is_empty()
                    && self.buff_history.iter().any(|iv| {
                        rule_buff_nos.contains(&iv.buff_no)
                            && roster.contains(&iv.target_actor_hash)
                            && iv.start_ms <= c.counters_observed_ms
                            && iv.end_ms >= c.start_ms
                    });
                if m.external_given <= 0.0 && !observed_on_roster {
                    return None;
                }
                m.partial = rule_ids.iter().any(|rid| {
                    reasons_set.contains_key(&format!("resource_success_unknown:{rid}"))
                        || reasons_set.contains_key(&format!("gap:resource_success_unknown:{rid}"))
                });
                Some(m)
            })
            .collect();

        RdpsSnapshot {
            status: "estimated".to_string(),
            model: rs.policy.id.clone(),
            policy_sha256: rs.policy_sha256.clone(),
            difficulty,
            npc_no: c.npc_no,
            encounter_anchor: Some(c.start_observed_at.clone()),
            through_observed_at: Some(c.counters_observed_at.clone()),
            actors: actor_list,
            mechanics: mech_list,
            transfers: transfers.into_values().collect(),
            given_taken_error,
            reasons: reasons_set.into_keys().collect(),
        }
    }

    pub fn buff_history(&self) -> &[BuffInterval] {
        &self.buff_history
    }

    pub fn current_encounter_anchor(&self) -> Option<&str> {
        self.current.as_ref().map(|c| c.start_observed_at.as_str())
    }

    pub fn current_encounter_ended(&self) -> bool {
        self.current.as_ref().is_some_and(|c| c.end_ms.is_some())
    }

    pub fn current_hit_count(&self) -> usize {
        self.current.as_ref().map(|c| c.hits.len()).unwrap_or(0)
    }

    pub fn current_counters(&self) -> Option<&[ActorStatisticRow]> {
        self.current.as_ref().map(|c| c.counters.as_slice())
    }

    #[cfg(test)]
    pub(crate) fn has_identity_npc(&self, actor: ActorId) -> bool {
        self.identity_context
            .as_ref()
            .is_some_and(|ctx| ctx.npcs.iter().any(|n| n.actor_hash == actor))
    }

    #[cfg(test)]
    pub(crate) fn actor_is_boss(&self, actor: ActorId) -> Option<bool> {
        self.attrs.get(&actor).and_then(|a| a.is_boss)
    }

    #[cfg(test)]
    pub(crate) fn active_buff_count(&self) -> usize {
        self.buffs.len()
    }

    #[cfg(test)]
    pub(crate) fn open_history_count(&self) -> usize {
        self.open_history.len()
    }

    #[cfg(test)]
    pub(crate) fn actor_attrs(&self, actor: ActorId) -> Option<&ActorAttributesSnapshot> {
        self.attrs.get(&actor)
    }

    #[cfg(test)]
    pub(crate) fn actor_buff_revision(&self, actor: ActorId) -> u64 {
        self.buff_revisions.get(&actor).copied().unwrap_or(0)
    }
}

fn live_buff_bag_rank(bag: Option<&str>) -> u8 {
    match bag {
        Some("ac_buffs") => 3,
        None => 2,
        Some("oc_buffs") => 1,
        Some(_) => 0,
    }
}

fn should_replace_deduped_buff(existing: &LiveBuff, candidate: &LiveBuff) -> bool {
    let existing_key = (
        existing.effect.resource_change_success.is_some(),
        live_buff_bag_rank(existing.bag.as_deref()),
        existing.expires_ms,
    );
    let candidate_key = (
        candidate.effect.resource_change_success.is_some(),
        live_buff_bag_rank(candidate.bag.as_deref()),
        candidate.expires_ms,
    );
    candidate_key > existing_key
}

fn collect_deduped_active_effects<'a>(
    buffs: impl Iterator<Item = &'a LiveBuff>,
) -> Vec<ActiveEffect> {
    let mut chosen: FxHashMap<(ActorId, &str, u32), &'a LiveBuff> = FxHashMap::default();
    for b in buffs {
        let k = (
            b.effect.target_actor_hash,
            b.effect.buff_instance_hash.as_str(),
            b.effect.buff_no,
        );
        match chosen.get_mut(&k) {
            Some(prev) => {
                if should_replace_deduped_buff(prev, b) {
                    *prev = b;
                }
            }
            None => {
                chosen.insert(k, b);
            }
        }
    }
    chosen.into_values().map(|b| b.effect.clone()).collect()
}

fn live_effect_providers(e: &ActiveEffect) -> Vec<ActorId> {
    if let Some(cp) = &e.chain_providers {
        cp.clone()
    } else {
        e.source_actor_hash.into_iter().collect()
    }
}
