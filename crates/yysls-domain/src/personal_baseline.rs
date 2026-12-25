//! Multi-rule 3-valued logic personal buff baseline evaluator.
//!
//! Faithful Rust port of `resources/modules/domain/personal-buff-baselines.cjs`
//! and `resources/modules/rdps-20261225/personal-buff-baselines.cjs`.

use crate::policy::{DomainContext, GameDataIdentity, LiupaiInfo, RdpsRuleSet};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use yysls_types::ActorId;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActorAttributesSnapshot {
    pub base_resistance: Option<f64>,
    pub base_defense: Option<f64>,
    pub attribute_resistance_with_effects: [Option<f64>; 5], // A..E
    pub current_hp: Option<f64>,
    pub max_hp: Option<f64>,
    pub hp_percent: Option<f64>,
    pub qi_percent: Option<f64>,
    pub self_shield_value: Option<f64>,
    pub total_shield_value: Option<f64>,
    pub combat_resource_53: Option<f64>,
    pub flying: Option<bool>,
    pub controlled: Option<bool>,
    pub be_hit: Option<bool>,
    pub final_effective_crit_prob: Option<f64>,
    pub final_effective_bash_prob: Option<f64>,
    pub npc_template_no: Option<i64>,
    pub is_boss: Option<bool>,
    pub is_monster: Option<bool>,
    pub absent_personal_buffs: Vec<u32>,
    pub absent_own_personal_buffs: Vec<u32>,
    pub salt_generation: Option<u64>,
}

impl ActorAttributesSnapshot {
    pub fn attr_res(&self, channel: &str) -> Option<f64> {
        let idx = channel_letter_index(channel)?;
        self.attribute_resistance_with_effects[idx]
    }

    pub fn set_attr_res(&mut self, channel: &str, val: Option<f64>) {
        if let Some(idx) = channel_letter_index(channel) {
            self.attribute_resistance_with_effects[idx] = val;
        }
    }
}

#[inline]
pub fn channel_letter_index(ch: &str) -> Option<usize> {
    match ch {
        "A" => Some(0),
        "B" => Some(1),
        "C" => Some(2),
        "D" => Some(3),
        "E" => Some(4),
        _ => None,
    }
}

#[inline]
pub fn full_channel_index(ch: &str) -> Option<usize> {
    match ch {
        "physical" => Some(0),
        "A" => Some(1),
        "B" => Some(2),
        "C" => Some(3),
        "D" => Some(4),
        "E" => Some(5),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct ActiveEffect {
    pub buff_no: u32,
    pub level: i64,
    pub charge_level: i64,
    pub buff_instance_hash: String,
    pub target_actor_hash: ActorId,
    pub source_actor_hash: Option<ActorId>,
    pub ambiguous_stack_owner: bool,
    pub resource_change_success: Option<bool>,
    pub chain_providers: Option<Vec<ActorId>>,
    pub stack_parts: Option<Vec<(ActorId, f64)>>,
}

#[derive(Debug, Clone)]
pub struct PersonalBaselineTotals {
    pub damage: f64,
    pub attack: f64,
    pub attack_by_channel: [f64; 6], // [physical, A, B, C, D, E]
    pub separate: f64,
    pub has_separate_entry: bool,
    pub archer: f64,
    pub pre_damage_multiplier: f64,
    pub penetration: [f64; 6],
    pub typed_damage: [f64; 6],
    pub skill_formula_physical_power: f64,
    pub skill_formula_attribute_power: f64,
    pub skill_formula_numerical_ratio: f64,
    pub issues: Vec<String>,
    pub entry_count: usize,
}

impl Default for PersonalBaselineTotals {
    fn default() -> Self {
        Self {
            damage: 0.0,
            attack: 0.0,
            attack_by_channel: [0.0; 6],
            separate: 0.0,
            has_separate_entry: false,
            archer: 0.0,
            pre_damage_multiplier: 1.0,
            penetration: [0.0; 6],
            typed_damage: [0.0; 6],
            skill_formula_physical_power: 0.0,
            skill_formula_attribute_power: 0.0,
            skill_formula_numerical_ratio: 0.0,
            issues: Vec::new(),
            entry_count: 0,
        }
    }
}

pub struct PersonalEvalContext<'a> {
    pub effects: &'a [ActiveEffect],
    pub excluded_baseline_buff_nos: &'a FxHashSet<u32>,
    pub source_actor_hash: ActorId,
    pub target_actor_hash: Option<ActorId>,
    pub target_attrs: &'a ActorAttributesSnapshot,
    pub source_attrs: &'a ActorAttributesSnapshot,
    pub target_weak: Option<bool>,
    pub current_kungfu: Option<i64>,
    pub encounter_school: Option<&'a LiupaiInfo>,
    pub game_data: &'a GameDataIdentity,
    pub schema_preset: Option<usize>,
    pub raw_calcpoint_id: Option<i64>,
    pub raw_skill_id: Option<i64>,
    pub damage_flags: Option<i64>,
}

pub fn calcpoint_record<'a>(
    rs: &'a RdpsRuleSet,
    raw_calcpoint_id: Option<i64>,
    schema_preset: Option<usize>,
) -> Option<&'a serde_json::Value> {
    let cp_id = raw_calcpoint_id?;
    let key = cp_id.to_string();
    if rs.versioned_calcpoints.contains(&key) {
        let preset_key = schema_preset?.to_string();
        let prof = rs.personal_buffs.schema_profiles.get(&preset_key)?;
        if let Some(ov) = prof.get("calcpointOverrides").and_then(|v| v.get(&key)) {
            return Some(ov);
        }
        return rs.personal_buffs.calcpoints.get(&key);
    }
    rs.personal_buffs.calcpoints.get(&key)
}

pub fn normal_damage_eligible(
    rs: &RdpsRuleSet,
    raw_calcpoint_id: Option<i64>,
    schema_preset: Option<usize>,
) -> Option<bool> {
    let rec = calcpoint_record(rs, raw_calcpoint_id, schema_preset)?;
    rec.as_array()?.first()?.as_i64().map(|v| v == 1)
}

pub fn calcpoint_type(
    rs: &RdpsRuleSet,
    raw_calcpoint_id: Option<i64>,
    schema_preset: Option<usize>,
) -> Option<i64> {
    calcpoint_record(rs, raw_calcpoint_id, schema_preset)?
        .as_array()?
        .get(2)?
        .as_i64()
}

pub fn calcpoint_has_tag(
    rs: &RdpsRuleSet,
    raw_calcpoint_id: Option<i64>,
    tag: i64,
    schema_preset: Option<usize>,
) -> Option<bool> {
    let tags = calcpoint_record(rs, raw_calcpoint_id, schema_preset)?
        .as_array()?
        .get(3)?
        .as_array()?;
    Some(tags.iter().any(|x| x.as_i64() == Some(tag)))
}

pub fn observed_personal_baseline(
    domain: &DomainContext,
    eval: &PersonalEvalContext<'_>,
) -> PersonalBaselineTotals {
    let rs = domain.ruleset_for(eval.game_data);
    let hit_result: Option<&'static str> = eval.damage_flags.filter(|&f| f >= 0).and_then(|f| {
        match (f as u64) >> 24 {
            0 => Some("normal"),
            1 => Some("abrasion"),
            2 => Some("bash"),
            4 => Some("crit"),
            8 => Some("critHeal"),
            16 => Some("evade"),
            _ => None,
        }
    });

    let mut totals = PersonalBaselineTotals::default();
    let mut seen: FxHashSet<(u32, ActorId, String)> = FxHashSet::default();

    #[derive(Clone)]
    struct Entry {
        pool: String,
        channel: Option<String>,
        attack_channels: Vec<String>,
        rate: f64,
    }
    let mut entries: Vec<Entry> = Vec::new();
    let mut mutex_groups: FxHashMap<String, Entry> = FxHashMap::default();

    let versioned_rules: FxHashSet<u32> = rs
        .personal_buffs
        .versioned_rule_ids
        .iter()
        .copied()
        .collect();
    let preset_key = eval.schema_preset.map(|p| p.to_string());
    let profile = preset_key
        .as_deref()
        .and_then(|k| rs.personal_buffs.schema_profiles.get(k));

    for eff in eval.effects {
        let buff_key = eff.buff_no.to_string();
        if !rs.personal_buffs.rules.contains_key(&buff_key)
            || eval.excluded_baseline_buff_nos.contains(&eff.buff_no)
        {
            continue;
        }
        if versioned_rules.contains(&eff.buff_no) && profile.is_none() {
            totals
                .issues
                .push(format!("personal_buff_schema_unknown:{}", eff.buff_no));
            continue;
        }
        let rule = profile
            .and_then(|p| p.get("ruleOverrides"))
            .and_then(|m| m.get(&buff_key))
            .unwrap_or(&rs.personal_buffs.rules[&buff_key]);

        let holder_is_target = rule.get("holder").and_then(|v| v.as_str()) == Some("target");
        let holder = if holder_is_target {
            eval.target_actor_hash
        } else {
            Some(eval.source_actor_hash)
        };
        if holder != Some(eff.target_actor_hash) {
            continue;
        }

        let source_bound = rule.get("sourceBound").and_then(|v| v.as_bool()) == Some(true);
        if source_bound && eff.source_actor_hash != Some(eval.source_actor_hash) {
            if eff.source_actor_hash.is_none() {
                totals
                    .issues
                    .push(format!("personal_buff_source_unknown:{}", eff.buff_no));
            }
            continue;
        }
        if eff.ambiguous_stack_owner {
            totals
                .issues
                .push(format!("personal_buff_stack_owner_unknown:{}", eff.buff_no));
            continue;
        }

        let dedup_key = (
            eff.buff_no,
            eff.target_actor_hash,
            eff.buff_instance_hash.clone(),
        );
        if !seen.insert(dedup_key) {
            continue;
        }

        let level_ok = rule
            .get("levels")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().any(|x| x.as_i64() == Some(eff.level)))
            .unwrap_or(false);
        if !level_ok {
            totals
                .issues
                .push(format!("personal_buff_level_unknown:{}", eff.buff_no));
            continue;
        }

        let max_stacks = rule.get("maxStacks").and_then(|v| v.as_i64()).unwrap_or(1);
        let stacks = if max_stacks == 1 { 1 } else { eff.charge_level };
        if stacks < 1 || stacks > max_stacks {
            totals
                .issues
                .push(format!("personal_buff_stacks_unknown:{}", eff.buff_no));
            continue;
        }

        let parts: Vec<&serde_json::Value> = match rule.get("components").and_then(|v| v.as_array()) {
            Some(arr) => arr.iter().collect(),
            None => vec![rule],
        };

        let partial = rule.get("partialBaseline").and_then(|v| v.as_bool()) == Some(true);
        let mutex_family: Option<Cow<'_, str>> = rule.get("mutexFamily").and_then(|v| {
            v.as_str()
                .filter(|s| !s.is_empty())
                .map(Cow::Borrowed)
                .or_else(|| {
                    v.as_i64()
                        .filter(|&n| n != 0)
                        .map(|n| Cow::Owned(n.to_string()))
                })
                .or_else(|| {
                    v.as_u64()
                        .filter(|&n| n != 0)
                        .map(|n| Cow::Owned(n.to_string()))
                })
        });

        for part in parts {
            let cond = part.get("condition");
            let eligible = match cond {
                Some(c) => matches_condition(rs, c, eval, hit_result),
                None => Some(true),
            };
            match eligible {
                Some(false) => continue,
                None => {
                    totals.issues.push(format!(
                        "personal_buff_hit_condition_unknown:{}",
                        eff.buff_no
                    ));
                    continue;
                }
                Some(true) => {}
            }
            if partial {
                totals
                    .issues
                    .push(format!("personal_buff_partial_baseline:{}", eff.buff_no));
            }
            let base_rate = part.get("rate").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let scale_by_stacks = part.get("scaleByStacks").and_then(|v| v.as_bool()) != Some(false);
            let mut rate = base_rate * if scale_by_stacks { stacks as f64 } else { 1.0 };

            if part.get("dynamicMagnitude").and_then(|v| v.as_str())
                == Some("effective-bash-capped")
            {
                match eval.source_attrs.final_effective_bash_prob {
                    Some(prob) if prob.is_finite() && (0.0..=1.0).contains(&prob) => {
                        rate = rate.signum() * rate.abs().min(prob);
                    }
                    _ => {
                        totals.issues.push(format!(
                            "personal_buff_dynamic_attribute_unknown:{}",
                            eff.buff_no
                        ));
                        continue;
                    }
                }
            }

            let pool = part
                .get("pool")
                .and_then(|v| v.as_str())
                .unwrap_or("damage")
                .to_string();
            let channel = part
                .get("channel")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let attack_channels = part
                .get("attackChannels")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let entry = Entry {
                pool: pool.clone(),
                channel: channel.clone(),
                attack_channels,
                rate,
            };

            if let Some(mf) = mutex_family.as_deref() {
                let gkey = format!("{mf}:{pool}:{}", channel.as_deref().unwrap_or(""));
                let replace = mutex_groups
                    .get(&gkey)
                    .map(|old| entry.rate > old.rate)
                    .unwrap_or(true);
                if replace {
                    mutex_groups.insert(gkey, entry);
                }
            } else {
                entries.push(entry);
            }
        }
    }

    entries.extend(mutex_groups.into_values());
    totals.entry_count = entries.len();

    for entry in entries {
        match entry.pool.as_str() {
            "preDamage" => totals.pre_damage_multiplier *= 1.0 + entry.rate,
            "damage" => totals.damage += entry.rate,
            "separate" => {
                totals.has_separate_entry = true;
                totals.separate += entry.rate;
            }
            "archer" => totals.archer += entry.rate,
            "attack" => {
                totals.attack += entry.rate;
                for ch in &entry.attack_channels {
                    if let Some(idx) = full_channel_index(ch) {
                        totals.attack_by_channel[idx] += entry.rate;
                    }
                }
            }
            "penetration" => {
                if let Some(idx) = entry.channel.as_deref().and_then(full_channel_index) {
                    totals.penetration[idx] += entry.rate;
                }
            }
            "typedDamage" => {
                if let Some(idx) = entry.channel.as_deref().and_then(full_channel_index) {
                    totals.typed_damage[idx] += entry.rate;
                }
            }
            "skillFormula" => match entry.channel.as_deref() {
                Some("physicalPower") => totals.skill_formula_physical_power += entry.rate,
                Some("attributePower") => totals.skill_formula_attribute_power += entry.rate,
                Some("numericalRatio") => totals.skill_formula_numerical_ratio += entry.rate,
                _ => {}
            },
            _ => {}
        }
    }

    totals
}

/// Exact 3-valued logic evaluator (`Some(true)`, `Some(false)`, `None` = unknown).
fn matches_condition(
    rs: &RdpsRuleSet,
    c: &serde_json::Value,
    eval: &PersonalEvalContext<'_>,
    hit_result: Option<&str>,
) -> Option<bool> {
    let Some(obj) = c.as_object() else {
        return Some(true);
    };

    let cp = calcpoint_record(rs, eval.raw_calcpoint_id, eval.schema_preset)
        .and_then(|v| v.as_array());
    let profile = eval
        .schema_preset
        .and_then(|p| rs.personal_buffs.schema_profiles.get(&p.to_string()));
    let skill_class: Option<i64> = eval.raw_skill_id.and_then(|sk| {
        let key = sk.to_string();
        if !rs.personal_buffs.schema_profiles.is_empty() {
            let basis = profile
                .and_then(|p| p.get("skillClassesBasis"))
                .and_then(|v| v.as_str());
            if basis == Some("legacy-table") {
                rs.personal_buffs.skill_classes.get(&key).copied()
            } else {
                profile
                    .and_then(|p| p.get("skillClasses"))
                    .and_then(|m| m.get(&key))
                    .and_then(|v| v.as_i64())
            }
        } else {
            rs.personal_buffs.skill_classes.get(&key).copied()
        }
    });

    let mut has_unknown = false;
    let mut record = |res: Option<bool>| -> bool {
        match res {
            Some(false) => false,
            Some(true) => true,
            None => {
                has_unknown = true;
                true
            }
        }
    };

    // Scalar checks
    if obj.contains_key("unresolvedPredicate") {
        record(None);
    }
    if obj.contains_key("archerWeakpoint") {
        let flags = rs
            .personal_buffs
            .hit_conditions
            .as_ref()
            .map(|h| h.archer_weakpoint_flags.as_slice())
            .unwrap_or(&[]);
        let res = eval.damage_flags.map(|df| {
            df >= 0 && !flags.is_empty() && flags.iter().all(|&m| ((df as u64) & m) == m)
        });
        if !record(res) {
            return Some(false);
        }
    }
    if obj.contains_key("sourceShield") {
        if !record(eval.source_attrs.total_shield_value.map(|v| v > 0.0)) {
            return Some(false);
        }
    }
    if obj.contains_key("targetShield") {
        if !record(eval.target_attrs.total_shield_value.map(|v| v > 0.0)) {
            return Some(false);
        }
    }
    if obj.contains_key("sourceSelfShield") {
        if !record(eval.source_attrs.self_shield_value.map(|v| v > 0.0)) {
            return Some(false);
        }
    }
    if obj.contains_key("targetFlying") {
        if !record(eval.target_attrs.flying) {
            return Some(false);
        }
    }
    if obj.contains_key("targetControlled") {
        if !record(eval.target_attrs.controlled) {
            return Some(false);
        }
    }
    if obj.contains_key("targetBeHit") {
        if !record(eval.target_attrs.be_hit) {
            return Some(false);
        }
    }
    if let Some(req) = obj.get("sourceResourceMin") {
        let code = req.get("code").and_then(|v| v.as_i64());
        let min_v = req.get("value").and_then(|v| v.as_f64()).unwrap_or(f64::INFINITY);
        let cur = if code == Some(53) {
            eval.source_attrs.combat_resource_53
        } else {
            None
        };
        if !record(cur.map(|v| v >= min_v)) {
            return Some(false);
        }
    }
    if obj.contains_key("targetPlayer") {
        let res = if rs.personal_buffs.combat_mode.as_deref() == Some("pve-only") {
            Some(false)
        } else {
            None
        };
        if !record(res) {
            return Some(false);
        }
    }
    if obj.contains_key("pveTarget") {
        let res = if rs.personal_buffs.combat_mode.as_deref() == Some("pve-only") {
            Some(true)
        } else {
            None
        };
        if !record(res) {
            return Some(false);
        }
    }
    if obj.contains_key("targetNonBossMonster") {
        let res = if eval.target_attrs.is_boss == Some(true) {
            Some(false)
        } else if eval.target_attrs.is_monster == Some(true)
            && eval.target_attrs.is_boss == Some(false)
        {
            Some(true)
        } else {
            None
        };
        if !record(res) {
            return Some(false);
        }
    }
    if let Some(thresh) = obj.get("sourceCritThreshold").and_then(|v| v.as_f64()) {
        let res = eval.source_attrs.final_effective_crit_prob.map(|v| {
            (0.0..=1.0).contains(&v)
                && if thresh > 0.0 {
                    v * 100.0 < thresh
                } else {
                    v * 100.0 >= -thresh
                }
        });
        if !record(res) {
            return Some(false);
        }
    }
    if let Some(req_hr) = obj.get("hitResult").and_then(|v| v.as_str()) {
        if !record(hit_result.map(|hr| hr == req_hr)) {
            return Some(false);
        }
    }
    if let Some(hp_cond) = obj.get("sourceHpPercent") {
        if !record(check_hp_percent(eval.source_attrs.hp_percent, hp_cond)) {
            return Some(false);
        }
    }
    if let Some(hp_cond) = obj.get("targetHpPercent") {
        if !record(check_hp_percent(eval.target_attrs.hp_percent, hp_cond)) {
            return Some(false);
        }
    }
    if let Some(qi_thresh) = obj.get("targetQiPercent").and_then(|v| v.as_f64()) {
        let cur = if eval.target_weak == Some(true) {
            Some(0.0)
        } else {
            eval.target_attrs.qi_percent
        };
        let res = cur.map(|v| {
            (0.0..=100.0).contains(&v)
                && if qi_thresh > 0.0 {
                    v < qi_thresh
                } else {
                    v > -qi_thresh
                }
        });
        if !record(res) {
            return Some(false);
        }
    }
    if let Some(dt) = obj.get("damageType").and_then(|v| v.as_i64()) {
        let actual = cp.and_then(|a| a.first()).and_then(|v| v.as_i64());
        if !record(actual.map(|v| v == dt)) {
            return Some(false);
        }
    }
    if let Some(arr) = obj.get("calcpointClassAny").and_then(|v| v.as_array()) {
        let orig = cp.and_then(|a| a.get(1)).and_then(|v| v.as_i64());
        let resolved = rs.resolve_calcpoint_class(
            eval.raw_calcpoint_id,
            eval.schema_preset,
            eval.game_data,
            orig,
        );
        if !record(resolved.map(|v| arr.iter().any(|x| x.as_i64() == Some(v)))) {
            return Some(false);
        }
    }
    if let Some(ct) = obj.get("calcpointType").and_then(|v| v.as_i64()) {
        let actual = cp.and_then(|a| a.get(2)).and_then(|v| v.as_i64());
        if !record(actual.map(|v| v == ct)) {
            return Some(false);
        }
    }
    if let Some(req_tags) = obj.get("calcpointTagsAny").and_then(|v| v.as_array()) {
        let tags = cp.and_then(|a| a.get(3)).and_then(|v| v.as_array());
        let res = tags.map(|t| {
            t.iter()
                .any(|x| req_tags.iter().any(|r| r.as_i64() == x.as_i64()))
        });
        if !record(res) {
            return Some(false);
        }
    }
    if let Some(forbid_tags) = obj.get("calcpointTagsNone").and_then(|v| v.as_array()) {
        let tags = cp.and_then(|a| a.get(3)).and_then(|v| v.as_array());
        let res = tags.map(|t| {
            !t.iter()
                .any(|x| forbid_tags.iter().any(|r| r.as_i64() == x.as_i64()))
        });
        if !record(res) {
            return Some(false);
        }
    }
    if obj.contains_key("targetBoss") {
        if !record(eval.target_attrs.is_boss) {
            return Some(false);
        }
    }
    if let Some(req_weak) = obj.get("targetWeak").and_then(|v| v.as_bool()) {
        if !record(eval.target_weak.map(|w| w == req_weak)) {
            return Some(false);
        }
    }
    if let Some(arr) = obj.get("sourceKungfuAny").and_then(|v| v.as_array()) {
        if !record(
            eval.current_kungfu
                .map(|k| arr.iter().any(|x| x.as_i64() == Some(k))),
        ) {
            return Some(false);
        }
    }
    if let Some(arr) = obj.get("sourceSchoolAny").and_then(|v| v.as_array()) {
        let liupai = if eval.current_kungfu.is_none() {
            eval.encounter_school.map(|s| s.liupai_id as i64)
        } else {
            None
        };
        if !record(liupai.map(|id| arr.iter().any(|x| x.as_i64() == Some(id)))) {
            return Some(false);
        }
    }
    if let Some(arr) = obj.get("calcpointIds").and_then(|v| v.as_array()) {
        if !record(
            eval.raw_calcpoint_id
                .map(|id| arr.iter().any(|x| x.as_i64() == Some(id))),
        ) {
            return Some(false);
        }
    }
    if let Some(arr) = obj.get("skillIds").and_then(|v| v.as_array()) {
        if !record(
            eval.raw_skill_id
                .map(|id| arr.iter().any(|x| x.as_i64() == Some(id))),
        ) {
            return Some(false);
        }
    }
    if let Some(arr) = obj.get("skillClasses").and_then(|v| v.as_array()) {
        if !record(skill_class.map(|sc| arr.iter().any(|x| x.as_i64() == Some(sc)))) {
            return Some(false);
        }
    }
    if let Some(arr) = obj.get("targetNpcTemplateAny").and_then(|v| v.as_array()) {
        if !record(
            eval.target_attrs
                .npc_template_no
                .map(|no| arr.iter().any(|x| x.as_i64() == Some(no))),
        ) {
            return Some(false);
        }
    }
    if obj.contains_key("targetObservedNpc") {
        let res = eval
            .target_attrs
            .npc_template_no
            .filter(|&n| n > 0)
            .map(|_| true);
        if !record(res) {
            return Some(false);
        }
    }

    // Absence & buff presence predicates
    if let Some(arr) = obj.get("sourceOwnBuffsAbsent").and_then(|v| v.as_array()) {
        for v in arr {
            let Some(no) = v.as_u64().map(|x| x as u32) else {
                continue;
            };
            let relevant: Vec<&ActiveEffect> = eval
                .effects
                .iter()
                .filter(|e| e.target_actor_hash == eval.source_actor_hash && e.buff_no == no)
                .collect();
            let res = if relevant
                .iter()
                .any(|e| e.source_actor_hash == Some(eval.source_actor_hash))
            {
                Some(false)
            } else if relevant.iter().any(|e| e.source_actor_hash.is_none()) {
                None
            } else if eval.source_attrs.absent_own_personal_buffs.contains(&no) {
                Some(true)
            } else {
                None
            };
            if !record(res) {
                return Some(false);
            }
        }
    }
    if let Some(arr) = obj.get("sourceBuffsAbsent").and_then(|v| v.as_array()) {
        for v in arr {
            let Some(no) = v.as_u64().map(|x| x as u32) else {
                continue;
            };
            let active = eval
                .effects
                .iter()
                .any(|e| e.target_actor_hash == eval.source_actor_hash && e.buff_no == no);
            let res = if active {
                Some(false)
            } else if eval.source_attrs.absent_personal_buffs.contains(&no) {
                Some(true)
            } else {
                None
            };
            if !record(res) {
                return Some(false);
            }
        }
    }

    for (key, holder) in [
        ("sourceBuffs", Some(eval.source_actor_hash)),
        ("targetBuffs", eval.target_actor_hash),
    ] {
        if let Some(arr) = obj.get(key).and_then(|v| v.as_array()) {
            for req in arr {
                let Some(no) = req.get("buffNo").and_then(|v| v.as_u64()).map(|x| x as u32) else {
                    continue;
                };
                let sb = req.get("sourceBound").and_then(|v| v.as_bool()) == Some(true);
                let min_st = req.get("minStacks").and_then(|v| v.as_i64());
                let matched = holder.is_some_and(|h| {
                    eval.effects.iter().any(|e| {
                        e.target_actor_hash == h
                            && e.buff_no == no
                            && (!sb || e.source_actor_hash == Some(eval.source_actor_hash))
                            && min_st.map(|m| e.charge_level >= m).unwrap_or(true)
                    })
                });
                let res = if matched { Some(true) } else { None };
                if !record(res) {
                    return Some(false);
                }
            }
        }
    }

    if let Some(all_arr) = obj.get("all").and_then(|v| v.as_array()) {
        for node in all_arr {
            if !record(matches_condition(rs, node, eval, hit_result)) {
                return Some(false);
            }
        }
    }
    if let Some(any_arr) = obj.get("any").and_then(|v| v.as_array()) {
        let mut any_true = false;
        let mut any_unknown = false;
        for node in any_arr {
            match matches_condition(rs, node, eval, hit_result) {
                Some(true) => {
                    any_true = true;
                    break;
                }
                None => any_unknown = true,
                Some(false) => {}
            }
        }
        let branch = if any_true {
            Some(true)
        } else if any_unknown {
            None
        } else {
            Some(false)
        };
        if !record(branch) {
            return Some(false);
        }
    }

    if has_unknown { None } else { Some(true) }
}

fn check_hp_percent(hp: Option<f64>, cond: &serde_json::Value) -> Option<bool> {
    let v = hp?;
    if !v.is_finite() || !(0.0..=100.0).contains(&v) {
        return Some(false);
    }
    let max_inc = cond.get("maxInclusive").and_then(|x| x.as_f64())?;
    let min_exc = cond.get("minExclusive").and_then(|x| x.as_f64());
    Some(v <= max_inc && min_exc.map(|m| v > m).unwrap_or(true))
}
