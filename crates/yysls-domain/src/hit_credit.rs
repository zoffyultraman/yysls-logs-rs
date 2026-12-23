//! 7-pool log-additive `simple_hit_credit` (`yysls-original-pool-credit-channel-post-weight-v5`)
//! and `recorded_component_credit` for delayed/recorded damage (`步乱 221004`).
//!
//! Faithful Rust port of `resources/modules/domain/hit-credit.cjs` and `recorded-credit.cjs`.

use crate::personal_baseline::{
    ActiveEffect, ActorAttributesSnapshot, PersonalEvalContext, calcpoint_type, full_channel_index,
    normal_damage_eligible, observed_personal_baseline,
};
use crate::policy::{DomainContext, LiupaiInfo, SharedRule};
use crate::resistance::{defense_multiplier, physical_resistance_multiplier};
use anyhow::{Result, bail};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use yysls_types::ActorId;

/// Provider identifier: either a player `ActorId` or an encounter mechanic (`mechanic:xueji` / `mechanic:pohe`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ProviderId {
    Actor(ActorId),
    Mechanic(String),
}

impl ProviderId {
    pub fn as_key(&self) -> String {
        match self {
            ProviderId::Actor(id) => id.to_hex_16(),
            ProviderId::Mechanic(s) => s.clone(),
        }
    }

    pub fn is_actor(&self, actor: ActorId) -> bool {
        matches!(self, ProviderId::Actor(id) if *id == actor)
    }
}

#[derive(Debug, Clone)]
pub struct HitCreditInput<'a> {
    pub amount: f64,
    pub source_actor_hash: ActorId,
    pub target_actor_hash: Option<ActorId>,
    pub effects: &'a [ActiveEffect],
    pub source_attrs: &'a ActorAttributesSnapshot,
    pub target_attrs: &'a ActorAttributesSnapshot,
    pub target_weak: Option<bool>,
    pub current_kungfu: Option<i64>,
    pub encounter_school: Option<&'a LiupaiInfo>,
    pub game_data_manifest_sha256: Option<&'a str>,
    pub schema_preset: Option<usize>,
    pub raw_calcpoint_id: Option<i64>,
    pub raw_skill_id: Option<i64>,
    pub damage_flags: Option<i64>,
    pub personal_damage_bonus: Option<f64>,
    pub conditional_damage_eligible: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct CreditEntry {
    pub provider_id: ProviderId,
    pub beneficiary_id: ActorId,
    pub rule_id: String,
    pub name: String,
    pub pool_id: String,
    pub weight: f64,
    pub credited_damage: f64,
}

#[derive(Debug, Clone)]
pub struct AttackChannelComponent {
    pub log_gain: f64,
    pub other_log_gain: f64,
    pub share: f64,
    pub credited_damage: f64,
}

#[derive(Debug, Clone)]
pub struct PoolSummary {
    pub id: String,
    pub effective_multiplier: f64,
    pub log_gain: f64,
    pub credit_weight: f64,
    pub credited_damage: f64,
    pub attack_components: Option<[AttackChannelComponent; 2]>,
}

#[derive(Debug, Clone)]
pub struct HitCreditResult {
    pub gain: f64,
    pub unweighted_gain: f64,
    pub conservation_error: f64,
    pub credit: Vec<CreditEntry>,
    pub pools: Vec<PoolSummary>,
    pub issues: Vec<String>,
    pub personal_baseline_known: bool,
    pub observed_personal_entries: usize,
}

struct ChosenEffect<'a> {
    effect: &'a ActiveEffect,
    provider: Option<ProviderId>,
    rule: SharedRule,
    stacks: i64,
    score: f64,
    ambiguous: bool,
}

struct PoolBuildEntry {
    provider_id: ProviderId,
    rule_id: String,
    name: String,
    weight: f64,
}

struct PoolBuild {
    id: String,
    log_gain: f64,
    credit_weight: f64,
    entries: Vec<PoolBuildEntry>,
    attack_components: Option<[AttackChannelComponent; 2]>,
}

pub fn simple_hit_credit(domain: &DomainContext, input: &HitCreditInput<'_>) -> Result<HitCreditResult> {
    if !input.amount.is_finite() || input.amount < 0.0 {
        bail!("invalid_simple_hit");
    }
    let cond_eligible = input.conditional_damage_eligible.or_else(|| {
        normal_damage_eligible(domain, input.raw_calcpoint_id, input.schema_preset)
    });

    let fixed_school = if domain.policy.fixed_encounter_school.enabled {
        input.encounter_school
    } else {
        None
    };
    let resolved_school_owned = if fixed_school.is_none() {
        domain.resolve_encounter_school(
            input.raw_skill_id,
            input.raw_calcpoint_id,
            input.current_kungfu,
        )
    } else {
        None
    };
    let school = fixed_school.or(resolved_school_owned.as_ref());
    let composition = school.and_then(|s| domain.damage_composition.get(&s.liupai_id));
    let attack_weight = school.and_then(|s| domain.attack_weights.get(&s.liupai_id));

    let mut issues: Vec<String> = Vec::new();
    let mut chosen: FxHashMap<String, ChosenEffect<'_>> = FxHashMap::default();

    for eff in input.effects {
        let Some(base_rule) = domain.rules_by_id.get(&eff.buff_no) else {
            continue;
        };
        let expected_holder = if base_rule.holder == "source" {
            Some(input.source_actor_hash)
        } else {
            input.target_actor_hash
        };
        if expected_holder != Some(eff.target_actor_hash) {
            continue;
        }
        let Some(rule) =
            domain.resolve_shared_rule(eff.buff_no, input.game_data_manifest_sha256)
        else {
            issues.push(format!("game_data_version_unknown:{}", eff.buff_no));
            continue;
        };
        if let Some(levels) = &rule.levels {
            if !levels.contains(&eff.level) {
                issues.push(format!("unknown_level:{}", eff.buff_no));
                continue;
            }
        }
        if rule.requires_normal_damage {
            let elig = normal_damage_eligible(domain, input.raw_calcpoint_id, input.schema_preset);
            if elig != Some(true) {
                if elig.is_none() {
                    issues.push(format!("normal_damage_unknown:{}", eff.buff_no));
                }
                continue;
            }
        }
        if rule.requires_resource_success && eff.resource_change_success != Some(true) {
            if eff.resource_change_success != Some(false) {
                issues.push(format!("resource_success_unknown:{}", eff.buff_no));
            }
            continue;
        }
        let stacks = if rule.max_stacks.is_some() {
            eff.charge_level
        } else {
            1
        };
        let max_st = rule.max_stacks.unwrap_or(1);
        if stacks < 1 || stacks > max_st {
            issues.push(format!("unknown_stacks:{}", eff.buff_no));
            continue;
        }
        if eff.ambiguous_stack_owner {
            issues.push(format!("ambiguous_stack_owner:{}", eff.buff_no));
            continue;
        }

        let provider = if let Some(mech_id) = &rule.credit_provider_id {
            Some(ProviderId::Mechanic(mech_id.clone()))
        } else {
            eff.source_actor_hash.map(ProviderId::Actor)
        };

        let magnitude = if rule.rate != 0.0 {
            rule.rate
        } else if let Some(rps) = rule.resistance_per_stack {
            rps * stacks as f64
        } else if let Some(dps) = rule.defense_per_stack {
            dps * stacks as f64
        } else {
            0.0
        };
        let score = rule.priority * 100.0 + magnitude;

        let fam = rule.family.clone();
        match chosen.get_mut(&fam) {
            None => {
                chosen.insert(
                    fam,
                    ChosenEffect {
                        effect: eff,
                        provider,
                        rule,
                        stacks,
                        score,
                        ambiguous: false,
                    },
                );
            }
            Some(old) => {
                if score > old.score {
                    *old = ChosenEffect {
                        effect: eff,
                        provider,
                        rule,
                        stacks,
                        score,
                        ambiguous: false,
                    };
                } else if score == old.score && provider != old.provider {
                    old.ambiguous = true;
                }
            }
        }
    }

    if let Some(atk) = chosen.get("attack") {
        if atk.rule.provider_only
            && atk
                .provider
                .as_ref()
                .map(|p| !p.is_actor(input.source_actor_hash))
                .unwrap_or(true)
        {
            issues.push("source_only_attack_variant".to_string());
        }
    }

    let mut active = Vec::new();
    for item in chosen.into_values() {
        if item.ambiguous {
            issues.push(format!("ambiguous_provider:{}", item.rule.family));
            continue;
        }
        let Some(provider) = item.provider else {
            issues.push(format!("missing_provider:{}", item.rule.family));
            continue;
        };
        if item.rule.provider_only && !provider.is_actor(input.source_actor_hash) {
            issues.push(format!("provider_only:{}", item.effect.buff_no));
            continue;
        }
        if item.rule.requires_weak && input.target_weak != Some(true) {
            if input.target_weak.is_none() {
                issues.push(format!("target_weak_unknown:{}", item.effect.buff_no));
            }
            continue;
        }
        active.push((item.effect, provider, item.rule, item.stacks));
    }

    let personal_baseline_known = input.personal_damage_bonus.is_some();
    if let Some(pdb) = input.personal_damage_bonus {
        if !pdb.is_finite() || pdb < 0.0 {
            bail!("invalid_personal_damage_bonus");
        }
    }

    let mut replaced = FxHashSet::default();
    for (eff, _, rule, _) in &active {
        if rule.replaces_personal_baseline {
            replaced.insert(eff.buff_no);
        }
    }

    let observed_personal = observed_personal_baseline(
        domain,
        &PersonalEvalContext {
            effects: input.effects,
            excluded_baseline_buff_nos: &replaced,
            source_actor_hash: input.source_actor_hash,
            target_actor_hash: input.target_actor_hash,
            target_attrs: input.target_attrs,
            source_attrs: input.source_attrs,
            target_weak: input.target_weak,
            current_kungfu: input.current_kungfu,
            encounter_school: fixed_school,
            game_data_manifest_sha256: input.game_data_manifest_sha256,
            schema_preset: input.schema_preset,
            raw_calcpoint_id: input.raw_calcpoint_id,
            raw_skill_id: input.raw_skill_id,
            damage_flags: input.damage_flags,
        },
    );
    issues.extend(observed_personal.issues.iter().cloned());

    let personal_damage_bonus = match input.personal_damage_bonus {
        Some(v) => v,
        None => {
            issues.push("personal_damage_bonus_unobserved".to_string());
            observed_personal.damage
        }
    };

    let mut pools: Vec<PoolBuild> = Vec::new();
    let mut resistance_items: Vec<(&ActiveEffect, &ProviderId, &SharedRule, f64)> = Vec::new();
    let mut attr_res_items: Vec<(&ActiveEffect, &ProviderId, &SharedRule, f64, bool)> = Vec::new();
    let mut defense_items: Vec<(&ActiveEffect, &ProviderId, &SharedRule, f64)> = Vec::new();
    let mut damage_items: Vec<(&ActiveEffect, &ProviderId, &SharedRule, f64)> = Vec::new();
    let mut attack_items: Vec<(&ActiveEffect, &ProviderId, &SharedRule, f64)> = Vec::new();
    let mut separate_items: Vec<(&ActiveEffect, &ProviderId, &SharedRule, f64)> = Vec::new();

    for (eff, provider, rule, stacks) in &active {
        let mut rate = rule.rate;
        if let Some(dot_rate) = rule.dot_rate_per_stack {
            rate = 0.0;
            let kind = calcpoint_type(domain, input.raw_calcpoint_id, input.schema_preset);
            if cond_eligible == Some(true) && kind == Some(2) {
                rate = dot_rate * (*stacks as f64);
                if let Some(cond_dot) = rule.dot_conditional_rate_per_stack {
                    let matches = if let Some(cur) = input.current_kungfu {
                        Some(rule.kungfu.contains(&cur))
                    } else {
                        fixed_school.map(|fs| rule.conditional_school_ids.contains(&fs.liupai_id))
                    };
                    if matches == Some(true) {
                        rate += cond_dot * (*stacks as f64);
                        if input.current_kungfu.is_none() {
                            issues.push(format!("conditional_extra_fixed_school:{}", eff.buff_no));
                        }
                    } else if matches.is_none() {
                        issues.push(format!("conditional_extra_not_applied:{}", eff.buff_no));
                    }
                }
            } else if cond_eligible == Some(true)
                && kind == Some(1)
                && input.raw_calcpoint_id == rule.special_calcpoint_id
            {
                if let Some(sp) = rule.special_rate_per_stack {
                    rate = sp * (*stacks as f64);
                }
            } else if cond_eligible.is_none() || kind.is_none() {
                issues.push(format!("jingshen_damage_condition_unknown:{}", eff.buff_no));
            }
        }

        if let Some(cond_rate) = rule.conditional_rate {
            let matches = if let Some(cur) = input.current_kungfu {
                Some(rule.kungfu.contains(&cur))
            } else {
                fixed_school.map(|fs| rule.conditional_school_ids.contains(&fs.liupai_id))
            };
            let eligibility = if cond_eligible.is_none()
                && fixed_school.is_some()
                && domain
                    .policy
                    .fixed_encounter_school
                    .unknown_hp_damage_type
                    .as_deref()
                    == Some("normal-damage-estimate")
            {
                Some(true)
            } else {
                cond_eligible
            };
            if matches == Some(true) && eligibility == Some(true) {
                rate += cond_rate;
                if input.current_kungfu.is_none() {
                    issues.push(format!("conditional_extra_fixed_school:{}", eff.buff_no));
                }
                if cond_eligible.is_none() {
                    issues.push(format!("conditional_extra_hp_type_estimate:{}", eff.buff_no));
                }
            } else if matches.is_none() || (matches == Some(true) && eligibility.is_none()) {
                issues.push(format!("conditional_extra_not_applied:{}", eff.buff_no));
            }
        }

        if let Some(attr_red) = rule.attribute_resistance_reduction {
            attr_res_items.push((eff, provider, rule, attr_red, false));
        }
        if let Some(attr_pen) = &rule.attribute_penetration {
            match school {
                None => issues.push("penetration_school_composition_unknown".to_string()),
                Some(sc) if sc.channel == attr_pen.channel => {
                    attr_res_items.push((eff, provider, rule, attr_pen.points, true));
                }
                _ => {}
            }
        }

        if rule.pool.as_deref() == Some("separate") {
            separate_items.push((eff, provider, rule, rate));
            continue;
        }
        if rule.pool.as_deref() == Some("damage") {
            if rate > 0.0 {
                damage_items.push((eff, provider, rule, rate));
            }
            continue;
        }
        if rule.family == "attack" {
            attack_items.push((eff, provider, rule, rate));
            continue;
        }
        if rule.resistance_per_stack.is_some() || rule.full_stack_resistance.is_some() {
            let mut red = rule.resistance_per_stack.unwrap_or(0.0) * (*stacks as f64);
            if Some(*stacks) == rule.max_stacks {
                red += rule.full_stack_resistance.unwrap_or(0.0);
            }
            if red != 0.0 {
                resistance_items.push((eff, provider, rule, red));
            }
        }
        if let Some(dps) = rule.defense_per_stack {
            defense_items.push((eff, provider, rule, dps * (*stacks as f64)));
        }
        if rate > 0.0 && !provider.is_actor(input.source_actor_hash) {
            pools.push(PoolBuild {
                id: rule.family.clone(),
                log_gain: rate.ln_1p(),
                credit_weight: 1.0,
                entries: vec![PoolBuildEntry {
                    provider_id: provider.clone(),
                    rule_id: eff.buff_no.to_string(),
                    name: rule.name.clone(),
                    weight: 1.0,
                }],
                attack_components: None,
            });
        }
    }

    // Separate damage pool
    if !separate_items.is_empty() || observed_personal.has_separate_entry {
        let ext: Vec<_> = separate_items
            .iter()
            .filter(|(_, p, _, _)| !p.is_actor(input.source_actor_hash))
            .collect();
        let ext_sum: f64 = ext.iter().map(|x| x.3).sum();
        let self_sum: f64 = separate_items
            .iter()
            .filter(|(_, p, _, _)| p.is_actor(input.source_actor_hash))
            .map(|x| x.3)
            .sum();
        let baseline = 1.0 + observed_personal.separate + self_sum;
        if baseline > 0.0 {
            if ext_sum > 0.0 {
                pools.push(PoolBuild {
                    id: "separate-damage".to_string(),
                    log_gain: (ext_sum / baseline).ln_1p(),
                    credit_weight: 1.0,
                    entries: ext
                        .iter()
                        .map(|(e, p, r, red)| PoolBuildEntry {
                            provider_id: (*p).clone(),
                            rule_id: e.buff_no.to_string(),
                            name: r.name.clone(),
                            weight: *red / ext_sum,
                        })
                        .collect(),
                    attack_components: None,
                });
            }
        } else {
            issues.push("personal_separate_baseline_nonpositive".to_string());
        }
    }

    // Shared Damage pool
    let ext_dmg: Vec<_> = damage_items
        .iter()
        .filter(|(_, p, _, _)| !p.is_actor(input.source_actor_hash))
        .collect();
    let ext_dmg_sum: f64 = ext_dmg.iter().map(|x| x.3).sum();
    let self_dmg_sum: f64 = damage_items
        .iter()
        .filter(|(_, p, _, _)| p.is_actor(input.source_actor_hash))
        .map(|x| x.3)
        .sum();
    if ext_dmg_sum > 0.0 {
        let baseline = 1.0 + personal_damage_bonus + self_dmg_sum;
        pools.push(PoolBuild {
            id: "damage".to_string(),
            log_gain: (ext_dmg_sum / baseline).ln_1p(),
            credit_weight: 1.0,
            entries: ext_dmg
                .iter()
                .map(|(e, p, r, red)| PoolBuildEntry {
                    provider_id: (*p).clone(),
                    rule_id: e.buff_no.to_string(),
                    name: r.name.clone(),
                    weight: *red / ext_dmg_sum,
                })
                .collect(),
            attack_components: None,
        });
    }

    // Channel-split Attack pool (v5: physical + attribute channels post-weighted by unnormalized attackWeight)
    let ext_atk: Vec<_> = attack_items
        .iter()
        .filter(|(_, p, _, _)| !p.is_actor(input.source_actor_hash))
        .collect();
    let ext_atk_sum: f64 = ext_atk.iter().map(|x| x.3).sum();
    if ext_atk_sum > 0.0 {
        match (attack_weight, school) {
            (Some(aw), Some(sc)) => {
                let self_atk_all: f64 = attack_items
                    .iter()
                    .filter(|(_, p, _, _)| p.is_actor(input.source_actor_hash))
                    .map(|x| x.3)
                    .sum();
                let ref_baseline = 1.0 + observed_personal.attack + self_atk_all;

                let mut credit_weight = 0.0;
                let mut comps: [AttackChannelComponent; 2] = [
                    AttackChannelComponent {
                        log_gain: 0.0,
                        other_log_gain: 0.0,
                        share: aw.physical,
                        credited_damage: 0.0,
                    },
                    AttackChannelComponent {
                        log_gain: 0.0,
                        other_log_gain: 0.0,
                        share: aw.attribute,
                        credited_damage: 0.0,
                    },
                ];

                for (ci, ch_name) in ["physical", "attribute"].iter().enumerate() {
                    let ch_ext: f64 = ext_atk
                        .iter()
                        .filter(|(_, _, r, _)| r.attack_channels.iter().any(|c| c == ch_name))
                        .map(|x| x.3)
                        .sum();
                    let ch_self: f64 = attack_items
                        .iter()
                        .filter(|(_, p, r, _)| {
                            p.is_actor(input.source_actor_hash)
                                && r.attack_channels.iter().any(|c| c == ch_name)
                        })
                        .map(|x| x.3)
                        .sum();
                    let attr_ch = if *ch_name == "physical" {
                        "physical"
                    } else {
                        sc.channel.as_str()
                    };
                    let pers_base = full_channel_index(attr_ch)
                        .map(|idx| observed_personal.attack_by_channel[idx])
                        .unwrap_or(0.0);
                    let ch_baseline = 1.0 + pers_base + ch_self;
                    comps[ci].log_gain = if ch_ext > 0.0 {
                        (ch_ext / ch_baseline).ln_1p()
                    } else {
                        0.0
                    };
                    credit_weight += (ch_ext / ext_atk_sum) * comps[ci].share;
                }

                pools.push(PoolBuild {
                    id: "attack".to_string(),
                    log_gain: (ext_atk_sum / ref_baseline).ln_1p(),
                    credit_weight,
                    entries: ext_atk
                        .iter()
                        .map(|(e, p, r, red)| PoolBuildEntry {
                            provider_id: (*p).clone(),
                            rule_id: e.buff_no.to_string(),
                            name: r.name.clone(),
                            weight: *red / ext_atk_sum,
                        })
                        .collect(),
                    attack_components: Some(comps),
                });
            }
            _ => issues.push("attack_school_composition_unknown".to_string()),
        }
    }

    // Physical Resistance pool
    let ext_res: Vec<_> = resistance_items
        .iter()
        .filter(|(_, p, _, _)| !p.is_actor(input.source_actor_hash))
        .collect();
    if !ext_res.is_empty() {
        match (composition, input.target_attrs.base_resistance) {
            (None, _) => issues.push("penetration_school_composition_unknown".to_string()),
            (_, None) => issues.push("missing_base_resistance".to_string()),
            (Some(comp), Some(base_res)) => {
                let all: f64 = resistance_items.iter().map(|x| x.3).sum();
                let ext: f64 = ext_res.iter().map(|x| x.3).sum();
                let signal = base_res
                    - all
                    - domain.active_baseline.physical_penetration
                    - observed_personal.penetration[0];
                if let (Some(m_with), Some(m_without)) = (
                    physical_resistance_multiplier(signal),
                    physical_resistance_multiplier(signal + ext),
                ) {
                    let mult = m_with / m_without;
                    pools.push(PoolBuild {
                        id: "resistance".to_string(),
                        log_gain: mult.ln(),
                        credit_weight: comp.physical,
                        entries: ext_res
                            .iter()
                            .map(|(e, p, r, red)| PoolBuildEntry {
                                provider_id: (*p).clone(),
                                rule_id: e.buff_no.to_string(),
                                name: r.name.clone(),
                                weight: *red / ext,
                            })
                            .collect(),
                        attack_components: None,
                    });
                }
            }
        }
    }

    // Defense pool
    let ext_def: Vec<_> = defense_items
        .iter()
        .filter(|(_, p, _, _)| !p.is_actor(input.source_actor_hash))
        .collect();
    if !ext_def.is_empty() {
        let all: f64 = defense_items.iter().map(|x| x.3).sum();
        let ext: f64 = ext_def.iter().map(|x| x.3).sum();
        match input.target_attrs.base_defense.and_then(|d| {
            defense_multiplier(d, all, ext, domain.policy.defense_damage_gain_per_point)
        }) {
            Some(mult) => {
                pools.push(PoolBuild {
                    id: "defense".to_string(),
                    log_gain: mult.ln(),
                    credit_weight: 1.0,
                    entries: ext_def
                        .iter()
                        .map(|(e, p, r, red)| PoolBuildEntry {
                            provider_id: (*p).clone(),
                            rule_id: e.buff_no.to_string(),
                            name: r.name.clone(),
                            weight: *red / ext,
                        })
                        .collect(),
                    attack_components: None,
                });
            }
            None => issues.push("missing_or_invalid_base_defense".to_string()),
        }
    }

    // Attribute Resistance pool
    let ext_attr: Vec<_> = attr_res_items
        .iter()
        .filter(|(_, p, _, _, _)| !p.is_actor(input.source_actor_hash))
        .collect();
    if !ext_attr.is_empty() {
        match (composition, school) {
            (None, _) => issues.push("penetration_school_composition_unknown".to_string()),
            (_, None) => issues.push("juren_school_channel_unknown".to_string()),
            (Some(comp), Some(sc)) => {
                let ch = sc.channel.as_str();
                match input.target_attrs.attr_res(ch) {
                    None => {
                        for x in &ext_attr {
                            issues.push(format!("missing_attribute_resistance:{}", x.0.buff_no));
                        }
                    }
                    Some(v) => {
                        let ext_sum: f64 = ext_attr.iter().map(|x| x.3).sum();
                        let synthetic_all: f64 =
                            attr_res_items.iter().filter(|x| x.4).map(|x| x.3).sum();
                        let pers_pen = full_channel_index(ch)
                            .map(|idx| observed_personal.penetration[idx])
                            .unwrap_or(0.0);
                        let signal = v
                            - domain.active_baseline.attribute_penetration
                            - pers_pen
                            - synthetic_all;
                        if let (Some(m_with), Some(m_without)) = (
                            physical_resistance_multiplier(signal),
                            physical_resistance_multiplier(signal + ext_sum),
                        ) {
                            let mult = m_with / m_without;
                            pools.push(PoolBuild {
                                id: "attribute-resistance".to_string(),
                                log_gain: mult.ln(),
                                credit_weight: comp.attribute,
                                entries: ext_attr
                                    .iter()
                                    .map(|(e, p, r, red, _)| PoolBuildEntry {
                                        provider_id: (*p).clone(),
                                        rule_id: e.buff_no.to_string(),
                                        name: r.name.clone(),
                                        weight: *red / ext_sum,
                                    })
                                    .collect(),
                                attack_components: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // Cross-pool allocation
    let total_log_gain: f64 = pools.iter().map(|p| p.log_gain).sum();
    let unweighted_gain = input.amount * (-(-total_log_gain).exp_m1());

    let mut pool_summaries = Vec::with_capacity(pools.len());
    let mut credit = Vec::new();
    let mut total_gain = 0.0;

    for (idx, mut p) in pools.into_iter().enumerate() {
        let credited_pool = if p.id == "attack" {
            let other_log_gain = total_log_gain - p.log_gain;
            let mut ch_total = 0.0;
            if let Some(comps) = p.attack_components.as_mut() {
                for c in comps.iter_mut() {
                    let joint = other_log_gain + c.log_gain;
                    c.other_log_gain = other_log_gain;
                    let unw = if joint != 0.0 {
                        input.amount * (-(-joint).exp_m1()) * c.log_gain / joint
                    } else {
                        0.0
                    };
                    c.credited_damage = unw * c.share;
                    ch_total += c.credited_damage;
                }
            }
            let _ = idx;
            ch_total
        } else if total_log_gain != 0.0 {
            unweighted_gain * (p.log_gain / total_log_gain) * p.credit_weight
        } else {
            0.0
        };

        total_gain += credited_pool;
        for e in p.entries {
            credit.push(CreditEntry {
                provider_id: e.provider_id,
                beneficiary_id: input.source_actor_hash,
                rule_id: e.rule_id,
                name: e.name,
                pool_id: p.id.clone(),
                weight: e.weight,
                credited_damage: credited_pool * e.weight,
            });
        }
        pool_summaries.push(PoolSummary {
            id: p.id,
            effective_multiplier: p.log_gain.exp(),
            log_gain: p.log_gain,
            credit_weight: p.credit_weight,
            credited_damage: credited_pool,
            attack_components: p.attack_components,
        });
    }

    let credited_sum: f64 = credit.iter().map(|c| c.credited_damage).sum();
    let conservation_error = credited_sum - total_gain;
    if !total_gain.is_finite()
        || total_gain < 0.0
        || total_gain > input.amount + 1e-9 * input.amount.max(1.0)
        || credit
            .iter()
            .any(|c| !c.credited_damage.is_finite() || c.credited_damage < 0.0)
        || conservation_error.abs() > 1e-9 * input.amount.max(1.0)
    {
        bail!("invalid_simple_allocation (conservation_error={conservation_error})");
    }

    // Deduplicate issues preserving order
    let mut seen_issues = FxHashSet::default();
    issues.retain(|x| seen_issues.insert(x.clone()));

    Ok(HitCreditResult {
        gain: total_gain,
        unweighted_gain,
        conservation_error,
        credit,
        pools: pool_summaries,
        issues,
        personal_baseline_known,
        observed_personal_entries: observed_personal.entry_count,
    })
}

#[derive(Debug, Clone)]
pub struct RecordedCreditResult {
    pub amount: f64,
    pub gain: f64,
    pub unweighted_gain: f64,
    pub credit: Vec<CreditEntry>,
}

/// Exact port of `resources/modules/domain/recorded-credit.cjs` (`recordedComponentCredit`).
pub fn recorded_component_credit(
    origin_amount: f64,
    origin: &HitCreditResult,
    ratio: f64,
    source_actor_hash: ActorId,
    provider_actor_hash: Option<ActorId>,
    recorded_rate: f64,
    rule_id: &str,
) -> Result<RecordedCreditResult> {
    if !origin_amount.is_finite()
        || origin_amount < 0.0
        || !ratio.is_finite()
        || ratio <= 0.0
        || !recorded_rate.is_finite()
        || recorded_rate < 0.0
        || (recorded_rate > 0.0 && provider_actor_hash.is_none())
    {
        bail!("invalid_recorded_component");
    }

    let raw_l: f64 = origin.pools.iter().map(|p| p.effective_multiplier.ln()).sum();
    let base_origin_gain = if origin.unweighted_gain.is_finite() {
        origin.unweighted_gain
    } else {
        origin.gain
    };

    let b = match provider_actor_hash {
        Some(p) if p != source_actor_hash => recorded_rate.ln_1p(),
        _ => 0.0,
    };
    let total = raw_l + b;
    let amount = origin_amount * ratio * (1.0 + recorded_rate);
    let unweighted_gain = amount * (-(-total).exp_m1());
    let origin_scale = if total != 0.0 && base_origin_gain != 0.0 {
        unweighted_gain * raw_l / total / base_origin_gain
    } else {
        0.0
    };

    let attack_comps = origin
        .pools
        .iter()
        .find(|p| p.id == "attack")
        .and_then(|p| p.attack_components.as_ref());

    let mut credit: Vec<CreditEntry> = origin
        .credit
        .iter()
        .map(|c| {
            let credited_damage = if c.pool_id == "attack" {
                if let Some(comps) = attack_comps {
                    comps
                        .iter()
                        .map(|ch| {
                            let joint = ch.other_log_gain + ch.log_gain + b;
                            if joint != 0.0 {
                                amount * (-(-joint).exp_m1()) * ch.log_gain / joint
                                    * ch.share
                                    * c.weight
                            } else {
                                0.0
                            }
                        })
                        .sum()
                } else {
                    c.credited_damage * origin_scale
                }
            } else {
                c.credited_damage * origin_scale
            };
            CreditEntry {
                credited_damage,
                ..c.clone()
            }
        })
        .collect();

    if b > 0.0 {
        if let Some(prov) = provider_actor_hash {
            credit.push(CreditEntry {
                provider_id: ProviderId::Actor(prov),
                beneficiary_id: source_actor_hash,
                rule_id: rule_id.to_string(),
                name: "步乱".to_string(),
                pool_id: "recorded".to_string(),
                weight: 1.0,
                credited_damage: unweighted_gain * b / total,
            });
        }
    }

    let gain: f64 = credit.iter().map(|c| c.credited_damage).sum();
    if !gain.is_finite() || gain > amount + 1e-8 * amount.max(1.0) {
        bail!("recorded_allocation_not_conserved");
    }

    Ok(RecordedCreditResult {
        amount,
        gain,
        unweighted_gain,
        credit,
    })
}
