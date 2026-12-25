//! Statistic-jump residual gap reconciliation with LIFO late-hit retraction.
//!
//! Faithful Rust port of `resources/modules/domain/gap-reconstruction.cjs`.

use crate::hit_credit::{HitCreditInput, HitCreditResult, simple_hit_credit};
use crate::personal_baseline::{ActiveEffect, ActorAttributesSnapshot};
use crate::policy::{DomainContext, GameDataIdentity, LiupaiInfo};
use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Arc;
use yysls_types::ActorId;

#[derive(Debug, Clone)]
pub struct FrozenJumpSnapshot {
    pub game_data: GameDataIdentity,
    pub schema_preset: Option<usize>,
    pub uncertain_targets: FxHashSet<ActorId>,
    pub resynced: Option<FxHashSet<ActorId>>,
    pub effects: Arc<Vec<ActiveEffect>>,
    pub revisions: Arc<FxHashMap<ActorId, u64>>,
    pub attributes: Arc<FxHashMap<ActorId, ActorAttributesSnapshot>>,
    pub weak: Arc<FxHashMap<ActorId, Option<bool>>>,
}

impl FrozenJumpSnapshot {
    pub fn is_target_state_known(&self, target: ActorId) -> bool {
        !self.uncertain_targets.contains(&target)
            && self.resynced.as_ref().is_none_or(|r| r.contains(&target))
    }
}

#[derive(Debug, Clone)]
pub struct StatHistoryTick {
    pub t_ms: i64,
    pub transport_record_ordinal: Option<u64>,
    pub actors: FxHashMap<ActorId, f64>,
    pub jump: Arc<FrozenJumpSnapshot>,
}

#[derive(Debug, Clone)]
pub struct GapWindow {
    pub from_ms: Option<i64>,
    pub to_ms: i64,
    pub missing: f64,
    pub transport_record_ordinal: Option<u64>,
    pub jump: Arc<FrozenJumpSnapshot>,
    pub previous_jump: Option<Arc<FrozenJumpSnapshot>>,
}

#[inline]
pub fn at_or_before(
    hit_ordinal: Option<u64>,
    hit_ms: i64,
    tick_ordinal: Option<u64>,
    tick_ms: i64,
) -> bool {
    match (hit_ordinal, tick_ordinal) {
        (Some(ho), Some(to)) => ho <= to,
        _ => hit_ms <= tick_ms,
    }
}

/// Reconcile cumulative server damage residuals against captured per-hit totals.
/// Late-arriving hits retract the most recent unmatched gap windows LIFO.
pub fn compute_gap_windows(
    history: &[StatHistoryTick],
    actor_hits: &[(Option<u64>, i64, f64)], // (ordinal, timestamp_ms, amount)
    actor_id: ActorId,
) -> Vec<GapWindow> {
    let mut captured = 0.0_f64;
    let mut idx = 0usize;
    let mut residual = 0.0_f64;
    let mut previous: Option<&StatHistoryTick> = None;
    let mut windows: Vec<GapWindow> = Vec::new();

    for tick in history {
        while idx < actor_hits.len()
            && at_or_before(
                actor_hits[idx].0,
                actor_hits[idx].1,
                tick.transport_record_ordinal,
                tick.t_ms,
            )
        {
            captured += actor_hits[idx].2;
            idx += 1;
        }
        let Some(&server) = tick.actors.get(&actor_id) else {
            continue;
        };
        if !server.is_finite() {
            continue;
        }
        let next = (server - captured).max(0.0);
        let change = next - residual;
        if change > 1e-7 {
            windows.push(GapWindow {
                from_ms: previous.map(|p| p.t_ms),
                to_ms: tick.t_ms,
                missing: change,
                transport_record_ordinal: tick.transport_record_ordinal,
                jump: Arc::clone(&tick.jump),
                previous_jump: previous.map(|p| Arc::clone(&p.jump)),
            });
        } else if change < 0.0 {
            let mut retract = -change;
            while retract > 1e-7 && !windows.is_empty() {
                let last = windows.last_mut().unwrap();
                let take = last.missing.min(retract);
                last.missing -= take;
                retract -= take;
                if last.missing < 1e-7 {
                    windows.pop();
                }
            }
        }
        let prev_server = previous.and_then(|p| p.actors.get(&actor_id).copied());
        if previous.is_none() || prev_server != Some(server) {
            previous = Some(tick);
        }
        residual = next;
    }

    windows.retain(|w| w.missing > 0.01);
    windows
}

type EffectSignatureTuple<'a> = (
    ActorId,
    &'a str,
    u32,
    Option<ActorId>,
    i64,
    i64,
    bool,
    Option<bool>,
    Option<&'a [ActorId]>,
);

fn relevant_effect_signature<'a>(
    effects: &'a [ActiveEffect],
    source_actor_hash: ActorId,
    target_actor_hash: Option<ActorId>,
) -> Vec<EffectSignatureTuple<'a>> {
    let mut sig: Vec<EffectSignatureTuple<'a>> = effects
        .iter()
        .filter(|e| {
            e.target_actor_hash == source_actor_hash
                || target_actor_hash == Some(e.target_actor_hash)
        })
        .map(|e| {
            (
                e.target_actor_hash,
                e.buff_instance_hash.as_str(),
                e.buff_no,
                e.source_actor_hash,
                e.charge_level,
                e.level,
                e.ambiguous_stack_owner,
                e.resource_change_success,
                e.chain_providers.as_deref(),
            )
        })
        .collect();
    sig.sort_unstable();
    sig
}

pub fn reconstruct_gap_jump(
    domain: &DomainContext,
    window: &GapWindow,
    source_actor_hash: ActorId,
    target_actor_hash: Option<ActorId>,
    missing_amount: f64,
    encounter_school: Option<&LiupaiInfo>,
) -> Result<(HitCreditResult, bool)> {
    let relevant: Vec<ActiveEffect> = window
        .jump
        .effects
        .iter()
        .filter(|e| {
            e.target_actor_hash == source_actor_hash
                || target_actor_hash == Some(e.target_actor_hash)
        })
        .cloned()
        .collect();

    let buff_changed = if let Some(prev) = &window.previous_jump {
        let rev_diff = prev.revisions.get(&source_actor_hash).copied().unwrap_or(0)
            != window
                .jump
                .revisions
                .get(&source_actor_hash)
                .copied()
                .unwrap_or(0)
            || target_actor_hash
                .map(|t| {
                    prev.revisions.get(&t).copied().unwrap_or(0)
                        != window.jump.revisions.get(&t).copied().unwrap_or(0)
                })
                .unwrap_or(false);
        rev_diff
            || relevant_effect_signature(
                prev.effects.as_slice(),
                source_actor_hash,
                target_actor_hash,
            ) != relevant_effect_signature(
                window.jump.effects.as_slice(),
                source_actor_hash,
                target_actor_hash,
            )
    } else {
        false
    };

    let default_attrs = ActorAttributesSnapshot::default();
    let source_attrs = window
        .jump
        .attributes
        .get(&source_actor_hash)
        .unwrap_or(&default_attrs);
    let target_attrs = target_actor_hash
        .and_then(|t| window.jump.attributes.get(&t))
        .unwrap_or(&default_attrs);
    let target_weak = target_actor_hash
        .and_then(|t| window.jump.weak.get(&t).copied())
        .flatten();

    let target_state_known = match target_actor_hash {
        Some(t) => window.jump.is_target_state_known(t),
        None => window.jump.resynced.is_none() && window.jump.uncertain_targets.is_empty(),
    };

    let mut res = simple_hit_credit(
        domain,
        &HitCreditInput {
            amount: missing_amount,
            source_actor_hash,
            target_actor_hash,
            effects: &relevant,
            source_attrs,
            target_attrs,
            target_weak,
            current_kungfu: None,
            encounter_school,
            game_data: &window.jump.game_data,
            schema_preset: window.jump.schema_preset,
            raw_calcpoint_id: None,
            raw_skill_id: None,
            damage_flags: None,
            personal_damage_bonus: None,
            conditional_damage_eligible: None,
            target_state_known,
        },
    )?;

    if buff_changed {
        res.issues
            .push("buff_changed_in_statistic_interval".to_string());
    }
    Ok((res, buff_changed))
}
