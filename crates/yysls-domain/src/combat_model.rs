//! Live `CombatModel` (encounter splitting, duration priority, Boss Qi exhaustion timer).
//!
//! Faithful Rust port of `resources/modules/domain/combat-model.cjs` and `resources/app/boss-qi.cjs`.

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use yysls_proto::msgpack_rpc::ActorStatisticRow;
use yysls_types::ActorId;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncounterClock {
    pub session_id: String,
    pub npc_no: i64,
    pub start_ms: i64,
    pub end_ms: Option<i64>,
    #[serde(default)]
    pub space_hash: Option<ActorId>,
}

#[derive(Debug, Clone)]
pub struct LiveEncounter {
    pub id: String,
    pub npc_no: i64,
    pub actors: FxHashMap<ActorId, ActorStatisticRow>,
    pub first_observed_ms: i64,
    pub last_observed_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub space_hash: Option<ActorId>,
    pub authoritative_seconds: Option<f64>,
    pub finalized: bool,
    pub estimated_start_ms: Option<i64>,
    pub saw_clean_start: bool,
    pub saw_damage_growth: bool,
    pub clock: Option<EncounterClock>,
    estimated_clock_end_ms: Cell<Option<i64>>,
}

impl LiveEncounter {
    pub fn duration_seconds(&self, now_ms: i64, is_live_healthy: bool) -> (Option<f64>, &'static str) {
        if let Some(sec) = self.authoritative_seconds {
            return (Some(sec), "server-end-summary");
        }
        let (start, basis) = if let Some(clk) = self.clock.as_ref() {
            (Some(clk.start_ms), "server-battle-state-received")
        } else if let Some(est) = self.estimated_start_ms {
            (Some(est), "local-statistic-start-estimate")
        } else if self.saw_clean_start {
            (Some(self.first_observed_ms), "local-clean-pull-start")
        } else {
            (None, "unavailable")
        };
        let Some(start_ms) = start else {
            return (None, "unavailable");
        };
        let fixed_end = self
            .clock
            .as_ref()
            .and_then(|c| c.end_ms)
            .or(self.ended_at_ms);
        let end = if let Some(e) = fixed_end {
            e
        } else {
            let mut e = self.last_observed_ms;
            if is_live_healthy && !self.finalized && now_ms >= e && now_ms - e <= 3500 {
                e = now_ms;
            }
            if !self.finalized {
                let high = match self.estimated_clock_end_ms.get() {
                    Some(prev) => e.max(prev),
                    None => e,
                };
                self.estimated_clock_end_ms.set(Some(high));
                e = high;
            } else if let Some(prev) = self.estimated_clock_end_ms.get() {
                e = e.max(prev);
            }
            e
        };
        let secs = ((end - start_ms).max(0) as f64) / 1000.0;
        (if secs > 0.0 { Some(secs) } else { None }, basis)
    }
}

#[derive(Default)]
pub struct CombatModel {
    session: Option<String>,
    pub current: Option<LiveEncounter>,
    pub history: Vec<LiveEncounter>,
    counter: u64,
    last_zero: Option<(i64, i64)>, // (npc_no, observed_ms)
}

/// Returns `true` when `live` appears to be a stale server carry-over copy of `prev`
/// (e.g., Boss 1's cumulative damage repeated under Boss 2's `npc_no`, or a post-wipe
/// heartbeat where teammates departed or regressed slightly while at least one actor's
/// damage still matches `prev`).
pub fn is_stale_carryover(
    prev: &FxHashMap<ActorId, ActorStatisticRow>,
    live: &[ActorStatisticRow],
) -> bool {
    let mut prev_total = 0.0_f64;
    let mut prev_positive_count = 0usize;
    for a in prev.values() {
        if a.damage.is_finite() && a.damage > 0.0 {
            prev_total += a.damage;
            prev_positive_count += 1;
        }
    }
    let live_total: f64 = live
        .iter()
        .filter(|a| a.damage.is_finite() && a.damage > 0.0)
        .map(|a| a.damage)
        .sum();
    if prev_total <= 0.0 || live_total <= 0.0 {
        return false;
    }

    let match_tol = if prev_positive_count == 1 { 1e-2 } else { 1.0 };
    let mut exact_matches = 0usize;
    let mut matched_prev_subset_total = 0.0_f64;
    for a in live {
        if !a.damage.is_finite() {
            return false;
        }
        if a.damage <= 0.0 {
            continue;
        }
        let Some(prev_row) = prev.get(&a.id_hash) else {
            return false;
        };
        let prev_dmg = prev_row.damage;
        if !prev_dmg.is_finite() || prev_dmg <= 0.0 {
            return false;
        }
        if a.damage > prev_dmg + 1.0 {
            return false;
        }
        matched_prev_subset_total += prev_dmg;
        if (a.damage - prev_dmg).abs() <= match_tol {
            exact_matches += 1;
        }
    }
    exact_matches > 0
        && matched_prev_subset_total.is_finite()
        && matched_prev_subset_total > 0.0
        && live_total >= matched_prev_subset_total * 0.99
}

fn actors_grew(
    existing: &FxHashMap<ActorId, ActorStatisticRow>,
    incoming: &[ActorStatisticRow],
) -> bool {
    incoming.iter().any(|a| {
        if !a.damage.is_finite() {
            return false;
        }
        let prev_dmg = existing
            .get(&a.id_hash)
            .map(|old| old.damage)
            .filter(|d| d.is_finite())
            .unwrap_or(0.0);
        a.damage > prev_dmg + 1e-6
    })
}

fn clock_matches(
    clk: &EncounterClock,
    session_id: &str,
    npc_no: i64,
    first_observed_ms: i64,
) -> bool {
    clk.session_id == session_id
        && clk.npc_no == npc_no
        && first_observed_ms >= clk.start_ms.saturating_sub(1000)
        && clk
            .end_ms
            .map(|e| e >= clk.start_ms && first_observed_ms <= e.saturating_add(2500))
            .unwrap_or(true)
}

impl CombatModel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_clock_ended(&mut self, end_ms: i64) {
        if let Some(fight) = self.current.as_mut() {
            if let Some(clk) = fight.clock.as_mut() {
                if clk.end_ms.is_none() {
                    clk.end_ms = Some(end_ms.max(clk.start_ms));
                }
            }
            if fight.ended_at_ms.is_none() {
                fight.ended_at_ms = Some(end_ms.max(fight.first_observed_ms));
            }
            fight.finalized = true;
        }
    }

    pub fn set_current_space_hash_if_none(&mut self, space: ActorId) {
        if let Some(fight) = self.current.as_mut() {
            if fight.space_hash.is_none() {
                fight.space_hash = Some(space);
            }
        }
    }

    pub fn attach_early_pull_clock(
        &mut self,
        mut clock: EncounterClock,
        space_hash: Option<ActorId>,
        obs_ms: i64,
        max_age_ms: i64,
    ) -> bool {
        let Some(c) = self.current.as_mut() else {
            return false;
        };
        if c.clock.is_some() || c.finalized || c.ended_at_ms.is_some() {
            return false;
        }
        let space_ok = c.space_hash.is_none() || space_hash.is_none() || c.space_hash == space_hash;
        if !space_ok {
            return false;
        }
        if max_age_ms < 0 || obs_ms.abs_diff(c.first_observed_ms) > max_age_ms as u64 {
            return false;
        }
        if clock.npc_no == 0 && c.npc_no != 0 {
            clock.npc_no = c.npc_no;
        }
        c.clock = Some(clock);
        c.saw_clean_start = true;
        if c.space_hash.is_none() {
            c.space_hash = space_hash;
        }
        true
    }

    pub fn ingest(
        &mut self,
        session_id: &str,
        npc_no: i64,
        time_cost_seconds: f64,
        observed_ms: i64,
        actors: &[ActorStatisticRow],
        clock: Option<EncounterClock>,
    ) {
        let total_damage: f64 = actors.iter().map(|a| a.damage).sum();
        if !total_damage.is_finite() || actors.iter().any(|a| !a.damage.is_finite()) {
            return;
        }

        if self.session.as_deref() != Some(session_id) {
            self.archive();
            self.session = Some(session_id.to_string());
            self.last_zero = None;
        }

        if let Some(c) = &self.current {
            let ended = c.finalized
                || c.ended_at_ms.is_some()
                || c.clock.as_ref().is_some_and(|prev| prev.end_ms.is_some());
            let stale_carryover = ended && is_stale_carryover(&c.actors, actors);
            let supplies_missing_tc_same_npc = c.npc_no == npc_no
                && time_cost_seconds.is_finite()
                && time_cost_seconds > 0.0
                && c.authoritative_seconds.is_none();
            if stale_carryover && !supplies_missing_tc_same_npc {
                return;
            }
            let regressed = actors.iter().any(|a| {
                c.actors
                    .get(&a.id_hash)
                    .map(|old| a.damage < old.damage)
                    .unwrap_or(false)
            });
            let cleared_to_zero =
                total_damage <= 0.0 && c.actors.values().any(|a| a.damage > 0.0);
            let fresh_clock_for_ended = ended
                && c.npc_no == npc_no
                && total_damage > 0.0
                && !stale_carryover
                && clock.as_ref().is_some_and(|clk| {
                    clk.end_ms.is_none()
                        && clock_matches(clk, session_id, npc_no, observed_ms)
                        && (c.ended_at_ms.is_some_and(|e| clk.start_ms > e)
                            || c.clock
                                .as_ref()
                                .is_some_and(|prev| clk.start_ms != prev.start_ms))
                });
            if !stale_carryover
                && (c.npc_no != npc_no || regressed || cleared_to_zero || fresh_clock_for_ended)
            {
                self.archive();
            }
        }

        if total_damage <= 0.0 || npc_no == 0 {
            self.last_zero = if npc_no != 0 {
                Some((npc_no, observed_ms))
            } else {
                None
            };
            return;
        }

        let is_new_encounter = self.current.is_none();
        if is_new_encounter {
            self.counter += 1;
            let clock_valid = clock
                .as_ref()
                .is_some_and(|clk| clock_matches(clk, session_id, npc_no, observed_ms));
            let saw_zero_same_npc = self.last_zero.is_some_and(|(z_npc, _)| z_npc == npc_no);
            let estimated_start_ms = self.last_zero.and_then(|(z_npc, z_ms)| {
                let delta = observed_ms - z_ms;
                (z_npc == npc_no && delta > 0 && delta <= 2500).then_some((z_ms + observed_ms) / 2)
            });
            let saw_clean_start = saw_zero_same_npc || clock_valid;
            self.last_zero = None;
            self.current = Some(LiveEncounter {
                id: format!("{session_id}:{}", self.counter),
                npc_no,
                actors: FxHashMap::default(),
                first_observed_ms: observed_ms,
                last_observed_ms: observed_ms,
                ended_at_ms: None,
                space_hash: if clock_valid {
                    clock.as_ref().and_then(|c| c.space_hash)
                } else {
                    None
                },
                authoritative_seconds: None,
                finalized: false,
                estimated_start_ms,
                saw_clean_start,
                saw_damage_growth: false,
                clock: None,
                estimated_clock_end_ms: Cell::new(None),
            });
        }

        let fight = self.current.as_mut().unwrap();
        let already_ended = fight.finalized
            || fight.ended_at_ms.is_some()
            || fight.clock.as_ref().is_some_and(|c| c.end_ms.is_some());
        if already_ended {
            // Once an encounter has ended (kill/wipe/map-exit), NEVER wipe `authoritative_seconds`,
            // NEVER un-finalize on trailing post-kill DoT ticks with `time_cost_seconds == 0`,
            // and NEVER advance `last_observed_ms` on stale carry-over heartbeats in the next map!
            let end_anchor = fight
                .clock
                .as_ref()
                .and_then(|c| c.end_ms)
                .or(fight.ended_at_ms);
            let within_settle_grace =
                end_anchor.is_none_or(|e| observed_ms <= e.saturating_add(2_500));
            let supplies_missing_tc = time_cost_seconds.is_finite()
                && time_cost_seconds > 0.0
                && fight.authoritative_seconds.is_none()
                && end_anchor.is_none_or(|e| observed_ms <= e.saturating_add(10_000));
            if within_settle_grace || supplies_missing_tc {
                if !is_new_encounter && actors_grew(&fight.actors, actors) {
                    fight.saw_damage_growth = true;
                }
                for a in actors {
                    fight.actors.insert(a.id_hash, a.clone());
                }
                if time_cost_seconds.is_finite() && time_cost_seconds > 0.0 {
                    fight.authoritative_seconds = Some(time_cost_seconds);
                }
            }
            return;
        }

        if !is_new_encounter && actors_grew(&fight.actors, actors) {
            fight.saw_damage_growth = true;
        }
        for a in actors {
            fight.actors.insert(a.id_hash, a.clone());
        }
        fight.last_observed_ms = observed_ms;

        if let Some(clk) = clock {
            if clock_matches(&clk, session_id, fight.npc_no, fight.first_observed_ms) {
                if fight.space_hash.is_none() {
                    fight.space_hash = clk.space_hash;
                }
                if clk.end_ms.is_some() {
                    fight.ended_at_ms = clk.end_ms;
                    fight.finalized = true;
                }
                fight.clock = Some(clk);
            }
        }

        if time_cost_seconds.is_finite() && time_cost_seconds > 0.0 {
            fight.authoritative_seconds = Some(time_cost_seconds);
            fight.ended_at_ms.get_or_insert(observed_ms);
            fight.finalized = true;
        }
    }

    pub fn archive(&mut self) {
        if let Some(cur) = self.current.take() {
            self.history.push(cur);
            if self.history.len() > 50 {
                let excess = self.history.len() - 50;
                self.history.drain(..excess);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExtensionBuffInstance {
    stacks: Option<u32>,
    observed_ms: i64,
}

/// Boss Qi exhaustion countdown tracker (`10000ms` base + `200ms/stack` for buff `200172` max 20 / `200173` max 10).
#[derive(Debug, Clone, Default)]
pub struct BossQiTracker {
    pub current_qi: Option<f64>,
    pub weak: bool,
    pub weak_started_ms: Option<i64>,
    pub extension_stacks: u32,
    extension_instances: FxHashMap<String, ExtensionBuffInstance>,
}

impl BossQiTracker {
    pub const BASE_WEAK_MS: i64 = 10_000;
    pub const EXTENSION_MS_PER_STACK: i64 = 200;

    fn reset_weak(&mut self) {
        self.weak = false;
        self.weak_started_ms = None;
        self.extension_stacks = 0;
        self.extension_instances.clear();
    }

    fn sync_extension_stacks(&mut self) {
        let Some(start) = self.weak.then_some(self.weak_started_ms).flatten() else {
            self.extension_stacks = 0;
            return;
        };
        let mut active = self
            .extension_instances
            .values()
            .filter(|inst| inst.observed_ms >= start);
        self.extension_stacks = match (active.next(), active.next()) {
            (Some(inst), None) => inst.stacks.unwrap_or(0),
            _ => 0,
        };
    }

    pub fn observe_qi(&mut self, current_qi: Option<f64>, weak: Option<bool>, now_ms: i64) {
        if current_qi.is_none_or(|v| !v.is_finite() || v < 0.0) {
            self.current_qi = None;
            self.reset_weak();
            return;
        }
        self.current_qi = current_qi;
        match weak {
            Some(true) => {
                if !self.weak {
                    self.weak = true;
                    self.weak_started_ms = Some(now_ms);
                    // Retain extension buffs that arrived in the exact same packet (`observed_ms == now_ms`)
                    // while discarding any stale pre-weak observations (`observed_ms < now_ms`).
                    self.extension_instances
                        .retain(|_, inst| inst.observed_ms == now_ms);
                    self.sync_extension_stacks();
                }
            }
            Some(false) | None => {
                self.reset_weak();
            }
        }
    }

    pub fn observe_extension_buff(&mut self, buff_no: u32, stacks: u32) {
        let key = buff_no.to_string();
        self.observe_extension_buff_instance(&key, buff_no, stacks);
    }

    pub fn observe_extension_buff_instance(
        &mut self,
        instance_key: &str,
        buff_no: u32,
        stacks: u32,
    ) {
        if !self.weak {
            return;
        }
        let observed_ms = self.weak_started_ms.unwrap_or(i64::MIN);
        self.observe_extension_buff_instance_at(instance_key, buff_no, stacks, observed_ms);
    }

    pub fn observe_extension_buff_instance_at(
        &mut self,
        instance_key: &str,
        buff_no: u32,
        stacks: u32,
        observed_ms: i64,
    ) {
        let max_stacks = match buff_no {
            200172 => 20,
            200173 => 10,
            _ => return,
        };
        let valid_stacks = (stacks > 0 && stacks <= max_stacks).then_some(stacks);
        self.extension_instances.insert(
            instance_key.to_string(),
            ExtensionBuffInstance {
                stacks: valid_stacks,
                observed_ms,
            },
        );
        self.sync_extension_stacks();
    }

    pub fn remove_extension_buff_instance(&mut self, instance_key: &str) {
        self.extension_instances.remove(instance_key);
        self.sync_extension_stacks();
    }

    pub fn clear_extension_buffs(&mut self) {
        self.extension_instances.clear();
        self.extension_stacks = 0;
    }

    pub fn remaining_weak_secs(&self, now_ms: i64) -> Option<(f64, f64)> {
        if !self.weak {
            return None;
        }
        let start = self.weak_started_ms?;
        if now_ms < start {
            return None;
        }
        let mut active = self
            .extension_instances
            .values()
            .filter(|inst| inst.observed_ms >= start && inst.observed_ms <= now_ms);
        let stacks = match (active.next(), active.next()) {
            (None, _) => 0,
            (Some(inst), None) => inst.stacks?,
            (Some(_), Some(_)) => return None,
        };
        let extra_ms = stacks as i64 * Self::EXTENSION_MS_PER_STACK;
        let rem_ms = start
            .saturating_add(Self::BASE_WEAK_MS)
            .saturating_add(extra_ms)
            .saturating_sub(now_ms);
        if rem_ms <= 0 {
            return None;
        }
        let rem_secs = ((rem_ms as f64) / 100.0).ceil() / 10.0;
        let extra_secs = (extra_ms as f64) / 1000.0;
        Some((rem_secs, extra_secs))
    }
}
