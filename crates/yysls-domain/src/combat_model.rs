//! Live `CombatModel` (encounter splitting, duration priority, Boss Qi exhaustion timer).
//!
//! Faithful Rust port of `resources/modules/domain/combat-model.cjs` and `resources/app/boss-qi.cjs`.

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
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
    pub clock: Option<EncounterClock>,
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
    had_prior_reset: bool,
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

    pub fn ingest(
        &mut self,
        session_id: &str,
        npc_no: i64,
        time_cost_seconds: f64,
        observed_ms: i64,
        actors: &[ActorStatisticRow],
        clock: Option<EncounterClock>,
    ) {
        if self.session.as_deref() != Some(session_id) {
            self.archive();
            self.session = Some(session_id.to_string());
            self.last_zero = None;
            self.had_prior_reset = false;
        }

        let total_damage: f64 = actors.iter().map(|a| a.damage).sum();
        if let Some(c) = &self.current {
            let regressed = actors.iter().any(|a| {
                c.actors
                    .get(&a.id_hash)
                    .map(|old| a.damage < old.damage)
                    .unwrap_or(false)
            });
            let cleared_to_zero =
                total_damage <= 0.0 && c.actors.values().any(|a| a.damage > 0.0);
            let ended = c.finalized
                || c.ended_at_ms.is_some()
                || c.clock.as_ref().is_some_and(|prev| prev.end_ms.is_some());
            let fresh_clock_for_ended = ended
                && c.npc_no == npc_no
                && total_damage > 0.0
                && clock.as_ref().is_some_and(|clk| {
                    clk.end_ms.is_none()
                        && clock_matches(clk, session_id, npc_no, observed_ms)
                        && (c.ended_at_ms.is_some_and(|e| clk.start_ms > e)
                            || c.clock
                                .as_ref()
                                .is_some_and(|prev| clk.start_ms != prev.start_ms))
                });
            if c.npc_no != npc_no || regressed || cleared_to_zero || fresh_clock_for_ended {
                self.archive();
                self.had_prior_reset = true;
            }
        }

        if total_damage <= 0.0 || npc_no == 0 {
            self.last_zero = if npc_no != 0 {
                Some((npc_no, observed_ms))
            } else {
                None
            };
            self.had_prior_reset = true;
            return;
        }

        if self.current.is_none() {
            self.counter += 1;
            let clock_valid = clock
                .as_ref()
                .is_some_and(|clk| clock_matches(clk, session_id, npc_no, observed_ms));
            let saw_zero_same_npc = self.last_zero.is_some_and(|(z_npc, _)| z_npc == npc_no);
            let estimated_start_ms = self.last_zero.and_then(|(z_npc, z_ms)| {
                let delta = observed_ms - z_ms;
                (z_npc == npc_no && delta > 0 && delta <= 2500).then_some((z_ms + observed_ms) / 2)
            });
            let saw_clean_start =
                saw_zero_same_npc || self.had_prior_reset || clock_valid;
            self.last_zero = None;
            self.had_prior_reset = false;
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
                clock: None,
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
                for a in actors {
                    fight.actors.insert(a.id_hash, a.clone());
                }
                if time_cost_seconds.is_finite() && time_cost_seconds > 0.0 {
                    fight.authoritative_seconds = Some(time_cost_seconds);
                }
            }
            return;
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
            self.had_prior_reset = true;
        }
    }
}

/// Boss Qi exhaustion countdown tracker (`10000ms` base + `200ms/stack` for buff `200172` max 20 / `200173` max 10).
#[derive(Debug, Clone, Default)]
pub struct BossQiTracker {
    pub current_qi: Option<f64>,
    pub weak: bool,
    pub weak_started_ms: Option<i64>,
    pub extension_stacks: u32,
    extension_instances: FxHashMap<String, u32>,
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
        self.extension_stacks = if self.extension_instances.len() == 1 {
            *self.extension_instances.values().next().unwrap()
        } else {
            0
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
                    self.extension_stacks = 0;
                    self.extension_instances.clear();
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
        let max_stacks = match buff_no {
            200172 => 20,
            200173 => 10,
            _ => return,
        };
        let clamped = stacks.min(max_stacks);
        self.extension_instances
            .insert(instance_key.to_string(), clamped);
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
        if !self.weak || self.extension_instances.len() > 1 {
            return None;
        }
        let start = self.weak_started_ms?;
        if now_ms < start {
            return None;
        }
        let extra_ms = self.extension_stacks as i64 * Self::EXTENSION_MS_PER_STACK;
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
