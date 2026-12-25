pub mod combat_model;
pub mod gap_reconstruction;
pub mod hit_credit;
pub mod personal_baseline;
pub mod policy;
pub mod resistance;
pub mod rdps_stream;

pub use combat_model::is_stale_carryover;
pub use policy::{DomainContext, GameDataIdentity, RdpsRuleSet};
pub use rdps_stream::SimpleRdpsStream;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hit_credit::{HitCreditInput, ProviderId, recorded_component_credit, simple_hit_credit};
    use crate::personal_baseline::{ActiveEffect, ActorAttributesSnapshot};
    use crate::policy::DomainContext;
    use crate::rdps_stream::SimpleRdpsStream;
    use crate::resistance::physical_resistance_multiplier;
    use std::sync::Arc;
    use yysls_proto::msgpack_rpc::{ActorStatisticRow, DamageHitEvent};
    use yysls_proto::streams::{
        AttributeEvent, BuffEvent, EncounterEvent, EncounterIdentityContext, NpcIdentityRow,
    };
    use yysls_types::ActorId;

    fn load_domain() -> Arc<DomainContext> {
        let dir = yysls_config::resolve_resources_dir().unwrap();
        Arc::new(DomainContext::load(&dir).unwrap())
    }

    #[test]
    fn loads_full_domain_context_with_verified_hashes() {
        let domain = load_domain();
        assert_eq!(domain.policy.id, "yysls-cn-simple-rdps-20261108-v48");
        assert!(domain.rules_by_id.len() >= 25);
        assert!(domain.personal_buff_ids.len() >= 150);
        assert_eq!(domain.active_baseline.physical_penetration, 63.78);
        assert_eq!(domain.active_baseline.attribute_penetration, 30.0);
        // Verify unnormalized Wind (破竹风 = 5) attack weights preserved exactly
        let wind = &domain.attack_weights[&5];
        assert_eq!(wind.physical, 0.78);
        assert_eq!(wind.attribute, 0.27);
    }

    #[test]
    fn physical_resistance_piecewise_matches_upstream() {
        assert!((physical_resistance_multiplier(-20.0).unwrap() - 1.1).abs() < 1e-12);
        assert!((physical_resistance_multiplier(0.0).unwrap() - 1.0).abs() < 1e-12);
        assert!((physical_resistance_multiplier(50.0).unwrap() - 0.5).abs() < 1e-12);
        assert!((physical_resistance_multiplier(75.0).unwrap() - 0.25).abs() < 1e-12);
        assert!((physical_resistance_multiplier(100.0).unwrap() - 0.20).abs() < 1e-12);
    }

    #[test]
    fn channel_split_attack_pool_preserves_unnormalized_wind_weights() {
        let domain = load_domain();
        let dps = ActorId(0x1111_0000_0000_0001);
        let healer = ActorId(0x2222_0000_0000_0002);
        let boss = ActorId(0x9999_0000_0000_0009);
        let wind_school = domain.liupai_by_id.get(&5).unwrap(); // 破竹·风 (0.78 + 0.27 = 1.05!)

        // Shuogu 200228 (+12% attack on both physical and attribute channels)
        let effects = vec![ActiveEffect {
            buff_no: 200228,
            level: 1,
            charge_level: 1,
            buff_instance_hash: "inst1".to_string(),
            target_actor_hash: dps,
            source_actor_hash: Some(healer),
            ambiguous_stack_owner: false,
            resource_change_success: None,
            chain_providers: None,
            stack_parts: None,
        }];
        let attrs = ActorAttributesSnapshot::default();
        let res = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &effects,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(wind_school),
                game_data: &GameDataIdentity::LegacyUnversioned,
                schema_preset: Some(10487),
                raw_calcpoint_id: None,
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: Some(true),
                target_state_known: true,
            },
        )
        .unwrap();

        // Expected: each channel has L = ln(1.12), unweighted gain = 10000 * (1 - 1/1.12) = 1071.4285714...
        // Total attack credit = unweighted * (0.78 + 0.27) = 1125.0!
        let expected = 10000.0 * (1.0 - 1.0 / 1.12) * (0.78 + 0.27);
        assert!((res.gain - expected).abs() < 1e-9, "got {} expected {}", res.gain, expected);
        assert!(res.conservation_error.abs() < 1e-9);
        assert_eq!(res.credit[0].provider_id, ProviderId::Actor(healer));
    }

    #[test]
    fn hd_game_data_override_changes_duanshi_defense_per_stack() {
        let domain = load_domain();
        let legacy = domain
            .resolve_shared_rule(10245461, &GameDataIdentity::LegacyUnversioned)
            .unwrap();
        let hd_20261212 = domain
            .resolve_shared_rule(
                10245461,
                &GameDataIdentity::Manifest(
                    "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2".to_string(),
                ),
            )
            .unwrap();
        let unknown = domain.resolve_shared_rule(10245461, &GameDataIdentity::ExplicitUnknown);
        assert_eq!(legacy.defense_per_stack, Some(0.05));
        assert_eq!(hd_20261212.defense_per_stack, Some(0.10));
        assert!(unknown.is_none());
    }

    #[test]
    fn recorded_component_credit_conserves_joint_buluan_allocation() {
        let domain = load_domain();
        let dps = ActorId(1);
        let sup_lin = ActorId(2);
        let sup_buluan = ActorId(3);
        let boss = ActorId(9);
        let attrs = ActorAttributesSnapshot::default();
        let effects = vec![ActiveEffect {
            buff_no: 1058032, // 增伤·霖 +24%
            level: 1,
            charge_level: 1,
            buff_instance_hash: "lin".to_string(),
            target_actor_hash: dps,
            source_actor_hash: Some(sup_lin),
            ambiguous_stack_owner: false,
            resource_change_success: None,
            chain_providers: None,
            stack_parts: None,
        }];
        let origin = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 1000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &effects,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: None,
                game_data: &GameDataIdentity::LegacyUnversioned,
                schema_preset: None,
                raw_calcpoint_id: None,
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: Some(true),
                target_state_known: true,
            },
        )
        .unwrap();

        let rec = recorded_component_credit(1000.0, &origin, 0.30, dps, Some(sup_buluan), 0.20, "221004").unwrap();
        assert!((rec.amount - 360.0).abs() < 1e-9);
        let sum: f64 = rec.credit.iter().map(|c| c.credited_damage).sum();
        assert!((sum - rec.gain).abs() < 1e-9);
        assert_eq!(rec.credit.len(), 2);
    }

    #[test]
    fn rdps_stream_end_to_end_conservation_with_xueji_and_gap_reconstruction() {
        let domain = load_domain();
        let mut stream = SimpleRdpsStream::new(domain, None);
        let dps = ActorId(0xaaaa_0000_0000_0001);
        let healer = ActorId(0xbbbb_0000_0000_0002);
        let boss = ActorId(0xcccc_0000_0000_0009);
        let space = ActorId(0xdddd_0000_0000_0001);

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(250),
            dungeon_game_id: Some(572),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800004),
                custom_value_id: Some(228000042),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        // Encounter starts
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx.clone(),
            },
            "2026-12-23T08:00:00.000Z",
            1_000_000,
        );

        // Initial boss W_DEF = 1000
        stream.observe_attribute(&AttributeEvent {
            target_actor_hash: Some(boss),
            target_class: Some("Npc".to_string()),
            attribute: Some("W_DEF".to_string()),
            initial: true,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(1000.0),
            reason: None,
        });

        // Healer applies 增伤·霖 (1058032) & Blood Sacrifice (1870156) with resourceChangeSuccess = true
        stream.observe_buff(
            &BuffEvent {
                kind: "apply_candidate".to_string(),
                raw_operation: Some(11),
                target_actor_hash: Some(dps),
                target_class: Some("Avatar".to_string()),
                initial: false,
                bag: Some("ac_buffs".to_string()),
                buff_instance_hash: Some("b1".to_string()),
                buff_no: Some(1058032),
                level: Some(1),
                charge_level: Some(1),
                duration: Some(150.0),
                duration_seconds: Some(15.0),
                raw_start_timestamp: Some(100.0),
                start_timestamp_seconds: None,
                start_ts_changed: None,
                skill_id: None,
                complete_fields: false,
                source_actor_hash: Some(healer),
                source_changed: false,
                resource_change_remaining: None,
                resource_change_success: None,
            },
            1_000_100,
        );
        stream.observe_buff(
            &BuffEvent {
                kind: "apply_candidate".to_string(),
                raw_operation: Some(11),
                target_actor_hash: Some(dps),
                target_class: Some("Avatar".to_string()),
                initial: false,
                bag: Some("ac_buffs".to_string()),
                buff_instance_hash: Some("b2".to_string()),
                buff_no: Some(1870156),
                level: Some(1),
                charge_level: Some(1),
                duration: Some(100.0),
                duration_seconds: Some(10.0),
                raw_start_timestamp: Some(101.0),
                start_timestamp_seconds: None,
                start_ts_changed: None,
                skill_id: None,
                complete_fields: false,
                source_actor_hash: Some(dps),
                source_changed: false,
                resource_change_remaining: Some(0.0),
                resource_change_success: Some(true),
            },
            1_000_200,
        );

        // Statistic tick 0 (baseline before gap)
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 0.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 5000.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-23T08:00:00.500Z",
            1_000_500,
            Some(10),
        );

        // Captured hit: 10000 damage
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_001_000,
            Some(20),
        );

        // Statistic tick 1: server reports 15000 (10000 captured + 5000 gap!)
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 15000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 10000.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-23T08:00:01.500Z",
            1_001_500,
            Some(30),
        );

        let snap = stream.snapshot();
        assert_eq!(snap.status, "estimated");
        assert_eq!(snap.difficulty, "challenge");
        assert!(snap.given_taken_error.abs() < 1e-9);

        let dps_row = snap.actors.iter().find(|a| a.id == dps).unwrap();
        assert!((dps_row.observed_damage - 10000.0).abs() < 1e-6);
        assert!((dps_row.reconstructed_damage - 5000.0).abs() < 1e-6);
        assert!(dps_row.external_gain > 0.0);

        let healer_row = snap.actors.iter().find(|a| a.id == healer).unwrap();
        assert!(healer_row.external_given > 0.0);
        assert!(healer_row.reconstructed_given > 0.0);

        let xueji = snap.mechanics.iter().find(|m| m.id == "mechanic:xueji").unwrap();
        assert!(xueji.external_given > 0.0);

        // Regression test: BossBattleState(false) closes the encounter, followed 200ms later by
        // the server's final settlement StatisticRpc. `has_encounter_for(149)` MUST stay true so
        // callers do not wipe accumulated rDPS with an empty fallback encounter!
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: false,
                initial: false,
                previous_active: Some(true),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-23T08:00:02.000Z",
            1_002_000,
        );
        assert!(!stream.has_active_encounter());
        assert!(stream.has_encounter_for(149));
        assert!(!stream.has_encounter_for(77));

        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 15500.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 10500.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-23T08:00:02.200Z",
            1_002_200,
            Some(40),
        );
        let post_snap = stream.snapshot();
        assert_eq!(post_snap.status, "estimated");
        let post_dps = post_snap.actors.iter().find(|a| a.id == dps).unwrap();
        let post_healer = post_snap.actors.iter().find(|a| a.id == healer).unwrap();
        assert!(post_dps.external_gain > 0.0);
        assert!(post_healer.external_given > 0.0);
    }

    #[test]
    fn resolves_guan_chao_ke_136_and_zhen_yue_race_display_names() {
        let domain = load_domain();
        let boss = ActorId(0x225f_5aae_d121_a444);
        let ctx_136 = EncounterIdentityContext {
            space_hash: ActorId(0x3f81_a3bc_caf2_2434),
            dungeon_sid: Some(207),
            dungeon_game_id: Some(490),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(75000180),
                custom_value_id: None,
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let resolved = domain
            .resolve_display_identity(
                &ctx_136,
                136,
                Some("34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2"),
            )
            .expect("npcNo 136 观潮客 should resolve");
        assert_eq!(resolved.boss_name, "观潮客（普通模式）");
        assert_eq!(resolved.boss_actor_hash, boss);
        assert_eq!(domain.display_name_by_npc_no(136).as_deref(), Some("观潮客"));
        assert_eq!(domain.display_name_by_npc_no(152).as_deref(), Some("枕月"));
    }

    #[test]
    fn challenge_race_label_and_mid_instance_npc_difficulty_work() {
        let domain = load_domain();
        let boss = ActorId(0x565e_0c21_acbf_81a6);
        let ctx_mid = EncounterIdentityContext {
            space_hash: ActorId(0),
            dungeon_sid: None,
            dungeon_game_id: None,
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(23300013),
                custom_value_id: Some(233000132),
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let resolved = domain
            .resolve_display_identity(
                &ctx_mid,
                151,
                Some("34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2"),
            )
            .expect("mid-instance customValueId 233000132 should resolve 观澜使 挑战竞速");
        let diff = resolved.difficulty.as_ref().expect("difficulty present");
        assert_eq!(diff.mode, "challenge");
        assert_eq!(diff.variant.as_deref(), Some("race-challenge"));
        assert_eq!(
            policy::format_difficulty_label(
                &resolved.boss_name,
                &diff.mode,
                diff.variant.as_deref()
            ),
            "观澜使（挑战竞速）"
        );
    }

    #[test]
    fn combat_model_archives_on_wipe_zero_and_never_fakes_mid_attach_duration() {
        let mut cm = combat_model::CombatModel::new();
        let p1 = ActorId(1);
        let row = |dmg: f64| yysls_proto::msgpack_rpc::ActorStatisticRow {
            id_hash: p1,
            damage: dmg,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // Mid-fight attach: huge cumulative damage with no clock or zero-bracket -> duration must be None!
        cm.ingest("s1", 151, 0.0, 10_000, &[row(23_125_000.0)], None);
        let cur = cm.current.as_ref().expect("active mid-fight");
        assert_eq!(cur.duration_seconds(10_500, true).0, None);

        // Wipe/restart sends zero counters -> archives pull #1 immediately!
        cm.ingest("s1", 151, 0.0, 20_000, &[row(0.0)], None);
        assert!(cm.current.is_none());
        assert_eq!(cm.history.len(), 1);

        // Team waits 15 seconds, then pulls cleanly -> real duration from first damage tick!
        cm.ingest("s1", 151, 0.0, 35_000, &[row(120_000.0)], None);
        cm.ingest("s1", 151, 0.0, 45_000, &[row(1_200_000.0)], None);
        let pull2 = cm.current.as_ref().expect("pull 2 active");
        let (dur, _) = pull2.duration_seconds(45_000, true);
        assert!((dur.expect("real duration") - 10.0).abs() < 1e-6);

        // Wipe #2 regresses damage -> archives pull #2!
        cm.ingest("s1", 151, 0.0, 60_000, &[row(50_000.0)], None);
        assert_eq!(cm.history.len(), 2);
    }

    #[test]
    fn combat_model_freezes_boss1_across_trailing_dots_and_boss2_map_transition() {
        let mut cm = combat_model::CombatModel::new();
        let p1 = ActorId(1);
        let p2 = ActorId(2);
        let space1 = ActorId(0x1111);
        let space2 = ActorId(0x2222);
        let mk = |id: ActorId, dmg: f64| yysls_proto::msgpack_rpc::ActorStatisticRow {
            id_hash: id,
            damage: dmg,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // 1. Pull Boss 1 (npc=151) on space1 with server clock
        let clk1 = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 151,
            start_ms: 100_000,
            end_ms: None,
            space_hash: Some(space1),
        };
        cm.ingest("s1", 151, 0.0, 101_000, &[mk(p1, 100_000.0), mk(p2, 80_000.0)], Some(clk1.clone()));
        cm.ingest("s1", 151, 0.0, 227_000, &[mk(p1, 35_000_000.0), mk(p2, 29_000_000.0)], Some(clk1.clone()));

        // 2. Boss 1 dies at 227.8s: server sends authoritative time_cost=127.81s + BossBattleState(false)
        cm.ingest("s1", 151, 127.81, 227_800, &[mk(p1, 35_200_000.0), mk(p2, 29_062_913.0)], Some(clk1.clone()));
        cm.mark_clock_ended(227_900);

        // 3. 1s later: trailing DoT +66k arrives with time_cost=0.0 (reproducing real log -010!)
        // Must NEVER wipe authoritative_seconds or un-finalize!
        cm.ingest("s1", 151, 0.0, 228_900, &[mk(p1, 35_266_203.0), mk(p2, 29_062_913.0)], Some(clk1.clone()));
        let cur = cm.current.as_ref().unwrap();
        assert!(cur.finalized);
        assert_eq!(cur.authoritative_seconds, Some(127.81));
        assert!((cur.duration_seconds(350_000, true).0.unwrap() - 127.81).abs() < 1e-6);

        // 4. 2 minutes later on Boss 2's map: stale Boss 1 heartbeat with tc=0.0 & departed teammate!
        cm.ingest("s1", 151, 0.0, 348_000, &[mk(p1, 35_266_203.0)], None);
        let cur = cm.current.as_ref().unwrap();
        assert_eq!(cur.authoritative_seconds, Some(127.81));
        assert!((cur.duration_seconds(349_000, true).0.unwrap() - 127.81).abs() < 1e-6);
        assert_eq!(cur.actors.len(), 2);

        // 5. Boss 2 (npc=152) pulled on space2 with fresh clock -> archives Boss 1 cleanly & runs Boss 2!
        let clk2 = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 152,
            start_ms: 400_000,
            end_ms: None,
            space_hash: Some(space2),
        };
        cm.ingest("s1", 152, 0.0, 405_000, &[mk(p1, 500_000.0)], Some(clk2.clone()));
        assert_eq!(cm.history.len(), 1);
        assert_eq!(cm.history[0].npc_no, 151);
        let boss2 = cm.current.as_ref().unwrap();
        assert_eq!(boss2.npc_no, 152);
        assert!(!boss2.finalized);
        assert!((boss2.duration_seconds(405_000, true).0.unwrap() - 5.0).abs() < 1e-6);

        // 6. Map exit without `tc > 0` and without clock still freezes at `ended_at_ms`!
        let mut cm2 = combat_model::CombatModel::new();
        cm2.ingest("s1", 153, 0.0, 10_000, &[mk(p1, 0.0)], None);
        cm2.ingest("s1", 153, 0.0, 11_000, &[mk(p1, 100_000.0)], None);
        cm2.ingest("s1", 153, 0.0, 71_000, &[mk(p1, 5_000_000.0)], None);
        cm2.mark_clock_ended(71_500);
        cm2.ingest("s1", 153, 0.0, 190_000, &[mk(p1, 5_000_000.0)], None);
        let frozen = cm2.current.as_ref().unwrap();
        let (dur, _) = frozen.duration_seconds(191_000, true);
        assert!((dur.unwrap() - 61.0).abs() < 1e-6);
    }

    #[test]
    fn boss_qi_tracker_resets_checks_clock_skew_and_tracks_instances() {
        let mut qi = combat_model::BossQiTracker::default();
        qi.observe_qi(Some(0.0), Some(true), 10_000);
        assert!(qi.weak);
        assert_eq!(qi.remaining_weak_secs(9_500), None);
        assert_eq!(qi.remaining_weak_secs(10_000), Some((10.0, 0.0)));

        qi.observe_extension_buff_instance("inst_a", 200172, 10);
        assert_eq!(qi.extension_stacks, 10);
        assert_eq!(qi.remaining_weak_secs(10_000), Some((12.0, 2.0)));

        // > 1 distinct active extension instance -> ambiguous -> None.
        qi.observe_extension_buff_instance("inst_b", 200173, 5);
        assert_eq!(qi.extension_stacks, 0);
        assert_eq!(qi.remaining_weak_secs(10_000), None);

        qi.remove_extension_buff_instance("inst_a");
        assert_eq!(qi.extension_stacks, 5);
        assert_eq!(qi.remaining_weak_secs(10_000), Some((11.0, 1.0)));

        qi.clear_extension_buffs();
        assert_eq!(qi.extension_stacks, 0);
        assert_eq!(qi.remaining_weak_secs(10_000), Some((10.0, 0.0)));

        // Legacy forwarding helper works for valid stacks and marks out-of-range stacks unknown (never clamping).
        qi.observe_extension_buff(200173, 10);
        assert_eq!(qi.extension_stacks, 10);
        assert_eq!(qi.remaining_weak_secs(10_000), Some((12.0, 2.0)));
        qi.observe_extension_buff(200173, 15);
        assert_eq!(qi.extension_stacks, 0);
        assert_eq!(qi.remaining_weak_secs(10_000), None);

        // AOI leave (`weak: None`) resets tracker completely.
        qi.observe_qi(None, None, 11_000);
        assert!(!qi.weak);
        assert_eq!(qi.weak_started_ms, None);
        assert_eq!(qi.extension_stacks, 0);
        assert_eq!(qi.remaining_weak_secs(11_000), None);

        // Invalid negative/NaN current_qi also resets weak state.
        qi.observe_qi(Some(0.0), Some(true), 20_000);
        assert!(qi.weak);
        qi.observe_qi(Some(-1.0), Some(true), 21_000);
        assert!(!qi.weak);
        assert_eq!(qi.current_qi, None);
    }

    #[test]
    fn combat_model_prevalidates_clock_archives_fresh_clock_and_bounds_missing_tc() {
        let mut cm = combat_model::CombatModel::new();
        let p1 = ActorId(1);
        let mk = |dmg: f64| ActorStatisticRow {
            id_hash: p1,
            damage: dmg,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // Mismatched clock (wrong npc_no) must NOT set saw_clean_start or copy space_hash!
        let bad_clk = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 999,
            start_ms: 9_000,
            end_ms: None,
            space_hash: Some(ActorId(0xbeef)),
        };
        cm.ingest("s1", 151, 0.0, 10_000, &[mk(500_000.0)], Some(bad_clk));
        let cur = cm.current.as_ref().unwrap();
        assert!(!cur.saw_clean_start);
        assert_eq!(cur.space_hash, None);
        assert_eq!(cur.duration_seconds(11_000, true).0, None);

        // Mark ended at t=20_000 without authoritative_seconds: tc at +15s must be rejected!
        cm.mark_clock_ended(20_000);
        cm.ingest("s1", 151, 10.0, 35_000, &[mk(500_000.0)], None);
        assert_eq!(cm.current.as_ref().unwrap().authoritative_seconds, None);

        // Delayed tc at +8s (within 10s bound) is accepted.
        cm.ingest("s1", 151, 10.0, 28_000, &[mk(500_000.0)], None);
        assert_eq!(cm.current.as_ref().unwrap().authoritative_seconds, Some(10.0));

        // Fresh active EncounterClock for same npc_no without zero packet archives previous pull!
        let fresh_clk = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 151,
            start_ms: 50_000,
            end_ms: None,
            space_hash: Some(ActorId(0x2222)),
        };
        cm.ingest("s1", 151, 0.0, 52_000, &[mk(600_000.0)], Some(fresh_clk));
        assert_eq!(cm.history.len(), 1);
        let pull2 = cm.current.as_ref().unwrap();
        assert!(!pull2.finalized);
        assert_eq!(pull2.space_hash, Some(ActorId(0x2222)));
        assert!((pull2.duration_seconds(52_000, true).0.unwrap() - 2.0).abs() < 1e-6);
    }

    #[test]
    fn combat_model_is_stale_carryover_detects_copies_and_rejects_real_pulls() {
        use rustc_hash::FxHashMap;

        let p1 = ActorId(1);
        let p2 = ActorId(2);
        let p3 = ActorId(3);
        let p4 = ActorId(4);
        let mk = |id: ActorId, dmg: f64| ActorStatisticRow {
            id_hash: id,
            damage: dmg,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        let mut prev: FxHashMap<ActorId, ActorStatisticRow> = FxHashMap::default();
        prev.insert(p1, mk(p1, 60_013_010.57677803));
        prev.insert(p2, mk(p2, 45_000_000.0));
        prev.insert(p3, mk(p3, 30_000_000.0));

        // 1. Exact Boss 1 -> Boss 2 carry-over copy
        assert!(is_stale_carryover(
            &prev,
            &[
                mk(p1, 60_013_010.57677803),
                mk(p2, 45_000_000.0),
                mk(p3, 30_000_000.0),
            ],
        ));

        // 2. Partial post-wipe regression with departed teammate (p3 departed, p2 regressed, p1 exact)
        assert!(is_stale_carryover(
            &prev,
            &[mk(p1, 60_013_010.57677803), mk(p2, 44_900_000.0)],
        ));

        // 3. Real growth on any actor rejected even when another actor matches
        assert!(!is_stale_carryover(
            &prev,
            &[
                mk(p1, 60_013_010.57677803),
                mk(p2, 45_005_000.0),
                mk(p3, 30_000_000.0),
            ],
        ));

        // 4. New positive actor rejected even when existing actors match
        assert!(!is_stale_carryover(
            &prev,
            &[
                mk(p1, 60_013_010.57677803),
                mk(p2, 45_000_000.0),
                mk(p4, 5_000.0),
            ],
        ));
        // Zero-damage new actor is ignored, so carry-over still detected
        assert!(is_stale_carryover(
            &prev,
            &[
                mk(p1, 60_013_010.57677803),
                mk(p2, 45_000_000.0),
                mk(p4, 0.0),
            ],
        ));

        // 5. Brand-new pull with low fresh damage rejected
        assert!(!is_stale_carryover(
            &prev,
            &[mk(p1, 5_531.0), mk(p2, 12_000.0), mk(p3, 8_000.0)],
        ));

        // 6. Single-positive-actor prev uses tighter 1e-2 tolerance
        let mut prev_single: FxHashMap<ActorId, ActorStatisticRow> = FxHashMap::default();
        prev_single.insert(p1, mk(p1, 5_000.0));
        prev_single.insert(p2, mk(p2, 0.0));
        assert!(is_stale_carryover(&prev_single, &[mk(p1, 5_000.0)]));
        assert!(is_stale_carryover(&prev_single, &[mk(p1, 5_000.005)]));
        assert!(!is_stale_carryover(&prev_single, &[mk(p1, 5_000.5)]));
        assert!(!is_stale_carryover(&prev_single, &[mk(p1, 4_999.5)]));
        assert!(!is_stale_carryover(&prev_single, &[mk(p1, 5_000.0), mk(p2, 100.0)]));

        // 7. Empty or zero-total maps/slices never match
        let empty: FxHashMap<ActorId, ActorStatisticRow> = FxHashMap::default();
        assert!(!is_stale_carryover(&empty, &[mk(p1, 5_000.0)]));
        assert!(!is_stale_carryover(&prev, &[]));
        assert!(!is_stale_carryover(&prev, &[mk(p1, 0.0)]));

        // 8. `fresh_clock_for_ended` in `CombatModel::ingest` is gated by `!is_stale_carryover`
        let mut cm = combat_model::CombatModel::new();
        let clk1 = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 151,
            start_ms: 10_000,
            end_ms: None,
            space_hash: Some(ActorId(0x1111)),
        };
        cm.ingest(
            "s1",
            151,
            0.0,
            11_000,
            &[mk(p1, 500_000.0), mk(p2, 400_000.0)],
            Some(clk1),
        );
        cm.mark_clock_ended(20_000);
        let fresh_clk = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 151,
            start_ms: 50_000,
            end_ms: None,
            space_hash: Some(ActorId(0x1111)),
        };
        // Exact stale copy must NOT split/archive the ended pull even with a fresh clock
        cm.ingest(
            "s1",
            151,
            0.0,
            51_000,
            &[mk(p1, 500_000.0), mk(p2, 400_000.0)],
            Some(fresh_clk.clone()),
        );
        assert!(cm.history.is_empty());
        assert!(cm.current.as_ref().unwrap().finalized);

        // Real new pull damage DOES archive the ended pull and start pull #2
        cm.ingest(
            "s1",
            151,
            0.0,
            52_000,
            &[mk(p1, 600_000.0), mk(p2, 400_000.0)],
            Some(fresh_clk),
        );
        assert_eq!(cm.history.len(), 1);
        assert!(!cm.current.as_ref().unwrap().finalized);
    }

    #[test]
    fn combat_model_no_fabricated_clean_start_and_tracks_saw_damage_growth() {
        let mut cm = combat_model::CombatModel::new();
        let p1 = ActorId(1);
        let p2 = ActorId(2);
        let mk = |id: ActorId, dmg: f64| ActorStatisticRow {
            id_hash: id,
            damage: dmg,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // 1. Boss 1 finishes with a valid server clock
        let clk1 = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 157,
            start_ms: 100_000,
            end_ms: None,
            space_hash: Some(ActorId(0xaaaa)),
        };
        cm.ingest("s1", 157, 0.0, 101_000, &[mk(p1, 100_000.0)], Some(clk1.clone()));
        assert!(!cm.current.as_ref().unwrap().saw_damage_growth);
        cm.ingest("s1", 157, 519.841, 620_000, &[mk(p1, 60_013_010.58)], Some(clk1));
        assert!(cm.current.as_ref().unwrap().saw_damage_growth);
        cm.mark_clock_ended(620_100);

        // 2a. Stale Boss 1->2 carry-over copy under a new npcNo MUST be rejected before archiving!
        cm.ingest("s1", 158, 0.0, 699_000, &[mk(p1, 60_013_010.58)], None);
        assert!(cm.history.is_empty());
        assert_eq!(cm.current.as_ref().unwrap().npc_no, 157);

        // 2b. Unclocked new npcNo with distinct damage (without prior zero for 158) must NOT fabricate saw_clean_start!
        cm.ingest("s1", 158, 0.0, 700_000, &[mk(p1, 12_345_678.0)], None);
        assert_eq!(cm.history.len(), 1);
        let cur = cm.current.as_ref().unwrap();
        assert!(!cur.saw_clean_start);
        assert!(!cur.saw_damage_growth);
        assert_eq!(cur.duration_seconds(700_328, true).0, None);

        // 3. Static repeat tick keeps saw_damage_growth == false
        cm.ingest("s1", 158, 0.0, 701_000, &[mk(p1, 12_345_678.0)], None);
        let cur = cm.current.as_ref().unwrap();
        assert!(!cur.saw_damage_growth);
        assert!(!cur.saw_clean_start);

        // 4. Subsequent tick with > 1e-6 damage increase sets saw_damage_growth == true
        cm.ingest(
            "s1",
            158,
            0.0,
            702_000,
            &[mk(p1, 12_345_678.0), mk(p2, 5_000.0)],
            None,
        );
        assert!(cm.current.as_ref().unwrap().saw_damage_growth);

        // 5. Explicit archive() without subsequent zero does NOT grant saw_clean_start
        cm.archive();
        cm.ingest("s1", 158, 0.0, 710_000, &[mk(p1, 123_456.0)], None);
        let unclocked = cm.current.as_ref().unwrap();
        assert!(!unclocked.saw_clean_start);
        assert!(!unclocked.saw_damage_growth);
        assert_eq!(unclocked.duration_seconds(711_000, true).0, None);

        // 6. Zero tick for a DIFFERENT npcNo does not grant saw_clean_start for npc 158
        cm.ingest("s1", 157, 0.0, 720_000, &[mk(p1, 0.0)], None);
        cm.ingest("s1", 158, 0.0, 721_000, &[mk(p1, 10_000.0)], None);
        assert!(!cm.current.as_ref().unwrap().saw_clean_start);

        // 7. Zero tick for the SAME npcNo DOES grant saw_clean_start
        cm.ingest("s1", 158, 0.0, 730_000, &[mk(p1, 0.0)], None);
        cm.ingest("s1", 158, 0.0, 740_000, &[mk(p1, 10_000.0)], None);
        let clean = cm.current.as_ref().unwrap();
        assert!(clean.saw_clean_start);
        assert!(!clean.saw_damage_growth);
        cm.ingest("s1", 158, 0.0, 745_000, &[mk(p1, 25_000.0)], None);
        let clean = cm.current.as_ref().unwrap();
        assert!(clean.saw_damage_growth);
        assert!((clean.duration_seconds(745_000, true).0.unwrap() - 5.0).abs() < 1e-6);
    }

    #[test]
    fn combat_model_attach_early_pull_clock_handles_valid_and_rejected_cases() {
        let p1 = ActorId(1);
        let space1 = ActorId(0x1111);
        let space2 = ActorId(0x2222);
        let mk = |dmg: f64| ActorStatisticRow {
            id_hash: p1,
            damage: dmg,
            heal: 0.0,
            absorb_dmg: 0.0,
        };
        let mk_clk = |start_ms: i64, sp: Option<ActorId>| combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 0,
            start_ms,
            end_ms: None,
            space_hash: sp,
        };

        // 1. Empty model rejects attach
        let mut cm = combat_model::CombatModel::new();
        assert!(!cm.attach_early_pull_clock(mk_clk(100_047, Some(space1)), Some(space1), 100_047, 1_000));

        // 2. Early-arriving StatisticRpc (-47ms before BossBattleState) attaches cleanly
        cm.ingest("s1", 158, 0.0, 100_000, &[mk(5_531.0)], None);
        {
            let cur = cm.current.as_ref().unwrap();
            assert!(cur.clock.is_none());
            assert!(!cur.saw_clean_start);
            assert_eq!(cur.space_hash, None);
        }
        assert!(cm.attach_early_pull_clock(
            mk_clk(100_047, Some(space1)),
            Some(space1),
            100_047,
            1_000,
        ));
        {
            let cur = cm.current.as_ref().unwrap();
            assert!(cur.saw_clean_start);
            assert_eq!(cur.space_hash, Some(space1));
            let clk = cur.clock.as_ref().expect("clock attached");
            assert_eq!(clk.start_ms, 100_047);
            assert_eq!(clk.npc_no, 158);
        }
        // Second attach on already-clocked fight returns false
        assert!(!cm.attach_early_pull_clock(
            mk_clk(100_100, Some(space1)),
            Some(space1),
            100_100,
            1_000,
        ));
        // Subsequent tick runs normally on attached clock
        let live_clk = cm.current.as_ref().unwrap().clock.clone();
        cm.ingest("s1", 158, 0.0, 102_047, &[mk(250_000.0)], live_clk);
        let cur = cm.current.as_ref().unwrap();
        assert!(cur.saw_damage_growth);
        let (dur, basis) = cur.duration_seconds(102_047, true);
        assert_eq!(basis, "server-battle-state-received");
        assert!((dur.unwrap() - 2.0).abs() < 1e-6);

        // 3. Rejects when age exceeds max_age_ms
        let mut cm_old = combat_model::CombatModel::new();
        cm_old.ingest("s1", 158, 0.0, 100_000, &[mk(5_531.0)], None);
        assert!(!cm_old.attach_early_pull_clock(
            mk_clk(101_001, Some(space1)),
            Some(space1),
            101_001,
            1_000,
        ));
        assert!(cm_old.current.as_ref().unwrap().clock.is_none());
        assert!(!cm_old.current.as_ref().unwrap().saw_clean_start);

        // 4. Rejects when space_hash mismatches, accepts when space_hash matches
        let mut cm_sp = combat_model::CombatModel::new();
        cm_sp.ingest("s1", 158, 0.0, 100_000, &[mk(5_531.0)], None);
        cm_sp.set_current_space_hash_if_none(space1);
        assert!(!cm_sp.attach_early_pull_clock(
            mk_clk(100_050, Some(space2)),
            Some(space2),
            100_050,
            1_000,
        ));
        assert!(cm_sp.current.as_ref().unwrap().clock.is_none());
        assert!(cm_sp.attach_early_pull_clock(
            mk_clk(100_050, Some(space1)),
            Some(space1),
            100_050,
            1_000,
        ));
        assert!(cm_sp.current.as_ref().unwrap().clock.is_some());

        // 5. Rejects when encounter is already finalized / ended
        let mut cm_end = combat_model::CombatModel::new();
        cm_end.ingest("s1", 158, 0.0, 100_000, &[mk(5_531.0)], None);
        cm_end.mark_clock_ended(100_010);
        assert!(!cm_end.attach_early_pull_clock(
            mk_clk(100_050, Some(space1)),
            Some(space1),
            100_050,
            1_000,
        ));
        assert!(cm_end.current.as_ref().unwrap().clock.is_none());
    }

    #[test]
    fn rdps_monitor_invalidate_overflow_expiry_and_gap_natural_expiration() {
        use crate::gap_reconstruction::{FrozenJumpSnapshot, GapWindow, reconstruct_gap_jump};
        use rustc_hash::{FxHashMap, FxHashSet};

        let domain = load_domain();
        let mut stream = SimpleRdpsStream::new(Arc::clone(&domain), None);
        let dps = ActorId(0x101);
        let healer = ActorId(0x102);
        let outsider = ActorId(0x103);
        let boss = ActorId(0x201);
        let space = ActorId(0x301);

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(250),
            dungeon_game_id: Some(572),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800004),
                custom_value_id: Some(228000042),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-23T08:00:00.000Z",
            1_000_000,
        );

        // Huge finite duration_seconds (1e18) must not overflow or expire immediately.
        stream.observe_buff(
            &BuffEvent {
                kind: "apply_candidate".to_string(),
                raw_operation: Some(11),
                target_actor_hash: Some(dps),
                target_class: Some("Avatar".to_string()),
                initial: false,
                bag: Some("ac_buffs".to_string()),
                buff_instance_hash: Some("huge".to_string()),
                buff_no: Some(1058032),
                level: Some(1),
                charge_level: Some(1),
                duration: Some(1e19),
                duration_seconds: Some(1e18),
                raw_start_timestamp: Some(10.0),
                start_timestamp_seconds: None,
                start_ts_changed: None,
                skill_id: None,
                complete_fields: false,
                source_actor_hash: Some(healer),
                source_changed: false,
                resource_change_remaining: None,
                resource_change_success: None,
            },
            1_000_100,
        );
        assert_eq!(stream.buff_history().len(), 1);
        assert_eq!(stream.buff_history()[0].end_ms, i64::MAX / 2);

        // Bag-scoped monitor invalidation removes `ac_buffs` and closes its history interval.
        stream.observe_monitor_invalidate(Some(dps), Some("ac_buffs"), 1_000_200);
        assert_eq!(stream.buff_history()[0].end_ms, 1_000_200);

        // Outsider provider on a gap jump with no captured hits records gap_target_unknown & gap:provider_not_in_roster.
        stream.observe_buff(
            &BuffEvent {
                kind: "apply_candidate".to_string(),
                raw_operation: Some(11),
                target_actor_hash: Some(dps),
                target_class: Some("Avatar".to_string()),
                initial: false,
                bag: Some("ac_buffs".to_string()),
                buff_instance_hash: Some("ext".to_string()),
                buff_no: Some(1058032),
                level: Some(1),
                charge_level: Some(1),
                duration: Some(150.0),
                duration_seconds: Some(15.0),
                raw_start_timestamp: Some(20.0),
                start_timestamp_seconds: None,
                start_ts_changed: None,
                skill_id: None,
                complete_fields: false,
                source_actor_hash: Some(outsider),
                source_changed: false,
                resource_change_remaining: None,
                resource_change_success: None,
            },
            1_000_300,
        );
        stream.observe_statistic(
            149,
            &[ActorStatisticRow {
                id_hash: dps,
                damage: 0.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
            "2026-12-23T08:00:00.400Z",
            1_000_400,
            Some(1),
        );
        stream.observe_statistic(
            149,
            &[ActorStatisticRow {
                id_hash: dps,
                damage: 5000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
            "2026-12-23T08:00:01.000Z",
            1_001_000,
            Some(2),
        );
        let snap = stream.snapshot();
        assert!(snap.reasons.iter().any(|r| r == "gap_target_unknown"));
        assert!(snap.reasons.iter().any(|r| r == "gap:provider_not_in_roster"));

        // Direct test of gap_reconstruction detecting natural buff expiration even with equal revisions.
        let prev_jump = Arc::new(FrozenJumpSnapshot {
            game_data: GameDataIdentity::LegacyUnversioned,
            schema_preset: Some(10487),
            uncertain_targets: FxHashSet::default(),
            resynced: None,
            effects: Arc::new(vec![ActiveEffect {
                buff_no: 1058032,
                level: 1,
                charge_level: 1,
                buff_instance_hash: "b1".to_string(),
                target_actor_hash: dps,
                source_actor_hash: Some(healer),
                ambiguous_stack_owner: false,
                resource_change_success: None,
                chain_providers: None,
                stack_parts: None,
            }]),
            revisions: Arc::new(FxHashMap::default()),
            attributes: Arc::new(FxHashMap::default()),
            weak: Arc::new(FxHashMap::default()),
        });
        let cur_jump = Arc::new(FrozenJumpSnapshot {
            game_data: GameDataIdentity::LegacyUnversioned,
            schema_preset: Some(10487),
            uncertain_targets: FxHashSet::default(),
            resynced: None,
            effects: Arc::new(Vec::new()),
            revisions: Arc::new(FxHashMap::default()),
            attributes: Arc::new(FxHashMap::default()),
            weak: Arc::new(FxHashMap::default()),
        });
        let win = GapWindow {
            from_ms: Some(1000),
            to_ms: 2000,
            missing: 5000.0,
            transport_record_ordinal: Some(2),
            jump: cur_jump,
            previous_jump: Some(prev_jump),
        };
        let (res, changed) =
            reconstruct_gap_jump(&domain, &win, dps, Some(boss), 5000.0, None).unwrap();
        assert!(changed);
        assert!(
            res.issues
                .iter()
                .any(|i| i == "buff_changed_in_statistic_interval")
        );

        // Verify `salt_update` invalidation preserves boss identity in `identity_context`
        // while `observed_aoi_leave` prunes it.
        let mut boss_stream = SimpleRdpsStream::new(Arc::clone(&domain), None);
        let boss_ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(251),
            dungeon_game_id: Some(594),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(18500021),
                custom_value_id: Some(185000212),
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        boss_stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: boss_ctx,
            },
            "2026-12-23T08:00:00.000Z",
            1_000_000,
        );
        boss_stream.observe_statistic(
            150,
            &[ActorStatisticRow {
                id_hash: dps,
                damage: 1000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
            "2026-12-23T08:00:01.000Z",
            1_001_000,
            Some(1),
        );
        assert!(boss_stream.has_identity_npc(boss));
        assert_eq!(boss_stream.actor_is_boss(boss), Some(true));

        // Mid-fight `salt_update` invalidation must keep boss in `identity_context` & `is_boss`.
        boss_stream.observe_attribute(&AttributeEvent {
            target_actor_hash: Some(boss),
            target_class: Some("Npc".to_string()),
            attribute: None,
            initial: false,
            salt_generation: Some(2),
            salt_known: true,
            status: "invalidated".to_string(),
            value: None,
            reason: Some("salt_update".to_string()),
        });
        assert!(boss_stream.has_identity_npc(boss));
        assert_eq!(boss_stream.actor_is_boss(boss), Some(true));

        // AOI leave invalidation MUST prune boss from `identity_context` & clear `is_boss`.
        boss_stream.observe_attribute(&AttributeEvent {
            target_actor_hash: Some(boss),
            target_class: Some("Npc".to_string()),
            attribute: None,
            initial: false,
            salt_generation: None,
            salt_known: false,
            status: "invalidated".to_string(),
            value: None,
            reason: Some("observed_aoi_leave".to_string()),
        });
        assert!(!boss_stream.has_identity_npc(boss));
        assert_eq!(boss_stream.actor_is_boss(boss), None);
    }

    #[test]
    fn mid_instance_boss_battle_with_empty_npcs_preserves_pending_and_live_hits() {
        let domain = load_domain();
        let mut stream = SimpleRdpsStream::new(Arc::clone(&domain), None);
        let dps = ActorId(0x1001);
        let healer = ActorId(0x1002);
        let boss = ActorId(0x9001);
        let space = ActorId(0x5001);

        // Opening hit arrives right before BossBattleState(true), while ctx.npcs is still empty.
        stream.observe_buff(
            &BuffEvent {
                kind: "apply_candidate".to_string(),
                raw_operation: Some(11),
                target_actor_hash: Some(dps),
                target_class: Some("Avatar".to_string()),
                initial: false,
                bag: Some("ac_buffs".to_string()),
                buff_instance_hash: Some("lin_mid".to_string()),
                buff_no: Some(1058032),
                level: Some(1),
                charge_level: Some(1),
                duration: Some(150.0),
                duration_seconds: Some(15.0),
                raw_start_timestamp: Some(50.0),
                start_timestamp_seconds: None,
                start_ts_changed: None,
                skill_id: None,
                complete_fields: false,
                source_actor_hash: Some(healer),
                source_changed: false,
                resource_change_remaining: None,
                resource_change_success: None,
            },
            1_000_000,
        );
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 3000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_200,
            Some(1),
        );

        // Mid-instance BossBattleState arrives with synthesized empty `npcs: []`.
        let empty_ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: None,
            dungeon_game_id: None,
            npcs: Vec::new(),
            preset: 10487,
            decoder_proof: None,
        };
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: empty_ctx,
            },
            "2026-12-25T08:00:00.500Z",
            1_000_500,
        );

        // Live hit during fight + accidental PvP hit (which must be filtered by roster in snapshot).
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 7000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_001_000,
            Some(2),
        );
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: healer,
                amount: 500.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_001_100,
            Some(3),
        );

        stream.observe_statistic(
            151,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 10000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 2000.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T08:00:01.500Z",
            1_001_500,
            Some(4),
        );

        let snap = stream.snapshot();
        assert_eq!(snap.status, "estimated");
        let dps_row = snap.actors.iter().find(|a| a.id == dps).unwrap();
        assert!(
            (dps_row.observed_damage - 10000.0).abs() < 1e-6,
            "expected opening 3000 + live 7000 observed damage, got {}",
            dps_row.observed_damage
        );
        assert!(dps_row.external_gain > 0.0);
        let healer_row = snap.actors.iter().find(|a| a.id == healer).unwrap();
        assert!(healer_row.external_given > 0.0);
    }

    #[test]
    fn game_data_identity_three_state_contract_and_fail_closed_attribution() {
        let domain = load_domain();
        let hd_1212 = "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2";
        let hd_1128 = "df00f6a4d7933baee1b38e6fb72427e2fa583d43999ca0325fd555eb96d70053";

        // 1. Constructors & accessors
        assert_eq!(
            GameDataIdentity::from_live_manifest(None),
            GameDataIdentity::ExplicitUnknown
        );
        assert_eq!(
            GameDataIdentity::from_live_manifest(Some("   ".to_string())),
            GameDataIdentity::ExplicitUnknown
        );
        assert_eq!(
            GameDataIdentity::from_live_manifest(Some(hd_1212.to_string())),
            GameDataIdentity::Manifest(hd_1212.to_string())
        );

        assert_eq!(
            GameDataIdentity::from_optional_legacy(None),
            GameDataIdentity::LegacyUnversioned
        );
        assert_eq!(
            GameDataIdentity::from_optional_legacy(Some("".to_string())),
            GameDataIdentity::LegacyUnversioned
        );
        assert_eq!(
            GameDataIdentity::from_optional_legacy(Some(hd_1212.to_string())),
            GameDataIdentity::Manifest(hd_1212.to_string())
        );

        assert_eq!(
            GameDataIdentity::from_manifest_json(None),
            GameDataIdentity::LegacyUnversioned
        );
        assert_eq!(
            GameDataIdentity::from_manifest_json(Some(&serde_json::Value::Null)),
            GameDataIdentity::ExplicitUnknown
        );
        let empty_obj = serde_json::json!({});
        assert_eq!(
            GameDataIdentity::from_manifest_json(Some(&empty_obj)),
            GameDataIdentity::ExplicitUnknown
        );
        let null_sha = serde_json::json!({ "manifestSha256": null });
        assert_eq!(
            GameDataIdentity::from_manifest_json(Some(&null_sha)),
            GameDataIdentity::ExplicitUnknown
        );
        let blank_sha = serde_json::json!({ "manifestSha256": "  " });
        assert_eq!(
            GameDataIdentity::from_manifest_json(Some(&blank_sha)),
            GameDataIdentity::ExplicitUnknown
        );
        let valid_sha = serde_json::json!({ "manifestSha256": hd_1212 });
        let parsed = GameDataIdentity::from_manifest_json(Some(&valid_sha));
        assert_eq!(parsed, GameDataIdentity::Manifest(hd_1212.to_string()));
        assert_eq!(parsed.as_manifest_sha256(), Some(hd_1212));
        assert_eq!(GameDataIdentity::LegacyUnversioned.as_manifest_sha256(), None);
        assert_eq!(GameDataIdentity::ExplicitUnknown.as_manifest_sha256(), None);

        // 2. Versioned rule 10245461 (断石) & non-versioned rule 1058032 (增伤·霖)
        assert_eq!(
            domain
                .resolve_shared_rule(10245461, &GameDataIdentity::LegacyUnversioned)
                .unwrap()
                .defense_per_stack,
            Some(0.05)
        );
        assert!(
            domain
                .resolve_shared_rule(10245461, &GameDataIdentity::ExplicitUnknown)
                .is_none()
        );
        assert!(
            domain
                .resolve_shared_rule(
                    10245461,
                    &GameDataIdentity::Manifest("0".repeat(64)),
                )
                .is_none()
        );
        assert_eq!(
            domain
                .resolve_shared_rule(10245461, &GameDataIdentity::Manifest(hd_1212.to_string()))
                .unwrap()
                .defense_per_stack,
            Some(0.10)
        );
        assert!(
            domain
                .resolve_shared_rule(1058032, &GameDataIdentity::ExplicitUnknown)
                .is_some()
        );

        // 3. Versioned calcpoint class 720021022001 (preset 10487)
        assert_eq!(
            domain.resolve_calcpoint_class(
                Some(720021022001),
                Some(10487),
                &GameDataIdentity::LegacyUnversioned,
                Some(0),
            ),
            Some(0)
        );
        assert_eq!(
            domain.resolve_calcpoint_class(
                Some(720021022001),
                Some(10487),
                &GameDataIdentity::ExplicitUnknown,
                Some(0),
            ),
            None
        );
        assert_eq!(
            domain.resolve_calcpoint_class(
                Some(720021022001),
                Some(10487),
                &GameDataIdentity::Manifest(hd_1128.to_string()),
                Some(0),
            ),
            Some(0)
        );
        assert_eq!(
            domain.resolve_calcpoint_class(
                Some(720021022001),
                Some(10487),
                &GameDataIdentity::Manifest(hd_1212.to_string()),
                Some(0),
            ),
            Some(109)
        );
        assert_eq!(
            domain.resolve_calcpoint_class(
                Some(720021022001),
                Some(10012),
                &GameDataIdentity::Manifest(hd_1212.to_string()),
                Some(0),
            ),
            None
        );

        // 4. End-to-end hit credit + personal baseline calcpoint check under ExplicitUnknown
        let dps = ActorId(0x2001);
        let sup = ActorId(0x2002);
        let boss = ActorId(0x9002);
        let source_attrs = ActorAttributesSnapshot::default();
        let mut target_attrs = ActorAttributesSnapshot::default();
        target_attrs.base_defense = Some(1000.0);

        let effects = vec![
            ActiveEffect {
                buff_no: 10245461,
                level: 1,
                charge_level: 1,
                buff_instance_hash: "ds".to_string(),
                target_actor_hash: boss,
                source_actor_hash: Some(sup),
                ambiguous_stack_owner: false,
                resource_change_success: None,
                chain_providers: None,
                stack_parts: None,
            },
            ActiveEffect {
                buff_no: 200177, // 惊春: checks calcpointClassAny [104]
                level: 1,
                charge_level: 1,
                buff_instance_hash: "jc".to_string(),
                target_actor_hash: dps,
                source_actor_hash: Some(dps),
                ambiguous_stack_owner: false,
                resource_change_success: None,
                chain_providers: None,
                stack_parts: None,
            },
        ];

        let legacy_id = GameDataIdentity::LegacyUnversioned;
        let unknown_id = GameDataIdentity::ExplicitUnknown;
        let hd_id = GameDataIdentity::Manifest(hd_1212.to_string());

        let run_credit = |gd: &GameDataIdentity| {
            simple_hit_credit(
                &domain,
                &HitCreditInput {
                    amount: 10000.0,
                    source_actor_hash: dps,
                    target_actor_hash: Some(boss),
                    effects: &effects,
                    source_attrs: &source_attrs,
                    target_attrs: &target_attrs,
                    target_weak: Some(false),
                    current_kungfu: None,
                    encounter_school: None,
                    game_data: gd,
                    schema_preset: Some(10487),
                    raw_calcpoint_id: Some(720021022001),
                    raw_skill_id: None,
                    damage_flags: None,
                    personal_damage_bonus: None,
                    conditional_damage_eligible: Some(true),
                    target_state_known: true,
                },
            )
            .unwrap()
        };

        let res_unknown = run_credit(&unknown_id);
        assert_eq!(res_unknown.gain, 0.0);
        assert!(
            res_unknown
                .issues
                .iter()
                .any(|i| i == "game_data_version_unknown:10245461")
        );
        assert!(
            res_unknown
                .issues
                .iter()
                .any(|i| i == "personal_buff_hit_condition_unknown:200177")
        );

        let res_legacy = run_credit(&legacy_id);
        let res_hd = run_credit(&hd_id);
        assert!(res_legacy.gain > 0.0);
        assert!(res_hd.gain > res_legacy.gain);
        assert!(
            !res_hd
                .issues
                .iter()
                .any(|i| i == "personal_buff_hit_condition_unknown:200177")
        );

        // 5. SimpleRdpsStream::with_game_data_identity propagates ExplicitUnknown through live hits & gap jumps
        let mut stream = SimpleRdpsStream::with_game_data_identity(
            Arc::clone(&domain),
            GameDataIdentity::ExplicitUnknown,
        );
        let space = ActorId(0x6001);
        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(250),
            dungeon_game_id: Some(572),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800004),
                custom_value_id: Some(228000042),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-25T08:00:00.000Z",
            1_000_000,
        );
        stream.observe_attribute(&AttributeEvent {
            target_actor_hash: Some(boss),
            target_class: Some("Npc".to_string()),
            attribute: Some("W_DEF".to_string()),
            initial: true,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(1000.0),
            reason: None,
        });
        stream.observe_buff(
            &BuffEvent {
                kind: "apply_candidate".to_string(),
                raw_operation: Some(11),
                target_actor_hash: Some(boss),
                target_class: Some("Npc".to_string()),
                initial: false,
                bag: Some("ac_buffs".to_string()),
                buff_instance_hash: Some("ds_live".to_string()),
                buff_no: Some(10245461),
                level: Some(1),
                charge_level: Some(1),
                duration: Some(150.0),
                duration_seconds: Some(15.0),
                raw_start_timestamp: Some(100.0),
                start_timestamp_seconds: None,
                start_ts_changed: None,
                skill_id: None,
                complete_fields: false,
                source_actor_hash: Some(sup),
                source_changed: false,
                resource_change_remaining: None,
                resource_change_success: None,
            },
            1_000_100,
        );
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 0.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: sup,
                    damage: 0.0,
                    heal: 100.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T08:00:00.500Z",
            1_000_500,
            Some(1),
        );
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 5000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_001_000,
            Some(2),
        );
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 8000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: sup,
                    damage: 0.0,
                    heal: 200.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T08:00:01.500Z",
            1_001_500,
            Some(3),
        );

        let snap = stream.snapshot();
        assert_eq!(snap.status, "estimated");
        let dps_row = snap.actors.iter().find(|a| a.id == dps).unwrap();
        assert_eq!(dps_row.external_gain, 0.0);
        assert!(
            snap.reasons
                .iter()
                .any(|r| r == "game_data_version_unknown:10245461")
        );
        assert!(
            snap.reasons
                .iter()
                .any(|r| r == "gap:game_data_version_unknown:10245461")
        );

        // 6. `unknown_operation` buff event clears/does not resurrect actor buffs in SimpleRdpsStream
        stream.observe_buff(
            &BuffEvent {
                kind: "unknown_operation".to_string(),
                raw_operation: Some(77),
                target_actor_hash: Some(boss),
                target_class: Some("Npc".to_string()),
                initial: false,
                bag: Some("ac_buffs".to_string()),
                buff_instance_hash: Some("ds_live".to_string()),
                buff_no: Some(10245461),
                level: Some(1),
                charge_level: Some(1),
                duration: Some(150.0),
                duration_seconds: Some(15.0),
                raw_start_timestamp: Some(100.0),
                start_timestamp_seconds: None,
                start_ts_changed: None,
                skill_id: None,
                complete_fields: false,
                source_actor_hash: Some(sup),
                source_changed: false,
                resource_change_remaining: None,
                resource_change_success: None,
            },
            1_001_600,
        );
        assert_eq!(stream.buff_history()[0].end_ms, 1_001_600);
    }

    #[test]
    fn domain_context_preset_admission_separates_remote_signed_from_local_runtime() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<DomainContext>();

        let domain = load_domain();
        let boss = ActorId(0x9000_0000_0000_0001);
        let space = ActorId(0x8000_0000_0000_0001);
        let dps = ActorId(0x7000_0000_0000_0001);
        let future_gd = "a1b2c3d4".repeat(8);
        let other_gd = "b".repeat(64);
        let builtin_gd = "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2";

        let ctx_10612 = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(250),
            dungeon_game_id: Some(572),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800004),
                custom_value_id: Some(228000042),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10612,
            decoder_proof: None,
        };

        // Sentinel 0 is never validated; built-in 10487 is validated; future 10612 is initially rejected.
        assert!(!domain.is_preset_validated(0));
        assert!(domain.is_preset_validated(10487));
        assert!(domain.is_verified_preset_for_game_data(builtin_gd, 10487));
        assert!(!domain.is_preset_validated(10612));
        assert!(!domain.is_verified_preset_for_game_data(&future_gd, 10612));
        assert!(domain.resolve_attribution_boss(&ctx_10612, 149).is_none());

        // Local runtime preset unlocks `resolve_attribution_boss` ONLY — never `is_verified_preset_for_game_data`.
        domain.set_local_runtime_preset(Some(10612));
        assert!(domain.is_preset_validated(10612));
        assert!(!domain.is_preset_validated(0));
        assert!(domain.resolve_attribution_boss(&ctx_10612, 149).is_some());
        assert!(!domain.is_verified_preset_for_game_data(&future_gd, 10612));

        // Clearing local runtime preset restores rejection.
        domain.set_local_runtime_preset(None);
        assert!(!domain.is_preset_validated(10612));
        assert!(domain.resolve_attribution_boss(&ctx_10612, 149).is_none());

        // Ed25519-verified remote preset unlocks BOTH `resolve_attribution_boss` and `is_verified_preset_for_game_data`.
        domain.admit_verified_remote_preset(10612, Some(&future_gd));
        assert!(domain.is_preset_validated(10612));
        assert!(domain.resolve_attribution_boss(&ctx_10612, 149).is_some());
        assert!(domain.is_verified_preset_for_game_data(&future_gd, 10612));
        assert!(!domain.is_verified_preset_for_game_data(&other_gd, 10612));

        // Out-of-bounds preset and malformed MANIFEST SHA are rejected.
        domain.admit_verified_remote_preset(0, Some(&future_gd));
        domain.admit_verified_remote_preset(100_001, Some(&future_gd));
        assert!(!domain.is_preset_validated(0));
        assert!(!domain.is_preset_validated(100_001));
        domain.admit_verified_remote_preset(10613, Some("not-a-64-hex-sha"));
        assert!(domain.is_preset_validated(10613));
        assert!(!domain.is_verified_preset_for_game_data("not-a-64-hex-sha", 10613));

        // `SimpleRdpsStream::set_initial_schema_preset` seeds preset and admitted preset resolves `is_boss`.
        let mut stream = SimpleRdpsStream::new(Arc::clone(&domain), None);
        assert_eq!(stream.schema_preset(), None);
        stream.set_initial_schema_preset(Some(10612));
        assert_eq!(stream.schema_preset(), Some(10612));
        stream.set_initial_schema_preset(Some(0));
        assert_eq!(stream.schema_preset(), None);
        stream.set_initial_schema_preset(Some(10612));

        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx_10612,
            },
            "2026-12-25T08:00:00.000Z",
            1_000_000,
        );
        stream.observe_statistic(
            149,
            &[ActorStatisticRow {
                id_hash: dps,
                damage: 1000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
            "2026-12-25T08:00:01.000Z",
            1_001_000,
            Some(1),
        );
        assert_eq!(stream.actor_is_boss(boss), Some(true));
    }

    const HD_20261225_SHA: &str =
        "fd03a960ec1d04795e420cb9f11eb40c6d3bd5d673409edac2821660de43c78d";
    const HD_20261225_POLICY_SHA: &str =
        "7c207096720add39772176a85e21fce8915ff1b1af303728689451fdbdc74ada";

    fn mk_eff(
        buff_no: u32,
        target: ActorId,
        source: Option<ActorId>,
        stacks: i64,
        inst: &str,
    ) -> ActiveEffect {
        ActiveEffect {
            buff_no,
            level: 1,
            charge_level: stacks,
            buff_instance_hash: inst.to_string(),
            target_actor_hash: target,
            source_actor_hash: source,
            ambiguous_stack_owner: false,
            resource_change_success: None,
            chain_providers: None,
            stack_parts: None,
        }
    }

    fn mk_buff(
        kind: &str,
        target: ActorId,
        source: Option<ActorId>,
        buff_no: u32,
        stacks: i64,
        inst: &str,
        dur_secs: f64,
        raw_start_ts: f64,
        start_ts_changed: Option<bool>,
        source_changed: bool,
    ) -> BuffEvent {
        BuffEvent {
            kind: kind.to_string(),
            raw_operation: None,
            target_actor_hash: Some(target),
            target_class: Some("Npc".to_string()),
            initial: false,
            bag: Some("ac_buffs".to_string()),
            buff_instance_hash: Some(inst.to_string()),
            buff_no: Some(buff_no),
            level: Some(1),
            charge_level: Some(stacks),
            duration: Some(dur_secs * 10.0),
            duration_seconds: Some(dur_secs),
            raw_start_timestamp: Some(raw_start_ts),
            start_timestamp_seconds: None,
            start_ts_changed,
            skill_id: None,
            complete_fields: false,
            source_actor_hash: source,
            source_changed,
            resource_change_remaining: None,
            resource_change_success: None,
        }
    }

    #[test]
    fn rdps_20261225_routing_and_policy_verification() {
        let domain = load_domain();
        let gd_new = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let gd_1212 = GameDataIdentity::Manifest(
            "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2".to_string(),
        );

        assert!(domain.is_20261225(&gd_new));
        assert!(!domain.is_20261225(&gd_1212));
        assert!(!domain.is_20261225(&GameDataIdentity::LegacyUnversioned));
        assert!(!domain.is_20261225(&GameDataIdentity::ExplicitUnknown));

        let rs = domain.ruleset_for(&gd_new);
        assert!(rs.is_20261225);
        assert_eq!(rs.policy.id, "yysls-cn-simple-rdps-20261225-v49");
        assert_eq!(rs.policy_sha256, HD_20261225_POLICY_SHA);
        assert_eq!(rs.rules_by_id.len(), 34);
        assert_eq!(rs.personal_buff_ids.len(), 207);
        assert_eq!(rs.huanming_regular_id, Some(10250131));
        assert_eq!(rs.huanming_upgraded_id, Some(10250136));
        assert!((rs.recorded_damage_rate() - 0.25).abs() < 1e-12);
        for ctx_id in [2090011u32, 10275230, 10280211, 10280221, 10280230] {
            assert!(
                rs.context_buff_ids.contains(&ctx_id),
                "missing 2026-12-25 context buff {ctx_id}"
            );
        }

        for old_gd in [
            &gd_1212,
            &GameDataIdentity::LegacyUnversioned,
            &GameDataIdentity::ExplicitUnknown,
        ] {
            let leg = domain.ruleset_for(old_gd);
            assert!(!leg.is_20261225);
            assert_eq!(leg.policy.id, "yysls-cn-simple-rdps-20261108-v48");
            assert!((leg.recorded_damage_rate() - 0.20).abs() < 1e-12);
        }

        let mut stream = SimpleRdpsStream::with_game_data_identity(Arc::clone(&domain), gd_new);
        let snap = stream.snapshot();
        assert_eq!(snap.model, "yysls-cn-simple-rdps-20261225-v49");
        assert_eq!(snap.policy_sha256, HD_20261225_POLICY_SHA);
    }

    #[test]
    fn rdps_20261225_lieshi_xiao_school_weights_and_shared_skill_tie_breaking() {
        let domain = load_domain();
        let rs = domain.rdps_20261225();

        let s_20802 = rs
            .resolve_encounter_school(Some(20802001), None, None)
            .expect("20802 skill resolves to 裂石·霄");
        let s_21101 = rs
            .resolve_encounter_school(Some(21101001), None, None)
            .expect("21101 skill resolves to 裂石·霄");
        assert_eq!(s_20802.liupai_id, 16);
        assert_eq!(s_20802.channel, "B");
        assert_eq!(s_21101.liupai_id, 16);

        let comp = &rs.damage_composition[&16];
        assert!((comp.physical - 0.6810345236147715).abs() < 1e-12);
        assert!((comp.attribute - 0.31896547638522854).abs() < 1e-12);
        let aw = &rs.attack_weights[&16];
        assert_eq!(aw.physical, 0.74);
        assert_eq!(aw.attribute, 0.26);

        // Shared 横刀 skill 20801010 ([20801, 20802]) must stay ambiguous without exact calcpoint/kungfu.
        assert!(
            rs.resolve_encounter_school(Some(20801010), None, None)
                .is_none()
        );
        assert!(
            rs.resolve_encounter_school(Some(20801010), Some(2080101001), None)
                .is_none()
        );
        // Exact calcpoint or observed currentKungfu breaks the tie cleanly.
        assert_eq!(
            rs.resolve_encounter_school(Some(20801010), Some(2080200101), None)
                .unwrap()
                .liupai_id,
            16
        );
        assert_eq!(
            rs.resolve_encounter_school(Some(20801010), None, Some(20802))
                .unwrap()
                .liupai_id,
            16
        );
        assert_eq!(
            rs.resolve_encounter_school(Some(20801010), None, Some(20801))
                .unwrap()
                .liupai_id,
            2
        );
    }

    #[test]
    fn rdps_20261225_mijin_absence_conditional_and_non_normal_gate() {
        let domain = load_domain();
        let gd = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let dps = ActorId(0x1010);
        let sup = ActorId(0x1020);
        let boss = ActorId(0x9010);
        let attrs = ActorAttributesSnapshot::default();

        // 1. With 易伤 200100 (self-applied) active on target: 迷津 gives base 3% only.
        let eff_with_ys = vec![
            mk_eff(21000281, boss, Some(sup), 1, "mj"),
            mk_eff(200100, boss, Some(dps), 1, "ys"),
        ];
        let r_with_ys = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_with_ys,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: Some(20101),
                encounter_school: None,
                game_data: &gd,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2037301), // normal damageType=1
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: None,
                target_state_known: true,
            },
        )
        .unwrap();
        let exp_with_ys = 10000.0 * (0.03 / 1.11);
        assert!((r_with_ys.gain - exp_with_ys).abs() < 1e-9);

        // 2. Without 200100 & target_state_known == true: 迷津 gives 3% + 3% = 6%.
        let eff_mijin = vec![mk_eff(21000281, boss, Some(sup), 1, "mj")];
        let r_absent_known = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_mijin,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: Some(20101),
                encounter_school: None,
                game_data: &gd,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2037301),
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: None,
                target_state_known: true,
            },
        )
        .unwrap();
        assert!((r_absent_known.gain - 10000.0 * (0.06 / 1.06)).abs() < 1e-9);

        // 3. Without 200100 & target_state_known == false: 3% only + target_buff_absence_unknown:21000281.
        let r_absent_unknown = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_mijin,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: Some(20101),
                encounter_school: None,
                game_data: &gd,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2037301),
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: None,
                target_state_known: false,
            },
        )
        .unwrap();
        assert!((r_absent_unknown.gain - 10000.0 * (0.03 / 1.03)).abs() < 1e-9);
        assert!(
            r_absent_unknown
                .issues
                .iter()
                .any(|i| i == "target_buff_absence_unknown:21000281")
        );

        // 4. 裂石·霄 (kungfu 20802) adds +6% conditional -> 12% total.
        let r_xiao = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_mijin,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: Some(20802),
                encounter_school: None,
                game_data: &gd,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2037301),
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: None,
                target_state_known: true,
            },
        )
        .unwrap();
        assert!((r_xiao.gain - 10000.0 * (0.12 / 1.12)).abs() < 1e-9);

        // 5. Non-normal calcpoint 2037701 (damageType=2): skipped completely.
        let r_non_normal = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_mijin,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: Some(20802),
                encounter_school: None,
                game_data: &gd,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2037701),
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: None,
                target_state_known: true,
            },
        )
        .unwrap();
        assert_eq!(r_non_normal.gain, 0.0);
    }

    #[test]
    fn rdps_20261225_same_clock_duration_extension_and_no_resurrection() {
        let domain = load_domain();
        let gd = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let mut stream = SimpleRdpsStream::with_game_data_identity(domain, gd);
        let sup = ActorId(0x2001);
        let boss = ActorId(0x9020);

        // Apply 迷津 (21000281) 15s at t=1000 -> expires at 16_000.
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                boss,
                Some(sup),
                21000281,
                1,
                "mijin_1",
                15.0,
                5000.0,
                Some(true),
                false,
            ),
            1_000,
            Some(1),
        );
        assert_eq!(stream.buff_history().len(), 1);
        assert_eq!(stream.buff_history()[0].end_ms, 16_000);

        // 覆泽 (10280211) from contextIds is retained in buff_history.
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                sup,
                Some(sup),
                10280211,
                1,
                "fuze_1",
                10.0,
                5045.0,
                Some(true),
                false,
            ),
            5_500,
            Some(2),
        );
        assert!(stream.buff_history().iter().any(|iv| iv.buff_no == 10280211));

        // Same-clock duration delta extension at t=6000 (+3s -> 18s): expires at 19_000 (NOT 24_000!).
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "update",
                boss,
                Some(sup),
                21000281,
                1,
                "mijin_1",
                18.0,
                5000.0,
                Some(false),
                false,
            ),
            6_000,
            Some(3),
        );
        let mijin_ivs: Vec<_> = stream
            .buff_history()
            .iter()
            .filter(|iv| iv.buff_no == 21000281)
            .collect();
        assert_eq!(mijin_ivs.len(), 2);
        assert_eq!(mijin_ivs[0].end_ms, 6_000);
        assert_eq!(mijin_ivs[1].start_ms, 6_000);
        assert_eq!(mijin_ivs[1].end_ms, 19_000);

        // Post-expiry update without start_ts change & field_patch MUST NOT resurrect!
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "update",
                boss,
                Some(sup),
                21000281,
                1,
                "mijin_1",
                21.0,
                5000.0,
                Some(false),
                false,
            ),
            20_000,
            Some(4),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "field_patch",
                boss,
                Some(sup),
                21000281,
                1,
                "mijin_1",
                22.0,
                5000.0,
                Some(false),
                false,
            ),
            20_500,
            Some(5),
        );
        let mijin_count = stream
            .buff_history()
            .iter()
            .filter(|iv| iv.buff_no == 21000281)
            .count();
        assert_eq!(mijin_count, 2);
    }

    #[test]
    fn rdps_20261225_quanwei_fuliangyiye_and_shared_typed_damage_pool() {
        let domain = load_domain();
        let gd = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let xiao = domain.rdps_20261225().liupai_by_id.get(&16).unwrap();
        let dps = ActorId(0x3001);
        let sup1 = ActorId(0x3002);
        let sup2 = ActorId(0x3003);
        let sup3 = ActorId(0x3004);
        let boss = ActorId(0x9030);
        let attrs = ActorAttributesSnapshot::default();

        // 1. Untagged normal calcpoint 2037301 + external 泉威 404017 -> base 3%.
        let eff_qw = vec![mk_eff(404017, boss, Some(sup3), 1, "qw")];
        let r_base = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_qw,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(xiao),
                game_data: &gd,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2037301),
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: None,
                target_state_known: true,
            },
        )
        .unwrap();
        assert!((r_base.gain - 10000.0 * (0.03 / 1.03)).abs() < 1e-9);

        // 2. Tagged normal calcpoint 2020420101 (tag 1142 in 1141..1148) -> 3% + 5% = 8%.
        let r_tagged = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_qw,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(xiao),
                game_data: &gd,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2020420101),
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: None,
                target_state_known: true,
            },
        )
        .unwrap();
        assert!((r_tagged.gain - 10000.0 * (0.08 / 1.08)).abs() < 1e-9);

        // 3. Attacker 浮梁一夜 10275230 adds +8% personal typedDamage (dilutes external share, no extra GIVEN).
        let eff_qw_flyy = vec![
            mk_eff(404017, boss, Some(sup3), 1, "qw"),
            mk_eff(10275230, dps, Some(dps), 1, "flyy"),
        ];
        let r_flyy = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_qw_flyy,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(xiao),
                game_data: &gd,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2020420101),
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: None,
                target_state_known: true,
            },
        )
        .unwrap();
        assert!((r_flyy.gain - 10000.0 * (0.08 / 1.16)).abs() < 1e-9);
        assert_eq!(r_flyy.credit.len(), 1);
        assert_eq!(r_flyy.credit[0].provider_id, ProviderId::Actor(sup3));
        assert_eq!(r_flyy.observed_personal_entries, 1);

        // 4. 裁云 109803 (2%) + 离猎 221005 (2%) + 泉威 404017 (8%) pool additively in typed-damage.
        let eff_pooled = vec![
            mk_eff(109803, dps, Some(sup1), 1, "cy"),
            mk_eff(221005, boss, Some(sup2), 1, "ll"),
            mk_eff(404017, boss, Some(sup3), 1, "qw"),
        ];
        let r_pool = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_pooled,
                source_attrs: &attrs,
                target_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(xiao),
                game_data: &gd,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2020420101),
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: None,
                target_state_known: true,
            },
        )
        .unwrap();
        let exp_pool = 10000.0 * (0.12 / 1.12);
        assert!((r_pool.gain - exp_pool).abs() < 1e-9);
        assert_eq!(r_pool.pools.len(), 1);
        assert_eq!(r_pool.pools[0].id, "typed-damage");
        let c1 = r_pool
            .credit
            .iter()
            .find(|c| c.provider_id == ProviderId::Actor(sup1))
            .unwrap()
            .credited_damage;
        let c2 = r_pool
            .credit
            .iter()
            .find(|c| c.provider_id == ProviderId::Actor(sup2))
            .unwrap()
            .credited_damage;
        let c3 = r_pool
            .credit
            .iter()
            .find(|c| c.provider_id == ProviderId::Actor(sup3))
            .unwrap()
            .credited_damage;
        assert!((c1 - exp_pool * (0.02 / 0.12)).abs() < 1e-9);
        assert!((c2 - exp_pool * (0.02 / 0.12)).abs() < 1e-9);
        assert!((c3 - exp_pool * (0.08 / 0.12)).abs() < 1e-9);
    }

    #[test]
    fn rdps_20261225_huanming_gu_chain_provenance_just_removed_and_equal_split() {
        let domain = load_domain();
        let gd = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let xiao = domain.rdps_20261225().liupai_by_id.get(&16).unwrap();
        let dps = ActorId(0x4001);
        let sup1 = ActorId(0x4002);
        let sup2 = ActorId(0x4003);
        let boss = ActorId(0x9040);
        let space = ActorId(0x5040);

        // 1. Stream test: confirmed 1->2 stacks on 10250131 + same-ordinal remove -> 10250136 at 3 stacks.
        let mut stream =
            SimpleRdpsStream::with_game_data_identity(Arc::clone(&domain), gd.clone());
        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(278),
            dungeon_game_id: Some(620),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(24800015),
                custom_value_id: None,
                serial_id: Some(6),
                dungeon_serial_id: 6,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-25T10:00:00.000Z",
            1_000_000,
        );
        stream.observe_attribute(&AttributeEvent {
            target_actor_hash: Some(boss),
            target_class: Some("Npc".to_string()),
            attribute: Some("W_ATK_PEN_RDC".to_string()),
            initial: true,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(80.0),
            reason: None,
        });
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                boss,
                Some(sup1),
                10250131,
                1,
                "hm_base",
                10.0,
                100.0,
                Some(true),
                false,
            ),
            1_000_100,
            Some(1),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "update",
                boss,
                Some(sup2),
                10250131,
                2,
                "hm_base",
                10.0,
                101.0,
                Some(true),
                true,
            ),
            1_000_200,
            Some(2),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "remove_candidate",
                boss,
                Some(sup2),
                10250131,
                2,
                "hm_base",
                10.0,
                101.0,
                Some(false),
                false,
            ),
            1_000_300,
            Some(3),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                boss,
                Some(sup2),
                10250136,
                3,
                "hm_gu",
                10.0,
                102.0,
                Some(true),
                false,
            ),
            1_000_300,
            Some(3),
        );

        let gu_iv = stream
            .buff_history()
            .iter()
            .rev()
            .find(|iv| iv.buff_no == 10250136)
            .expect("10250136 interval recorded");
        assert_eq!(gu_iv.stack_parts, Some(vec![(sup1, 1), (sup2, 2)]));

        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10000.0,
                hurt: 0.0,
                raw_skill_id: Some(20802001),
                raw_calcpoint_id: Some(2037301),
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_500,
            Some(4),
        );
        stream.observe_statistic(
            155,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 10000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: sup1,
                    damage: 0.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: sup2,
                    damage: 0.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:00:01.000Z",
            1_001_000,
            Some(5),
        );
        let snap = stream.snapshot();
        assert_eq!(snap.status, "estimated");
        assert!(
            !snap
                .reasons
                .iter()
                .any(|r| r.starts_with("huanming_equal_confirmed_providers"))
        );
        let g1 = snap
            .actors
            .iter()
            .find(|a| a.id == sup1)
            .unwrap()
            .external_given;
        let g2 = snap
            .actors
            .iter()
            .find(|a| a.id == sup2)
            .unwrap()
            .external_given;
        assert!(g1 > 0.0 && g2 > 0.0);
        assert!((g2 / g1 - 2.0).abs() < 1e-6, "expected 1:2 split, got g1={g1} g2={g2}");

        // 2. Unresolved batched stacks (missing stack_parts): equal split across confirmed providers.
        let mut target_attrs = ActorAttributesSnapshot::default();
        target_attrs.base_resistance = Some(80.0);
        let source_attrs = ActorAttributesSnapshot::default();
        let mut eff_unresolved = mk_eff(10250136, boss, Some(sup2), 4, "hm_gu_jump");
        eff_unresolved.ambiguous_stack_owner = true;
        eff_unresolved.chain_providers = Some(vec![sup2, sup1]);
        let r_eq = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &[eff_unresolved],
                source_attrs: &source_attrs,
                target_attrs: &target_attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(xiao),
                game_data: &gd,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2037301),
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: Some(true),
                target_state_known: true,
            },
        )
        .unwrap();
        assert!(
            r_eq.issues
                .iter()
                .any(|i| i == "huanming_equal_confirmed_providers:2")
        );
        assert_eq!(r_eq.credit.len(), 2);
        assert!((r_eq.credit[0].weight - 0.5).abs() < 1e-12);
        assert!((r_eq.credit[1].weight - 0.5).abs() < 1e-12);
        assert!((r_eq.credit[0].credited_damage - r_eq.credit[1].credited_damage).abs() < 1e-9);
    }

    #[test]
    fn rdps_20261225_qingyimei_full_stack_attr_res_fufeng_dual_and_shuogu_200280_200281() {
        let domain = load_domain();
        let gd_new = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let xiao = domain.rdps_20261225().liupai_by_id.get(&16).unwrap();
        let jun_legacy = domain.liupai_by_id.get(&2).unwrap();
        let dps = ActorId(0x5001);
        let sup = ActorId(0x5002);
        let boss = ActorId(0x9050);
        let source_attrs = ActorAttributesSnapshot::default();
        let mut target_attrs = ActorAttributesSnapshot::default();
        target_attrs.base_defense = Some(1000.0);
        target_attrs.base_resistance = Some(80.0);
        target_attrs.set_attr_res("B", Some(40.0));

        // 1. 青衣魅 10204218 at 5 stacks -> defense (0.06) + resistance (6) + attribute-resistance (6).
        let eff_qym5 = vec![mk_eff(10204218, boss, Some(sup), 5, "qym5")];
        let r_qym5 = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_qym5,
                source_attrs: &source_attrs,
                target_attrs: &target_attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(xiao),
                game_data: &gd_new,
                schema_preset: Some(10487),
                raw_calcpoint_id: None,
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: Some(true),
                target_state_known: true,
            },
        )
        .unwrap();
        assert!(r_qym5.pools.iter().any(|p| p.id == "defense"));
        assert!(r_qym5.pools.iter().any(|p| p.id == "resistance"));
        assert!(r_qym5.pools.iter().any(|p| p.id == "attribute-resistance"));

        // At 4 stacks: defense only.
        let eff_qym4 = vec![mk_eff(10204218, boss, Some(sup), 4, "qym4")];
        let r_qym4 = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_qym4,
                source_attrs: &source_attrs,
                target_attrs: &target_attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(xiao),
                game_data: &gd_new,
                schema_preset: Some(10487),
                raw_calcpoint_id: None,
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: Some(true),
                target_state_known: true,
            },
        )
        .unwrap();
        assert_eq!(r_qym4.pools.len(), 1);
        assert_eq!(r_qym4.pools[0].id, "defense");

        // 2. 扶风 200225 on 2026-12-25: 3% across BOTH physical (0.74) & attribute (0.26).
        let eff_ff = vec![mk_eff(200225, dps, Some(sup), 1, "ff")];
        let r_ff_new = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_ff,
                source_attrs: &source_attrs,
                target_attrs: &target_attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(xiao),
                game_data: &gd_new,
                schema_preset: Some(10487),
                raw_calcpoint_id: None,
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: Some(true),
                target_state_known: true,
            },
        )
        .unwrap();
        let exp_ff_new = 10000.0 * (1.0 - 1.0 / 1.03) * (0.74 + 0.26);
        assert!((r_ff_new.gain - exp_ff_new).abs() < 1e-9);

        // Legacy v48 扶风 200225 stays 6% attribute-only (0.26).
        let r_ff_leg = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_ff,
                source_attrs: &source_attrs,
                target_attrs: &target_attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(jun_legacy),
                game_data: &GameDataIdentity::LegacyUnversioned,
                schema_preset: Some(10487),
                raw_calcpoint_id: None,
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: Some(true),
                target_state_known: true,
            },
        )
        .unwrap();
        let exp_ff_leg = 10000.0 * (1.0 - 1.0 / 1.06) * 0.26;
        assert!((r_ff_leg.gain - exp_ff_leg).abs() < 1e-9);

        // 3. 烁鼓 200280 (15%) external vs 烁鼓·自身强化 200281 (21% providerOnly).
        let eff_sg280 = vec![mk_eff(200280, dps, Some(sup), 1, "sg280")];
        let r_sg280 = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_sg280,
                source_attrs: &source_attrs,
                target_attrs: &target_attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(xiao),
                game_data: &gd_new,
                schema_preset: Some(10487),
                raw_calcpoint_id: None,
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: Some(true),
                target_state_known: true,
            },
        )
        .unwrap();
        assert!((r_sg280.gain - 10000.0 * (1.0 - 1.0 / 1.15)).abs() < 1e-9);

        let eff_sg281 = vec![mk_eff(200281, dps, Some(sup), 1, "sg281")];
        let r_sg281 = simple_hit_credit(
            &domain,
            &HitCreditInput {
                amount: 10000.0,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                effects: &eff_sg281,
                source_attrs: &source_attrs,
                target_attrs: &target_attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: Some(xiao),
                game_data: &gd_new,
                schema_preset: Some(10487),
                raw_calcpoint_id: None,
                raw_skill_id: None,
                damage_flags: None,
                personal_damage_bonus: Some(0.0),
                conditional_damage_eligible: Some(true),
                target_state_known: true,
            },
        )
        .unwrap();
        assert_eq!(r_sg281.gain, 0.0);
        assert!(
            r_sg281
                .issues
                .iter()
                .any(|i| i == "source_only_attack_variant")
        );
        assert!(r_sg281.issues.iter().any(|i| i == "provider_only:200281"));
    }

    #[test]
    fn personal_baseline_integer_mutex_family_deduplicates_both_versions() {
        use crate::personal_baseline::{PersonalEvalContext, observed_personal_baseline};
        use rustc_hash::FxHashSet;

        let domain = load_domain();
        let dps = ActorId(0x6001);
        let boss = ActorId(0x9060);
        let attrs = ActorAttributesSnapshot::default();
        let excluded = FxHashSet::default();
        let gd_new = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());

        // Integer mutexFamily 200093 shared by 200093 (0.10) and 200095 (0.20) -> strongest 0.20 only!
        let eff_water = vec![
            mk_eff(200093, dps, Some(dps), 1, "w1"),
            mk_eff(200095, dps, Some(dps), 1, "w2"),
        ];
        for gd in [&GameDataIdentity::LegacyUnversioned, &gd_new] {
            let totals = observed_personal_baseline(
                &domain,
                &PersonalEvalContext {
                    effects: &eff_water,
                    excluded_baseline_buff_nos: &excluded,
                    source_actor_hash: dps,
                    target_actor_hash: Some(boss),
                    target_attrs: &attrs,
                    source_attrs: &attrs,
                    target_weak: Some(false),
                    current_kungfu: None,
                    encounter_school: None,
                    game_data: gd,
                    schema_preset: Some(10487),
                    raw_calcpoint_id: Some(2037301),
                    raw_skill_id: None,
                    damage_flags: None,
                },
            );
            assert!(
                (totals.damage - 0.20).abs() < 1e-12,
                "expected mutex-deduped 0.20, got {}",
                totals.damage
            );
        }

        // 2026-12-25 integer mutexFamily 10280311 shared by 10280311 (2*3=6) & 10280341 (3*4=12) -> 12 per channel.
        let eff_xiao_pen = vec![
            mk_eff(10280311, dps, Some(dps), 2, "p1"),
            mk_eff(10280341, dps, Some(dps), 3, "p2"),
        ];
        let totals_pen = observed_personal_baseline(
            &domain,
            &PersonalEvalContext {
                effects: &eff_xiao_pen,
                excluded_baseline_buff_nos: &excluded,
                source_actor_hash: dps,
                target_actor_hash: Some(boss),
                target_attrs: &attrs,
                source_attrs: &attrs,
                target_weak: Some(false),
                current_kungfu: None,
                encounter_school: None,
                game_data: &gd_new,
                schema_preset: Some(10487),
                raw_calcpoint_id: Some(2037301),
                raw_skill_id: None,
                damage_flags: None,
            },
        );
        assert!((totals_pen.penetration[0] - 12.0).abs() < 1e-12);
        assert!((totals_pen.penetration[2] - 12.0).abs() < 1e-12);
    }

    #[test]
    fn resolves_20261225_four_new_bosses_admitted_preset_and_split_peer() {
        let domain = load_domain();
        let boss = ActorId(0x7001);
        let peer_actor = ActorId(0x7002);
        let space = ActorId(0x8001);

        assert_eq!(domain.display_name_by_npc_no(155).as_deref(), Some("骰子兄弟"));
        assert_eq!(domain.display_name_by_npc_no(156).as_deref(), Some("婴母"));
        assert_eq!(domain.display_name_by_npc_no(157).as_deref(), Some("妙算"));
        assert_eq!(domain.display_name_by_npc_no(158).as_deref(), Some("虚妄身"));

        let mk_ctx = |sid, gid, tpl, cv, serial, preset| EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(sid),
            dungeon_game_id: Some(gid),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(tpl),
                custom_value_id: cv,
                serial_id: Some(serial),
                dungeon_serial_id: serial,
            }],
            preset,
            decoder_proof: None,
        };

        // Built-in preset 10487 resolves all 4 new bosses + dungeonName + race/challenge variants.
        let dice_norm = domain
            .resolve_display_identity(
                &mk_ctx(278, 620, 24800015, None, 6, 10487),
                155,
                Some(HD_20261225_SHA),
            )
            .expect("骰子兄弟 normal");
        assert_eq!(dice_norm.boss_name, "骰子兄弟（普通模式）");
        assert_eq!(dice_norm.dungeon_name.as_deref(), Some("人间恶相"));
        assert!(dice_norm.display_only);

        let dice_chal = domain
            .resolve_display_identity(
                &mk_ctx(279, 621, 24800015, Some(248000152), 6, 10487),
                155,
                Some(HD_20261225_SHA),
            )
            .expect("骰子兄弟 race-challenge");
        assert_eq!(dice_chal.boss_name, "骰子兄弟（挑战模式）");
        assert_eq!(
            dice_chal.difficulty.as_ref().and_then(|d| d.variant.as_deref()),
            Some("race-challenge")
        );

        let yingmu = domain
            .resolve_display_identity(
                &mk_ctx(280, 620, 24900036, None, 1, 10487),
                156,
                Some(HD_20261225_SHA),
            )
            .expect("婴母 normal");
        assert_eq!(yingmu.boss_name, "婴母（普通模式）");
        assert_eq!(yingmu.dungeon_name.as_deref(), Some("人间恶相"));

        let miaosuan = domain
            .resolve_display_identity(
                &mk_ctx(284, 623, 22800014, None, 1, 10487),
                157,
                Some(HD_20261225_SHA),
            )
            .expect("妙算 normal");
        assert_eq!(miaosuan.boss_name, "妙算（普通模式）");
        assert_eq!(miaosuan.dungeon_name.as_deref(), Some("尔欲几时休"));

        let xuwang_race = domain
            .resolve_display_identity(
                &mk_ctx(289, 625, 18500041, Some(185000411), 1, 10487),
                158,
                Some(HD_20261225_SHA),
            )
            .expect("虚妄身 race-basic");
        assert_eq!(xuwang_race.boss_name, "虚妄身（普通模式）");
        assert_eq!(xuwang_race.dungeon_name.as_deref(), Some("尔欲几时休·普通竞速"));
        assert_eq!(
            xuwang_race
                .difficulty
                .as_ref()
                .and_then(|d| d.variant.as_deref()),
            Some("race-basic")
        );

        // Live 2026-12-25 preset=11180: rejected before admission, accepted after local/remote admission,
        // while staying display-only (resolve_attribution_boss stays None).
        let ctx_11180 = mk_ctx(278, 620, 24800015, None, 6, 11180);
        assert!(
            domain
                .resolve_display_identity(&ctx_11180, 155, Some(HD_20261225_SHA))
                .is_none()
        );
        domain.set_local_runtime_preset(Some(11180));
        let local_res = domain
            .resolve_display_identity(&ctx_11180, 155, Some(HD_20261225_SHA))
            .expect("admitted local runtime preset 11180 resolves 骰子兄弟");
        assert!(local_res.display_only);
        assert_eq!(local_res.dungeon_name.as_deref(), Some("人间恶相"));
        assert!(domain.resolve_attribution_boss(&ctx_11180, 155).is_none());

        domain.set_local_runtime_preset(None);
        assert!(
            domain
                .resolve_display_identity(&ctx_11180, 155, Some(HD_20261225_SHA))
                .is_none()
        );
        domain.admit_verified_remote_preset(11180, Some(HD_20261225_SHA));
        assert!(
            domain
                .resolve_display_identity(&ctx_11180, 155, Some(HD_20261225_SHA))
                .is_some()
        );

        // Split HP rules: legacy top-level splitHp (愁铃客 sid=250/gid=572) + 2026-12-25 splitPeer (sid=318/gid=648).
        let ctx_legacy_split = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(250),
            dungeon_game_id: Some(572),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(22800004),
                    custom_value_id: Some(228000042),
                    serial_id: Some(2),
                    dungeon_serial_id: 2,
                },
                NpcIdentityRow {
                    actor_hash: peer_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(22800007),
                    custom_value_id: Some(228000072),
                    serial_id: Some(4),
                    dungeon_serial_id: 4,
                },
            ],
            preset: 10487,
            decoder_proof: None,
        };
        let (leg_boss, leg_fake) = domain
            .resolve_split_hp_rule(&ctx_legacy_split, Some(149), None)
            .expect("legacy splitHp 愁铃客");
        assert!(!leg_boss.display_only);
        assert_eq!(leg_fake.npc_template_no, 22800007);
        assert_eq!(leg_fake.custom_value_id, Some(228000072));

        let ctx_20261225_split = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(318),
            dungeon_game_id: Some(648),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: boss,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(22800004),
                    custom_value_id: Some(228000049),
                    serial_id: Some(2),
                    dungeon_serial_id: 2,
                },
                NpcIdentityRow {
                    actor_hash: peer_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(22800007),
                    custom_value_id: Some(228000079),
                    serial_id: Some(4),
                    dungeon_serial_id: 4,
                },
            ],
            preset: 11180,
            decoder_proof: None,
        };
        let (new_boss, new_peer) = domain
            .resolve_split_hp_rule(&ctx_20261225_split, Some(149), Some(HD_20261225_SHA))
            .expect("2026-12-25 splitPeer 愁铃客");
        assert!(new_boss.display_only);
        assert_eq!(new_boss.boss_name, "愁铃客（普通模式）");
        assert_eq!(new_boss.dungeon_name.as_deref(), Some("苍影妖铃"));
        assert_eq!(new_boss.boss_actor_hash, boss);
        assert_eq!(new_peer.npc_template_no, 22800007);
        assert_eq!(new_peer.custom_value_id, Some(228000079));
        assert_eq!(new_peer.serial_id, 4);
        assert_eq!(new_peer.dungeon_serial_id, 4);
    }

    #[test]
    fn resolve_pre_pull_boss_candidates_locks_boss2_and_rejects_ambiguity() {
        let domain = load_domain();
        let space = ActorId(0x8801);
        let yingmu_actor = ActorId(0x7111_22e3_5ece_239e);
        let mechanic_actor = ActorId(0x3b25_2c9a_0000_0001);
        let xuwang_actor = ActorId(0xbae5_b157_38f5_02ce);
        let prop_actor = ActorId(0x351b_3043_0000_0001);
        let dummy_actor = ActorId(0x1033_0000_0000_0001);
        let dup_boss_actor = ActorId(0x7111_22e3_5ece_239f);

        // 1. 婴母 (sid=280, gid=620, 24900036) + untargetable mechanic 24900037 (dser=-1) under preset=11180.
        let ctx_yingmu = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(280),
            dungeon_game_id: Some(620),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: yingmu_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24900036),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                },
                NpcIdentityRow {
                    actor_hash: mechanic_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24900037),
                    custom_value_id: None,
                    serial_id: None,
                    dungeon_serial_id: -1,
                },
            ],
            preset: 11180,
            decoder_proof: None,
        };

        // Unadmitted preset=11180 must be rejected pre-pull.
        assert!(
            domain
                .resolve_pre_pull_boss_candidates(&ctx_yingmu, Some(HD_20261225_SHA))
                .is_none()
        );

        // LocalRuntime-admitted preset=11180 locks cleanly onto 婴母 and ignores 24900037 (dser=-1).
        domain.set_local_runtime_preset(Some(11180));
        let ym_local = domain
            .resolve_pre_pull_boss_candidates(&ctx_yingmu, Some(HD_20261225_SHA))
            .expect("admitted local preset 11180 locks 婴母 pre-pull");
        assert_eq!(ym_local.boss_actor_hash, yingmu_actor);
        assert_eq!(ym_local.boss_name, "婴母（普通模式）");
        assert_eq!(ym_local.dungeon_name.as_deref(), Some("人间恶相"));
        assert!(ym_local.display_only);
        assert_eq!(
            ym_local.difficulty.as_ref().map(|d| d.mode.as_str()),
            Some("normal")
        );

        // RemoteSigned-admitted preset=11180 also locks cleanly after clearing local runtime preset.
        domain.set_local_runtime_preset(None);
        assert!(
            domain
                .resolve_pre_pull_boss_candidates(&ctx_yingmu, Some(HD_20261225_SHA))
                .is_none()
        );
        domain.admit_verified_remote_preset(11180, Some(HD_20261225_SHA));
        let ym_remote = domain
            .resolve_pre_pull_boss_candidates(&ctx_yingmu, Some(HD_20261225_SHA))
            .expect("admitted remote preset 11180 locks 婴母 pre-pull");
        assert_eq!(ym_remote.boss_actor_hash, yingmu_actor);
        assert_eq!(ym_remote.boss_name, "婴母（普通模式）");

        // 2. Mechanic entity 24900037 (dser=-1) alone must never match.
        let ctx_mech_only = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(280),
            dungeon_game_id: Some(620),
            npcs: vec![NpcIdentityRow {
                actor_hash: mechanic_actor,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(24900037),
                custom_value_id: None,
                serial_id: None,
                dungeon_serial_id: -1,
            }],
            preset: 11180,
            decoder_proof: None,
        };
        assert!(
            domain
                .resolve_pre_pull_boss_candidates(&ctx_mech_only, Some(HD_20261225_SHA))
                .is_none()
        );

        // 3. 虚妄身 (sid=286, gid=623, 18500041) with static props & dummies locks cleanly under preset=11180.
        let ctx_xuwang = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(286),
            dungeon_game_id: Some(623),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: prop_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(18500049),
                    custom_value_id: None,
                    serial_id: Some(11),
                    dungeon_serial_id: 11,
                },
                NpcIdentityRow {
                    actor_hash: xuwang_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(18500041),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                },
                NpcIdentityRow {
                    actor_hash: dummy_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(103300000),
                    custom_value_id: None,
                    serial_id: None,
                    dungeon_serial_id: -1,
                },
            ],
            preset: 11180,
            decoder_proof: None,
        };
        let xw = domain
            .resolve_pre_pull_boss_candidates(&ctx_xuwang, Some(HD_20261225_SHA))
            .expect("admitted preset 11180 locks 虚妄身 pre-pull");
        assert_eq!(xw.boss_actor_hash, xuwang_actor);
        assert_eq!(xw.boss_name, "虚妄身（普通模式）");
        assert_eq!(xw.dungeon_name.as_deref(), Some("尔欲几时休"));
        assert!(xw.display_only);

        // 4. Ambiguous match: two distinct boss actors both matching returns None.
        let ctx_ambiguous = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(280),
            dungeon_game_id: Some(620),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: yingmu_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24900036),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                },
                NpcIdentityRow {
                    actor_hash: dup_boss_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24900036),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                },
            ],
            preset: 11180,
            decoder_proof: None,
        };
        assert!(
            domain
                .resolve_pre_pull_boss_candidates(&ctx_ambiguous, Some(HD_20261225_SHA))
                .is_none()
        );

        // 5. Duplicate row for the SAME actor_hash deduplicates cleanly to Some(yingmu_actor).
        let ctx_same_actor_dup = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(280),
            dungeon_game_id: Some(620),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: yingmu_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24900036),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                },
                NpcIdentityRow {
                    actor_hash: yingmu_actor,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24900036),
                    custom_value_id: None,
                    serial_id: Some(1),
                    dungeon_serial_id: 1,
                },
            ],
            preset: 11180,
            decoder_proof: None,
        };
        let dedup = domain
            .resolve_pre_pull_boss_candidates(&ctx_same_actor_dup, Some(HD_20261225_SHA))
            .expect("same-actor duplicate deduplicates cleanly");
        assert_eq!(dedup.boss_actor_hash, yingmu_actor);

        // 6. Scoped catalog pre-pull match works without game_data_manifest_sha256 (display_only=false).
        let scoped_boss = ActorId(0x9999_0000_0000_0001);
        let ctx_scoped = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(250),
            dungeon_game_id: Some(572),
            npcs: vec![NpcIdentityRow {
                actor_hash: scoped_boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800004),
                custom_value_id: Some(228000042),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        let scoped_res = domain
            .resolve_pre_pull_boss_candidates(&ctx_scoped, None)
            .expect("scoped catalog resolves 愁铃客（挑战模式） pre-pull");
        assert_eq!(scoped_res.boss_actor_hash, scoped_boss);
        assert_eq!(scoped_res.boss_name, "愁铃客（挑战模式）");
        assert!(!scoped_res.display_only);
    }

    #[test]
    fn rdps_bag_snapshot_preserves_huanming_gu_stack_parts_timed_expiry_and_ambiguity() {
        let domain = load_domain();
        let gd = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let mut stream = SimpleRdpsStream::with_game_data_identity(Arc::clone(&domain), gd);

        let dps = ActorId(0x4101);
        let sup1 = ActorId(0x4102);
        let sup2 = ActorId(0x4103);
        let boss = ActorId(0x9101);
        let space = ActorId(0x5101);

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(278),
            dungeon_game_id: Some(620),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(24800015),
                custom_value_id: None,
                serial_id: Some(6),
                dungeon_serial_id: 6,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-25T10:00:00.000Z",
            1_000_000,
        );
        for (attr, val) in [("W_ATK_PEN_RDC", 80.0), ("W_DEF", 1000.0)] {
            stream.observe_attribute(&AttributeEvent {
                target_actor_hash: Some(boss),
                target_class: Some("Npc".to_string()),
                attribute: Some(attr.to_string()),
                initial: true,
                salt_generation: Some(1),
                salt_known: true,
                status: "decoded-observation".to_string(),
                value: Some(val),
                reason: None,
            });
        }

        // Build 幻鸣·固 (10250136) with confirmed stack_parts = [(sup1, 1), (sup2, 2)] expiring at 1_010_300.
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                boss,
                Some(sup1),
                10250131,
                1,
                "hm_base",
                10.0,
                100.0,
                Some(true),
                false,
            ),
            1_000_100,
            Some(1),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "update",
                boss,
                Some(sup2),
                10250131,
                2,
                "hm_base",
                10.0,
                101.0,
                Some(true),
                true,
            ),
            1_000_200,
            Some(2),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "remove_candidate",
                boss,
                Some(sup2),
                10250131,
                2,
                "hm_base",
                10.0,
                101.0,
                Some(false),
                false,
            ),
            1_000_300,
            Some(3),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                boss,
                Some(sup2),
                10250136,
                3,
                "hm_gu",
                10.0,
                102.0,
                Some(true),
                false,
            ),
            1_000_300,
            Some(3),
        );

        // Apply 迷津 (21000281) 15s at t=1_001_000 -> expires at 1_016_000.
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                boss,
                Some(sup1),
                21000281,
                1,
                "mj_1",
                15.0,
                110.0,
                Some(true),
                false,
            ),
            1_001_000,
            Some(4),
        );

        // Apply ambiguous 青衣魅 (10204218, maxStacks=5) across sup1 -> sup2 at t=1_001_200 -> expires at 1_011_200.
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                boss,
                Some(sup1),
                10204218,
                1,
                "qym_1",
                10.0,
                111.0,
                Some(true),
                false,
            ),
            1_001_100,
            Some(5),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "update",
                boss,
                Some(sup2),
                10204218,
                2,
                "qym_1",
                10.0,
                112.0,
                Some(true),
                true,
            ),
            1_001_200,
            Some(6),
        );

        // Live `bag_snapshot` at t=1_005_000: Invalidate("bag_snapshot") followed by snapshot rows.
        stream.observe_monitor_invalidate_with_reason(
            Some(boss),
            Some("ac_buffs"),
            1_005_000,
            Some("bag_snapshot"),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "snapshot",
                boss,
                Some(sup2),
                10250136,
                3,
                "hm_gu",
                10.0,
                102.0,
                Some(false),
                false,
            ),
            1_005_000,
            Some(10),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "snapshot",
                boss,
                Some(sup1),
                21000281,
                1,
                "mj_1",
                18.0, // same_clock +3s extension: 1_016_000 -> 1_019_000 (NOT 1_023_000!)
                110.0,
                Some(false),
                false,
            ),
            1_005_000,
            Some(10),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "snapshot",
                boss,
                Some(sup2),
                10204218,
                2,
                "qym_1",
                10.0,
                112.0,
                Some(false),
                false,
            ),
            1_005_000,
            Some(10),
        );

        // Verify buff_history preserved stack_parts, non-inflated expiries, same_clock delta, and ambiguity.
        let gu_iv = stream
            .buff_history()
            .iter()
            .rev()
            .find(|iv| iv.buff_no == 10250136)
            .expect("10250136 snapshot interval");
        assert_eq!(gu_iv.start_ms, 1_005_000);
        assert_eq!(gu_iv.end_ms, 1_010_300);
        assert_eq!(gu_iv.stack_parts, Some(vec![(sup1, 1), (sup2, 2)]));

        let mj_iv = stream
            .buff_history()
            .iter()
            .rev()
            .find(|iv| iv.buff_no == 21000281)
            .expect("21000281 snapshot interval");
        assert_eq!(mj_iv.start_ms, 1_005_000);
        assert_eq!(mj_iv.end_ms, 1_019_000);

        let qym_iv = stream
            .buff_history()
            .iter()
            .rev()
            .find(|iv| iv.buff_no == 10204218)
            .expect("10204218 snapshot interval");
        assert_eq!(qym_iv.start_ms, 1_005_000);
        assert_eq!(qym_iv.end_ms, 1_011_200);
        assert!(qym_iv.ambiguous_stack_owner);

        // Live hit after bag_snapshot still splits 幻鸣·固 1:2 between sup1 & sup2 and keeps 青衣魅 ambiguous.
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10000.0,
                hurt: 0.0,
                raw_skill_id: Some(20802001),
                raw_calcpoint_id: Some(2037301),
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_005_500,
            Some(11),
        );
        stream.observe_statistic(
            155,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 10000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: sup1,
                    damage: 0.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: sup2,
                    damage: 0.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:00:06.000Z",
            1_006_000,
            Some(12),
        );
        let snap = stream.snapshot();
        assert_eq!(snap.status, "estimated");
        let hm_sup1 = snap
            .transfers
            .iter()
            .find(|t| t.rule_id == "10250136" && t.provider_id == sup1.to_hex_16())
            .expect("sup1 10250136 transfer")
            .credited_damage;
        let hm_sup2 = snap
            .transfers
            .iter()
            .find(|t| t.rule_id == "10250136" && t.provider_id == sup2.to_hex_16())
            .expect("sup2 10250136 transfer")
            .credited_damage;
        assert!((hm_sup2 / hm_sup1 - 2.0).abs() < 1e-6);
        assert!(
            snap.reasons
                .iter()
                .any(|r| r == "ambiguous_stack_owner:10204218")
        );

        // Stashed snapshot_priors expire once t_ms advances past obs_ms.
        stream.observe_monitor_invalidate_with_reason(
            Some(boss),
            Some("ac_buffs"),
            1_007_000,
            Some("bag_snapshot"),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "snapshot",
                boss,
                Some(sup2),
                10250136,
                3,
                "hm_gu",
                10.0,
                102.0,
                Some(false),
                false,
            ),
            1_007_500,
            Some(13),
        );
        let stale_iv = stream
            .buff_history()
            .iter()
            .rev()
            .find(|iv| iv.buff_no == 10250136)
            .unwrap();
        assert_eq!(stale_iv.end_ms, 1_017_500);
        assert_eq!(stale_iv.stack_parts, None);
    }

    #[test]
    fn rdps_target_state_known_isolated_per_target_resynced_on_empty_bag_snapshot_and_reset_on_new_space()
    {
        use crate::gap_reconstruction::FrozenJumpSnapshot;
        use rustc_hash::{FxHashMap, FxHashSet};

        let domain = load_domain();
        let gd = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let dps = ActorId(0x4201);
        let sup = ActorId(0x4202);
        let boss1 = ActorId(0x9201);
        let unrelated_add = ActorId(0x9202);
        let boss2 = ActorId(0x9203);
        let space1 = ActorId(0x5201);
        let space2 = ActorId(0x5202);

        // 1. FrozenJumpSnapshot computes target_state_known per target (unrelated add never poisons boss).
        let mut uncertain = FxHashSet::default();
        uncertain.insert(unrelated_add);
        let frozen_with_add = FrozenJumpSnapshot {
            game_data: gd.clone(),
            schema_preset: Some(10487),
            uncertain_targets: uncertain,
            resynced: None,
            effects: Arc::new(Vec::new()),
            revisions: Arc::new(FxHashMap::default()),
            attributes: Arc::new(FxHashMap::default()),
            weak: Arc::new(FxHashMap::default()),
        };
        assert!(frozen_with_add.is_target_state_known(boss1));
        assert!(!frozen_with_add.is_target_state_known(unrelated_add));

        let mut resynced_set = FxHashSet::default();
        resynced_set.insert(boss1);
        let frozen_resynced = FrozenJumpSnapshot {
            game_data: gd.clone(),
            schema_preset: Some(10487),
            uncertain_targets: FxHashSet::default(),
            resynced: Some(resynced_set),
            effects: Arc::new(Vec::new()),
            revisions: Arc::new(FxHashMap::default()),
            attributes: Arc::new(FxHashMap::default()),
            weak: Arc::new(FxHashMap::default()),
        };
        assert!(frozen_resynced.is_target_state_known(boss1));
        assert!(!frozen_resynced.is_target_state_known(unrelated_add));

        // 2. Empty `bag_snapshot` on `ac_buffs` resyncs actors after `mark_gap()` even with 0 BuffEvents.
        let mut stream = SimpleRdpsStream::with_game_data_identity(Arc::clone(&domain), gd);
        let ctx1 = EncounterIdentityContext {
            space_hash: space1,
            dungeon_sid: Some(278),
            dungeon_game_id: Some(620),
            npcs: vec![
                NpcIdentityRow {
                    actor_hash: boss1,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24800015),
                    custom_value_id: None,
                    serial_id: Some(6),
                    dungeon_serial_id: 6,
                },
                NpcIdentityRow {
                    actor_hash: unrelated_add,
                    entity_class: "Npc".to_string(),
                    npc_template_no: Some(24800099),
                    custom_value_id: None,
                    serial_id: None,
                    dungeon_serial_id: -1,
                },
            ],
            preset: 10487,
            decoder_proof: None,
        };
        stream.mark_gap();
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space1,
                context: ctx1,
            },
            "2026-12-25T10:00:00.000Z",
            1_000_000,
        );
        // Empty ac_buffs bag_snapshot on dps & boss1 (zero BuffEvent snapshots) resyncs both!
        stream.observe_monitor_invalidate_with_reason(
            Some(dps),
            Some("ac_buffs"),
            1_000_050,
            Some("bag_snapshot"),
        );
        stream.observe_monitor_invalidate_with_reason(
            Some(boss1),
            Some("ac_buffs"),
            1_000_050,
            Some("bag_snapshot"),
        );
        // Unrelated add leaves AOI; must not poison boss1.
        stream.observe_monitor_invalidate_with_reason(
            Some(unrelated_add),
            None,
            1_000_080,
            Some("observed_aoi_leave"),
        );
        // Apply 迷津 (21000281) via apply_candidate (initial=false) on boss1 without 易伤 (200100).
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                boss1,
                Some(sup),
                21000281,
                1,
                "mj_b1",
                15.0,
                100.0,
                Some(true),
                false,
            ),
            1_000_100,
            Some(1),
        );
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss1,
                amount: 10000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: Some(2037301),
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_500,
            Some(2),
        );
        stream.observe_statistic(
            155,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 10000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: sup,
                    damage: 0.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:00:01.000Z",
            1_001_000,
            Some(3),
        );
        let snap1 = stream.snapshot();
        let expected_6pct = 10000.0 * (0.06 / 1.06);
        let sup_given1 = snap1
            .actors
            .iter()
            .find(|a| a.id == sup)
            .unwrap()
            .external_given;
        assert!(
            (sup_given1 - expected_6pct).abs() < 1e-6,
            "expected full 6% 迷津 after empty bag_snapshot resync, got {sup_given1}"
        );
        assert!(
            !snap1
                .reasons
                .iter()
                .any(|r| r.contains("target_buff_absence_unknown:21000281")
                    || r == "buff_state_unknown_after_transport_gap")
        );

        // 3. Prior transport gap is cleared completely on new SpaceData (`initial = true`).
        stream.mark_gap();
        let ctx2 = EncounterIdentityContext {
            space_hash: space2,
            dungeon_sid: Some(280),
            dungeon_game_id: Some(620),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss2,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(24900036),
                custom_value_id: None,
                serial_id: Some(1),
                dungeon_serial_id: 1,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: false,
                initial: true,
                previous_active: None,
                state_changed: false,
                space_hash: space2,
                context: ctx2.clone(),
            },
            "2026-12-25T10:05:00.000Z",
            2_000_000,
        );
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space2,
                context: ctx2,
            },
            "2026-12-25T10:05:01.000Z",
            2_001_000,
        );
        // No bag_snapshot or initial buff on dps/boss2 — new SpaceData already reset resynced = None!
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                boss2,
                Some(sup),
                21000281,
                1,
                "mj_b2",
                15.0,
                200.0,
                Some(true),
                false,
            ),
            2_001_100,
            Some(10),
        );
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss2,
                amount: 10000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: Some(2037301),
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            2_001_500,
            Some(11),
        );
        stream.observe_statistic(
            156,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 10000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: sup,
                    damage: 0.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:05:02.000Z",
            2_002_000,
            Some(12),
        );
        let snap2 = stream.snapshot();
        let sup_given2 = snap2
            .actors
            .iter()
            .find(|a| a.id == sup)
            .unwrap()
            .external_given;
        assert!(
            (sup_given2 - expected_6pct).abs() < 1e-6,
            "expected full 6% 迷津 in clean fight after new SpaceData, got {sup_given2}"
        );
        assert!(
            !snap2
                .reasons
                .iter()
                .any(|r| r.contains("target_buff_absence_unknown:21000281")
                    || r == "buff_state_unknown_after_transport_gap")
        );
    }

    #[test]
    fn rdps_reanchor_active_encounter_updates_anchor_and_space_hash_and_rejects_ended() {
        let domain = load_domain();
        let mut stream = SimpleRdpsStream::new(domain, None);
        let dps = ActorId(0x4301);
        let boss = ActorId(0x9301);
        let space = ActorId(0x5301);

        // No encounter yet -> returns false.
        assert!(!stream.reanchor_active_encounter("2026-12-25T10:00:00.000Z", 1_000_000, space));

        // Early-pull fallback encounter opens before SpaceData (space_hash = ActorId(0)).
        stream.start_fallback_encounter(155, "2026-12-25T09:59:59.950Z", 999_950);
        stream.observe_statistic(
            155,
            &[ActorStatisticRow {
                id_hash: dps,
                damage: 5000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
            "2026-12-25T09:59:59.950Z",
            999_950,
            Some(1),
        );
        assert_eq!(
            stream.current_encounter_anchor(),
            Some("2026-12-25T09:59:59.950Z")
        );

        // Reanchor when BossBattleState(true) arrives 50ms later with real space_hash.
        assert!(stream.reanchor_active_encounter("2026-12-25T10:00:00.000Z", 1_000_000, space));
        assert_eq!(
            stream.current_encounter_anchor(),
            Some("2026-12-25T10:00:00.000Z")
        );
        assert_eq!(
            stream.snapshot().encounter_anchor.as_deref(),
            Some("2026-12-25T10:00:00.000Z")
        );

        // Passing ActorId(0) updates anchor timestamp without clobbering real space_hash.
        assert!(stream.reanchor_active_encounter(
            "2026-12-25T10:00:00.010Z",
            1_000_010,
            ActorId(0),
        ));
        assert_eq!(
            stream.current_encounter_anchor(),
            Some("2026-12-25T10:00:00.010Z")
        );

        // BossBattleState(false) on `space` now matches `c.space_hash` and closes the encounter!
        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(278),
            dungeon_game_id: Some(620),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(24800015),
                custom_value_id: None,
                serial_id: Some(6),
                dungeon_serial_id: 6,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: false,
                initial: false,
                previous_active: Some(true),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-25T10:01:00.000Z",
            1_060_000,
        );
        assert!(!stream.has_active_encounter());
        assert!(stream.current_encounter_ended());

        // Ended encounter refuses reanchor and keeps its anchor unchanged.
        assert!(!stream.reanchor_active_encounter("2026-12-25T10:02:00.000Z", 1_120_000, space));
        assert_eq!(
            stream.current_encounter_anchor(),
            Some("2026-12-25T10:00:00.010Z")
        );
    }

    #[test]
    fn combat_model_rejects_nonfinite_damage_and_ended_stale_carryover_regressions() {
        let mut cm = combat_model::CombatModel::new();
        let p1 = ActorId(1);
        let p2 = ActorId(2);
        let space1 = ActorId(0x1111);
        let space2 = ActorId(0x2222);
        let mk = |id: ActorId, dmg: f64| ActorStatisticRow {
            id_hash: id,
            damage: dmg,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        // 1. NaN / ±Infinity damage returns early without mutating empty model.
        cm.ingest("s1", 155, 0.0, 10_000, &[mk(p1, f64::NAN)], None);
        cm.ingest("s1", 155, 0.0, 10_000, &[mk(p1, f64::INFINITY)], None);
        cm.ingest(
            "s1",
            155,
            0.0,
            10_000,
            &[mk(p1, 100.0), mk(p2, f64::NEG_INFINITY)],
            None,
        );
        assert!(cm.current.is_none());
        assert!(cm.history.is_empty());

        // 2. Start Pull 1 on Boss 1 (npc=155); NaN under another session must not archive or mutate it.
        let clk1 = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 155,
            start_ms: 10_000,
            end_ms: None,
            space_hash: Some(space1),
        };
        cm.ingest(
            "s1",
            155,
            0.0,
            11_000,
            &[mk(p1, 60_000_000.0), mk(p2, 45_000_000.0)],
            Some(clk1),
        );
        cm.ingest("s2", 155, 0.0, 15_000, &[mk(p1, f64::NAN)], None);
        assert!(cm.history.is_empty());
        assert_eq!(cm.current.as_ref().unwrap().npc_no, 155);
        assert_eq!(cm.current.as_ref().unwrap().actors.len(), 2);

        // 3. End Pull 1 without authoritative_seconds yet.
        cm.mark_clock_ended(20_000);

        // 3a. Post-wipe slightly-regressed carry-over heartbeat WITH fresh clock must be rejected!
        let fresh_clk_155 = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 155,
            start_ms: 50_000,
            end_ms: None,
            space_hash: Some(space1),
        };
        cm.ingest(
            "s1",
            155,
            0.0,
            51_000,
            &[mk(p1, 60_000_000.0), mk(p2, 44_900_000.0)],
            Some(fresh_clk_155.clone()),
        );
        assert!(cm.history.is_empty());
        assert!(cm.current.as_ref().unwrap().finalized);
        assert_eq!(cm.current.as_ref().unwrap().actors[&p2].damage, 45_000_000.0);

        // 3b. Boss 1 -> Boss 2 carry-over under new npc_no (with or without fresh clock) must be rejected!
        let fresh_clk_156 = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 156,
            start_ms: 50_000,
            end_ms: None,
            space_hash: Some(space2),
        };
        cm.ingest(
            "s1",
            156,
            0.0,
            52_000,
            &[mk(p1, 60_000_000.0), mk(p2, 45_000_000.0)],
            None,
        );
        cm.ingest(
            "s1",
            156,
            0.0,
            53_000,
            &[mk(p1, 60_000_000.0), mk(p2, 44_900_000.0)],
            Some(fresh_clk_156),
        );
        assert!(cm.history.is_empty());
        assert_eq!(cm.current.as_ref().unwrap().npc_no, 155);
        assert!(cm.current.as_ref().unwrap().finalized);

        // 3c. Delayed authoritative time_cost_seconds for same npc_no within 10s still attaches!
        cm.ingest(
            "s1",
            155,
            11.5,
            25_000,
            &[mk(p1, 60_000_000.0), mk(p2, 45_000_000.0)],
            None,
        );
        assert!(cm.history.is_empty());
        assert_eq!(cm.current.as_ref().unwrap().authoritative_seconds, Some(11.5));

        // 3d. Real Pull 2 damage with fresh clock DOES archive Pull 1 and open Pull 2.
        cm.ingest(
            "s1",
            155,
            0.0,
            55_000,
            &[mk(p1, 500_000.0), mk(p2, 300_000.0)],
            Some(fresh_clk_155),
        );
        assert_eq!(cm.history.len(), 1);
        assert_eq!(cm.history[0].authoritative_seconds, Some(11.5));
        assert!(!cm.current.as_ref().unwrap().finalized);
        assert_eq!(cm.current.as_ref().unwrap().npc_no, 155);
    }

    #[test]
    fn boss_qi_tracker_same_packet_arrival_out_of_range_and_timestamp_window() {
        let mut qi = combat_model::BossQiTracker::default();

        // Legacy method without timestamp remains a no-op when !weak.
        qi.observe_extension_buff_instance("legacy_pre", 200172, 5);
        assert_eq!(qi.extension_stacks, 0);

        // Stale pre-weak extension buff (< 10_000) and same-packet extension buff (== 10_000)
        // arrive before TargetQiState(weak=true) at 10_000.
        qi.observe_extension_buff_instance_at("stale_old", 200172, 10, 9_500);
        qi.observe_extension_buff_instance_at("same_pkt", 200172, 8, 10_000);
        assert_eq!(qi.extension_stacks, 0);

        qi.observe_qi(Some(0.0), Some(true), 10_000);
        assert!(qi.weak);
        assert_eq!(qi.extension_stacks, 8);
        assert_eq!(qi.remaining_weak_secs(10_000), Some((11.6, 1.6)));

        // Timestamp window check: extension observed at 12_000 is not applied at now_ms=11_000,
        // and applies at now_ms=12_000.
        qi.observe_extension_buff_instance_at("same_pkt", 200172, 12, 12_000);
        assert_eq!(qi.remaining_weak_secs(11_000), Some((9.0, 0.0)));
        assert_eq!(qi.remaining_weak_secs(12_000), Some((10.4, 2.4)));

        // Out-of-range stacks (0 or > max_stacks) return None instead of clamping.
        qi.observe_extension_buff_instance_at("same_pkt", 200172, 21, 12_000);
        assert_eq!(qi.extension_stacks, 0);
        assert_eq!(qi.remaining_weak_secs(12_000), None);

        qi.observe_extension_buff_instance_at("same_pkt", 200172, 0, 12_000);
        assert_eq!(qi.extension_stacks, 0);
        assert_eq!(qi.remaining_weak_secs(12_000), None);

        qi.observe_extension_buff_instance_at("same_pkt", 200173, 11, 12_000);
        assert_eq!(qi.extension_stacks, 0);
        assert_eq!(qi.remaining_weak_secs(12_000), None);

        // Removing the invalid instance restores base countdown.
        qi.remove_extension_buff_instance("same_pkt");
        assert_eq!(qi.remaining_weak_secs(12_000), Some((8.0, 0.0)));
    }

    #[test]
    fn rdps_snapshot_priors_oper11_bag_scoping_irrelevant_buffs_and_huanming_upgrade() {
        let domain = load_domain();
        let gd = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let dps = ActorId(0x4401);
        let sup1 = ActorId(0x4402);
        let sup2 = ActorId(0x4403);
        let boss = ActorId(0x9401);
        let space = ActorId(0x5401);

        let mk_ctx = || EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(278),
            dungeon_game_id: Some(620),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(24800015),
                custom_value_id: None,
                serial_id: Some(6),
                dungeon_serial_id: 6,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        // Case 1: oper=11 (`apply_candidate`) bag_snapshot + interleaved irrelevant buff & oc_buffs
        // delta + 10250131 -> 10250136 upgrade linking from `snapshot_priors`.
        let mut s1 = SimpleRdpsStream::with_game_data_identity(Arc::clone(&domain), gd.clone());
        s1.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: mk_ctx(),
            },
            "2026-12-25T10:00:00.000Z",
            1_000_000,
        );
        for (attr, val) in [("W_ATK_PEN_RDC", 80.0), ("W_DEF", 1000.0)] {
            s1.observe_attribute(&AttributeEvent {
                target_actor_hash: Some(boss),
                target_class: Some("Npc".to_string()),
                attribute: Some(attr.to_string()),
                initial: true,
                salt_generation: Some(1),
                salt_known: true,
                status: "decoded-observation".to_string(),
                value: Some(val),
                reason: None,
            });
        }
        // Build 迷津 (21000281, expires 1_016_000) and 幻鸣 (10250131, 2 stacks: sup1=1, sup2=1).
        s1.observe_buff_with_ordinal(
            &mk_buff("apply_candidate", boss, Some(sup1), 21000281, 1, "mj_op11", 15.0, 100.0, Some(true), false),
            1_001_000,
            Some(1),
        );
        s1.observe_buff_with_ordinal(
            &mk_buff("apply_candidate", boss, Some(sup1), 10250131, 1, "hm_base", 10.0, 101.0, Some(true), false),
            1_001_100,
            Some(2),
        );
        s1.observe_buff_with_ordinal(
            &mk_buff("update", boss, Some(sup2), 10250131, 2, "hm_base", 10.0, 102.0, Some(true), true),
            1_001_200,
            Some(3),
        );

        // oper=11 bag_snapshot on ac_buffs at t=1_005_000
        s1.observe_monitor_invalidate_with_reason(
            Some(boss),
            Some("ac_buffs"),
            1_005_000,
            Some("bag_snapshot"),
        );
        // Same-ms irrelevant buff update + same-ms cross-bag oc_buffs update must NOT wipe ac_buffs priors!
        s1.observe_buff_with_ordinal(
            &mk_buff("update", boss, Some(sup1), 99_999_999, 1, "irrel", 10.0, 103.0, Some(false), false),
            1_005_000,
            Some(10),
        );
        let mut oc_delta = mk_buff("update", boss, Some(sup1), 1058032, 1, "oc_x", 10.0, 104.0, Some(true), false);
        oc_delta.bag = Some("oc_buffs".to_string());
        s1.observe_buff_with_ordinal(&oc_delta, 1_005_000, Some(10));

        // oper=11 children arrive as `apply_candidate`: 迷津 extends +3s (1_016_000 -> 1_019_000),
        // and 10250131 upgrades into new-instance 幻鸣·固 (10250136, 3 stacks, source=sup2).
        s1.observe_buff_with_ordinal(
            &mk_buff("apply_candidate", boss, Some(sup1), 21000281, 1, "mj_op11", 18.0, 100.0, Some(false), false),
            1_005_000,
            Some(10),
        );
        s1.observe_buff_with_ordinal(
            &mk_buff("apply_candidate", boss, Some(sup2), 10250136, 3, "hm_gu_new", 10.0, 105.0, Some(true), false),
            1_005_000,
            Some(10),
        );

        let mj_iv = s1
            .buff_history()
            .iter()
            .rev()
            .find(|iv| iv.buff_no == 21000281)
            .expect("迷津 restored on oper=11 bag_snapshot");
        assert_eq!(mj_iv.end_ms, 1_019_000);

        let gu_iv = s1
            .buff_history()
            .iter()
            .rev()
            .find(|iv| iv.buff_no == 10250136)
            .expect("幻鸣·固 upgraded from snapshot_priors");
        assert_eq!(gu_iv.stack_parts, Some(vec![(sup1, 1), (sup2, 2)]));

        // Case 2: oper=49 (`snapshot`) bag_snapshot upgrading 10250131 -> new-instance 10250136
        // preserves both confirmed providers [sup1, sup2] via `snapshot_priors`.
        let mut s2 = SimpleRdpsStream::with_game_data_identity(Arc::clone(&domain), gd);
        s2.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: mk_ctx(),
            },
            "2026-12-25T10:00:00.000Z",
            1_000_000,
        );
        s2.observe_attribute(&AttributeEvent {
            target_actor_hash: Some(boss),
            target_class: Some("Npc".to_string()),
            attribute: Some("W_ATK_PEN_RDC".to_string()),
            initial: true,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(80.0),
            reason: None,
        });
        s2.observe_buff_with_ordinal(
            &mk_buff("apply_candidate", boss, Some(sup1), 10250131, 1, "hm_base2", 10.0, 200.0, Some(true), false),
            1_001_000,
            Some(1),
        );
        s2.observe_buff_with_ordinal(
            &mk_buff("update", boss, Some(sup2), 10250131, 2, "hm_base2", 10.0, 201.0, Some(true), true),
            1_001_100,
            Some(2),
        );
        s2.observe_monitor_invalidate_with_reason(
            Some(boss),
            Some("ac_buffs"),
            1_002_000,
            Some("bag_snapshot"),
        );
        s2.observe_buff_with_ordinal(
            &mk_buff("snapshot", boss, Some(sup2), 10250136, 3, "hm_gu_snap", 10.0, 202.0, Some(false), false),
            1_002_000,
            Some(3),
        );
        s2.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10000.0,
                hurt: 0.0,
                raw_skill_id: Some(20802001),
                raw_calcpoint_id: Some(2037301),
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_002_500,
            Some(4),
        );
        s2.observe_statistic(
            155,
            &[
                ActorStatisticRow { id_hash: dps, damage: 10000.0, heal: 0.0, absorb_dmg: 0.0 },
                ActorStatisticRow { id_hash: sup1, damage: 0.0, heal: 0.0, absorb_dmg: 0.0 },
                ActorStatisticRow { id_hash: sup2, damage: 0.0, heal: 0.0, absorb_dmg: 0.0 },
            ],
            "2026-12-25T10:00:03.000Z",
            1_003_000,
            Some(5),
        );
        let snap2 = s2.snapshot();
        let g1 = snap2.actors.iter().find(|a| a.id == sup1).unwrap().external_given;
        let g2 = snap2.actors.iter().find(|a| a.id == sup2).unwrap().external_given;
        assert!(g1 > 0.0 && g2 > 0.0, "expected both sup1 and sup2 credited, got g1={g1} g2={g2}");
    }

    #[test]
    fn rdps_oc_buffs_ac_buffs_uncertainty_and_resync_symmetry() {
        let domain = load_domain();
        let gd = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let dps = ActorId(0x4501);
        let sup = ActorId(0x4502);
        let boss = ActorId(0x9501);
        let space = ActorId(0x5501);

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(278),
            dungeon_game_id: Some(620),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(24800015),
                custom_value_id: None,
                serial_id: Some(6),
                dungeon_serial_id: 6,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        let mut stream = SimpleRdpsStream::with_game_data_identity(domain, gd);
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-25T10:00:00.000Z",
            1_000_000,
        );

        // 1. Non-snapshot `oc_buffs` invalidation must NOT poison `ac_buffs` target certainty.
        stream.observe_monitor_invalidate_with_reason(
            Some(boss),
            Some("oc_buffs"),
            1_000_050,
            Some("unresolved_bag_operation_2"),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff("apply_candidate", boss, Some(sup), 21000281, 1, "mj1", 15.0, 100.0, Some(true), false),
            1_000_100,
            Some(1),
        );
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: Some(2037301),
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_200,
            Some(2),
        );
        stream.observe_statistic(
            155,
            &[
                ActorStatisticRow { id_hash: dps, damage: 10000.0, heal: 0.0, absorb_dmg: 0.0 },
                ActorStatisticRow { id_hash: sup, damage: 0.0, heal: 0.0, absorb_dmg: 0.0 },
            ],
            "2026-12-25T10:00:00.300Z",
            1_000_300,
            Some(3),
        );
        let snap1 = stream.snapshot();
        let expected_6pct = 10000.0 * (0.06 / 1.06);
        let sup_g1 = snap1.actors.iter().find(|a| a.id == sup).unwrap().external_given;
        assert!((sup_g1 - expected_6pct).abs() < 1e-6);
        assert!(!snap1.reasons.iter().any(|r| r == "target_buff_absence_unknown:21000281"));

        // 2. Unresolved `ac_buffs` invalidation marks `boss` uncertain, and an `oc_buffs`-only
        // snapshot BuffEvent must NOT clear that `ac_buffs` uncertainty!
        stream.observe_monitor_invalidate_with_reason(
            Some(boss),
            Some("ac_buffs"),
            1_000_400,
            Some("unresolved_bag_operation_2"),
        );
        let mut oc_snap = mk_buff("snapshot", boss, Some(sup), 10280211, 1, "oc_s", 10.0, 101.0, Some(true), false);
        oc_snap.bag = Some("oc_buffs".to_string());
        stream.observe_buff_with_ordinal(&oc_snap, 1_000_450, Some(4));

        stream.observe_buff_with_ordinal(
            &mk_buff("apply_candidate", boss, Some(sup), 21000281, 1, "mj2", 15.0, 102.0, Some(true), false),
            1_000_500,
            Some(5),
        );
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: Some(2037301),
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_600,
            Some(6),
        );
        stream.observe_statistic(
            155,
            &[
                ActorStatisticRow { id_hash: dps, damage: 20000.0, heal: 0.0, absorb_dmg: 0.0 },
                ActorStatisticRow { id_hash: sup, damage: 0.0, heal: 0.0, absorb_dmg: 0.0 },
            ],
            "2026-12-25T10:00:00.700Z",
            1_000_700,
            Some(7),
        );
        let snap2 = stream.snapshot();
        let expected_3pct = 10000.0 * (0.03 / 1.03);
        let sup_g2 = snap2.actors.iter().find(|a| a.id == sup).unwrap().external_given;
        assert!((sup_g2 - (expected_6pct + expected_3pct)).abs() < 1e-6);
        assert!(snap2.reasons.iter().any(|r| r == "target_buff_absence_unknown:21000281"));

        // 3. `ac_buffs` bag_snapshot recovery DOES clear uncertainty and restores 6% 迷津.
        stream.observe_monitor_invalidate_with_reason(
            Some(boss),
            Some("ac_buffs"),
            1_000_800,
            Some("bag_snapshot"),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff("snapshot", boss, Some(sup), 21000281, 1, "mj2", 15.0, 102.0, Some(false), false),
            1_000_800,
            Some(8),
        );
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: Some(2037301),
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_900,
            Some(9),
        );
        stream.observe_statistic(
            155,
            &[
                ActorStatisticRow { id_hash: dps, damage: 30000.0, heal: 0.0, absorb_dmg: 0.0 },
                ActorStatisticRow { id_hash: sup, damage: 0.0, heal: 0.0, absorb_dmg: 0.0 },
            ],
            "2026-12-25T10:00:01.000Z",
            1_001_000,
            Some(10),
        );
        let snap3 = stream.snapshot();
        let sup_g3 = snap3.actors.iter().find(|a| a.id == sup).unwrap().external_given;
        assert!((sup_g3 - (expected_6pct * 2.0 + expected_3pct)).abs() < 1e-6);
    }

    #[test]
    fn rdps_clear_active_encounter_drops_current_and_pending_while_keeping_world_state() {
        let domain = load_domain();
        let mut stream = SimpleRdpsStream::new(domain, None);
        let dps = ActorId(0x4601);
        let healer = ActorId(0x4602);
        let boss = ActorId(0x9601);
        let space = ActorId(0x5601);

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(250),
            dungeon_game_id: Some(572),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800004),
                custom_value_id: Some(228000042),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        stream.observe_encounter(&EncounterEvent::Identity(ctx.clone()), "2026-12-25T10:00:00.000Z", 1_000_000);
        stream.observe_buff(
            &mk_buff("apply_candidate", dps, Some(healer), 1058032, 1, "lin_keep", 30.0, 100.0, Some(true), false),
            1_000_050,
        );

        // Pull 1 fallback encounter with active hit & counter.
        stream.start_fallback_encounter(149, "2026-12-25T10:00:00.100Z", 1_000_100);
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 5000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_200,
            Some(1),
        );
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow { id_hash: dps, damage: 5000.0, heal: 0.0, absorb_dmg: 0.0 },
                ActorStatisticRow { id_hash: healer, damage: 0.0, heal: 0.0, absorb_dmg: 0.0 },
            ],
            "2026-12-25T10:00:00.300Z",
            1_000_300,
            Some(2),
        );
        assert!(stream.has_active_encounter());
        assert!(stream.has_encounter_for(149));

        // 0-damage reset clears Pull 1 so reanchor cannot attach to Pull 1.
        stream.clear_active_encounter();
        assert!(!stream.has_active_encounter());
        assert!(!stream.has_encounter_for(149));
        assert_eq!(stream.current_encounter_anchor(), None);
        assert!(!stream.reanchor_active_encounter("2026-12-25T10:00:01.000Z", 1_001_000, space));
        assert_eq!(stream.snapshot().status, "unavailable");

        // Pre-reset pending hits are also cleared by `clear_active_encounter`.
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 1000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_900,
            Some(3),
        );
        stream.clear_active_encounter();

        // Pull 2 starts cleanly with 0 stale hits and still retains live buffs on `dps`.
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-25T10:00:01.000Z",
            1_001_000,
        );
        assert_eq!(stream.current_hit_count(), 0);
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 8000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_001_200,
            Some(4),
        );
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow { id_hash: dps, damage: 8000.0, heal: 0.0, absorb_dmg: 0.0 },
                ActorStatisticRow { id_hash: healer, damage: 0.0, heal: 0.0, absorb_dmg: 0.0 },
            ],
            "2026-12-25T10:00:01.300Z",
            1_001_300,
            Some(5),
        );
        let snap = stream.snapshot();
        assert_eq!(snap.status, "estimated");
        assert!(snap.actors.iter().find(|a| a.id == healer).unwrap().external_given > 0.0);
    }

    #[test]
    fn combat_model_is_stale_carryover_rejects_early_pull2_single_actor_coincidence() {
        use rustc_hash::FxHashMap;

        let a = ActorId(1);
        let b = ActorId(2);
        let c = ActorId(3);
        let d = ActorId(4);
        let mk = |id: ActorId, dmg: f64| ActorStatisticRow {
            id_hash: id,
            damage: dmg,
            heal: 0.0,
            absorb_dmg: 0.0,
        };

        let mut prev: FxHashMap<ActorId, ActorStatisticRow> = FxHashMap::default();
        prev.insert(a, mk(a, 100_000.0));
        prev.insert(b, mk(b, 100_000.0));
        prev.insert(c, mk(c, 50_000.0));
        prev.insert(d, mk(d, 500.0));

        // Early Pull 2: healer D happens to match Pull 1's 500 damage while DPS A/B/C are far lower.
        let pull2 = [mk(a, 15_000.0), mk(b, 12_000.0), mk(c, 8_000.0), mk(d, 500.0)];
        assert!(!is_stale_carryover(&prev, &pull2));

        // Verify CombatModel::ingest accepts Pull 2 with a fresh clock and archives Pull 1.
        let mut cm = combat_model::CombatModel::new();
        let clk1 = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 155,
            start_ms: 10_000,
            end_ms: None,
            space_hash: Some(ActorId(0x1111)),
        };
        cm.ingest(
            "s1",
            155,
            0.0,
            15_000,
            &[mk(a, 100_000.0), mk(b, 100_000.0), mk(c, 50_000.0), mk(d, 500.0)],
            Some(clk1),
        );
        cm.mark_clock_ended(20_000);

        let clk2 = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 155,
            start_ms: 40_000,
            end_ms: None,
            space_hash: Some(ActorId(0x1111)),
        };
        cm.ingest("s1", 155, 0.0, 42_000, &pull2, Some(clk2));
        assert_eq!(cm.history.len(), 1);
        let cur = cm.current.as_ref().unwrap();
        assert!(!cur.finalized);
        assert_eq!(cur.actors[&a].damage, 15_000.0);
    }

    #[test]
    fn live_encounter_duration_seconds_is_monotonic_across_3500ms_silence() {
        fn assert_send_clone_debug<T: Send + Clone + std::fmt::Debug>() {}
        assert_send_clone_debug::<combat_model::LiveEncounter>();

        let mut cm = combat_model::CombatModel::new();
        let p1 = ActorId(1);
        let mk = |dmg: f64| ActorStatisticRow {
            id_hash: p1,
            damage: dmg,
            heal: 0.0,
            absorb_dmg: 0.0,
        };
        let clk = combat_model::EncounterClock {
            session_id: "s1".to_string(),
            npc_no: 155,
            start_ms: 100_000,
            end_ms: None,
            space_hash: Some(ActorId(0x1111)),
        };
        cm.ingest("s1", 155, 0.0, 110_000, &[mk(500_000.0)], Some(clk.clone()));

        let cur = cm.current.as_ref().unwrap();
        // Live ticking within 3500ms window advances to 13.5s.
        assert_eq!(
            cur.duration_seconds(113_500, true),
            (Some(13.5), "server-battle-state-received")
        );
        // Crossing 3500ms silence freezes at 13.5s (NEVER ticks backward to 10.0s!).
        assert_eq!(
            cur.duration_seconds(114_000, true),
            (Some(13.5), "server-battle-state-received")
        );
        assert_eq!(
            cur.duration_seconds(120_000, true),
            (Some(13.5), "server-battle-state-received")
        );
        // Brief unhealthy signal also never ticks backward.
        assert_eq!(
            cur.duration_seconds(121_000, false),
            (Some(13.5), "server-battle-state-received")
        );

        // Fresh packet resumes forward progress.
        cm.ingest("s1", 155, 0.0, 122_000, &[mk(900_000.0)], Some(clk));
        let cur = cm.current.as_ref().unwrap();
        assert_eq!(
            cur.duration_seconds(122_500, true),
            (Some(22.5), "server-battle-state-received")
        );

        // Ending the encounter pins duration to the authoritative clock end.
        cm.mark_clock_ended(125_000);
        let cur = cm.current.as_ref().unwrap();
        assert_eq!(
            cur.duration_seconds(150_000, true),
            (Some(25.0), "server-battle-state-received")
        );
    }

    #[test]
    fn rdps_xueji_preserves_resource_success_across_bag_snapshot_and_reports_zero_and_partial_mechanics()
    {
        let domain = load_domain();
        let gd = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let dps = ActorId(0x6101);
        let healer = ActorId(0x6102);
        let boss = ActorId(0x9101);
        let space = ActorId(0x5101);

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(250),
            dungeon_game_id: Some(572),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800004),
                custom_value_id: Some(228000042),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };

        // Part A: Zero-credit observed `mechanic:xueji` (unknown resource state) is retained
        // in `snapshot().mechanics` with `damage == 0.0`, `external_given == 0.0`, `partial == true`.
        let mut s_zero = SimpleRdpsStream::with_game_data_identity(Arc::clone(&domain), gd.clone());
        s_zero.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx.clone(),
            },
            "2026-12-25T10:00:00.000Z",
            1_000_000,
        );
        s_zero.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                dps,
                Some(dps),
                1870156,
                1,
                "xj_unknown",
                10.0,
                100.0,
                Some(true),
                false,
            ),
            1_000_100,
            Some(1),
        );
        s_zero.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10_000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_200,
            Some(2),
        );
        s_zero.observe_statistic(
            149,
            &[ActorStatisticRow {
                id_hash: dps,
                damage: 10_000.0,
                heal: 0.0,
                absorb_dmg: 0.0,
            }],
            "2026-12-25T10:00:00.300Z",
            1_000_300,
            Some(3),
        );
        let snap_zero = s_zero.snapshot();
        assert_eq!(snap_zero.status, "estimated");
        assert_eq!(snap_zero.difficulty, "challenge");
        let xj_zero = snap_zero
            .mechanics
            .iter()
            .find(|m| m.id == "mechanic:xueji")
            .expect("observed zero-credit mechanic:xueji must be retained");
        assert_eq!(xj_zero.damage, 0.0);
        assert_eq!(xj_zero.external_given, 0.0);
        assert!(xj_zero.partial);

        // Part B: Active `血祭 (1870156)` with `resource_change_success == Some(true)` preserves
        // `Some(true)` across BOTH `bag_snapshot` invalidation + `snapshot` (`None`) AND in-place
        // `snapshot`, then turns `partial = true` when a `res_changed_record` clear `field_patch`
        // resets `resource_change_success` to `None` before a later hit.
        let mut stream = SimpleRdpsStream::with_game_data_identity(domain, gd);
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-25T10:00:00.000Z",
            1_000_000,
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "apply_candidate",
                dps,
                Some(dps),
                1870156,
                1,
                "xj_live",
                10.0,
                200.0,
                Some(true),
                false,
            ),
            1_000_100,
            Some(1),
        );
        let mut rcs_patch = mk_buff(
            "field_patch",
            dps,
            Some(dps),
            1870156,
            1,
            "xj_live",
            10.0,
            200.0,
            Some(false),
            false,
        );
        rcs_patch.resource_change_remaining = Some(0.0);
        rcs_patch.resource_change_success = Some(true);
        stream.observe_buff_with_ordinal(&rcs_patch, 1_000_150, Some(2));

        // 1. Live `bag_snapshot` invalidation followed by `snapshot` with `resource_change_success: None`.
        stream.observe_monitor_invalidate_with_reason(
            Some(dps),
            Some("ac_buffs"),
            1_000_200,
            Some("bag_snapshot"),
        );
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "snapshot",
                dps,
                Some(dps),
                1870156,
                1,
                "xj_live",
                10.0,
                200.0,
                Some(false),
                false,
            ),
            1_000_200,
            Some(3),
        );

        // 2. Offline JSONL replay in-place `snapshot` with `resource_change_success: None`.
        stream.observe_buff_with_ordinal(
            &mk_buff(
                "snapshot",
                dps,
                Some(dps),
                1870156,
                1,
                "xj_live",
                10.0,
                200.0,
                Some(false),
                false,
            ),
            1_000_250,
            Some(4),
        );

        // Hit 1 under preserved `Some(true)` -> full +25% (0.25 / 1.25 = 2000.0) mechanic credit, partial == false!
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10_000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_300,
            Some(5),
        );
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 10_000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 5_000.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:00:00.400Z",
            1_000_400,
            Some(6),
        );
        let snap1 = stream.snapshot();
        let xj1 = snap1
            .mechanics
            .iter()
            .find(|m| m.id == "mechanic:xueji")
            .unwrap();
        assert!((xj1.external_given - 2_000.0).abs() < 1e-6);
        assert_eq!(xj1.damage, 0.0);
        assert!(!xj1.partial);

        // 3. Explicit `res_changed_record`-clear `field_patch` (`resource_change_success: None`, no other change)
        // resets `resource_change_success` back to `None`, making subsequent hit mark `partial = true`.
        let clear_patch = mk_buff(
            "field_patch",
            dps,
            Some(dps),
            1870156,
            1,
            "xj_live",
            10.0,
            200.0,
            Some(false),
            false,
        );
        stream.observe_buff_with_ordinal(&clear_patch, 1_000_500, Some(7));
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10_000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_600,
            Some(8),
        );
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 20_000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 5_000.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:00:00.700Z",
            1_000_700,
            Some(9),
        );
        let snap2 = stream.snapshot();
        let xj2 = snap2
            .mechanics
            .iter()
            .find(|m| m.id == "mechanic:xueji")
            .unwrap();
        assert!((xj2.external_given - 2_000.0).abs() < 1e-6);
        assert!(xj2.partial);
    }

    #[test]
    fn rdps_bag_scoped_buffs_isolate_oc_buffs_deduplicate_mirrored_effects_and_handle_targetless_clears()
    {
        let domain = load_domain();
        let gd = GameDataIdentity::Manifest(HD_20261225_SHA.to_string());
        let rs = domain.ruleset_for(&gd);
        let absence_bno = *rs
            .absence_buff_ids
            .iter()
            .next()
            .expect("expected at least one absence personal buff id");

        let mut stream = SimpleRdpsStream::with_game_data_identity(domain, gd);
        let dps = ActorId(0x6201);
        let healer = ActorId(0x6202);
        let boss = ActorId(0x9201);
        let space = ActorId(0x5201);

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(250),
            dungeon_game_id: Some(572),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800004),
                custom_value_id: Some(228000042),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-25T10:00:00.000Z",
            1_000_000,
        );

        // Seed shield attribute and a personal absence on `dps`.
        stream.observe_attribute(&AttributeEvent {
            target_actor_hash: Some(dps),
            target_class: Some("Avatar".to_string()),
            attribute: Some("TOTAL_HP_SHIELD".to_string()),
            initial: false,
            salt_generation: Some(1),
            salt_known: true,
            status: "decoded-observation".to_string(),
            value: Some(3500.0),
            reason: None,
        });
        let mut p_abs = mk_buff(
            "apply_candidate",
            dps,
            Some(dps),
            absence_bno,
            1,
            "abs_1",
            10.0,
            50.0,
            Some(true),
            false,
        );
        p_abs.target_class = Some("Avatar".to_string());
        stream.observe_buff_with_ordinal(&p_abs, 1_000_010, Some(1));
        let mut p_abs_rem = p_abs.clone();
        p_abs_rem.kind = "remove_candidate".to_string();
        stream.observe_buff_with_ordinal(&p_abs_rem, 1_000_020, Some(2));
        assert!(
            stream
                .actor_attrs(dps)
                .unwrap()
                .absent_personal_buffs
                .contains(&absence_bno)
        );

        // 1. Apply 增伤·霖 (1058032) in BOTH `ac_buffs` and `oc_buffs` with the SAME `inst` ("shared_inst").
        let mut ac_lin = mk_buff(
            "apply_candidate",
            dps,
            Some(healer),
            1058032,
            1,
            "shared_inst",
            20.0,
            100.0,
            Some(true),
            false,
        );
        ac_lin.target_class = Some("Avatar".to_string());
        let mut oc_lin = ac_lin.clone();
        oc_lin.bag = Some("oc_buffs".to_string());
        stream.observe_buff_with_ordinal(&ac_lin, 1_000_100, Some(3));
        stream.observe_buff_with_ordinal(&oc_lin, 1_000_100, Some(4));
        assert_eq!(stream.active_buff_count(), 2);

        // Baseline stat tick + hit + gap jump: mirrored `ac_buffs` + `oc_buffs` MUST deduplicate
        // (never double-crediting `1058032` in either direct hits or gap reconstruction).
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 0.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 100.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:00:00.150Z",
            1_000_150,
            Some(5),
        );
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10_000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_000_200,
            Some(6),
        );

        // 2. Removing `oc_buffs` ("shared_inst") AND a bag-scoped `oc_buffs` clear (`inst: None`)
        // MUST NOT remove `ac_buffs` ("shared_inst") and MUST NOT wipe `dps`'s shield or absence attrs!
        let mut oc_rem = oc_lin.clone();
        oc_rem.kind = "remove_candidate".to_string();
        stream.observe_buff_with_ordinal(&oc_rem, 1_000_250, Some(7));
        assert_eq!(stream.active_buff_count(), 1);

        let oc_clear = BuffEvent {
            kind: "bag_clear".to_string(),
            bag: Some("oc_buffs".to_string()),
            target_actor_hash: Some(dps),
            ..Default::default()
        };
        stream.observe_buff_with_ordinal(&oc_clear, 1_000_260, Some(8));
        assert_eq!(stream.active_buff_count(), 1);
        assert_eq!(
            stream.actor_attrs(dps).unwrap().total_shield_value,
            Some(3500.0)
        );
        assert!(
            stream
                .actor_attrs(dps)
                .unwrap()
                .absent_personal_buffs
                .contains(&absence_bno)
        );

        // Gap jump from 10_000 -> 20_000 still sees active `ac_buffs` 1058032!
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 20_000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 200.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:00:00.300Z",
            1_000_300,
            Some(9),
        );
        let snap = stream.snapshot();
        assert_eq!(snap.status, "estimated");
        let healer_row = snap.actors.iter().find(|a| a.id == healer).unwrap();
        assert!(healer_row.external_given > 0.0);
        assert!(healer_row.reconstructed_given > 0.0);
        assert!((healer_row.external_given - healer_row.reconstructed_given * 2.0).abs() < 1e-6);

        // 3. Targetless (`target_actor_hash: None`) clear (`inst: None, bag: None`) removes all buffs,
        // closes `open_history`, and clears `absent_personal_buffs`.
        let rev_before = stream.actor_buff_revision(dps);
        let global_clear = BuffEvent {
            kind: "aoi_leave".to_string(),
            target_actor_hash: None,
            bag: None,
            buff_instance_hash: None,
            ..Default::default()
        };
        stream.observe_buff_with_ordinal(&global_clear, 1_000_400, Some(10));
        assert_eq!(stream.active_buff_count(), 0);
        assert_eq!(stream.open_history_count(), 0);
        assert!(stream.actor_buff_revision(dps) > rev_before);
        assert!(
            stream
                .actor_attrs(dps)
                .unwrap()
                .absent_personal_buffs
                .is_empty()
        );

        // 4. Targetless `unknown_operation` also clears all active buffs & open_history across actors.
        stream.observe_buff_with_ordinal(&ac_lin, 1_000_500, Some(11));
        assert_eq!(stream.active_buff_count(), 1);
        assert_eq!(stream.open_history_count(), 1);
        let global_unk = BuffEvent {
            kind: "unknown_operation".to_string(),
            raw_operation: Some(99),
            target_actor_hash: None,
            ..Default::default()
        };
        stream.observe_buff_with_ordinal(&global_unk, 1_000_600, Some(12));
        assert_eq!(stream.active_buff_count(), 0);
        assert_eq!(stream.open_history_count(), 0);
    }

    #[test]
    fn rdps_observe_statistic_enforces_post_end_10s_settlement_grace_bound() {
        let domain = load_domain();
        let mut stream = SimpleRdpsStream::new(domain, None);
        let dps = ActorId(0x6301);
        let healer = ActorId(0x6302);
        let boss = ActorId(0x9301);
        let space = ActorId(0x5301);

        let ctx = EncounterIdentityContext {
            space_hash: space,
            dungeon_sid: Some(250),
            dungeon_game_id: Some(572),
            npcs: vec![NpcIdentityRow {
                actor_hash: boss,
                entity_class: "Npc".to_string(),
                npc_template_no: Some(22800004),
                custom_value_id: Some(228000042),
                serial_id: Some(2),
                dungeon_serial_id: 2,
            }],
            preset: 10487,
            decoder_proof: None,
        };
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: true,
                initial: false,
                previous_active: Some(false),
                state_changed: true,
                space_hash: space,
                context: ctx.clone(),
            },
            "2026-12-25T10:00:00.000Z",
            1_000_000,
        );
        stream.observe_damage(
            &DamageHitEvent {
                source_actor_hash: dps,
                target_actor_hash: boss,
                amount: 10_000.0,
                hurt: 0.0,
                raw_skill_id: Some(20101001),
                raw_calcpoint_id: None,
                strength: None,
                absorbed_heal: None,
                damage_flags: 0,
                behit_param: "0".to_string(),
                sync_sub_index: None,
                envelope_method: 1164740750,
            },
            1_001_000,
            Some(1),
        );
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 10_000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 1_000.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:00:01.200Z",
            1_001_200,
            Some(2),
        );

        // Encounter ends at t = 1_002_000.
        stream.observe_encounter(
            &EncounterEvent::BossBattleState {
                active: false,
                initial: false,
                previous_active: Some(true),
                state_changed: true,
                space_hash: space,
                context: ctx,
            },
            "2026-12-25T10:00:02.000Z",
            1_002_000,
        );
        assert!(stream.current_encounter_ended());

        // Final settlement tick at end_ms + 10_000ms (1_012_000) IS accepted.
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 10_500.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 1_200.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:00:12.000Z",
            1_012_000,
            Some(3),
        );
        let snap_within = stream.snapshot();
        assert_eq!(
            snap_within.actors.iter().find(|a| a.id == dps).unwrap().damage,
            10_500.0
        );

        // Late non-regressing tick past 10s grace bound (1_012_001) MUST be rejected!
        stream.observe_buff(
            &mk_buff(
                "apply_candidate",
                dps,
                Some(healer),
                1058032,
                1,
                "post_end_lin",
                20.0,
                500.0,
                Some(true),
                false,
            ),
            1_012_001,
        );
        stream.observe_statistic(
            149,
            &[
                ActorStatisticRow {
                    id_hash: dps,
                    damage: 50_000.0,
                    heal: 0.0,
                    absorb_dmg: 0.0,
                },
                ActorStatisticRow {
                    id_hash: healer,
                    damage: 0.0,
                    heal: 5_000.0,
                    absorb_dmg: 0.0,
                },
            ],
            "2026-12-25T10:00:12.001Z",
            1_012_001,
            Some(4),
        );
        let snap_after = stream.snapshot();
        let dps_after = snap_after.actors.iter().find(|a| a.id == dps).unwrap();
        assert_eq!(dps_after.damage, 10_500.0);
        assert_eq!(
            snap_after.through_observed_at.as_deref(),
            Some("2026-12-25T10:00:12.000Z")
        );
    }
}
