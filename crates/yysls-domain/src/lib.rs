pub mod combat_model;
pub mod gap_reconstruction;
pub mod hit_credit;
pub mod personal_baseline;
pub mod policy;
pub mod resistance;
pub mod rdps_stream;

pub use policy::GameDataIdentity;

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

        // Legacy forwarding helper still works and clamps to max stacks (10 for 200173).
        qi.observe_extension_buff(200173, 15);
        assert_eq!(qi.extension_stacks, 10);
        assert_eq!(qi.remaining_weak_secs(10_000), Some((12.0, 2.0)));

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
    fn rdps_monitor_invalidate_overflow_expiry_and_gap_natural_expiration() {
        use crate::gap_reconstruction::{FrozenJumpSnapshot, GapWindow, reconstruct_gap_jump};
        use rustc_hash::FxHashMap;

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
            effects: Arc::new(vec![ActiveEffect {
                buff_no: 1058032,
                level: 1,
                charge_level: 1,
                buff_instance_hash: "b1".to_string(),
                target_actor_hash: dps,
                source_actor_hash: Some(healer),
                ambiguous_stack_owner: false,
                resource_change_success: None,
            }]),
            revisions: Arc::new(FxHashMap::default()),
            attributes: Arc::new(FxHashMap::default()),
            weak: Arc::new(FxHashMap::default()),
        });
        let cur_jump = Arc::new(FrozenJumpSnapshot {
            game_data: GameDataIdentity::LegacyUnversioned,
            schema_preset: Some(10487),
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
}
