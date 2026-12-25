pub mod battle_selection;
pub mod preparser;
pub mod session_store;
pub mod yylogs_pack;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::battle_selection::{
        export_filtered_reader_to_package, inspect_reader_battles, parse_identity_context,
    };
    use crate::preparser::{
        ActivityLeadInsConfig, build_parsed_package_from_reader, is_compatible_attribution,
        resolve_game_data_identity,
    };
    use crate::session_store::{
        IdentityCache, IdentityRecord, LedgerWriter, atomic_remove_dir_via_tombstone,
        atomic_write_json, normalize_windows_path, prune_old_completed_sessions, scan_sessions,
    };
    use crate::yylogs_pack::{
        PARSED_META_FILE, PARSED_MODE, SourceReader, UploadFormatLimits, YylogsPackageBuilder,
        assert_upload_eligible_manifest, create_upload_package, open_package_index,
        scan_jsonl_reader,
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use yysls_domain::GameDataIdentity;
    use yysls_domain::policy::DomainContext;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "yysls_storage_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_synthetic_capture(root: &PathBuf) {
        let mut lw = LedgerWriter::new();
        let sid = "sess-test-001";
        let space = "dddd000000000001";
        let dps = "aaaa000000000001";
        let healer = "bbbb000000000002";
        let boss = "cccc000000000009";

        // Fight 1 (wipe, 10s) and Fight 2 (kill, 12s)
        let f1_start = "2026-12-23T08:00:00.000Z";
        let f1_end = "2026-12-23T08:00:10.000Z";
        let f2_start = "2026-12-23T08:02:00.000Z";
        let f2_end = "2026-12-23T08:02:12.000Z";

        lw.append_json(
            &root.join("battles/index.jsonl"),
            &json!({ "id": "b1", "path": "001", "startObservedAt": f1_start }),
        )
        .unwrap();
        lw.append_json(
            &root.join("battles/index.jsonl"),
            &json!({ "id": "b2", "path": "002", "startObservedAt": f2_start }),
        )
        .unwrap();

        let make_battle = |id: &str, start: &str, end: &str, tc: f64| {
            json!({
                "schemaVersion": 1,
                "id": id,
                "status": "completed",
                "source": { "sessionId": sid, "mode": "live" },
                "clock": {
                    "startObservedAt": start,
                    "endObservedAt": end,
                    "spaceHash": space,
                    "npcNo": 120,
                    "timingBasis": "server-boss-battle-state",
                    "identityContext": {
                        "spaceHash": space,
                        "dungeonSid": 250,
                        "dungeonGameId": 572,
                        "preset": 10487,
                        "npcs": [{ "actorHash": boss, "entityClass": "Npc", "npcTemplateNo": 22800004, "customValueId": 228000042, "serialId": 2, "dungeonSerialId": 2 }]
                    }
                },
                "statistics": {
                    "observedAt": end,
                    "npcNo": 120,
                    "timeCostSeconds": tc,
                    "actors": [
                        { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                        { "idHash": healer, "damage": 1000.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                    ]
                }
            })
        };

        fs::create_dir_all(root.join("battles/001")).unwrap();
        fs::create_dir_all(root.join("battles/002")).unwrap();
        fs::write(
            root.join("battles/001/battle.json"),
            serde_json::to_vec(&make_battle("b1", f1_start, f1_end, 10.0)).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("battles/002/battle.json"),
            serde_json::to_vec(&make_battle("b2", f2_start, f2_end, 12.0)).unwrap(),
        )
        .unwrap();

        lw.append_json(
            &root.join("battles/001/statistics.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": f1_end,
                "transportRecordOrdinal": 20,
                "npcNo": 120,
                "timeCostSeconds": 10.0,
                "actors": [
                    { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                    { "idHash": healer, "damage": 1000.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                ]
            }),
        )
        .unwrap();
        lw.append_json(
            &root.join("battles/002/statistics.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": f2_end,
                "transportRecordOrdinal": 60,
                "npcNo": 120,
                "timeCostSeconds": 12.0,
                "actors": [
                    { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                    { "idHash": healer, "damage": 1000.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                ]
            }),
        )
        .unwrap();

        // Encounter events including Fight 2 completion + Qi state
        lw.append_json(
            &root.join("encounter-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": f1_start,
                "transportRecordOrdinal": 1,
                "kind": "boss-battle-state",
                "active": true, "initial": false, "previousActive": false, "stateChanged": true,
                "spaceHash": space,
                "identityContext": { "spaceHash": space, "dungeonSid": 250, "dungeonGameId": 572, "preset": 10487, "npcs": [] }
            }),
        )
        .unwrap();
        lw.append_json(
            &root.join("encounter-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": f1_end,
                "transportRecordOrdinal": 21,
                "kind": "boss-battle-state",
                "active": false, "initial": false, "previousActive": true, "stateChanged": true,
                "spaceHash": space
            }),
        )
        .unwrap();
        lw.append_json(
            &root.join("encounter-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": f2_start,
                "transportRecordOrdinal": 30,
                "kind": "boss-battle-state",
                "active": true, "initial": false, "previousActive": false, "stateChanged": true,
                "spaceHash": space,
                "identityContext": { "spaceHash": space, "dungeonSid": 250, "dungeonGameId": 572, "preset": 10487, "npcs": [] }
            }),
        )
        .unwrap();
        lw.append_json(
            &root.join("encounter-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:05.000Z",
                "transportRecordOrdinal": 45,
                "kind": "target-qi-state",
                "targetActorHash": boss,
                "currentQi": 0.0,
                "weak": true
            }),
        )
        .unwrap();
        lw.append_json(
            &root.join("encounter-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": f2_end,
                "transportRecordOrdinal": 61,
                "kind": "dungeon-completed",
                "initial": false,
                "spaceHash": space,
                "identityContext": { "spaceHash": space, "dungeonSid": 250, "dungeonGameId": 572, "preset": 10487, "npcs": [] }
            }),
        )
        .unwrap();

        // Buff event (霖 1058032 + 血祭 1870156 during Fight 2)
        lw.append_json(
            &root.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:01.000Z",
                "transportRecordOrdinal": 35,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": healer,
                "buffInstanceHash": "inst-lin",
                "buffNo": 1058032,
                "level": 1,
                "durationSeconds": 15.0,
                "startTimestampSeconds": 100.0
            }),
        )
        .unwrap();
        lw.append_json(
            &root.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:02.000Z",
                "transportRecordOrdinal": 36,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": dps,
                "buffInstanceHash": "inst-xj",
                "buffNo": 1870156,
                "level": 1,
                "durationSeconds": 15.0,
                "startTimestampSeconds": 101.0,
                "resourceChangeSuccess": true
            }),
        )
        .unwrap();

        // Damage hits in both fights (plus an incomplete truncated JSONL tail to test recover_tail!)
        lw.append_json(
            &root.join("damage-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:05.000Z",
                "transportRecordOrdinal": 10,
                "sourceActorHash": dps,
                "targetActorHash": boss,
                "amount": 10000.0,
                "hurt": 10000.0,
                "damageFlags": 67108864,
                "rawSkillId": 20201001,
                "rawCalcpointId": 20201001,
                "sequence": 1
            }),
        )
        .unwrap();
        lw.append_json(
            &root.join("damage-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:04.000Z",
                "transportRecordOrdinal": 40,
                "sourceActorHash": dps,
                "targetActorHash": boss,
                "amount": 10000.0,
                "hurt": 10000.0,
                "damageFlags": 67108864,
                "rawSkillId": 20201001,
                "rawCalcpointId": 20201001,
                "sequence": 2
            }),
        )
        .unwrap();

        lw.append_json(
            &root.join("identities.json"),
            &json!({
                "source": { "sessionId": sid, "mode": "live" },
                "names": [
                    { "idHash": dps, "name": "剑客一号", "nameSource": "wire.match.players_data.nickname", "observedAt": f1_start },
                    { "idHash": healer, "name": "素问奶妈", "nameSource": "wire.match.players_data.nickname", "observedAt": f1_start }
                ]
            }),
        )
        .unwrap();

        lw.close().unwrap();
        // Append a deliberate truncated line without trailing newline to damage-events.jsonl
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(root.join("damage-events.jsonl"))
            .unwrap();
        f.write_all(b"{\"truncated\": true").unwrap();
    }

    #[test]
    fn full_pipeline_raw_pack_filter_and_preparse_roundtrip() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let work = temp_test_dir("pipeline");
        let capture = work.join("capture");
        build_synthetic_capture(&capture);

        // 1. Pack full capture with recover_tail=true (recovers truncated tail!)
        let raw_pkg = work.join("full.yylogs");
        let built =
            create_upload_package(&capture, &raw_pkg, true, limits.clone(), |_, _, _| {}).unwrap();
        assert_eq!(built.mode, "raw-v1");
        assert_eq!(built.warnings.len(), 1);
        assert_eq!(built.warnings[0].file, "damage-events.jsonl");

        // Verify SHA-256 of every member inside raw package
        let idx = open_package_index(&raw_pkg, &limits).unwrap();
        for rel in idx.by_path.keys() {
            let bytes = idx.read_member_bytes(rel, true).unwrap();
            assert!(bytes.is_some());
        }

        // 2. Inspect battles from raw package -> Fight 1 wipe, Fight 2 kill
        let reader = SourceReader::open(&raw_pkg, false, limits.clone()).unwrap();
        let mut w = Vec::new();
        let inspected = inspect_reader_battles(&reader, &domain, &mut w).unwrap();
        assert_eq!(inspected.total_battles, 2);
        assert_eq!(inspected.battles[0].outcome, "wipe");
        assert_eq!(inspected.battles[1].outcome, "kill");

        // 3. Export only Fight 2 ("002") into filtered .yylogs
        let filtered_pkg = work.join("only_kill.yylogs");
        let filt = export_filtered_reader_to_package(
            &reader,
            &filtered_pkg,
            &domain,
            Some(&["002".to_string()]),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(filt.selected_fights, 1);
        assert_eq!(filt.total_fights, 2);

        // 4. Preparse filtered package -> .parsed.yylogs
        let filt_reader = SourceReader::open(&filtered_pkg, false, limits.clone()).unwrap();
        let parsed_pkg = work.join("only_kill.parsed.yylogs");
        let parsed = build_parsed_package_from_reader(
            &filt_reader,
            &parsed_pkg,
            &domain,
            &act_cfg,
            None,
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(parsed.package.mode, PARSED_MODE);
        assert_eq!(parsed.selected_fights, 1);

        // 5. Inspect .parsed.yylogs and verify challenge mode upgrade (血祭 1870156), hits, buffRows, qi!
        let pidx = open_package_index(&parsed_pkg, &limits).unwrap();
        assert_eq!(pidx.mode, PARSED_MODE);
        let meta_bytes = pidx.read_member_bytes(PARSED_META_FILE, true).unwrap().unwrap();
        let meta: Value = serde_json::from_slice(&meta_bytes).unwrap();
        assert_eq!(meta["fightCount"], 1);
        assert_eq!(meta["fights"][0]["outcome"]["result"], "kill");
        assert_eq!(meta["fights"][0]["difficulty"]["mode"], "challenge");
        assert!(meta["fights"][0]["name"].as_str().unwrap().contains("（挑战模式）"));

        let fight_bytes = pidx
            .read_member_bytes("parsed/fights/1.jsonl", true)
            .unwrap()
            .unwrap();
        let fight_str = String::from_utf8(fight_bytes).unwrap();
        let lines: Vec<Value> = fight_str
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines[0]["section"], "head");
        assert!(lines.iter().any(|l| l["section"] == "hits" && l["items"][0]["ht"] == "crit"));
        assert!(lines.iter().any(|l| l["section"] == "buffRows"));
        assert!(lines.iter().any(|l| l["section"] == "qi" && l["items"][0]["weak"] == true));
        assert!(lines.iter().any(|l| l["section"] == "series"));

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn identity_cache_roundtrip_and_validation() {
        let work = temp_test_dir("idcache");
        let sha = "a".repeat(64);
        let mut cache = IdentityCache::new(work.join("identities.json"), &sha);
        assert!(cache.observe_live(IdentityRecord {
            id_hash: "0123456789abcdef".to_string(),
            name: "燕云侠客".to_string(),
            name_source: "wire.match.players_data.nickname".to_string(),
            observed_at: "2026-12-23T08:00:00.000Z".to_string(),
            from_identity_cache: false,
            identity_recovery: None,
        }));
        // Invalid source rejected
        assert!(!cache.observe_live(IdentityRecord {
            id_hash: "fedcba9876543210".to_string(),
            name: "非法来源".to_string(),
            name_source: "untrusted.source".to_string(),
            observed_at: "2026-12-23T08:00:00.000Z".to_string(),
            from_identity_cache: false,
            identity_recovery: None,
        }));
        cache.publish().unwrap();

        let mut cache2 = IdentityCache::new(work.join("identities.json"), &sha);
        assert!(cache2.recover(100_000, &[], true));
        assert_eq!(cache2.names["0123456789abcdef"].name, "燕云侠客");
        assert!(cache2.names["0123456789abcdef"].from_identity_cache);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn atomic_write_json_and_ledger_handle_bare_relative_paths() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let bare_json = PathBuf::from(format!(
            ".yysls_bare_atomic_{}_{nanos}.json",
            std::process::id()
        ));
        let bare_ledger = PathBuf::from(format!(
            ".yysls_bare_ledger_{}_{nanos}.jsonl",
            std::process::id()
        ));

        struct Cleanup(Vec<PathBuf>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                for p in &self.0 {
                    let _ = fs::remove_file(p);
                }
            }
        }
        let _guard = Cleanup(vec![bare_json.clone(), bare_ledger.clone()]);

        atomic_write_json(&bare_json, &json!({ "v": 1 })).unwrap();
        atomic_write_json(&bare_json, &json!({ "v": 2 })).unwrap();
        let read_back: Value = serde_json::from_slice(&fs::read(&bare_json).unwrap()).unwrap();
        assert_eq!(read_back["v"], 2);

        let mut lw = LedgerWriter::new();
        lw.append_line(&bare_ledger, r#"{"ok":true}"#).unwrap();
        lw.close().unwrap();
        assert_eq!(fs::read_to_string(&bare_ledger).unwrap(), "{\"ok\":true}\n");
    }

    #[test]
    fn normalize_windows_path_strips_verbatim_and_unc_prefixes() {
        assert_eq!(
            normalize_windows_path(Path::new(r"\\?\C:\Users\test\logs")),
            PathBuf::from(r"C:\Users\test\logs")
        );
        assert_eq!(
            normalize_windows_path(Path::new(r"\\?\UNC\server\share\logs")),
            PathBuf::from(r"\\server\share\logs")
        );
        assert_eq!(
            normalize_windows_path(Path::new(r"\\?\unc\server\share\logs")),
            PathBuf::from(r"\\server\share\logs")
        );
        assert_eq!(
            normalize_windows_path(Path::new(r"\\?\中文目录\logs")),
            PathBuf::from(r"中文目录\logs")
        );
        assert_eq!(
            normalize_windows_path(Path::new(r"C:\normal\logs")),
            PathBuf::from(r"C:\normal\logs")
        );
    }

    #[test]
    fn package_guards_duplicates_parsed_meta_raw_battle_bytes_and_line_caps() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let work = temp_test_dir("guards");

        // 1. Duplicate case-insensitive member path rejected
        let dup_pkg = work.join("dup.yylogs");
        let mut builder = YylogsPackageBuilder::create(&dup_pkg, None, None, limits.clone()).unwrap();
        builder
            .write_member("battles/index.jsonl", |mw| mw.write_line(r#"{"path":"001"}"#))
            .unwrap();
        assert!(
            builder
                .write_member("BATTLES/INDEX.JSONL", |mw| mw.write_line(r#"{"path":"001"}"#))
                .is_err()
        );
        drop(builder);

        // 2. parsed-v1 package missing parsed/report-meta.json rejected by open_package_index
        let bad_parsed = work.join("missing_meta.parsed.yylogs");
        let mut pbuilder =
            YylogsPackageBuilder::create(&bad_parsed, Some(PARSED_MODE), Some(1), limits.clone())
                .unwrap();
        pbuilder
            .write_member("battles/index.jsonl", |mw| mw.write_line(r#"{"path":"001"}"#))
            .unwrap();
        pbuilder.finish(Vec::new()).unwrap();
        assert!(open_package_index(&bad_parsed, &limits).is_err());

        // 3. Oversized mid-file JSONL line rejected with small cap
        let mut tiny_limits = limits.clone();
        tiny_limits.jsonl_line_bytes = 32;
        let oversized = format!("{{\"msg\":\"{}\"}}\n", "x".repeat(128));
        let mut w = Vec::new();
        assert!(
            scan_jsonl_reader(
                oversized.as_bytes(),
                None,
                true,
                "test.jsonl",
                &tiny_limits,
                &mut w,
                |_, _| Ok(true),
            )
            .is_err()
        );

        // 4. Duplicate index path deduplicated and battle.json raw byte order preserved
        let cap = work.join("capture");
        fs::create_dir_all(cap.join("battles/001")).unwrap();
        // Deliberately non-alphabetical key order + UTF-8 BOM
        let raw_battle_body = r#"{"z_first":1,"id":"b1","clock":{"startObservedAt":"2026-12-23T08:00:00.000Z","npcNo":120},"statistics":{"observedAt":"2026-12-23T08:00:10.000Z","timeCostSeconds":10.0,"actors":[]}}"#;
        let expected_sha = hex::encode(Sha256::digest(raw_battle_body.as_bytes()));
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(raw_battle_body.as_bytes());
        fs::write(cap.join("battles/001/battle.json"), &with_bom).unwrap();
        fs::write(
            cap.join("battles/index.jsonl"),
            "{\"id\":\"b1\",\"path\":\"001\",\"rev\":1}\n{\"id\":\"b1\",\"path\":\"001\",\"rev\":2}\n",
        )
        .unwrap();

        // Destination inside capture dir must be rejected
        assert!(
            create_upload_package(
                &cap,
                &cap.join("nested/out.yylogs"),
                true,
                limits.clone(),
                |_, _, _| {}
            )
            .is_err()
        );

        let reader = SourceReader::open(&cap, true, limits.clone()).unwrap();
        let filtered_pkg = work.join("dedup_raw.yylogs");
        let filt = export_filtered_reader_to_package(
            &reader,
            &filtered_pkg,
            &domain,
            None,
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(filt.total_fights, 1);
        assert_eq!(filt.selected_fights, 1);

        let idx = open_package_index(&filtered_pkg, &limits).unwrap();
        let stored_battle = idx
            .read_member_bytes("battles/001/battle.json", true)
            .unwrap()
            .unwrap();
        assert_eq!(hex::encode(Sha256::digest(&stored_battle)), expected_sha);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn resolve_game_data_identity_distinguishes_legacy_explicit_unknown_and_manifest() {
        let sha = "a".repeat(64);

        // 1. Legacy battle with no gameData and no manifest -> LegacyUnversioned
        let legacy_battle = json!({ "source": { "sessionId": "s1", "mode": "live" } });
        assert_eq!(
            resolve_game_data_identity(&legacy_battle, None),
            GameDataIdentity::LegacyUnversioned
        );

        // 2. Battle with explicit gameData: { manifestSha256: null } -> ExplicitUnknown
        let unknown_battle = json!({
            "source": {
                "sessionId": "s1",
                "mode": "live",
                "gameData": { "manifestSha256": null }
            }
        });
        assert_eq!(
            resolve_game_data_identity(&unknown_battle, None),
            GameDataIdentity::ExplicitUnknown
        );

        // 3. Battle with valid manifestSha256 -> Manifest(sha)
        let known_battle = json!({
            "source": {
                "sessionId": "s1",
                "mode": "live",
                "gameData": { "manifestSha256": sha }
            }
        });
        assert_eq!(
            resolve_game_data_identity(&known_battle, None),
            GameDataIdentity::Manifest(sha.clone())
        );

        // 4. Fallback to capture manifest.json when battle.source omits gameData
        let unknown_manifest = json!({
            "sessionId": "s1",
            "gameData": { "manifestSha256": null }
        });
        assert_eq!(
            resolve_game_data_identity(&legacy_battle, Some(&unknown_manifest)),
            GameDataIdentity::ExplicitUnknown
        );

        let known_manifest = json!({
            "sessionId": "s1",
            "gameData": { "manifestSha256": sha }
        });
        assert_eq!(
            resolve_game_data_identity(&legacy_battle, Some(&known_manifest)),
            GameDataIdentity::Manifest(sha)
        );

        let legacy_manifest = json!({ "sessionId": "s1" });
        assert_eq!(
            resolve_game_data_identity(&legacy_battle, Some(&legacy_manifest)),
            GameDataIdentity::LegacyUnversioned
        );

        // 5. Mismatched manifest sessionId must not override battle identity
        let other_session_manifest = json!({
            "sessionId": "other-session",
            "gameData": { "manifestSha256": null }
        });
        assert_eq!(
            resolve_game_data_identity(&legacy_battle, Some(&other_session_manifest)),
            GameDataIdentity::LegacyUnversioned
        );
    }

    #[test]
    fn assert_upload_eligible_manifest_blocks_local_runtime_across_all_packers_and_scan_sessions() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        // Direct unit assertions on assert_upload_eligible_manifest
        assert!(assert_upload_eligible_manifest(None).is_ok());
        assert!(
            assert_upload_eligible_manifest(Some(&json!({
                "schemaSource": "builtin",
                "uploadEligible": true
            })))
            .is_ok()
        );
        assert!(
            assert_upload_eligible_manifest(Some(&json!({
                "schemaSource": "remote-signed",
                "uploadEligible": true,
                "propertySchemaProfile": { "source": "remote-signed" }
            })))
            .is_ok()
        );
        assert!(
            assert_upload_eligible_manifest(Some(&json!({
                "schemaSource": "local-runtime-schema"
            })))
            .is_err()
        );
        assert!(
            assert_upload_eligible_manifest(Some(&json!({
                "propertySchemaProfile": { "source": "local-runtime-schema" }
            })))
            .is_err()
        );
        assert!(
            assert_upload_eligible_manifest(Some(&json!({
                "uploadEligible": false
            })))
            .is_err()
        );

        let work = temp_test_dir("local_only_block");
        let roots_dir = work.join("roots");
        let local_capture = roots_dir.join("sess-local").join("capture");
        let builtin_capture = roots_dir.join("sess-builtin").join("capture");
        build_synthetic_capture(&local_capture);
        build_synthetic_capture(&builtin_capture);

        atomic_write_json(
            &local_capture.join("manifest.json"),
            &json!({
                "schemaVersion": 1,
                "sessionId": "sess-test-001",
                "mode": "live",
                "schemaPreset": 10612,
                "schemaSource": "local-runtime-schema",
                "uploadEligible": false,
                "propertySchemaProfile": {
                    "id": "runtime-10612",
                    "count": 10612,
                    "source": "local-runtime-schema"
                }
            }),
        )
        .unwrap();
        atomic_write_json(
            &builtin_capture.join("manifest.json"),
            &json!({
                "schemaVersion": 1,
                "sessionId": "sess-test-001",
                "mode": "live",
                "schemaPreset": 10487,
                "schemaSource": "builtin",
                "uploadEligible": true,
                "propertySchemaProfile": {
                    "id": "schema-10487",
                    "count": 10487,
                    "source": "builtin"
                }
            }),
        )
        .unwrap();

        // scan_sessions reads local_only_schema accurately from capture/manifest.json
        let discovered = scan_sessions(&[roots_dir]);
        let local_sess = discovered.iter().find(|s| s.name == "sess-local").unwrap();
        let builtin_sess = discovered.iter().find(|s| s.name == "sess-builtin").unwrap();
        assert!(local_sess.local_only_schema);
        assert!(!builtin_sess.local_only_schema);

        // 1. create_upload_package blocks local-runtime-schema
        let raw_out = work.join("blocked_raw.yylogs");
        assert!(
            create_upload_package(&local_capture, &raw_out, true, limits.clone(), |_, _, _| {})
                .is_err()
        );
        assert!(!raw_out.exists());

        // 2. export_filtered_reader_to_package blocks local-runtime-schema
        let reader = SourceReader::open(&local_capture, true, limits.clone()).unwrap();
        let filt_out = work.join("blocked_filt.yylogs");
        assert!(
            export_filtered_reader_to_package(&reader, &filt_out, &domain, None, |_, _, _| {})
                .is_err()
        );
        assert!(!filt_out.exists());

        // 3. build_parsed_package_from_reader blocks local-runtime-schema
        let parsed_out = work.join("blocked_parsed.parsed.yylogs");
        assert!(
            build_parsed_package_from_reader(
                &reader,
                &parsed_out,
                &domain,
                &act_cfg,
                None,
                |_, _, _| {},
            )
            .is_err()
        );
        assert!(!parsed_out.exists());

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn remote_signed_admitted_preset_resolves_boss_rdps_and_settlement_recovery() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let future_preset = 10612usize;
        let new_gd_sha = "f".repeat(64);
        assert!(!domain.is_preset_validated(future_preset));
        assert!(!domain.is_verified_preset_for_game_data(&new_gd_sha, future_preset));

        let proof_json = json!({
            "payload": "{\"format\":1,\"schema\":{\"count\":10612}}",
            "signature": "c2lnbmF0dXJl"
        });
        let space = "dddd000000000001";
        let dps = "aaaa000000000001";
        let healer = "bbbb000000000002";
        let boss = "cccc000000000009";
        let sid = "sess-remote-10612";
        let f1_start = "2026-12-23T08:00:00.000Z";
        let f1_end = "2026-12-23T08:00:12.000Z";

        // Verify parse_identity_context deserializes decoderProof cleanly
        let identity_ctx_json = json!({
            "spaceHash": space,
            "dungeonSid": 250,
            "dungeonGameId": 572,
            "preset": future_preset,
            "decoderProof": proof_json,
            "npcs": [{
                "actorHash": boss,
                "entityClass": "Npc",
                "npcTemplateNo": 22800004,
                "customValueId": 228000042,
                "serialId": 2,
                "dungeonSerialId": 2
            }]
        });
        let parsed_ctx = parse_identity_context(&identity_ctx_json).unwrap();
        assert_eq!(parsed_ctx.preset, future_preset);
        assert_eq!(
            parsed_ctx.decoder_proof,
            Some(yysls_proto::DecoderProof {
                payload: "{\"format\":1,\"schema\":{\"count\":10612}}".to_string(),
                signature: "c2lnbmF0dXJl".to_string(),
            })
        );

        let work = temp_test_dir("remote_signed_preparse");
        let capture = work.join("capture");
        fs::create_dir_all(capture.join("battles/001")).unwrap();

        let source_obj = json!({
            "sessionId": sid,
            "mode": "live",
            "gameData": { "manifestSha256": new_gd_sha }
        });

        atomic_write_json(
            &capture.join("manifest.json"),
            &json!({
                "schemaVersion": 1,
                "sessionId": sid,
                "mode": "live",
                "clientBuildSha256": "c".repeat(64),
                "gameData": { "manifestSha256": new_gd_sha },
                "schemaPreset": future_preset,
                "schemaSource": "remote-signed",
                "uploadEligible": true,
                "propertySchemaProfile": {
                    "id": "schema-10612",
                    "count": future_preset,
                    "sha256": "d".repeat(64),
                    "source": "remote-signed",
                    "decoderProof": proof_json
                }
            }),
        )
        .unwrap();

        let mut lw = LedgerWriter::new();
        lw.append_json(
            &capture.join("battles/index.jsonl"),
            &json!({ "id": "b1", "path": "001", "startObservedAt": f1_start }),
        )
        .unwrap();

        // battle.json has timeCostSeconds == 0.0 so observed_settlement_candidate must recover 12.5s
        atomic_write_json(
            &capture.join("battles/001/battle.json"),
            &json!({
                "schemaVersion": 1,
                "id": "b1",
                "status": "completed",
                "source": source_obj,
                "clock": {
                    "startObservedAt": f1_start,
                    "endObservedAt": f1_end,
                    "spaceHash": space,
                    "npcNo": 149,
                    "timingBasis": "server-boss-battle-state",
                    "identityContext": identity_ctx_json
                },
                "statistics": {
                    "observedAt": f1_end,
                    "npcNo": 149,
                    "timeCostSeconds": 0.0,
                    "actors": [
                        { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                        { "idHash": healer, "damage": 0.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                    ]
                }
            }),
        )
        .unwrap();

        lw.append_json(
            &capture.join("battles/001/statistics.jsonl"),
            &json!({
                "source": source_obj,
                "observedAt": "2026-12-23T08:00:01.000Z",
                "transportRecordOrdinal": 15,
                "npcNo": 149,
                "timeCostSeconds": 0.0,
                "actors": [
                    { "idHash": dps, "damage": 0.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                    { "idHash": healer, "damage": 0.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 }
                ]
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("battles/001/statistics.jsonl"),
            &json!({
                "source": source_obj,
                "observedAt": f1_end,
                "transportRecordOrdinal": 60,
                "npcNo": 149,
                "timeCostSeconds": 12.5,
                "encounterClock": {
                    "spaceHash": space,
                    "startObservedAt": f1_start,
                    "source": { "sessionId": sid }
                },
                "actors": [
                    { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                    { "idHash": healer, "damage": 0.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                ]
            }),
        )
        .unwrap();

        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_obj,
                "observedAt": f1_start,
                "transportRecordOrdinal": 1,
                "kind": "boss-battle-state",
                "active": true, "initial": false, "previousActive": false, "stateChanged": true,
                "spaceHash": space,
                "identityContext": identity_ctx_json
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_obj,
                "observedAt": f1_end,
                "transportRecordOrdinal": 61,
                "kind": "boss-battle-state",
                "active": false, "initial": false, "previousActive": true, "stateChanged": true,
                "spaceHash": space
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_obj,
                "observedAt": f1_end,
                "transportRecordOrdinal": 62,
                "kind": "dungeon-completed",
                "initial": false,
                "spaceHash": space,
                "identityContext": identity_ctx_json
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": source_obj,
                "observedAt": "2026-12-23T08:00:01.000Z",
                "transportRecordOrdinal": 10,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": healer,
                "buffInstanceHash": "inst-lin",
                "buffNo": 1058032,
                "level": 1,
                "durationSeconds": 15.0,
                "startTimestampSeconds": 100.0
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("damage-events.jsonl"),
            &json!({
                "source": source_obj,
                "observedAt": "2026-12-23T08:00:04.000Z",
                "transportRecordOrdinal": 20,
                "sourceActorHash": dps,
                "targetActorHash": boss,
                "amount": 10000.0,
                "hurt": 10000.0,
                "damageFlags": 0,
                "rawSkillId": 20101001,
                "rawCalcpointId": null,
                "sequence": 1
            }),
        )
        .unwrap();
        lw.close().unwrap();

        let reader = SourceReader::open(&capture, true, limits.clone()).unwrap();

        // Before admitting remote preset: Boss name stays unresolved
        let mut w_before = Vec::new();
        let before = inspect_reader_battles(&reader, &domain, &mut w_before).unwrap();
        assert_eq!(before.battles[0].name, "未命名首领 · npcNo 149（普通模式）");

        // Admit verified remote preset (as uploader/CLI do after Ed25519 proof verification)
        domain.admit_verified_remote_preset(future_preset, Some(&new_gd_sha));
        assert!(domain.is_preset_validated(future_preset));
        assert!(domain.is_verified_preset_for_game_data(&new_gd_sha, future_preset));

        let parsed_pkg = work.join("remote_signed.parsed.yylogs");
        let built = build_parsed_package_from_reader(
            &reader,
            &parsed_pkg,
            &domain,
            &act_cfg,
            None,
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(built.selected_fights, 1);

        let pidx = open_package_index(&parsed_pkg, &limits).unwrap();
        let meta: Value = serde_json::from_slice(
            &pidx.read_member_bytes(PARSED_META_FILE, true).unwrap().unwrap(),
        )
        .unwrap();
        assert_eq!(meta["fights"][0]["name"], "愁铃客（挑战模式）");
        assert_eq!(meta["fights"][0]["outcome"]["result"], "kill");
        assert_eq!(meta["fights"][0]["serverDurationSec"], 12.5);

        let fight_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let head: Value = serde_json::from_str(fight_text.lines().next().unwrap()).unwrap();
        assert_eq!(head["section"], "head");
        assert_eq!(
            head["fight"]["statisticsRecovery"]["kind"],
            "observed-server-settlement"
        );
        assert_eq!(head["fight"]["finalAttribution"]["status"], "estimated");
        let actors = head["fight"]["finalAttribution"]["actors"]
            .as_array()
            .unwrap();
        let healer_row = actors
            .iter()
            .find(|a| a["id"].as_str() == Some(healer))
            .unwrap();
        assert!(healer_row["externalGiven"].as_f64().unwrap() > 0.0);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn is_compatible_attribution_enforces_v49_and_legacy_separation() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = DomainContext::load(&res_dir).unwrap();
        let hd_20261225 = "fd03a960ec1d04795e420cb9f11eb40c6d3bd5d673409edac2821660de43c78d";
        let hd_legacy = "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2";
        let gd_v49 = GameDataIdentity::Manifest(hd_20261225.to_string());
        let gd_legacy = GameDataIdentity::Manifest(hd_legacy.to_string());
        let gd_unversioned = GameDataIdentity::LegacyUnversioned;

        let v49_rs = domain.rdps_20261225();
        let v49_attr = json!({
            "status": "estimated",
            "model": v49_rs.policy.id.as_str(),
            "policySha256": v49_rs.policy_sha256.as_str(),
            "source": {
                "sessionId": "s1",
                "gameData": { "manifestSha256": hd_20261225 }
            }
        });
        let v48_attr = json!({
            "status": "estimated",
            "model": domain.policy.id.as_str(),
            "policySha256": domain.policy_sha256.as_str(),
            "source": {
                "sessionId": "s1",
                "gameData": { "manifestSha256": hd_legacy }
            }
        });
        let v49_wrong_source = json!({
            "status": "estimated",
            "model": v49_rs.policy.id.as_str(),
            "policySha256": v49_rs.policy_sha256.as_str(),
            "source": {
                "sessionId": "s1",
                "gameData": { "manifestSha256": hd_legacy }
            }
        });
        let v48_on_20261225_source = json!({
            "status": "estimated",
            "model": domain.policy.id.as_str(),
            "policySha256": domain.policy_sha256.as_str(),
            "source": {
                "sessionId": "s1",
                "gameData": { "manifestSha256": hd_20261225 }
            }
        });

        assert!(is_compatible_attribution(&domain, &gd_v49, &Value::Null));
        assert!(is_compatible_attribution(&domain, &gd_legacy, &Value::Null));

        assert!(is_compatible_attribution(&domain, &gd_v49, &v49_attr));
        assert!(!is_compatible_attribution(&domain, &gd_v49, &v48_attr));
        assert!(!is_compatible_attribution(&domain, &gd_v49, &v49_wrong_source));
        assert!(!is_compatible_attribution(&domain, &gd_v49, &v48_on_20261225_source));

        assert!(is_compatible_attribution(&domain, &gd_legacy, &v48_attr));
        assert!(is_compatible_attribution(&domain, &gd_unversioned, &v48_attr));
        assert!(!is_compatible_attribution(&domain, &gd_legacy, &v49_attr));
        assert!(!is_compatible_attribution(&domain, &gd_unversioned, &v49_attr));
        assert!(!is_compatible_attribution(&domain, &gd_legacy, &v49_wrong_source));
        assert!(!is_compatible_attribution(&domain, &gd_legacy, &v48_on_20261225_source));
    }

    #[test]
    fn preparser_routes_20261225_to_v49_rejects_v48_and_emits_hd_fields() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let hd_20261225 = "fd03a960ec1d04795e420cb9f11eb40c6d3bd5d673409edac2821660de43c78d";
        let hd_legacy = "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2";
        let sid = "sess-20261225-v49";
        let space = "dddd000000000011";
        let dps = "aaaa000000000011";
        let healer = "bbbb000000000012";
        let boss = "cccc000000000019";
        let f1_start = "2026-12-25T10:00:00.000Z";
        let f1_end = "2026-12-25T10:00:12.000Z";

        let source_v49 = json!({
            "sessionId": sid,
            "mode": "live",
            "gameData": { "manifestSha256": hd_20261225 }
        });
        let identity_ctx = json!({
            "spaceHash": space,
            "dungeonSid": 278,
            "dungeonGameId": 620,
            "preset": 10487,
            "npcs": [{
                "actorHash": boss,
                "entityClass": "Npc",
                "npcTemplateNo": 24800015,
                "customValueId": Value::Null,
                "serialId": 6,
                "dungeonSerialId": 6
            }]
        });
        let stale_v48_attr = json!({
            "status": "estimated",
            "model": domain.policy.id.as_str(),
            "policySha256": domain.policy_sha256.as_str(),
            "source": {
                "sessionId": sid,
                "mode": "live",
                "gameData": { "manifestSha256": hd_legacy }
            },
            "npcNo": 155,
            "encounterAnchor": f1_start,
            "throughObservedAt": f1_end,
            "actors": [
                { "id": dps, "damage": 10000.0, "externalGain": 0.0, "externalGiven": 0.0 },
                { "id": healer, "damage": 0.0, "externalGain": 0.0, "externalGiven": 0.0 }
            ],
            "mechanics": [],
            "transfers": []
        });

        // Case A: Full 20261225 capture with stale v48 attribution + v48 saved revision + v48 snapshot
        // -> preparser rejects v48, replays with v49 (crediting v49-only 迷津 21000281),
        //    and emits `currentKungfu` on `hits` & `stacks` on `buffRows`.
        let work = temp_test_dir("preparse_20261225");
        let capture = work.join("capture_v49");
        fs::create_dir_all(capture.join("battles/001")).unwrap();

        let battle_json = json!({
            "schemaVersion": 1,
            "id": "b-v49",
            "status": "completed",
            "source": source_v49,
            "clock": {
                "startObservedAt": f1_start,
                "endObservedAt": f1_end,
                "spaceHash": space,
                "npcNo": 155,
                "timingBasis": "server-boss-battle-state",
                "identityContext": identity_ctx
            },
            "statistics": {
                "observedAt": f1_end,
                "npcNo": 155,
                "timeCostSeconds": 12.0,
                "actors": [
                    { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                    { "idHash": healer, "damage": 0.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                ]
            },
            "attribution": stale_v48_attr
        });
        let battle_bytes = serde_json::to_vec(&battle_json).unwrap();
        let battle_sha = hex::encode(Sha256::digest(&battle_bytes));
        fs::write(capture.join("battles/001/battle.json"), &battle_bytes).unwrap();

        atomic_write_json(
            &capture.join("attribution-revisions.json"),
            &json!({
                "schemaVersion": 1,
                "revisions": {
                    "b-v49": {
                        "kind": "saved-decoded-record-replay",
                        "battleObjectSha256": battle_sha,
                        "result": stale_v48_attr,
                        "series": [{
                            "observedAt": f1_end,
                            "status": "estimated",
                            "model": domain.policy.id.as_str(),
                            "policySha256": domain.policy_sha256.as_str(),
                            "actors": stale_v48_attr["actors"]
                        }]
                    }
                }
            }),
        )
        .unwrap();

        let mut lw = LedgerWriter::new();
        lw.append_json(
            &capture.join("battles/index.jsonl"),
            &json!({ "id": "b-v49", "path": "001", "startObservedAt": f1_start }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("battles/001/snapshots.jsonl"),
            &json!({
                "statistics": { "observedAt": f1_end },
                "attribution": stale_v48_attr
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("battles/001/statistics.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": f1_end,
                "transportRecordOrdinal": 50,
                "npcNo": 155,
                "timeCostSeconds": 12.0,
                "actors": [
                    { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                    { "idHash": healer, "damage": 0.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                ]
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": f1_start,
                "transportRecordOrdinal": 1,
                "kind": "boss-battle-state",
                "active": true, "initial": false, "previousActive": false, "stateChanged": true,
                "spaceHash": space,
                "identityContext": identity_ctx
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": f1_end,
                "transportRecordOrdinal": 51,
                "kind": "boss-battle-state",
                "active": false, "initial": false, "previousActive": true, "stateChanged": true,
                "spaceHash": space
            }),
        )
        .unwrap();
        // v49-only debuff 迷津 (21000281) on boss with charge_level=2 + sameClock duration patch
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": "2026-12-25T10:00:01.000Z",
                "transportRecordOrdinal": 10,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": boss,
                "sourceActorHash": healer,
                "buffInstanceHash": "inst-mijin",
                "buffNo": 21000281,
                "level": 1,
                "charge_level": 2,
                "duration": 150.0,
                "durationSeconds": 15.0,
                "rawStartTimestamp": 1000.0,
                "startTimestampSeconds": 1576080100.0,
                "changes": { "start_ts": 1000.0, "duration": 150.0 }
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": "2026-12-25T10:00:02.000Z",
                "transportRecordOrdinal": 12,
                "kind": "field_patch",
                "bag": "ac_buffs",
                "targetActorHash": boss,
                "sourceActorHash": healer,
                "buffInstanceHash": "inst-mijin",
                "buffNo": 21000281,
                "level": 1,
                "charge_level": 2,
                "duration": 180.0,
                "durationSeconds": 18.0,
                "rawStartTimestamp": 1000.0,
                "startTimestampSeconds": 1576080100.0,
                "changes": { "duration": 180.0 }
            }),
        )
        .unwrap();
        // Non-positive charge_level=0 must NOT emit `stacks` on buffRows
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": "2026-12-25T10:00:03.000Z",
                "transportRecordOrdinal": 14,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": dps,
                "buffInstanceHash": "inst-ctx-zero",
                "buffNo": 10280211,
                "level": 1,
                "charge_level": 0,
                "duration": 100.0,
                "durationSeconds": 10.0,
                "rawStartTimestamp": 1020.0,
                "startTimestampSeconds": 1576080102.0,
                "changes": { "start_ts": 1020.0 }
            }),
        )
        .unwrap();
        // Normal-damage hit (`rawCalcpointId: 2037101`) carrying `currentKungfu: 20802` (苍江忽渺)
        lw.append_json(
            &capture.join("damage-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": "2026-12-25T10:00:04.000Z",
                "transportRecordOrdinal": 20,
                "sourceActorHash": dps,
                "targetActorHash": boss,
                "amount": 10000.0,
                "hurt": 10000.0,
                "damageFlags": 0,
                "rawSkillId": 20101001,
                "rawCalcpointId": 2037101,
                "currentKungfu": 20802,
                "sequence": 1
            }),
        )
        .unwrap();
        lw.close().unwrap();

        let reader = SourceReader::open(&capture, true, limits.clone()).unwrap();
        let parsed_pkg = work.join("v49.parsed.yylogs");
        let built = build_parsed_package_from_reader(
            &reader,
            &parsed_pkg,
            &domain,
            &act_cfg,
            None,
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(built.selected_fights, 1);

        let pidx = open_package_index(&parsed_pkg, &limits).unwrap();
        let meta: Value = serde_json::from_slice(
            &pidx
                .read_member_bytes(PARSED_META_FILE, true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(meta["historicalAttribution"]["status"], "recovered");
        assert_eq!(meta["fights"][0]["name"], "骰子兄弟（普通模式）");

        let fight_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let lines: Vec<Value> = fight_text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let head = &lines[0]["fight"];
        assert_eq!(head["finalAttribution"]["status"], "estimated");
        assert_eq!(
            head["finalAttribution"]["model"],
            "yysls-cn-simple-rdps-20261225-v49"
        );
        assert_eq!(
            head["finalAttribution"]["policySha256"].as_str(),
            Some(domain.rdps_20261225().policy_sha256.as_str())
        );
        let healer_row = head["finalAttribution"]["actors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"].as_str() == Some(healer))
            .unwrap();
        assert!(
            healer_row["externalGiven"].as_f64().unwrap() > 0.0,
            "expected v49 迷津 21000281 credit to healer, got {healer_row:?}"
        );

        let rdps_intervals = head["rdpsBuffIntervals"].as_array().unwrap();
        assert!(
            rdps_intervals.iter().any(|iv| iv["buffNo"] == 21000281),
            "expected v49 shared rule 迷津 (21000281) in rdpsBuffIntervals, got {rdps_intervals:?}"
        );
        assert!(
            !rdps_intervals.iter().any(|iv| iv["buffNo"] == 10280211),
            "context-only buff 覆泽 (10280211) must not pollute rdpsBuffIntervals, got {rdps_intervals:?}"
        );

        let hits_sec = lines.iter().find(|l| l["section"] == "hits").unwrap();
        assert_eq!(hits_sec["items"][0]["currentKungfu"], 20802);

        let buff_sec = lines.iter().find(|l| l["section"] == "buffRows").unwrap();
        let buff_items = buff_sec["items"].as_array().unwrap();
        let mijin_row = buff_items
            .iter()
            .find(|r| r["n"] == 21000281 && r["k"] == "apply_candidate")
            .unwrap();
        assert_eq!(mijin_row["stacks"], 2);
        let zero_stack_row = buff_items.iter().find(|r| r["n"] == 10280211).unwrap();
        assert!(
            zero_stack_row.get("stacks").is_none(),
            "charge_level=0 must not emit stacks, got {zero_stack_row:?}"
        );

        // Case B: Without buff-events (no historical replay), incompatible v48 saved attribution,
        // saved revision, and snapshots MUST ALL be rejected (finalAttribution == null, no attributionSeries).
        let cap_reject = work.join("capture_v49_reject_v48");
        fs::create_dir_all(cap_reject.join("battles/001")).unwrap();
        fs::write(cap_reject.join("battles/001/battle.json"), &battle_bytes).unwrap();
        fs::copy(
            capture.join("attribution-revisions.json"),
            cap_reject.join("attribution-revisions.json"),
        )
        .unwrap();
        fs::copy(
            capture.join("battles/index.jsonl"),
            cap_reject.join("battles/index.jsonl"),
        )
        .unwrap();
        fs::copy(
            capture.join("battles/001/snapshots.jsonl"),
            cap_reject.join("battles/001/snapshots.jsonl"),
        )
        .unwrap();
        fs::copy(
            capture.join("battles/001/statistics.jsonl"),
            cap_reject.join("battles/001/statistics.jsonl"),
        )
        .unwrap();

        let reject_reader = SourceReader::open(&cap_reject, true, limits.clone()).unwrap();
        let reject_pkg = work.join("v49_reject.parsed.yylogs");
        build_parsed_package_from_reader(
            &reject_reader,
            &reject_pkg,
            &domain,
            &act_cfg,
            None,
            |_, _, _| {},
        )
        .unwrap();
        let ridx = open_package_index(&reject_pkg, &limits).unwrap();
        let rtext = String::from_utf8(
            ridx.read_member_bytes("parsed/fights/1.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let rlines: Vec<Value> = rtext
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(
            rlines[0]["fight"]["finalAttribution"].is_null(),
            "incompatible v48 fallback must be rejected, got {:?}",
            rlines[0]["fight"]["finalAttribution"]
        );
        assert!(
            !rlines.iter().any(|l| l["section"] == "attributionSeries"),
            "incompatible v48 snapshot series must be skipped"
        );

        // Case C: Sidecar row with mismatched source.gameData version aborts ordinal replay
        let cap_mixed = work.join("capture_v49_mixed_gd");
        fs::create_dir_all(cap_mixed.join("battles/001")).unwrap();
        fs::write(cap_mixed.join("battles/001/battle.json"), &battle_bytes).unwrap();
        fs::copy(
            capture.join("battles/index.jsonl"),
            cap_mixed.join("battles/index.jsonl"),
        )
        .unwrap();
        fs::copy(
            capture.join("battles/001/statistics.jsonl"),
            cap_mixed.join("battles/001/statistics.jsonl"),
        )
        .unwrap();
        fs::copy(
            capture.join("encounter-events.jsonl"),
            cap_mixed.join("encounter-events.jsonl"),
        )
        .unwrap();
        fs::copy(
            capture.join("damage-events.jsonl"),
            cap_mixed.join("damage-events.jsonl"),
        )
        .unwrap();
        let mut lw_mix = LedgerWriter::new();
        lw_mix
            .append_json(
                &cap_mixed.join("buff-events.jsonl"),
                &json!({
                    "source": {
                        "sessionId": sid,
                        "mode": "live",
                        "gameData": { "manifestSha256": hd_legacy }
                    },
                    "observedAt": "2026-12-25T10:00:01.000Z",
                    "transportRecordOrdinal": 10,
                    "kind": "apply_candidate",
                    "bag": "ac_buffs",
                    "targetActorHash": boss,
                    "sourceActorHash": healer,
                    "buffInstanceHash": "inst-mijin-bad",
                    "buffNo": 21000281,
                    "level": 1,
                    "durationSeconds": 15.0,
                    "rawStartTimestamp": 1000.0
                }),
            )
            .unwrap();
        lw_mix.close().unwrap();

        let mix_reader = SourceReader::open(&cap_mixed, true, limits.clone()).unwrap();
        let mix_pkg = work.join("v49_mixed.parsed.yylogs");
        build_parsed_package_from_reader(
            &mix_reader,
            &mix_pkg,
            &domain,
            &act_cfg,
            None,
            |_, _, _| {},
        )
        .unwrap();
        let midx = open_package_index(&mix_pkg, &limits).unwrap();
        let mmeta: Value = serde_json::from_slice(
            &midx
                .read_member_bytes(PARSED_META_FILE, true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(mmeta["historicalAttribution"]["status"], "unavailable");

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn preparser_keeps_legacy_34ee586c_battles_on_v48_without_hd_fields() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let hd_legacy = "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2";
        let hd_20261225 = "fd03a960ec1d04795e420cb9f11eb40c6d3bd5d673409edac2821660de43c78d";
        let sid = "sess-legacy-34ee586c";
        let space = "dddd000000000021";
        let dps = "aaaa000000000021";
        let healer = "bbbb000000000022";
        let boss = "cccc000000000029";
        let f1_start = "2026-12-20T08:00:00.000Z";
        let f1_end = "2026-12-20T08:00:12.000Z";

        let source_legacy = json!({
            "sessionId": sid,
            "mode": "live",
            "gameData": { "manifestSha256": hd_legacy }
        });
        let identity_ctx = json!({
            "spaceHash": space,
            "dungeonSid": 250,
            "dungeonGameId": 572,
            "preset": 10487,
            "npcs": [{
                "actorHash": boss,
                "entityClass": "Npc",
                "npcTemplateNo": 22800004,
                "customValueId": 228000042,
                "serialId": 2,
                "dungeonSerialId": 2
            }]
        });
        let v49_rs = domain.rdps_20261225();
        let incompatible_v49_attr = json!({
            "status": "estimated",
            "model": v49_rs.policy.id.as_str(),
            "policySha256": v49_rs.policy_sha256.as_str(),
            "source": {
                "sessionId": sid,
                "mode": "live",
                "gameData": { "manifestSha256": hd_20261225 }
            },
            "npcNo": 149,
            "encounterAnchor": f1_start,
            "throughObservedAt": f1_end,
            "actors": [
                { "id": dps, "damage": 10000.0, "externalGain": 0.0, "externalGiven": 0.0 },
                { "id": healer, "damage": 0.0, "externalGain": 0.0, "externalGiven": 0.0 }
            ],
            "mechanics": [],
            "transfers": []
        });

        let work = temp_test_dir("preparse_legacy_34ee586c");
        let capture = work.join("capture_legacy");
        fs::create_dir_all(capture.join("battles/001")).unwrap();

        atomic_write_json(
            &capture.join("battles/001/battle.json"),
            &json!({
                "schemaVersion": 1,
                "id": "b-legacy",
                "status": "completed",
                "source": source_legacy,
                "clock": {
                    "startObservedAt": f1_start,
                    "endObservedAt": f1_end,
                    "spaceHash": space,
                    "npcNo": 149,
                    "timingBasis": "server-boss-battle-state",
                    "identityContext": identity_ctx
                },
                "statistics": {
                    "observedAt": f1_end,
                    "npcNo": 149,
                    "timeCostSeconds": 12.0,
                    "actors": [
                        { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                        { "idHash": healer, "damage": 0.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                    ]
                },
                "attribution": incompatible_v49_attr
            }),
        )
        .unwrap();

        let mut lw = LedgerWriter::new();
        lw.append_json(
            &capture.join("battles/index.jsonl"),
            &json!({ "id": "b-legacy", "path": "001", "startObservedAt": f1_start }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("battles/001/statistics.jsonl"),
            &json!({
                "source": source_legacy,
                "observedAt": f1_end,
                "transportRecordOrdinal": 50,
                "npcNo": 149,
                "timeCostSeconds": 12.0,
                "actors": [
                    { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                    { "idHash": healer, "damage": 0.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                ]
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_legacy,
                "observedAt": f1_start,
                "transportRecordOrdinal": 1,
                "kind": "boss-battle-state",
                "active": true, "initial": false, "previousActive": false, "stateChanged": true,
                "spaceHash": space,
                "identityContext": identity_ctx
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_legacy,
                "observedAt": f1_end,
                "transportRecordOrdinal": 51,
                "kind": "boss-battle-state",
                "active": false, "initial": false, "previousActive": true, "stateChanged": true,
                "spaceHash": space
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": source_legacy,
                "observedAt": "2026-12-20T08:00:01.000Z",
                "transportRecordOrdinal": 10,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": healer,
                "buffInstanceHash": "inst-lin",
                "buffNo": 1058032,
                "level": 1,
                "charge_level": 3,
                "durationSeconds": 15.0,
                "startTimestampSeconds": 100.0
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("damage-events.jsonl"),
            &json!({
                "source": source_legacy,
                "observedAt": "2026-12-20T08:00:04.000Z",
                "transportRecordOrdinal": 20,
                "sourceActorHash": dps,
                "targetActorHash": boss,
                "amount": 10000.0,
                "hurt": 10000.0,
                "damageFlags": 0,
                "rawSkillId": 20101001,
                "rawCalcpointId": null,
                "currentKungfu": 20802,
                "sequence": 1
            }),
        )
        .unwrap();
        lw.close().unwrap();

        let reader = SourceReader::open(&capture, true, limits.clone()).unwrap();
        let parsed_pkg = work.join("legacy.parsed.yylogs");
        build_parsed_package_from_reader(
            &reader,
            &parsed_pkg,
            &domain,
            &act_cfg,
            None,
            |_, _, _| {},
        )
        .unwrap();

        let pidx = open_package_index(&parsed_pkg, &limits).unwrap();
        let fight_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let lines: Vec<Value> = fight_text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let head = &lines[0]["fight"];
        assert_eq!(head["finalAttribution"]["status"], "estimated");
        assert_eq!(
            head["finalAttribution"]["model"],
            "yysls-cn-simple-rdps-20261108-v48"
        );
        assert_eq!(
            head["finalAttribution"]["policySha256"].as_str(),
            Some(domain.policy_sha256.as_str())
        );
        let healer_row = head["finalAttribution"]["actors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"].as_str() == Some(healer))
            .unwrap();
        assert!(healer_row["externalGiven"].as_f64().unwrap() > 0.0);

        let hits_sec = lines.iter().find(|l| l["section"] == "hits").unwrap();
        assert!(
            hits_sec["items"][0].get("currentKungfu").is_none(),
            "legacy fight must not emit currentKungfu on hits"
        );

        let buff_sec = lines.iter().find(|l| l["section"] == "buffRows").unwrap();
        assert!(
            buff_sec["items"][0].get("stacks").is_none(),
            "legacy fight must not emit stacks on buffRows"
        );

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn preparser_parses_string_damage_flags_and_ids_matching_integer_replay() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let hd_20261225 = "fd03a960ec1d04795e420cb9f11eb40c6d3bd5d673409edac2821660de43c78d";
        let sid = "sess-str-flags-replay";
        let space = "dddd000000000031";
        let dps = "aaaa000000000031";
        let healer = "bbbb000000000032";
        let boss = "cccc000000000039";
        let f1_start = "2026-12-25T11:00:00.000Z";
        let f1_end = "2026-12-25T11:00:12.000Z";

        let source_v49 = json!({
            "sessionId": sid,
            "mode": "live",
            "gameData": { "manifestSha256": hd_20261225 }
        });
        let identity_ctx = json!({
            "spaceHash": space,
            "dungeonSid": 278,
            "dungeonGameId": 620,
            "preset": 10487,
            "npcs": [{
                "actorHash": boss,
                "entityClass": "Npc",
                "npcTemplateNo": 24800015,
                "customValueId": Value::Null,
                "serialId": 6,
                "dungeonSerialId": 6
            }]
        });

        let build_variant = |capture: &Path, as_strings: bool| {
            fs::create_dir_all(capture.join("battles/001")).unwrap();
            atomic_write_json(
                &capture.join("battles/001/battle.json"),
                &json!({
                    "schemaVersion": 1,
                    "id": "b-str-flags",
                    "status": "completed",
                    "source": source_v49,
                    "clock": {
                        "startObservedAt": f1_start,
                        "endObservedAt": f1_end,
                        "spaceHash": space,
                        "npcNo": 155,
                        "timingBasis": "server-boss-battle-state",
                        "identityContext": identity_ctx
                    },
                    "statistics": {
                        "observedAt": f1_end,
                        "npcNo": 155,
                        "timeCostSeconds": 12.0,
                        "actors": [
                            { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                            { "idHash": healer, "damage": 0.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                        ]
                    }
                }),
            )
            .unwrap();

            let mut lw = LedgerWriter::new();
            lw.append_json(
                &capture.join("battles/index.jsonl"),
                &json!({ "id": "b-str-flags", "path": "001", "startObservedAt": f1_start }),
            )
            .unwrap();
            lw.append_json(
                &capture.join("battles/001/statistics.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": f1_end,
                    "transportRecordOrdinal": 50,
                    "npcNo": 155,
                    "timeCostSeconds": 12.0,
                    "actors": [
                        { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                        { "idHash": healer, "damage": 0.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                    ]
                }),
            )
            .unwrap();
            lw.append_json(
                &capture.join("encounter-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": f1_start,
                    "transportRecordOrdinal": 1,
                    "kind": "boss-battle-state",
                    "active": true, "initial": false, "previousActive": false, "stateChanged": true,
                    "spaceHash": space,
                    "identityContext": identity_ctx
                }),
            )
            .unwrap();
            lw.append_json(
                &capture.join("encounter-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": f1_end,
                    "transportRecordOrdinal": 51,
                    "kind": "boss-battle-state",
                    "active": false, "initial": false, "previousActive": true, "stateChanged": true,
                    "spaceHash": space
                }),
            )
            .unwrap();
            // Shared v49 debuff 迷津 (21000281) requiring normal_damage_eligible via rawCalcpointId
            lw.append_json(
                &capture.join("buff-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T11:00:01.000Z",
                    "transportRecordOrdinal": 10,
                    "kind": "apply_candidate",
                    "bag": "ac_buffs",
                    "targetActorHash": boss,
                    "sourceActorHash": healer,
                    "buffInstanceHash": "inst-mijin",
                    "buffNo": 21000281,
                    "level": 1,
                    "charge_level": 1,
                    "duration": 150.0,
                    "durationSeconds": 15.0,
                    "rawStartTimestamp": 1000.0,
                    "startTimestampSeconds": 1576080100.0,
                    "changes": { "start_ts": 1000.0, "duration": 150.0 }
                }),
            )
            .unwrap();
            // Personal crit-gated buff 时雨 (107070) whose component 2 checks hitResult == "crit"
            lw.append_json(
                &capture.join("buff-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T11:00:01.500Z",
                    "transportRecordOrdinal": 11,
                    "kind": "apply_candidate",
                    "bag": "ac_buffs",
                    "targetActorHash": dps,
                    "sourceActorHash": dps,
                    "buffInstanceHash": "inst-shiyu",
                    "buffNo": 107070,
                    "level": 1,
                    "duration": 150.0,
                    "durationSeconds": 15.0,
                    "rawStartTimestamp": 1005.0,
                    "startTimestampSeconds": 1576080100.5,
                    "changes": { "start_ts": 1005.0, "duration": 150.0 }
                }),
            )
            .unwrap();

            let (flags1, flags2, skill_id, calc_id, kungfu) = if as_strings {
                (
                    json!("67108864"),
                    json!(" 67633152 "),
                    json!("20101001"),
                    json!("2037101"),
                    json!("20802"),
                )
            } else {
                (
                    json!(67108864),
                    json!(67633152),
                    json!(20101001),
                    json!(2037101),
                    json!(20802),
                )
            };

            lw.append_json(
                &capture.join("damage-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T11:00:04.000Z",
                    "transportRecordOrdinal": 20,
                    "sourceActorHash": dps,
                    "targetActorHash": boss,
                    "amount": 5000.0,
                    "hurt": 5000.0,
                    "damageFlags": flags1,
                    "rawSkillId": skill_id,
                    "rawCalcpointId": calc_id,
                    "currentKungfu": kungfu,
                    "sequence": 1
                }),
            )
            .unwrap();
            lw.append_json(
                &capture.join("damage-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T11:00:05.000Z",
                    "transportRecordOrdinal": 22,
                    "sourceActorHash": dps,
                    "targetActorHash": boss,
                    "amount": 5000.0,
                    "hurt": 5000.0,
                    "damageFlags": flags2,
                    "rawSkillId": skill_id,
                    "rawCalcpointId": calc_id,
                    "currentKungfu": kungfu,
                    "sequence": 2
                }),
            )
            .unwrap();
            lw.close().unwrap();
        };

        let work = temp_test_dir("str_damage_flags");
        let cap_int = work.join("cap_int");
        let cap_str = work.join("cap_str");
        build_variant(&cap_int, false);
        build_variant(&cap_str, true);

        let pkg_int = work.join("int.parsed.yylogs");
        let pkg_str = work.join("str.parsed.yylogs");
        let reader_int = SourceReader::open(&cap_int, true, limits.clone()).unwrap();
        let reader_str = SourceReader::open(&cap_str, true, limits.clone()).unwrap();
        build_parsed_package_from_reader(&reader_int, &pkg_int, &domain, &act_cfg, None, |_, _, _| {})
            .unwrap();
        build_parsed_package_from_reader(&reader_str, &pkg_str, &domain, &act_cfg, None, |_, _, _| {})
            .unwrap();

        let read_fight_lines = |pkg: &Path| -> (Value, Vec<Value>) {
            let pidx = open_package_index(pkg, &limits).unwrap();
            let meta: Value = serde_json::from_slice(
                &pidx
                    .read_member_bytes(PARSED_META_FILE, true)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            let text = String::from_utf8(
                pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            let lines: Vec<Value> = text
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            (meta, lines)
        };

        let (meta_int, lines_int) = read_fight_lines(&pkg_int);
        let (meta_str, lines_str) = read_fight_lines(&pkg_str);
        assert_eq!(meta_int["historicalAttribution"]["status"], "recovered");
        assert_eq!(meta_str["historicalAttribution"]["status"], "recovered");

        let hits_str = lines_str.iter().find(|l| l["section"] == "hits").unwrap();
        let items = hits_str["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["ht"], "crit");
        assert_eq!(items[0]["buffDmg"], false);
        assert_eq!(items[0]["a"], 20101001);
        assert_eq!(items[0]["cp"], 2037101);
        assert_eq!(items[0]["currentKungfu"], 20802);
        assert_eq!(items[1]["ht"], "crit");
        assert_eq!(items[1]["buffDmg"], true);
        assert_eq!(items[1]["a"], 20101001);
        assert_eq!(items[1]["cp"], 2037101);
        assert_eq!(items[1]["currentKungfu"], 20802);

        let attr_int = &lines_int[0]["fight"]["finalAttribution"];
        let attr_str = &lines_str[0]["fight"]["finalAttribution"];
        assert_eq!(attr_str["status"], "estimated");
        assert_eq!(attr_str, attr_int);

        let healer_row = attr_str["actors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"].as_str() == Some(healer))
            .unwrap();
        assert!(healer_row["externalGiven"].as_f64().unwrap() > 0.0);

        let reasons = attr_str["reasons"].as_array().unwrap();
        assert!(
            reasons
                .iter()
                .any(|r| r.as_str() == Some("personal_buff_hit_condition_unknown:107070")),
            "expected crit-gated personal buff 107070 evaluation from string damageFlags, got {reasons:?}"
        );

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn preparser_preserves_auxiliary_number_tips_heals_with_int_and_string_skill_ids() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let work = temp_test_dir("aux_heals");
        let capture = work.join("capture");
        build_synthetic_capture(&capture);

        let sid = "sess-test-001";
        let dps = "aaaa000000000001";
        let healer = "bbbb000000000002";
        let boss = "cccc000000000009";

        let mut lw = LedgerWriter::new();
        // 1. HP heal with integer rawSkillId
        lw.append_json(
            &capture.join("auxiliary-number-tips.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:03.000Z",
                "resource": "hp",
                "kind": "heal",
                "sourceActorHash": healer,
                "targetActorHash": dps,
                "rawSkillId": 20301126,
                "amount": 1234.0
            }),
        )
        .unwrap();
        // 2. HP heal with string rawSkillId
        lw.append_json(
            &capture.join("auxiliary-number-tips.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:04.000Z",
                "resource": "hp",
                "kind": "crit-heal",
                "sourceActorHash": healer,
                "targetActorHash": dps,
                "rawSkillId": "20301055",
                "amount": 2500.0
            }),
        )
        .unwrap();
        // 3. Non-HP resource must be filtered out
        lw.append_json(
            &capture.join("auxiliary-number-tips.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:05.000Z",
                "resource": "qi",
                "kind": "heal",
                "sourceActorHash": healer,
                "targetActorHash": dps,
                "rawSkillId": 20301120,
                "amount": 999.0
            }),
        )
        .unwrap();
        // 4. Non-heal kind must be filtered out
        lw.append_json(
            &capture.join("auxiliary-number-tips.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:06.000Z",
                "resource": "hp",
                "kind": "damage",
                "sourceActorHash": dps,
                "targetActorHash": boss,
                "rawSkillId": 20201001,
                "amount": 500.0
            }),
        )
        .unwrap();
        lw.close().unwrap();

        let reader = SourceReader::open(&capture, true, limits.clone()).unwrap();
        let parsed_pkg = work.join("heals.parsed.yylogs");
        build_parsed_package_from_reader(
            &reader,
            &parsed_pkg,
            &domain,
            &act_cfg,
            Some(&["002".to_string()]),
            |_, _, _| {},
        )
        .unwrap();

        let pidx = open_package_index(&parsed_pkg, &limits).unwrap();
        let fight_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let lines: Vec<Value> = fight_text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let heals_sec = lines.iter().find(|l| l["section"] == "heals").unwrap();
        let items = heals_sec["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["t"], 3000);
        assert_eq!(items[0]["s"], healer);
        assert_eq!(items[0]["d"], dps);
        assert_eq!(items[0]["a"], 20301126);
        assert_eq!(items[0]["amt"], 1234.0);
        assert_eq!(items[1]["t"], 4000);
        assert_eq!(items[1]["s"], healer);
        assert_eq!(items[1]["d"], dps);
        assert_eq!(items[1]["a"], 20301055);
        assert_eq!(items[1]["amt"], 2500.0);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn preparser_closes_rdps_buff_intervals_on_unknown_operation() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let work = temp_test_dir("unknown_op_interval");
        let capture = work.join("capture");
        build_synthetic_capture(&capture);

        let sid = "sess-test-001";
        let dps = "aaaa000000000001";

        let mut lw = LedgerWriter::new();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:05.000Z",
                "transportRecordOrdinal": 42,
                "kind": "unknown_operation",
                "targetActorHash": dps,
                "buffNo": Value::Null
            }),
        )
        .unwrap();
        lw.close().unwrap();

        let reader = SourceReader::open(&capture, true, limits.clone()).unwrap();
        let parsed_pkg = work.join("unknown_op.parsed.yylogs");
        build_parsed_package_from_reader(
            &reader,
            &parsed_pkg,
            &domain,
            &act_cfg,
            Some(&["002".to_string()]),
            |_, _, _| {},
        )
        .unwrap();

        let pidx = open_package_index(&parsed_pkg, &limits).unwrap();
        let fight_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let head: Value = serde_json::from_str(fight_text.lines().next().unwrap()).unwrap();
        let intervals = head["fight"]["rdpsBuffIntervals"].as_array().unwrap();

        let lin = intervals
            .iter()
            .find(|iv| iv["buffNo"] == 1058032)
            .expect("expected 1058032 interval");
        assert_eq!(lin["start"], 1000);
        assert_eq!(lin["end"], 5000);

        let xj = intervals
            .iter()
            .find(|iv| iv["buffNo"] == 1870156)
            .expect("expected 1870156 interval");
        assert_eq!(xj["start"], 2000);
        assert_eq!(xj["end"], 5000);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn prune_old_completed_sessions_enforces_quota_and_protections() {
        let work = temp_test_dir("prune_sessions");
        let logs_root = work.join("logs");
        fs::create_dir_all(&logs_root).unwrap();

        // Loose file inside logs_root must be ignored and untouched
        let loose_file = logs_root.join("loose.txt");
        fs::write(&loose_file, vec![b'z'; 5000]).unwrap();

        let make_session = |name: &str, completed: bool, payload_bytes: usize, secs: u64| -> PathBuf {
            let dir = logs_root.join(name);
            let cap = dir.join("capture");
            fs::create_dir_all(&cap).unwrap();
            let mtime = UNIX_EPOCH + std::time::Duration::from_secs(secs);

            let payload = cap.join("damage-events.jsonl");
            fs::write(&payload, vec![b'a'; payload_bytes]).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&payload)
                .unwrap()
                .set_modified(mtime)
                .unwrap();

            if completed {
                let comp = cap.join("completion.json");
                fs::write(&comp, b"{}").unwrap();
                fs::OpenOptions::new()
                    .write(true)
                    .open(&comp)
                    .unwrap()
                    .set_modified(mtime)
                    .unwrap();
            }
            dir
        };

        // 5 completed (1002 bytes each) + 1 incomplete (1000 bytes) = 6010 bytes total
        let s1_oldest = make_session("2026-12-20T01-00-00Z", true, 1000, 1_700_000_100);
        let s2_active = make_session("2026-12-20T02-00-00Z", true, 1000, 1_700_000_200);
        let s3_incomplete = make_session("2026-12-20T03-00-00Z", false, 1000, 1_700_000_300);
        let s4_mid = make_session("2026-12-20T04-00-00Z", true, 1000, 1_700_000_400);
        let s5_recent = make_session("2026-12-20T05-00-00Z", true, 1000, 1_700_000_500);
        let s6_newest = make_session("2026-12-20T06-00-00Z", true, 1000, 1_700_000_600);

        // 1. Within quota -> deletes nothing
        assert_eq!(
            prune_old_completed_sessions(&logs_root, 6010, 2, Some(&s2_active)),
            (0, 0)
        );
        assert!(s1_oldest.exists());

        // 2. Slightly over quota -> deletes only the oldest eligible session (s1_oldest)
        assert_eq!(
            prune_old_completed_sessions(&logs_root, 5500, 2, Some(&s2_active)),
            (1, 1002)
        );
        assert!(!s1_oldest.exists());
        assert!(s2_active.exists());
        assert!(s3_incomplete.exists());
        assert!(s4_mid.exists());
        assert!(s5_recent.exists());
        assert!(s6_newest.exists());

        // 3. Aggressive quota -> deletes remaining eligible (s4_mid), protects active, incomplete, and keep_recent=2
        assert_eq!(
            prune_old_completed_sessions(&logs_root, 1, 2, Some(&s2_active)),
            (1, 1002)
        );
        assert!(!s4_mid.exists());
        assert!(s2_active.exists());
        assert!(s3_incomplete.exists());
        assert!(s5_recent.exists());
        assert!(s6_newest.exists());
        assert!(loose_file.exists());

        // 4. Missing logs_root -> gracefully returns (0, 0)
        assert_eq!(
            prune_old_completed_sessions(&work.join("nonexistent"), 0, 0, None),
            (0, 0)
        );

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn prune_old_completed_sessions_ignores_utility_dirs_cleans_tombstones_and_renames_atomically() {
        let work = temp_test_dir("prune_tombstone_and_packages");
        let logs_root = work.join("logs");
        fs::create_dir_all(&logs_root).unwrap();

        let make_session = |name: &str, payload_bytes: usize, secs: u64| -> PathBuf {
            let dir = logs_root.join(name);
            let cap = dir.join("capture");
            fs::create_dir_all(&cap).unwrap();
            let mtime = UNIX_EPOCH + std::time::Duration::from_secs(secs);

            let payload = cap.join("damage-events.jsonl");
            fs::write(&payload, vec![b'a'; payload_bytes]).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&payload)
                .unwrap()
                .set_modified(mtime)
                .unwrap();

            let comp = cap.join("completion.json");
            fs::write(&comp, b"{}").unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&comp)
                .unwrap()
                .set_modified(mtime)
                .unwrap();
            dir
        };

        // Utility folder `logs/packages/` (huge + newest mtime, NO `capture/` subdir)
        let packages_dir = logs_root.join("packages");
        fs::create_dir_all(&packages_dir).unwrap();
        let packed_file = packages_dir.join("recent.parsed.yylogs");
        fs::write(&packed_file, vec![b'p'; 50_000]).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&packed_file)
            .unwrap()
            .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(1_700_009_999))
            .unwrap();

        // Leftover `.pruning-*` tombstone from a previous interrupted run
        let stale_tombstone = logs_root.join(".pruning-2026-12-19T00-00-00Z");
        fs::create_dir_all(stale_tombstone.join("capture/battles")).unwrap();
        fs::write(
            stale_tombstone.join("capture/battles/index.jsonl"),
            "{\"id\":\"old\",\"path\":\"001\"}\n",
        )
        .unwrap();

        let s1_old = make_session("2026-12-20T01-00-00Z", 1000, 1_700_000_100);
        let s2_mid = make_session("2026-12-20T02-00-00Z", 1000, 1_700_000_200);
        let s3_new = make_session("2026-12-20T03-00-00Z", 1000, 1_700_000_300);

        // `scan_sessions` must never expose `.pruning-*` tombstones
        let scanned = scan_sessions(&[logs_root.clone()]);
        assert!(!scanned.iter().any(|s| s.name.starts_with(".pruning-")));

        // 1. Real session total is 3006 B <= 10_000 B (despite 50_000 B in `packages/`):
        //    deletes 0 real sessions, leaves `packages/` intact, and cleans leftover `.pruning-*`.
        assert_eq!(prune_old_completed_sessions(&logs_root, 10_000, 2, None), (0, 0));
        assert!(!stale_tombstone.exists());
        assert!(packages_dir.exists());
        assert!(s1_old.exists());
        assert!(s2_mid.exists());
        assert!(s3_new.exists());

        // 2. Colliding regular file `.pruning-2026-12-20T01-00-00Z` forces unique fallback suffix;
        //    `packages/` (newest mtime) must NOT consume a `keep_recent=2` slot, so `s2_mid` and
        //    `s3_new` stay protected while `s1_old` is pruned.
        let colliding_file = logs_root.join(".pruning-2026-12-20T01-00-00Z");
        fs::write(&colliding_file, b"keep-non-dir").unwrap();
        assert_eq!(prune_old_completed_sessions(&logs_root, 2_500, 2, None), (1, 1002));
        assert!(!s1_old.exists());
        assert!(s2_mid.exists());
        assert!(s3_new.exists());
        assert!(packages_dir.exists());
        assert!(colliding_file.is_file());

        // 3. On Windows, an open file handle inside `s2_mid` makes atomic `fs::rename` fail
        //    without mutating or stripping `capture/completion.json` (no zombie session!).
        #[cfg(windows)]
        {
            let locked = fs::File::open(s2_mid.join("capture/damage-events.jsonl")).unwrap();
            assert_eq!(prune_old_completed_sessions(&logs_root, 1, 1, None), (0, 0));
            assert!(s2_mid.exists());
            assert!(s2_mid.join("capture/completion.json").is_file());
            assert!(s2_mid.join("capture/damage-events.jsonl").is_file());
            drop(locked);

            assert_eq!(prune_old_completed_sessions(&logs_root, 1, 1, None), (1, 1002));
            assert!(!s2_mid.exists());
            assert!(s3_new.exists());
            assert!(packages_dir.exists());
        }

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn preparser_backfills_missing_target_actor_hash_before_rdps_timeline_observation() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let work = temp_test_dir("backfill_target_rdps");
        let capture = work.join("capture");
        build_synthetic_capture(&capture);

        let sid = "sess-test-001";
        let dps = "aaaa000000000001";
        let healer = "bbbb000000000002";

        // Overwrite `buff-events.jsonl` so Fight 1 (08:00:00..08:00:10) applies long-duration
        // 血祭 (1870156, 300s) and removes it at 08:00:05 WITHOUT `targetActorHash`, while
        // Fight 2 (08:02:00..08:02:12) is a normal pull (with 霖 1058032 also removed without
        // `targetActorHash`) plus a global `aoi_clear` lacking both target & instance hash.
        fs::remove_file(capture.join("buff-events.jsonl")).unwrap();
        let mut lw = LedgerWriter::new();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:01.000Z",
                "transportRecordOrdinal": 5,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": dps,
                "buffInstanceHash": "inst-xj-f1",
                "buffNo": 1870156,
                "level": 1,
                "durationSeconds": 300.0,
                "startTimestampSeconds": 100.0,
                "resourceChangeSuccess": true
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:05.000Z",
                "transportRecordOrdinal": 8,
                "kind": "remove_candidate",
                "bag": "ac_buffs",
                "buffInstanceHash": "inst-xj-f1"
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:01:00.000Z",
                "transportRecordOrdinal": 25,
                "kind": "aoi_clear"
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:01.000Z",
                "transportRecordOrdinal": 35,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": healer,
                "buffInstanceHash": "inst-lin-f2",
                "buffNo": 1058032,
                "level": 1,
                "durationSeconds": 30.0,
                "startTimestampSeconds": 220.0
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:06.000Z",
                "transportRecordOrdinal": 42,
                "kind": "remove_candidate",
                "bag": "ac_buffs",
                "targetActorHash": Value::Null,
                "buffInstanceHash": "inst-lin-f2"
            }),
        )
        .unwrap();
        lw.close().unwrap();

        let reader = SourceReader::open(&capture, true, limits.clone()).unwrap();
        let parsed_pkg = work.join("backfill.parsed.yylogs");
        build_parsed_package_from_reader(
            &reader,
            &parsed_pkg,
            &domain,
            &act_cfg,
            None,
            |_, _, _| {},
        )
        .unwrap();

        let pidx = open_package_index(&parsed_pkg, &limits).unwrap();
        let meta: Value = serde_json::from_slice(
            &pidx
                .read_member_bytes(PARSED_META_FILE, true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(meta["fightCount"], 2);
        assert_eq!(meta["fights"][0]["difficulty"]["mode"], "challenge");
        assert_eq!(
            meta["fights"][1]["difficulty"]["mode"], "normal",
            "Fight 2 must stay normal once Fight 1 血祭 removal is backfilled into rdps_timeline"
        );

        let f1_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let f1_head: Value = serde_json::from_str(f1_text.lines().next().unwrap()).unwrap();
        let f1_xj = f1_head["fight"]["rdpsBuffIntervals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|iv| iv["buffNo"] == 1870156)
            .expect("expected 1870156 interval in Fight 1");
        assert_eq!(f1_xj["start"], 1000);
        assert_eq!(f1_xj["end"], 5000);

        let f2_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/2.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let f2_head: Value = serde_json::from_str(f2_text.lines().next().unwrap()).unwrap();
        let f2_intervals = f2_head["fight"]["rdpsBuffIntervals"].as_array().unwrap();
        assert!(
            !f2_intervals.iter().any(|iv| iv["buffNo"] == 1870156),
            "closed 血祭 must not leak into Fight 2 intervals"
        );
        let f2_lin = f2_intervals
            .iter()
            .find(|iv| iv["buffNo"] == 1058032)
            .expect("expected 1058032 interval in Fight 2");
        assert_eq!(f2_lin["start"], 121_000);
        assert_eq!(f2_lin["end"], 126_000);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn preparser_parses_whole_number_float_ids_and_null_damage_flags_consistently() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let hd_20261225 = "fd03a960ec1d04795e420cb9f11eb40c6d3bd5d673409edac2821660de43c78d";
        let sid = "sess-float-null-flags";
        let space = "dddd000000000041";
        let dps = "aaaa000000000041";
        let healer = "bbbb000000000042";
        let boss = "cccc000000000049";
        let f1_start = "2026-12-25T12:00:00.000Z";
        let f1_end = "2026-12-25T12:00:12.000Z";

        let source_v49 = json!({
            "sessionId": sid,
            "mode": "live",
            "gameData": { "manifestSha256": hd_20261225 }
        });
        let identity_ctx = json!({
            "spaceHash": space,
            "dungeonSid": 278,
            "dungeonGameId": 620,
            "preset": 10487,
            "npcs": [{
                "actorHash": boss,
                "entityClass": "Npc",
                "npcTemplateNo": 24800015,
                "customValueId": Value::Null,
                "serialId": 6,
                "dungeonSerialId": 6
            }]
        });

        let build_variant = |capture: &Path, as_floats: bool| {
            fs::create_dir_all(capture.join("battles/001")).unwrap();
            atomic_write_json(
                &capture.join("battles/001/battle.json"),
                &json!({
                    "schemaVersion": 1,
                    "id": "b-float-flags",
                    "status": "completed",
                    "source": source_v49,
                    "clock": {
                        "startObservedAt": f1_start,
                        "endObservedAt": f1_end,
                        "spaceHash": space,
                        "npcNo": 155,
                        "timingBasis": "server-boss-battle-state",
                        "identityContext": identity_ctx
                    },
                    "statistics": {
                        "observedAt": f1_end,
                        "npcNo": 155,
                        "timeCostSeconds": 12.0,
                        "actors": [
                            { "idHash": dps, "damage": 12000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                            { "idHash": healer, "damage": 0.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                        ]
                    }
                }),
            )
            .unwrap();

            let mut lw = LedgerWriter::new();
            lw.append_json(
                &capture.join("battles/index.jsonl"),
                &json!({ "id": "b-float-flags", "path": "001", "startObservedAt": f1_start }),
            )
            .unwrap();
            lw.append_json(
                &capture.join("battles/001/statistics.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": f1_end,
                    "transportRecordOrdinal": 50,
                    "npcNo": 155,
                    "timeCostSeconds": 12.0,
                    "actors": [
                        { "idHash": dps, "damage": 12000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                        { "idHash": healer, "damage": 0.0, "heal": 5000.0, "absorbDmg": 0.0, "dead": 0 }
                    ]
                }),
            )
            .unwrap();
            lw.append_json(
                &capture.join("encounter-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": f1_start,
                    "transportRecordOrdinal": 1,
                    "kind": "boss-battle-state",
                    "active": true, "initial": false, "previousActive": false, "stateChanged": true,
                    "spaceHash": space,
                    "identityContext": identity_ctx
                }),
            )
            .unwrap();
            lw.append_json(
                &capture.join("encounter-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": f1_end,
                    "transportRecordOrdinal": 51,
                    "kind": "boss-battle-state",
                    "active": false, "initial": false, "previousActive": true, "stateChanged": true,
                    "spaceHash": space
                }),
            )
            .unwrap();
            lw.append_json(
                &capture.join("buff-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T12:00:01.000Z",
                    "transportRecordOrdinal": 10,
                    "kind": "apply_candidate",
                    "bag": "ac_buffs",
                    "targetActorHash": boss,
                    "sourceActorHash": healer,
                    "buffInstanceHash": "inst-mijin-f",
                    "buffNo": 21000281,
                    "level": 1,
                    "charge_level": 1,
                    "duration": 150.0,
                    "durationSeconds": 15.0,
                    "rawStartTimestamp": 1000.0,
                    "startTimestampSeconds": 1576080100.0,
                    "changes": { "start_ts": 1000.0, "duration": 150.0 }
                }),
            )
            .unwrap();

            let (flags1, flags2, skill_id, calc_id, kungfu) = if as_floats {
                (
                    json!(67108864.0),
                    json!(67633152.0),
                    json!(20101001.0),
                    json!(2037101.0),
                    json!(20802.0),
                )
            } else {
                (
                    json!(67108864),
                    json!(67633152),
                    json!(20101001),
                    json!(2037101),
                    json!(20802),
                )
            };

            lw.append_json(
                &capture.join("damage-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T12:00:04.000Z",
                    "transportRecordOrdinal": 20,
                    "sourceActorHash": dps,
                    "targetActorHash": boss,
                    "amount": 5000.0,
                    "hurt": 5000.0,
                    "damageFlags": flags1,
                    "rawSkillId": skill_id,
                    "rawCalcpointId": calc_id,
                    "currentKungfu": kungfu,
                    "sequence": 1
                }),
            )
            .unwrap();
            lw.append_json(
                &capture.join("damage-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T12:00:05.000Z",
                    "transportRecordOrdinal": 22,
                    "sourceActorHash": dps,
                    "targetActorHash": boss,
                    "amount": 5000.0,
                    "hurt": 5000.0,
                    "damageFlags": flags2,
                    "rawSkillId": skill_id,
                    "rawCalcpointId": calc_id,
                    "currentKungfu": kungfu,
                    "sequence": 2
                }),
            )
            .unwrap();
            // Explicit `damageFlags: null` -> matches `Number(null) === 0` ("normal", buffDmg=false)
            lw.append_json(
                &capture.join("damage-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T12:00:06.000Z",
                    "transportRecordOrdinal": 24,
                    "sourceActorHash": dps,
                    "targetActorHash": boss,
                    "amount": 1000.0,
                    "hurt": 1000.0,
                    "damageFlags": Value::Null,
                    "rawSkillId": skill_id,
                    "rawCalcpointId": calc_id,
                    "sequence": 3
                }),
            )
            .unwrap();
            // Omitted `damageFlags` -> "unknown", buffDmg=null
            lw.append_json(
                &capture.join("damage-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T12:00:07.000Z",
                    "transportRecordOrdinal": 26,
                    "sourceActorHash": dps,
                    "targetActorHash": boss,
                    "amount": 500.0,
                    "hurt": 500.0,
                    "rawSkillId": skill_id,
                    "rawCalcpointId": calc_id,
                    "sequence": 4
                }),
            )
            .unwrap();
            // Non-integer float and out-of-safe-integer float -> rejected ("unknown", buffDmg=null)
            lw.append_json(
                &capture.join("damage-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T12:00:08.000Z",
                    "transportRecordOrdinal": 28,
                    "sourceActorHash": dps,
                    "targetActorHash": boss,
                    "amount": 250.0,
                    "hurt": 250.0,
                    "damageFlags": 12.5,
                    "rawSkillId": 20101001.5,
                    "rawCalcpointId": 9_007_199_254_740_992.0,
                    "sequence": 5
                }),
            )
            .unwrap();
            lw.append_json(
                &capture.join("damage-events.jsonl"),
                &json!({
                    "source": source_v49,
                    "observedAt": "2026-12-25T12:00:09.000Z",
                    "transportRecordOrdinal": 30,
                    "sourceActorHash": dps,
                    "targetActorHash": boss,
                    "amount": 250.0,
                    "hurt": 250.0,
                    "damageFlags": 9_007_199_254_740_992.0,
                    "rawSkillId": skill_id,
                    "rawCalcpointId": calc_id,
                    "sequence": 6
                }),
            )
            .unwrap();
            lw.close().unwrap();
        };

        let work = temp_test_dir("float_and_null_flags");
        let cap_int = work.join("cap_int");
        let cap_flt = work.join("cap_flt");
        build_variant(&cap_int, false);
        build_variant(&cap_flt, true);

        let pkg_int = work.join("int.parsed.yylogs");
        let pkg_flt = work.join("flt.parsed.yylogs");
        let reader_int = SourceReader::open(&cap_int, true, limits.clone()).unwrap();
        let reader_flt = SourceReader::open(&cap_flt, true, limits.clone()).unwrap();
        build_parsed_package_from_reader(&reader_int, &pkg_int, &domain, &act_cfg, None, |_, _, _| {})
            .unwrap();
        build_parsed_package_from_reader(&reader_flt, &pkg_flt, &domain, &act_cfg, None, |_, _, _| {})
            .unwrap();

        let read_fight_lines = |pkg: &Path| -> Vec<Value> {
            let pidx = open_package_index(pkg, &limits).unwrap();
            let text = String::from_utf8(
                pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            text.lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        };

        let lines_int = read_fight_lines(&pkg_int);
        let lines_flt = read_fight_lines(&pkg_flt);
        let attr_flt = &lines_flt[0]["fight"]["finalAttribution"];
        assert_eq!(attr_flt["status"], "estimated");
        assert_eq!(attr_flt, &lines_int[0]["fight"]["finalAttribution"]);
        let healer_row = attr_flt["actors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"].as_str() == Some(healer))
            .unwrap();
        assert!(healer_row["externalGiven"].as_f64().unwrap() > 0.0);

        let hits_flt = lines_flt.iter().find(|l| l["section"] == "hits").unwrap();
        let items = hits_flt["items"].as_array().unwrap();
        assert_eq!(items.len(), 6);
        assert_eq!(items[0]["ht"], "crit");
        assert_eq!(items[0]["buffDmg"], false);
        assert_eq!(items[0]["a"], 20101001);
        assert_eq!(items[0]["cp"], 2037101);
        assert_eq!(items[0]["currentKungfu"], 20802);

        assert_eq!(items[1]["ht"], "crit");
        assert_eq!(items[1]["buffDmg"], true);
        assert_eq!(items[1]["currentKungfu"], 20802);

        assert_eq!(items[2]["ht"], "normal");
        assert_eq!(items[2]["buffDmg"], false);

        assert_eq!(items[3]["ht"], "unknown");
        assert_eq!(items[3]["buffDmg"], Value::Null);

        assert_eq!(items[4]["ht"], "unknown");
        assert_eq!(items[4]["buffDmg"], Value::Null);
        assert_eq!(items[4]["a"], 0);
        assert_eq!(items[4]["cp"], Value::Null);

        assert_eq!(items[5]["ht"], "unknown");
        assert_eq!(items[5]["buffDmg"], Value::Null);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn filtered_export_retains_unknown_operation_outside_buff_windows() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let work = temp_test_dir("filtered_unknown_op");
        let capture = work.join("capture");
        build_synthetic_capture(&capture);

        let sid = "sess-test-001";
        let dps = "aaaa000000000001";
        let healer = "bbbb000000000002";

        // Fight 2 starts at 08:02:00.000Z, so its `buff_windows` begins at 08:00:55.000Z
        // (`start_ms - 65s`). Place a long-span (`durationSeconds: 300.0`) buff apply at
        // 08:00:01 (retained by `keep_by_span` because it spans into Fight 2) and an
        // `unknown_operation` invalidation at 08:00:06 — BOTH strictly outside Fight 2's
        // `buff_windows`.
        fs::remove_file(capture.join("buff-events.jsonl")).unwrap();
        let mut lw = LedgerWriter::new();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:01.000Z",
                "transportRecordOrdinal": 5,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": healer,
                "buffInstanceHash": "inst-long-lin",
                "buffNo": 1058032,
                "level": 1,
                "durationSeconds": 300.0,
                "startTimestampSeconds": 100.0
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:02.000Z",
                "transportRecordOrdinal": 6,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": dps,
                "buffInstanceHash": "inst-long-xj",
                "buffNo": 1870156,
                "level": 1,
                "durationSeconds": 300.0,
                "startTimestampSeconds": 101.0,
                "resourceChangeSuccess": true
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:06.000Z",
                "transportRecordOrdinal": 9,
                "kind": "unknown_operation",
                "targetActorHash": dps,
                "buffNo": Value::Null
            }),
        )
        .unwrap();
        lw.close().unwrap();

        let reader = SourceReader::open(&capture, true, limits.clone()).unwrap();
        let filtered_pkg = work.join("only_f2.yylogs");
        let filt = export_filtered_reader_to_package(
            &reader,
            &filtered_pkg,
            &domain,
            Some(&["002".to_string()]),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(filt.selected_fights, 1);

        // Filtered `buff-events.jsonl` must retain `unknown_operation` alongside the long-span applies.
        let fidx = open_package_index(&filtered_pkg, &limits).unwrap();
        let buff_text = String::from_utf8(
            fidx.read_member_bytes("buff-events.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let kinds: Vec<String> = buff_text
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter_map(|v| v.get("kind").and_then(|k| k.as_str()).map(|s| s.to_string()))
            .collect();
        assert!(kinds.iter().any(|k| k == "apply_candidate"));
        assert!(
            kinds.iter().any(|k| k == "unknown_operation"),
            "filtered export must keep unknown_operation outside buff_windows, got {kinds:?}"
        );

        // Re-preparsing the filtered package must NOT leak the invalidated buffs into Fight 2.
        let filt_reader = SourceReader::open(&filtered_pkg, false, limits.clone()).unwrap();
        let parsed_pkg = work.join("only_f2.parsed.yylogs");
        build_parsed_package_from_reader(
            &filt_reader,
            &parsed_pkg,
            &domain,
            &act_cfg,
            None,
            |_, _, _| {},
        )
        .unwrap();
        let pidx = open_package_index(&parsed_pkg, &limits).unwrap();
        let meta: Value = serde_json::from_slice(
            &pidx
                .read_member_bytes(PARSED_META_FILE, true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(meta["fights"][0]["difficulty"]["mode"], "normal");
        let fight_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let head: Value = serde_json::from_str(fight_text.lines().next().unwrap()).unwrap();
        let intervals = head["fight"]["rdpsBuffIntervals"].as_array().unwrap();
        assert!(
            !intervals.iter().any(|iv| iv["buffNo"] == 1058032 || iv["buffNo"] == 1870156),
            "invalidated buffs must not remain active in Fight 2: {intervals:?}"
        );

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn atomic_remove_dir_via_tombstone_and_ledger_close_file_dir_release_handles() {
        let work = temp_test_dir("tombstone_and_ledger_close");
        let sess_dir = work.join("2026-12-25T20-00-00Z");
        let cap_dir = sess_dir.join("capture");
        fs::create_dir_all(&cap_dir).unwrap();
        fs::write(cap_dir.join("completion.json"), b"{\"completed\":true}").unwrap();

        let dmg_path = cap_dir.join("damage-events.jsonl");
        let b001_dir = cap_dir.join("battles").join("001");
        let b002_dir = cap_dir.join("battles").join("002");
        let b0010_dir = cap_dir.join("battles").join("0010");

        let mut lw = LedgerWriter::new();
        lw.append_json(&dmg_path, &json!({ "seq": 1 })).unwrap();
        lw.append_json(&b001_dir.join("statistics.jsonl"), &json!({ "tick": 1 }))
            .unwrap();
        lw.append_json(&b001_dir.join("snapshots.jsonl"), &json!({ "snap": 1 }))
            .unwrap();
        lw.append_json(&b002_dir.join("statistics.jsonl"), &json!({ "tick": 2 }))
            .unwrap();
        lw.append_json(&b0010_dir.join("statistics.jsonl"), &json!({ "tick": 10 }))
            .unwrap();

        // On Windows, while LedgerWriter holds open file handles inside `sess_dir`,
        // `atomic_remove_dir_via_tombstone` MUST fail at directory rename without deleting
        // `capture/completion.json`!
        #[cfg(windows)]
        {
            assert!(atomic_remove_dir_via_tombstone(&sess_dir).is_err());
            assert!(sess_dir.exists());
            assert!(cap_dir.join("completion.json").is_file());
        }

        // `close_dir(&b001_dir)` flushes and drops ONLY `battles/001/*` (NOT `0010` or `002`!).
        lw.close_dir(&b001_dir).unwrap();
        assert_eq!(
            fs::read_to_string(b001_dir.join("statistics.jsonl")).unwrap(),
            "{\"tick\":1}\n"
        );
        assert_eq!(
            fs::read_to_string(b001_dir.join("snapshots.jsonl")).unwrap(),
            "{\"snap\":1}\n"
        );
        // `b001_dir` handles are now closed so `atomic_remove_dir_via_tombstone(&b001_dir)` succeeds!
        atomic_remove_dir_via_tombstone(&b001_dir).unwrap();
        assert!(!b001_dir.exists());
        assert!(b002_dir.exists());
        assert!(b0010_dir.exists());

        // `close_file` flushes & releases a single ledger file (and is a no-op if called twice).
        lw.close_file(&dmg_path).unwrap();
        lw.close_file(&dmg_path).unwrap();
        assert_eq!(fs::read_to_string(&dmg_path).unwrap(), "{\"seq\":1}\n");

        // Close remaining battle dirs (`002` and `0010`) and verify full session tombstone removal.
        lw.close_dir(&cap_dir.join("battles")).unwrap();
        atomic_remove_dir_via_tombstone(&sess_dir).unwrap();
        assert!(!sess_dir.exists());
        let leftover: Vec<_> = fs::read_dir(&work)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            leftover.is_empty(),
            "expected no leftover .pruning-* tombstones, found {leftover:?}"
        );

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn preparser_historical_replay_and_activity_tracker_backfill_targets_and_handle_unknown_op() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();
        let rule = &act_cfg.rules[0];

        let work = temp_test_dir("hist_replay_and_activity_backfill");
        let capture = work.join("capture");
        build_synthetic_capture(&capture);

        let sid = "sess-test-001";
        let dps = "aaaa000000000001";
        let healer = "bbbb000000000002";

        // Rewrite `buff-events.jsonl` so:
        // 1. Fight 1 (08:00:00..08:00:10, hit at 08:00:05):
        //    - Applies shared buff 霖 (1058032, 300s) on `dps` from `healer` at 08:00:01 (ord 2)
        //    - Removes `inst-lin-early` at 08:00:02 (ord 3) WITHOUT `targetActorHash`!
        //      -> Step 2 historical replay MUST backfill `targetActorHash` and close 霖 BEFORE
        //         the 08:00:05 hit (`ord 10`), yielding `externalGiven == 0.0` for `healer`!
        //    - Applies activity buff (`rule.buff_no` / `rule.source_skill_id`, `completeFields: true`)
        //      at 08:00:02.500Z (ord 4) and removes it at 08:00:06.500Z (ord 12) WITHOUT `targetActorHash`!
        //      -> Step 7 MUST backfill `targetActorHash` BEFORE `activity_tracker.observe` and record 1 pair!
        //    - Applies a 2nd activity buff (`inst-act-invalidated`) at 08:00:07.000Z (ord 13),
        //      followed by actor-level `unknown_operation` (`targetActorHash: dps`, no `buffInstanceHash`)
        //      at 08:00:08.000Z (ord 14), then a stale `remove_candidate` at 08:00:09.000Z (ord 15)
        //      -> `unknown_operation` MUST invalidate the open activity so NO 2nd pair leaks!
        // 2. Fight 2 (08:02:00..08:02:12):
        //    - Applies activity buff (`inst-act-f2`) at 08:02:01.000Z (ord 31), followed by global
        //      `aoi_clear` with empty-string `"targetActorHash": ""` at 08:02:02.000Z (ord 32),
        //      followed by `remove_candidate` at 08:02:05.000Z (ord 41)
        //      -> `.filter(|s| !s.is_empty())` MUST treat `""` as global clear and drop the open activity!
        fs::remove_file(capture.join("buff-events.jsonl")).unwrap();
        let mut lw = LedgerWriter::new();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:01.000Z",
                "transportRecordOrdinal": 2,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": healer,
                "buffInstanceHash": "inst-lin-early",
                "buffNo": 1058032,
                "level": 1,
                "durationSeconds": 300.0,
                "startTimestampSeconds": 100.0
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:02.000Z",
                "transportRecordOrdinal": 3,
                "kind": "remove_candidate",
                "bag": "ac_buffs",
                "buffInstanceHash": "inst-lin-early"
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:02.500Z",
                "transportRecordOrdinal": 4,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": dps,
                "buffInstanceHash": "inst-act-ok",
                "buffNo": rule.buff_no,
                "skill_id": rule.source_skill_id,
                "completeFields": true,
                "initial": false,
                "durationSeconds": 4.0,
                "startTimestampSeconds": 102.5
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:06.500Z",
                "transportRecordOrdinal": 12,
                "kind": "remove_candidate",
                "bag": "ac_buffs",
                "sourceActorHash": dps,
                "buffInstanceHash": "inst-act-ok",
                "buffNo": rule.buff_no,
                "skill_id": rule.source_skill_id
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:07.000Z",
                "transportRecordOrdinal": 13,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": dps,
                "buffInstanceHash": "inst-act-invalidated",
                "buffNo": rule.buff_no,
                "skill_id": rule.source_skill_id,
                "completeFields": true,
                "initial": false,
                "durationSeconds": 4.0,
                "startTimestampSeconds": 107.0
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:08.000Z",
                "transportRecordOrdinal": 14,
                "kind": "unknown_operation",
                "targetActorHash": dps
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:00:09.000Z",
                "transportRecordOrdinal": 15,
                "kind": "remove_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": dps,
                "buffInstanceHash": "inst-act-invalidated",
                "buffNo": rule.buff_no,
                "skill_id": rule.source_skill_id
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:01.000Z",
                "transportRecordOrdinal": 31,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": dps,
                "buffInstanceHash": "inst-act-f2",
                "buffNo": rule.buff_no,
                "skill_id": rule.source_skill_id,
                "completeFields": true,
                "initial": false,
                "durationSeconds": 5.0,
                "startTimestampSeconds": 221.0
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:02.000Z",
                "transportRecordOrdinal": 32,
                "kind": "aoi_clear",
                "targetActorHash": ""
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": { "sessionId": sid },
                "observedAt": "2026-12-23T08:02:05.000Z",
                "transportRecordOrdinal": 41,
                "kind": "remove_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": dps,
                "buffInstanceHash": "inst-act-f2",
                "buffNo": rule.buff_no,
                "skill_id": rule.source_skill_id
            }),
        )
        .unwrap();
        lw.close().unwrap();

        let reader = SourceReader::open(&capture, true, limits.clone()).unwrap();
        let parsed_pkg = work.join("hist_activity.parsed.yylogs");
        build_parsed_package_from_reader(
            &reader,
            &parsed_pkg,
            &domain,
            &act_cfg,
            None,
            |_, _, _| {},
        )
        .unwrap();

        let pidx = open_package_index(&parsed_pkg, &limits).unwrap();
        let meta: Value = serde_json::from_slice(
            &pidx
                .read_member_bytes(PARSED_META_FILE, true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(meta["historicalAttribution"]["status"], "recovered");

        let f1_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let f1_lines: Vec<Value> = f1_text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let f1_head = &f1_lines[0]["fight"];
        assert_eq!(f1_head["finalAttribution"]["status"], "estimated");
        let healer_attr = f1_head["finalAttribution"]["actors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"].as_str() == Some(healer))
            .unwrap();
        assert_eq!(
            healer_attr["externalGiven"].as_f64(),
            Some(0.0),
            "targetless remove_candidate must close 霖 during Step 2 historical replay"
        );

        let act_states = f1_head["activityStates"].as_array().unwrap();
        assert_eq!(act_states.len(), 1, "expected only 1 valid activity pair, got {act_states:?}");
        assert_eq!(act_states[0]["actor"], dps);
        assert_eq!(act_states[0]["ruleId"], rule.id);
        assert_eq!(act_states[0]["start"], 2500);
        assert_eq!(act_states[0]["end"], 6500);

        let f2_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/2.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let f2_head: Value = serde_json::from_str(f2_text.lines().next().unwrap()).unwrap();
        assert!(
            f2_head["fight"]["activityStates"]
                .as_array()
                .unwrap()
                .is_empty(),
            "empty-string targetActorHash on aoi_clear must perform global invalidation"
        );

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn create_upload_package_discards_nul_crash_tail_and_rejects_mid_file_nul_corruption() {
        use std::io::Write;

        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let limits = UploadFormatLimits::load(&res_dir).unwrap();

        let work = temp_test_dir("nul_tail_and_mid_corrupt");
        let cap_tail = work.join("cap_nul_tail");
        build_synthetic_capture(&cap_tail);

        // Replace truncated tail in `damage-events.jsonl` with two valid lines + NTFS crash-zeroed NUL tail.
        let valid_lines = concat!(
            "{\"source\":{\"sessionId\":\"sess-test-001\"},\"observedAt\":\"2026-12-23T08:00:05.000Z\",\"transportRecordOrdinal\":10,\"sourceActorHash\":\"aaaa000000000001\",\"targetActorHash\":\"cccc000000000009\",\"amount\":10000.0,\"hurt\":10000.0,\"damageFlags\":67108864,\"rawSkillId\":20201001,\"sequence\":1}\n",
            "{\"source\":{\"sessionId\":\"sess-test-001\"},\"observedAt\":\"2026-12-23T08:02:04.000Z\",\"transportRecordOrdinal\":40,\"sourceActorHash\":\"aaaa000000000001\",\"targetActorHash\":\"cccc000000000009\",\"amount\":10000.0,\"hurt\":10000.0,\"damageFlags\":67108864,\"rawSkillId\":20201001,\"sequence\":2}\n",
        );
        {
            let mut f = fs::File::create(cap_tail.join("damage-events.jsonl")).unwrap();
            f.write_all(valid_lines.as_bytes()).unwrap();
            f.write_all(&[0u8; 7]).unwrap();
        }

        let out_tail = work.join("nul_tail.yylogs");
        let built =
            create_upload_package(&cap_tail, &out_tail, true, limits.clone(), |_, _, _| {})
                .unwrap();
        assert_eq!(built.warnings.len(), 1);
        assert_eq!(built.warnings[0].file, "damage-events.jsonl");
        assert_eq!(built.warnings[0].discarded_incomplete_tail_bytes, 7);

        let idx = open_package_index(&out_tail, &limits).unwrap();
        let dmg_bytes = idx
            .read_member_bytes("damage-events.jsonl", true)
            .unwrap()
            .unwrap();
        assert!(
            !dmg_bytes.contains(&0u8),
            "packed .yylogs member must never contain raw NUL bytes"
        );
        for line in std::str::from_utf8(&dmg_bytes).unwrap().lines() {
            if !line.trim().is_empty() {
                serde_json::from_str::<Value>(line).unwrap();
            }
        }

        // Mid-file NUL corruption (`\0\0{...}\n`) MUST bail with `"记录中段损坏，未生成压缩包"`.
        let cap_mid = work.join("cap_nul_mid");
        build_synthetic_capture(&cap_mid);
        {
            let mut f = fs::File::create(cap_mid.join("damage-events.jsonl")).unwrap();
            f.write_all(b"\0\0{\"corrupt\":1}\n").unwrap();
            f.write_all(valid_lines.as_bytes()).unwrap();
        }
        let out_mid = work.join("nul_mid.yylogs");
        let err = create_upload_package(&cap_mid, &out_mid, true, limits, |_, _, _| {})
            .expect_err("mid-file NUL corruption must abort packing");
        assert!(
            err.to_string().contains("记录中段损坏，未生成压缩包"),
            "unexpected error message: {err}"
        );
        assert!(!out_mid.exists());

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn filtered_export_retains_initial_boss_battle_state_for_prepull_hits_and_cross_space_reset() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = Arc::new(DomainContext::load(&res_dir).unwrap());
        let limits = UploadFormatLimits::load(&res_dir).unwrap();
        let act_cfg = ActivityLeadInsConfig::load(&res_dir).unwrap();

        let hd_20261225 = "fd03a960ec1d04795e420cb9f11eb40c6d3bd5d673409edac2821660de43c78d";
        let sid = "sess-cross-space-prepull";
        let space_s1 = "dddd000000000101";
        let space_s2 = "dddd000000000102";
        let boss1 = "cccc000000000101";
        let boss2 = "cccc000000000102";
        let dps = "aaaa000000000101";
        let healer = "bbbb000000000102";

        let f1_start = "2026-12-25T14:00:00.000Z";
        let f1_end = "2026-12-25T14:00:10.000Z";
        let f2_start = "2026-12-25T14:02:00.000Z";
        let f2_end = "2026-12-25T14:02:12.000Z";

        let source_v49 = json!({
            "sessionId": sid,
            "mode": "live",
            "gameData": { "manifestSha256": hd_20261225 }
        });
        let ctx_s1 = json!({
            "spaceHash": space_s1,
            "dungeonSid": 250,
            "dungeonGameId": 572,
            "preset": 10487,
            "npcs": [{
                "actorHash": boss1,
                "entityClass": "Npc",
                "npcTemplateNo": 22800004,
                "serialId": 2,
                "dungeonSerialId": 2
            }]
        });
        let ctx_s2 = json!({
            "spaceHash": space_s2,
            "dungeonSid": 278,
            "dungeonGameId": 620,
            "preset": 10487,
            "npcs": [{
                "actorHash": boss2,
                "entityClass": "Npc",
                "npcTemplateNo": 24800015,
                "serialId": 6,
                "dungeonSerialId": 6
            }]
        });

        let work = temp_test_dir("filtered_initial_boss_state");
        let capture = work.join("capture");
        fs::create_dir_all(capture.join("battles/001")).unwrap();
        fs::create_dir_all(capture.join("battles/002")).unwrap();

        atomic_write_json(
            &capture.join("battles/001/battle.json"),
            &json!({
                "schemaVersion": 1,
                "id": "b1-s1",
                "status": "interrupted",
                "source": source_v49,
                "clock": {
                    "startObservedAt": f1_start,
                    "endObservedAt": f1_end,
                    "spaceHash": space_s1,
                    "npcNo": 120,
                    "timingBasis": "server-boss-battle-state",
                    "identityContext": ctx_s1
                },
                "statistics": {
                    "observedAt": f1_end,
                    "npcNo": 120,
                    "timeCostSeconds": 10.0,
                    "actors": [
                        { "idHash": dps, "damage": 5000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                        { "idHash": healer, "damage": 0.0, "heal": 2000.0, "absorbDmg": 0.0, "dead": 0 }
                    ]
                }
            }),
        )
        .unwrap();
        atomic_write_json(
            &capture.join("battles/002/battle.json"),
            &json!({
                "schemaVersion": 1,
                "id": "b2-s2",
                "status": "completed",
                "source": source_v49,
                "clock": {
                    "startObservedAt": f2_start,
                    "endObservedAt": f2_end,
                    "spaceHash": space_s2,
                    "npcNo": 155,
                    "timingBasis": "server-boss-battle-state",
                    "identityContext": ctx_s2
                },
                "statistics": {
                    "observedAt": f2_end,
                    "npcNo": 155,
                    "timeCostSeconds": 12.0,
                    "actors": [
                        { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                        { "idHash": healer, "damage": 0.0, "heal": 4000.0, "absorbDmg": 0.0, "dead": 0 }
                    ]
                }
            }),
        )
        .unwrap();

        let mut lw = LedgerWriter::new();
        lw.append_json(
            &capture.join("battles/index.jsonl"),
            &json!({ "id": "b1-s1", "path": "001", "startObservedAt": f1_start }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("battles/index.jsonl"),
            &json!({ "id": "b2-s2", "path": "002", "startObservedAt": f2_start }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("battles/001/statistics.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": f1_end,
                "transportRecordOrdinal": 20,
                "npcNo": 120,
                "timeCostSeconds": 10.0,
                "actors": [
                    { "idHash": dps, "damage": 5000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                    { "idHash": healer, "damage": 0.0, "heal": 2000.0, "absorbDmg": 0.0, "dead": 0 }
                ]
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("battles/002/statistics.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": f2_end,
                "transportRecordOrdinal": 60,
                "npcNo": 155,
                "timeCostSeconds": 12.0,
                "actors": [
                    { "idHash": dps, "damage": 10000.0, "heal": 0.0, "absorbDmg": 0.0, "dead": 0 },
                    { "idHash": healer, "damage": 0.0, "heal": 4000.0, "absorbDmg": 0.0, "dead": 0 }
                ]
            }),
        )
        .unwrap();

        // Space S1 entry (`initial: true`) + Fight 1 start (no explicit `active: false` before S2 transition!)
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": "2026-12-25T13:59:50.000Z",
                "transportRecordOrdinal": 1,
                "kind": "boss-battle-state",
                "active": false, "initial": true, "previousActive": Value::Null, "stateChanged": false,
                "spaceHash": space_s1,
                "identityContext": ctx_s1
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": f1_start,
                "transportRecordOrdinal": 2,
                "kind": "boss-battle-state",
                "active": true, "initial": false, "previousActive": false, "stateChanged": true,
                "spaceHash": space_s1,
                "identityContext": ctx_s1
            }),
        )
        .unwrap();
        // Space S2 transition (`initial: true`) carrying Boss 2 `npcs` & `preset: 10487` BEFORE pre-pull hit!
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": "2026-12-25T14:01:50.000Z",
                "transportRecordOrdinal": 30,
                "kind": "boss-battle-state",
                "active": false, "initial": true, "previousActive": Value::Null, "stateChanged": false,
                "spaceHash": space_s2,
                "identityContext": ctx_s2
            }),
        )
        .unwrap();
        // Fight 2 start (note `identityContext.npcs` empty on delta `AoiProp`, relying on `initial: true` S2 entry!)
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": f2_start,
                "transportRecordOrdinal": 40,
                "kind": "boss-battle-state",
                "active": true, "initial": false, "previousActive": false, "stateChanged": true,
                "spaceHash": space_s2,
                "identityContext": { "spaceHash": space_s2, "dungeonSid": 278, "dungeonGameId": 620, "preset": 10487, "npcs": [] }
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("encounter-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": f2_end,
                "transportRecordOrdinal": 61,
                "kind": "boss-battle-state",
                "active": false, "initial": false, "previousActive": true, "stateChanged": true,
                "spaceHash": space_s2
            }),
        )
        .unwrap();

        // Long-duration 霖 (300s) applied in S1 at 14:00:01 (must be cleared by S2 `initial: true` transition!),
        // plus pre-pull 迷津 (21000281) applied on Boss 2 at 14:01:59.200Z (`t_start - 800ms`).
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": "2026-12-25T14:00:01.000Z",
                "transportRecordOrdinal": 5,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": dps,
                "sourceActorHash": healer,
                "buffInstanceHash": "inst-s1-lin",
                "buffNo": 1058032,
                "level": 1,
                "duration": 3000.0,
                "durationSeconds": 300.0,
                "rawStartTimestamp": 500.0,
                "startTimestampSeconds": 1576080050.0,
                "changes": { "start_ts": 500.0, "duration": 3000.0 }
            }),
        )
        .unwrap();
        lw.append_json(
            &capture.join("buff-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": "2026-12-25T14:01:59.200Z",
                "transportRecordOrdinal": 35,
                "kind": "apply_candidate",
                "bag": "ac_buffs",
                "targetActorHash": boss2,
                "sourceActorHash": healer,
                "buffInstanceHash": "inst-s2-mijin",
                "buffNo": 21000281,
                "level": 1,
                "charge_level": 1,
                "duration": 150.0,
                "durationSeconds": 15.0,
                "rawStartTimestamp": 1692.0,
                "startTimestampSeconds": 1576080169.2,
                "changes": { "start_ts": 1692.0, "duration": 150.0 }
            }),
        )
        .unwrap();

        // Pre-pull opening hit on Boss 2 at `t_start - 500ms` (14:01:59.500Z, ord 36) carrying all 10,000 damage!
        lw.append_json(
            &capture.join("damage-events.jsonl"),
            &json!({
                "source": source_v49,
                "observedAt": "2026-12-25T14:01:59.500Z",
                "transportRecordOrdinal": 36,
                "sourceActorHash": dps,
                "targetActorHash": boss2,
                "amount": 10000.0,
                "hurt": 10000.0,
                "damageFlags": 0,
                "rawSkillId": 20101001,
                "rawCalcpointId": 2037101,
                "sequence": 1
            }),
        )
        .unwrap();
        lw.close().unwrap();

        // Export ONLY Fight 2 ("002") into a filtered `.yylogs` archive.
        let reader = SourceReader::open(&capture, true, limits.clone()).unwrap();
        let filtered_pkg = work.join("only_s2.yylogs");
        let filt = export_filtered_reader_to_package(
            &reader,
            &filtered_pkg,
            &domain,
            Some(&["002".to_string()]),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(filt.selected_fights, 1);

        let fidx = open_package_index(&filtered_pkg, &limits).unwrap();
        let enc_text = String::from_utf8(
            fidx.read_member_bytes("encounter-events.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let enc_rows: Vec<Value> = enc_text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert!(
            enc_rows.iter().any(|r| {
                r["kind"] == "boss-battle-state"
                    && r["initial"] == true
                    && r["spaceHash"] == space_s2
            }),
            "filtered export must retain initial:true boss-battle-state rows, got {enc_rows:?}"
        );

        // Preparse the filtered `.yylogs`: historical replay must see S2's `initial: true` row so:
        // 1. S1's unclosed 300s 霖 (`1058032`) is wiped on the S1 -> S2 space transition;
        // 2. Boss 2 (`boss2`) and `preset: 10487` are registered BEFORE the pre-pull opening hit at -500ms,
        //    so `observedDamage == 10000.0` and `迷津` (`21000281`) credits `healer` cleanly!
        let filt_reader = SourceReader::open(&filtered_pkg, false, limits.clone()).unwrap();
        let parsed_pkg = work.join("only_s2.parsed.yylogs");
        build_parsed_package_from_reader(
            &filt_reader,
            &parsed_pkg,
            &domain,
            &act_cfg,
            None,
            |_, _, _| {},
        )
        .unwrap();

        let pidx = open_package_index(&parsed_pkg, &limits).unwrap();
        let fight_text = String::from_utf8(
            pidx.read_member_bytes("parsed/fights/1.jsonl", true)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let head: Value = serde_json::from_str(fight_text.lines().next().unwrap()).unwrap();
        let final_attr = &head["fight"]["finalAttribution"];
        assert_eq!(final_attr["status"], "estimated");
        let dps_row = final_attr["actors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"].as_str() == Some(dps))
            .unwrap();
        assert_eq!(
            dps_row["observedDamage"].as_f64(),
            Some(10000.0),
            "pre-pull opening hit on Boss 2 must be retained via initial:true identityContext, got {dps_row:?}"
        );
        let healer_row = final_attr["actors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"].as_str() == Some(healer))
            .unwrap();
        assert!(healer_row["externalGiven"].as_f64().unwrap() > 0.0);
        let transfers = final_attr["transfers"].as_array().unwrap();
        assert!(
            transfers.iter().all(|t| t["ruleId"] != 1058032 && t["ruleId"] != "1058032"),
            "S1 霖 (1058032) must be cleared by S2 initial:true space reset, got {transfers:?}"
        );

        let _ = fs::remove_dir_all(&work);
    }
}
