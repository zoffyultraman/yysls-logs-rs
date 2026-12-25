pub mod battle_selection;
pub mod preparser;
pub mod session_store;
pub mod yylogs_pack;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::battle_selection::{export_filtered_reader_to_package, inspect_reader_battles};
    use crate::preparser::{
        ActivityLeadInsConfig, build_parsed_package_from_reader, resolve_game_data_identity,
    };
    use crate::session_store::{
        IdentityCache, IdentityRecord, LedgerWriter, atomic_write_json, normalize_windows_path,
    };
    use crate::yylogs_pack::{
        PARSED_META_FILE, PARSED_MODE, SourceReader, UploadFormatLimits, YylogsPackageBuilder,
        create_upload_package, open_package_index, scan_jsonl_reader,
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
}
