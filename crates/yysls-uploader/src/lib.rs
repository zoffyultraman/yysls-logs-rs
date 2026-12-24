pub mod cache_cleanup;
pub mod client;
pub mod npcap_setup;
pub mod self_updater;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache_cleanup::{
        UploaderSettings, cleanup_after_completed_upload, lookup_package_lineage,
        read_uploader_settings, record_package_lineage, save_uploader_settings,
    };
    use crate::client::percent_encode_uri_component;
    use crate::npcap_setup::parse_npcap_installer_url;
    use crate::self_updater::{
        RUST_UPDATE_DOMAIN, RustUpdateEnvelope, apply_verified_binary_swap, is_newer_version,
        is_safe_update_artifact_path, verify_rust_update_envelope,
    };
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn parses_official_npcap_installer_url_from_html() {
        let html = r#"<a href="dist/npcap-1.80.exe">Download Npcap 1.80</a>"#;
        assert_eq!(
            parse_npcap_installer_url(html).unwrap(),
            "https://npcap.com/dist/npcap-1.80.exe"
        );
        assert!(parse_npcap_installer_url("<html>no link</html>").is_err());
    }

    #[test]
    fn ed25519_rust_updater_verify_and_binary_swap_roundtrip() {
        let signing = SigningKey::from_bytes(&[42u8; 32]);
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(&signing.verifying_key().to_bytes());
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            BASE64_STD.encode(&spki)
        );

        let payload = json!({
            "schemaVersion": 1,
            "version": "0.2.0",
            "publishedAt": "2026-12-23T12:00:00Z",
            "title": "Rust GPUI Release",
            "notes": ["Full native collector & uploader"],
            "artifacts": [{
                "path": "yysls-logs.exe",
                "url": "https://example.invalid/yysls-logs.exe",
                "bytes": 1024,
                "sha256": "a".repeat(64)
            }]
        })
        .to_string();
        let sig = signing.sign(format!("{RUST_UPDATE_DOMAIN}\n{payload}").as_bytes());
        let env = RustUpdateEnvelope {
            schema_version: 1,
            domain: RUST_UPDATE_DOMAIN.to_string(),
            payload,
            signature: BASE64_STD.encode(sig.to_bytes()),
        };

        let man = verify_rust_update_envelope(&env, &pem).unwrap();
        assert_eq!(man.version, "0.2.0");
        assert!(is_newer_version("0.1.0", &man.version).unwrap());

        // Atomic swap test
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("yysls_upd_{nanos}"));
        fs::create_dir_all(&tmp).unwrap();
        let exe = tmp.join("yysls-logs.exe");
        fs::write(&exe, b"old-binary").unwrap();
        let new_bytes = b"new-verified-binary";
        let sha = hex::encode(Sha256::digest(new_bytes));
        apply_verified_binary_swap(&exe, new_bytes, &sha).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), new_bytes);
        assert_eq!(fs::read(tmp.join("yysls-logs.exe.old")).unwrap(), b"old-binary");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cache_cleanup_protects_active_sessions_and_cleans_completed() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("yysls_clean_{nanos}"));
        let data = tmp.join("data");
        let root = data.join("sessions");
        let sdir = root.join("sess1");
        let cap = sdir.join("capture");
        fs::create_dir_all(&cap).unwrap();
        let pkg = tmp.join("sess1.yylogs");
        fs::write(&pkg, b"dummy").unwrap();

        let settings = save_uploader_settings(
            &data,
            UploaderSettings {
                schema_version: 1,
                local_preparse: true,
                upload_preparse: true,
                auto_clean_packages: true,
                auto_clean_sessions: true,
            },
        )
        .unwrap();
        assert_eq!(read_uploader_settings(&data).auto_clean_sessions, true);

        record_package_lineage(&data, &pkg, "s1", &sdir, &cap, true);
        // Active session (no completion.json) -> package deleted, raw session protected!
        let out = cleanup_after_completed_upload(&pkg, false, &data, &[root.clone()], &settings);
        assert!(out.package_deleted);
        assert!(!out.session_deleted);
        assert!(sdir.is_dir());

        // Completed session -> both package and raw session cleaned!
        fs::write(&pkg, b"dummy2").unwrap();
        fs::write(cap.join("completion.json"), b"{\"status\":\"ok\"}").unwrap();
        record_package_lineage(&data, &pkg, "s1", &sdir, &cap, true);
        let out2 = cleanup_after_completed_upload(&pkg, false, &data, &[root], &settings);
        assert!(out2.package_deleted);
        assert!(out2.session_deleted);
        assert!(!sdir.exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn self_updater_rejects_traversal_drive_ads_bad_sha_and_supports_uppercase_non_exe() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(&signing.verifying_key().to_bytes());
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            BASE64_STD.encode(&spki)
        );

        let sign_art = |path: &str, sha: &str| {
            let payload = json!({
                "schemaVersion": 1,
                "version": "0.3.0",
                "publishedAt": "2026-12-24T00:00:00Z",
                "title": "Test",
                "notes": [],
                "artifacts": [{
                    "path": path,
                    "url": "https://example.invalid/art",
                    "bytes": 16,
                    "sha256": sha
                }]
            })
            .to_string();
            let sig = signing.sign(format!("{RUST_UPDATE_DOMAIN}\n{payload}").as_bytes());
            RustUpdateEnvelope {
                schema_version: 1,
                domain: RUST_UPDATE_DOMAIN.to_string(),
                payload,
                signature: BASE64_STD.encode(sig.to_bytes()),
            }
        };

        let good_sha = "A".repeat(64);
        for bad_path in [
            "",
            "../evil.exe",
            "a/../b.exe",
            "./a.exe",
            "/abs.exe",
            "C:/Windows/cmd.exe",
            "foo.exe:ads",
            "a\\b.exe",
            "bad\nname.exe",
        ] {
            assert!(!is_safe_update_artifact_path(bad_path), "should reject {bad_path:?}");
            assert!(verify_rust_update_envelope(&sign_art(bad_path, &good_sha), &pem).is_err());
        }
        assert!(is_safe_update_artifact_path("sub/yysls-logs.exe"));
        // Non-hex 64-char sha256 rejected
        assert!(verify_rust_update_envelope(&sign_art("ok.exe", &"z".repeat(64)), &pem).is_err());

        // Case-insensitive SHA-256 + non-.exe backup extension preservation
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("yysls_upd_nonexe_{nanos}"));
        fs::create_dir_all(&tmp).unwrap();
        let target = tmp.join("helper.bin");
        fs::write(&target, b"old-bin").unwrap();
        let new_bytes = b"new-bin-bytes";
        let upper_sha = hex::encode(Sha256::digest(new_bytes)).to_ascii_uppercase();
        apply_verified_binary_swap(&target, new_bytes, &upper_sha).unwrap();
        assert_eq!(fs::read(&target).unwrap(), new_bytes);
        assert_eq!(fs::read(tmp.join("helper.bin.old")).unwrap(), b"old-bin");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cache_cleanup_rejects_parent_dir_and_fails_closed_on_service_json() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("yysls_clean_sec_{nanos}"));
        let data = tmp.join("data");
        let root = data.join("sessions");
        let sdir = root.join("sess1");
        let cap = sdir.join("capture");
        fs::create_dir_all(&cap).unwrap();
        fs::write(cap.join("completion.json"), b"{\"status\":\"ok\"}").unwrap();

        let settings = UploaderSettings {
            schema_version: 1,
            local_preparse: true,
            upload_preparse: true,
            auto_clean_packages: true,
            auto_clean_sessions: true,
        };

        // 1. ParentDir ("..") in session_dir rejected
        let pkg1 = tmp.join("p1.yylogs");
        fs::write(&pkg1, b"pkg1").unwrap();
        let evil_sdir = root.join("sub").join("..").join("sess1");
        record_package_lineage(&data, &pkg1, "s1", &evil_sdir, &cap, true);
        let out1 = cleanup_after_completed_upload(&pkg1, false, &data, &[root.clone()], &settings);
        assert!(out1.package_deleted);
        assert!(!out1.session_deleted);
        assert!(sdir.is_dir());
        assert!(lookup_package_lineage(&data, &pkg1).is_none());

        // 2. Corrupt service.json fails closed -> protects session
        fs::write(data.join("service.json"), b"{corrupt").unwrap();
        let pkg2 = tmp.join("p2.yylogs");
        fs::write(&pkg2, b"pkg2").unwrap();
        record_package_lineage(&data, &pkg2, "s1", &sdir, &cap, true);
        let out2 = cleanup_after_completed_upload(&pkg2, false, &data, &[root.clone()], &settings);
        assert!(out2.package_deleted);
        assert!(!out2.session_deleted);
        assert!(sdir.is_dir());

        // 3. Live PID in service.json with \\?\-prefixed latestPath protects session
        let verbatim_latest = format!(r"\\?\{}", cap.display());
        fs::write(
            data.join("service.json"),
            json!({ "pid": std::process::id(), "latestPath": verbatim_latest }).to_string(),
        )
        .unwrap();
        let pkg3 = tmp.join("p3.yylogs");
        fs::write(&pkg3, b"pkg3").unwrap();
        record_package_lineage(&data, &pkg3, "s1", &sdir, &cap, true);
        let out3 = cleanup_after_completed_upload(&pkg3, false, &data, &[root.clone()], &settings);
        assert!(out3.package_deleted);
        assert!(!out3.session_deleted);
        assert!(sdir.is_dir());

        // 4. Null PID alongside matching latestPath still fails safe -> protects session
        fs::write(
            data.join("service.json"),
            json!({ "pid": null, "latestPath": verbatim_latest }).to_string(),
        )
        .unwrap();
        let pkg4 = tmp.join("p4.yylogs");
        fs::write(&pkg4, b"pkg4").unwrap();
        record_package_lineage(&data, &pkg4, "s1", &sdir, &cap, true);
        let out4 = cleanup_after_completed_upload(&pkg4, false, &data, &[root], &settings);
        assert!(out4.package_deleted);
        assert!(!out4.session_deleted);
        assert!(sdir.is_dir());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn npcap_url_case_insensitive_and_client_percent_encoding() {
        let html = r#"<a href="DIST/NPCAP-1.80.EXE">Download</a>"#;
        assert_eq!(
            parse_npcap_installer_url(html).unwrap(),
            "https://npcap.com/DIST/NPCAP-1.80.EXE"
        );
        assert_eq!(percent_encode_uri_component("abc-123_4.5~"), "abc-123_4.5~");
        assert_eq!(
            percent_encode_uri_component("id/1&x=2#3"),
            "id%2F1%26x%3D2%233"
        );
    }
}
