pub mod cache_cleanup;
pub mod client;
pub mod npcap_setup;
pub mod self_updater;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache_cleanup::{
        UploaderSettings, cleanup_after_completed_upload, read_uploader_settings,
        record_package_lineage, save_uploader_settings,
    };
    use crate::npcap_setup::parse_npcap_installer_url;
    use crate::self_updater::{
        RUST_UPDATE_DOMAIN, RustUpdateEnvelope, apply_verified_binary_swap, is_newer_version,
        verify_rust_update_envelope,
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
}
