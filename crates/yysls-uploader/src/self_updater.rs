//! Independent Ed25519-signed Rust binary update verifier & atomic rollback swapper.
//!
//! Separate from upstream Electron's `update-channel.json` (which forbids `.exe` updates).

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub const RUST_UPDATE_DOMAIN: &str = "yysls-rust-client-update-v1";
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustUpdateEnvelope {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub domain: String,
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustUpdateArtifact {
    pub path: String,
    pub url: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustUpdateManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub version: String,
    #[serde(rename = "publishedAt")]
    pub published_at: String,
    pub title: String,
    pub notes: Vec<String>,
    pub artifacts: Vec<RustUpdateArtifact>,
}

pub fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    let base = v.trim().split('-').next()?;
    let mut parts = base.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool> {
    let a = parse_semver(current).context("invalid current semver")?;
    let b = parse_semver(candidate).context("invalid candidate semver")?;
    Ok(b > a)
}

pub fn verify_rust_update_envelope(
    envelope: &RustUpdateEnvelope,
    public_key_pem: &str,
) -> Result<RustUpdateManifest> {
    if envelope.schema_version != 1 || envelope.domain != RUST_UPDATE_DOMAIN {
        bail!("更新清单信封格式不受支持");
    }
    if envelope.payload.is_empty() || envelope.payload.len() > 2 * 1024 * 1024 {
        bail!("更新清单大小超出安全上限");
    }
    let b64: String = public_key_pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let der = BASE64_STD.decode(b64.as_bytes())?;
    if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
        bail!("无效的 Ed25519 公钥");
    }
    let key_bytes: [u8; 32] = der[12..44].try_into().unwrap();
    let vk = VerifyingKey::from_bytes(&key_bytes)?;
    let sig_bytes: [u8; 64] = BASE64_STD
        .decode(envelope.signature.as_bytes())?
        .try_into()
        .map_err(|_| anyhow::anyhow!("更新清单签名长度无效"))?;
    let sig = Signature::from_bytes(&sig_bytes);

    let msg = format!("{RUST_UPDATE_DOMAIN}\n{}", envelope.payload);
    vk.verify(msg.as_bytes(), &sig)
        .map_err(|_| anyhow::anyhow!("更新清单数字签名校验失败"))?;

    let manifest: RustUpdateManifest = serde_json::from_str(&envelope.payload)?;
    if manifest.schema_version != 1 || parse_semver(&manifest.version).is_none() {
        bail!("更新清单版本字段无效");
    }
    for art in &manifest.artifacts {
        if art.path.contains("..")
            || art.path.starts_with('/')
            || art.path.contains('\\')
            || art.sha256.len() != 64
        {
            bail!("更新文件路径或摘要无效: {}", art.path);
        }
    }
    Ok(manifest)
}

/// Windows-safe atomic executable replacement (`cur.exe` -> `cur.exe.old`, `staged.exe` -> `cur.exe`)
/// verifying SHA-256 before moving.
pub fn apply_verified_binary_swap(
    current_exe: &Path,
    staged_bytes: &[u8],
    expected_sha256: &str,
) -> Result<()> {
    let actual = hex::encode(Sha256::digest(staged_bytes));
    if actual != expected_sha256 {
        bail!("下载文件 SHA-256 不匹配：expected {expected_sha256}, got {actual}");
    }
    let staged_path = current_exe.with_extension("exe.new");
    let backup_path = current_exe.with_extension("exe.old");
    fs::write(&staged_path, staged_bytes)?;
    let _ = fs::remove_file(&backup_path);
    if current_exe.exists() {
        fs::rename(current_exe, &backup_path)?;
    }
    if let Err(e) = fs::rename(&staged_path, current_exe) {
        if backup_path.exists() {
            let _ = fs::rename(&backup_path, current_exe);
        }
        return Err(e.into());
    }
    Ok(())
}
