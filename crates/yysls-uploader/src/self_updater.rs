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
use std::path::{Component, Path, PathBuf};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedSemver<'a> {
    core: (u64, u64, u64),
    prerelease: Option<&'a str>,
}

fn is_valid_semver_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn parse_u64_digits(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn parse_semver_full(v: &str) -> Option<ParsedSemver<'_>> {
    let trimmed = v.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    let (without_build, build_opt) = match stripped.split_once('+') {
        Some((head, build)) => (head, Some(build)),
        None => (stripped, None),
    };
    if let Some(build) = build_opt {
        if build.is_empty() || !build.split('.').all(is_valid_semver_ident) {
            return None;
        }
    }

    let (core, pre_opt) = match without_build.split_once('-') {
        Some((c, pre)) => (c, Some(pre)),
        None => (without_build, None),
    };
    if let Some(pre) = pre_opt {
        if pre.is_empty() || !pre.split('.').all(is_valid_semver_ident) {
            return None;
        }
    }

    let mut parts = core.split('.');
    let major = parse_u64_digits(parts.next()?)?;
    let minor = parse_u64_digits(parts.next()?)?;
    let patch = parse_u64_digits(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }

    Some(ParsedSemver {
        core: (major, minor, patch),
        prerelease: pre_opt,
    })
}

fn cmp_prerelease_ident(a: &str, b: &str) -> std::cmp::Ordering {
    let a_num = !a.is_empty() && a.bytes().all(|c| c.is_ascii_digit());
    let b_num = !b.is_empty() && b.bytes().all(|c| c.is_ascii_digit());
    match (a_num, b_num) {
        (true, true) => {
            let a_nz = a.trim_start_matches('0');
            let b_nz = b.trim_start_matches('0');
            a_nz.len().cmp(&b_nz.len()).then_with(|| a_nz.cmp(b_nz))
        }
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => a.cmp(b),
    }
}

fn cmp_prerelease(a: Option<&str>, b: Option<&str>) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(pa), Some(pb)) => {
            let mut ia = pa.split('.');
            let mut ib = pb.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (Some(sa), Some(sb)) => {
                        let ord = cmp_prerelease_ident(sa, sb);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (None, None) => return Ordering::Equal,
                }
            }
        }
    }
}

pub fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    parse_semver_full(v).map(|p| p.core)
}

pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool> {
    let a = parse_semver_full(current).context("invalid current semver")?;
    let b = parse_semver_full(candidate).context("invalid candidate semver")?;
    let ord = b
        .core
        .cmp(&a.core)
        .then_with(|| cmp_prerelease(b.prerelease, a.prerelease));
    Ok(ord == std::cmp::Ordering::Greater)
}

pub fn is_safe_update_artifact_path(rel: &str) -> bool {
    if rel.is_empty()
        || rel.contains(':')
        || rel.contains('\\')
        || rel.chars().any(|c| c.is_control())
    {
        return false;
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return false;
    }
    let mut has_component = false;
    for comp in p.components() {
        match comp {
            Component::Normal(seg) if !seg.is_empty() => {
                has_component = true;
            }
            _ => return false,
        }
    }
    has_component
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
        let valid_sha =
            art.sha256.len() == 64 && art.sha256.bytes().all(|b| b.is_ascii_hexdigit());
        if !is_safe_update_artifact_path(&art.path) || !valid_sha {
            bail!("更新文件路径或摘要无效: {}", art.path);
        }
    }
    Ok(manifest)
}

/// Windows-safe atomic executable replacement (`cur.exe` -> `cur.exe.old`, `cur.exe.new` -> `cur.exe`)
/// verifying SHA-256 (case-insensitively) before moving.
pub fn apply_verified_binary_swap(
    current_exe: &Path,
    staged_bytes: &[u8],
    expected_sha256: &str,
) -> Result<()> {
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("期望的 SHA-256 摘要格式无效");
    }
    let actual = hex::encode(Sha256::digest(staged_bytes));
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        bail!("下载文件 SHA-256 不匹配：expected {expected_sha256}, got {actual}");
    }

    let mut staged_os = current_exe.as_os_str().to_os_string();
    staged_os.push(".new");
    let staged_path = PathBuf::from(staged_os);

    let mut backup_os = current_exe.as_os_str().to_os_string();
    backup_os.push(".old");
    let mut backup_path = PathBuf::from(backup_os);

    struct StagedGuard {
        path: PathBuf,
        active: bool,
    }
    impl Drop for StagedGuard {
        fn drop(&mut self) {
            if self.active {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
    let mut staged_guard = StagedGuard {
        path: staged_path.clone(),
        active: true,
    };

    fs::write(&staged_path, staged_bytes)?;

    if backup_path.exists() && fs::remove_file(&backup_path).is_err() {
        let mut fallback_os = current_exe.as_os_str().to_os_string();
        fallback_os.push(format!(".old.{}", std::process::id()));
        backup_path = PathBuf::from(fallback_os);
        let _ = fs::remove_file(&backup_path);
    }

    let mut moved_old = false;
    if current_exe.exists() {
        if let Err(e) = fs::rename(current_exe, &backup_path) {
            let mut fallback_os = current_exe.as_os_str().to_os_string();
            fallback_os.push(format!(".old.{}", std::process::id()));
            let fallback_path = PathBuf::from(fallback_os);
            if fallback_path != backup_path {
                let _ = fs::remove_file(&fallback_path);
                fs::rename(current_exe, &fallback_path)?;
                backup_path = fallback_path;
            } else {
                return Err(e.into());
            }
        }
        moved_old = true;
    }

    if let Err(e) = fs::rename(&staged_path, current_exe) {
        if moved_old && backup_path.exists() {
            let _ = fs::rename(&backup_path, current_exe);
        }
        return Err(e.into());
    }
    staged_guard.active = false;
    Ok(())
}
