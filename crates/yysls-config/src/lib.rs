use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Expected byte-exact SHA-256 digests from YyslsLogs 0.5.7 upstream configs & protobuf descriptors.
pub const EXPECTED_COMMON_PROTO_SHA256: &str =
    "2f8394f6eaeeec25d481678f57d3a48753e32209988abda7d423f10adfe4fff0";
pub const EXPECTED_CLIENT_GATE_PROTO_SHA256: &str =
    "069764e6d3690e83225476401cfa8f34706a0934b97d1f971b81e1ce02270403";
pub const EXPECTED_DAMAGE_COMPOSITION_SHA256: &str =
    "6e8d3290fa9ffc74607204d79fb298307c950a0c9439a8718c4645ad790c5964";
pub const EXPECTED_ATTACK_WEIGHTS_SHA256: &str =
    "2b13aa383b88bf71ee3fa42e9fe8e1213e8ec989cbbed76198515202d6f81f73";
pub const EXPECTED_GAME_DATA_PROFILES_SHA256: &str =
    "c18e3f9e49491f85a3d47525a5762f6565adba40992b5b933b8ddd530e73267b";

/// Locate `resources/` next to the executable, in CWD, or relative to workspace root during tests.
pub fn resolve_resources_dir() -> Result<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let beside = parent.join("resources");
            if beside.join("config").is_dir() {
                return Ok(beside);
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let local = cwd.join("resources");
        if local.join("config").is_dir() {
            return Ok(local);
        }
    }
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../resources");
    if workspace.join("config").is_dir() {
        return Ok(workspace);
    }
    bail!("could not locate resources/config directory")
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("failed to read {} for SHA-256", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

#[derive(Debug, Clone)]
pub struct DigestVerificationReport {
    pub policy_id: String,
    pub policy_sha256: String,
    pub all_verified: bool,
    pub checked_files: usize,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RdpsPolicyHeader {
    id: String,
}

/// Verify upstream byte-exact SHA-256 invariants for descriptors and pinned rDPS sub-configs.
pub fn verify_core_digests(resources_dir: &Path) -> Result<DigestVerificationReport> {
    let policy_path = resources_dir.join("config/rdps-simple-v1.json");
    let policy_bytes = std::fs::read(&policy_path)
        .with_context(|| format!("missing {}", policy_path.display()))?;
    let header: RdpsPolicyHeader = serde_json::from_slice(&policy_bytes)
        .context("failed to parse rdps-simple-v1.json header")?;
    let policy_sha256 = hex::encode(Sha256::digest(&policy_bytes));

    let checks = [
        (
            "config/rd-damage-composition.json",
            EXPECTED_DAMAGE_COMPOSITION_SHA256,
        ),
        (
            "config/attack-source-weights.json",
            EXPECTED_ATTACK_WEIGHTS_SHA256,
        ),
        (
            "config/game-data-profiles.json",
            EXPECTED_GAME_DATA_PROFILES_SHA256,
        ),
        (
            "evidence/p0/runtime-rpc-analysis/common.proto.descriptor.bin",
            EXPECTED_COMMON_PROTO_SHA256,
        ),
        (
            "evidence/p0/runtime-rpc-analysis/client_gate.proto.descriptor.bin",
            EXPECTED_CLIENT_GATE_PROTO_SHA256,
        ),
    ];

    for (rel, expected) in checks {
        let actual = sha256_file(&resources_dir.join(rel))?;
        if actual != expected {
            return Ok(DigestVerificationReport {
                policy_id: header.id,
                policy_sha256,
                all_verified: false,
                checked_files: checks.len(),
                error: Some(format!(
                    "SHA-256 mismatch for {rel}: expected {expected}, got {actual}"
                )),
            });
        }
    }

    Ok(DigestVerificationReport {
        policy_id: header.id,
        policy_sha256,
        all_verified: true,
        checked_files: checks.len(),
        error: None,
    })
}

#[derive(Debug, Deserialize)]
struct MonitorBuffNamesFile {
    names: BTreeMap<String, String>,
}

/// Folded buff entry matching `resources/app/buff-groups.cjs` semantics:
/// all buff IDs sharing the same display name fold into one searchable catalog item.
#[derive(Debug, Clone)]
pub struct FoldedBuffEntry {
    pub display_name: String,
    pub primary_id: u32,
    pub ids: Vec<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct MonitorBuffCatalog {
    pub raw_count: usize,
    pub entries: Vec<FoldedBuffEntry>,
    pub by_id: FxHashMap<u32, String>,
}

impl MonitorBuffCatalog {
    pub fn load(resources_dir: &Path) -> Result<Self> {
        let path = resources_dir.join("config/monitor-buff-names.json");
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let parsed: MonitorBuffNamesFile =
            serde_json::from_str(&raw).context("failed to parse monitor-buff-names.json")?;

        let raw_count = parsed.names.len();
        let mut by_name: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        let mut by_id: FxHashMap<u32, String> = FxHashMap::default();
        for (id_str, name) in parsed.names {
            if let Ok(id) = id_str.parse::<u32>() {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    by_id.insert(id, trimmed.to_string());
                    by_name.entry(trimmed.to_string()).or_default().push(id);
                }
            }
        }

        let mut entries = Vec::with_capacity(by_name.len());
        for (display_name, mut ids) in by_name {
            ids.sort_unstable();
            ids.dedup();
            let primary_id = ids[0];
            entries.push(FoldedBuffEntry {
                display_name,
                primary_id,
                ids,
            });
        }

        Ok(Self {
            raw_count,
            entries,
            by_id,
        })
    }

    pub fn name_of(&self, id: u32) -> Option<&str> {
        self.by_id.get(&id).map(|s| s.as_str())
    }

    /// Search by Chinese display name substring OR numeric buff ID prefix.
    pub fn search(&self, query: &str, limit: usize) -> Vec<&FoldedBuffEntry> {
        if limit == 0 {
            return Vec::new();
        }
        let q = query.trim();
        if q.is_empty() {
            return self.entries.iter().take(limit).collect();
        }
        let is_digits = q.bytes().all(|b| b.is_ascii_digit());
        let mut out = Vec::with_capacity(limit.min(32));
        for entry in &self.entries {
            let matched = if is_digits {
                entry.ids.iter().any(|id| id.to_string().starts_with(q))
            } else {
                entry.display_name.contains(q)
            };
            if matched {
                out.push(entry);
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }
}

#[derive(Debug, Deserialize)]
struct OverlaySchoolsFile {
    schools: FxHashMap<String, SchoolRawEntry>,
    #[serde(default)]
    skills: FxHashMap<String, u64>,
}

#[derive(Debug, Deserialize)]
struct SchoolRawEntry {
    id: u32,
    name: String,
    color: Option<String>,
    placeholder: bool,
}

#[derive(Debug, Clone)]
pub struct SchoolPresentation {
    pub id: u32,
    pub name: String,
    pub color_rgb: u32,
}

#[derive(Debug, Clone, Default)]
pub struct OverlaySchoolsCatalog {
    pub total_entries: usize,
    pub colored_schools: Vec<SchoolPresentation>,
    by_skill: FxHashMap<i64, SchoolPresentation>,
}

impl OverlaySchoolsCatalog {
    pub fn load(resources_dir: &Path) -> Result<Self> {
        let path = resources_dir.join("config/overlay-schools.json");
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let parsed: OverlaySchoolsFile =
            serde_json::from_str(&raw).context("failed to parse overlay-schools.json")?;
        let total_entries = parsed.schools.len();
        let mut unique: BTreeMap<u32, SchoolPresentation> = BTreeMap::new();
        let mut by_key: FxHashMap<u64, SchoolPresentation> = FxHashMap::default();
        for (k, entry) in parsed.schools {
            if entry.placeholder {
                continue;
            }
            let rgb = entry
                .color
                .as_deref()
                .and_then(parse_hex_rgb)
                .unwrap_or(0x7c96b4);
            let pres = SchoolPresentation {
                id: entry.id,
                name: entry.name,
                color_rgb: rgb,
            };
            if entry.color.is_some() {
                unique.entry(entry.id).or_insert_with(|| pres.clone());
            }
            if let Ok(key_num) = k.parse::<u64>() {
                by_key.insert(key_num, pres);
            }
        }
        let mut by_skill = FxHashMap::default();
        for (sk_str, school_key) in parsed.skills {
            if let (Ok(sk_id), Some(pres)) = (sk_str.parse::<i64>(), by_key.get(&school_key)) {
                by_skill.insert(sk_id, pres.clone());
            }
        }
        Ok(Self {
            total_entries,
            colored_schools: unique.into_values().collect(),
            by_skill,
        })
    }

    pub fn lookup_skill(
        &self,
        raw_skill_id: Option<i64>,
        raw_calcpoint_id: Option<i64>,
    ) -> Option<&SchoolPresentation> {
        if let Some(sk) = raw_skill_id {
            if let Some(p) = self.by_skill.get(&sk) {
                return Some(p);
            }
        }
        if let Some(cp) = raw_calcpoint_id {
            if let Some(p) = self.by_skill.get(&(cp / 100)) {
                return Some(p);
            }
        }
        None
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct OverlayBuffSpec {
    pub slot: String,
    pub name: String,
    #[serde(default)]
    pub variant: String,
    #[serde(rename = "maxStacks", default)]
    pub max_stacks: Option<u32>,
    #[serde(rename = "requiresResourceSuccess", default)]
    pub requires_resource_success: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CooldownEstimateRule {
    pub id: u32,
    #[serde(rename = "parentBuffIds", default)]
    pub parent_buff_ids: Vec<u32>,
    #[serde(rename = "triggerBuffIds", default)]
    pub trigger_buff_ids: Vec<u32>,
    #[serde(rename = "cooldownSeconds")]
    pub cooldown_seconds: f64,
    pub label: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OverlayBuffsConfig {
    #[serde(default)]
    pub slots: Vec<String>,
    #[serde(default)]
    pub buffs: BTreeMap<String, OverlayBuffSpec>,
    #[serde(rename = "cooldownEstimates", default)]
    pub cooldown_estimates: Vec<CooldownEstimateRule>,
}

impl OverlayBuffsConfig {
    pub fn load(resources_dir: &Path) -> Result<Self> {
        let path = resources_dir.join("config/overlay-buffs.json");
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        Ok(serde_json::from_str(&raw)?)
    }
}

pub fn parse_hex_rgb(hex: &str) -> Option<u32> {
    let s = hex.trim().trim_start_matches('#');
    if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_digests_remain_byte_exact() {
        let dir = resolve_resources_dir().expect("resources dir should exist");
        let report = verify_core_digests(&dir).expect("digest verification should run");
        assert!(
            report.all_verified,
            "digest verification failed: {:?}",
            report.error
        );
        assert_eq!(report.policy_id, "yysls-cn-simple-rdps-20261108-v48");
        assert_eq!(report.checked_files, 5);
    }

    #[test]
    fn monitor_buff_catalog_loads_and_searches_chinese_and_id() {
        let dir = resolve_resources_dir().expect("resources dir");
        let cat = MonitorBuffCatalog::load(&dir).expect("load monitor-buff-names.json");
        assert!(cat.raw_count >= 12_000, "expected >=12k raw buffs, got {}", cat.raw_count);
        let hits = cat.search("烁鼓", 10);
        assert!(!hits.is_empty(), "expected matches for 烁鼓");
        let id_hits = cat.search("10208233", 10);
        assert!(!id_hits.is_empty(), "expected match for 10208233");
        assert!(cat.search("烁鼓", 0).is_empty());
        assert!(cat.search("10208233", 0).is_empty());
        assert!(cat.search("", 0).is_empty());
    }

    #[test]
    fn overlay_schools_catalog_loads_colored_schools() {
        let dir = resolve_resources_dir().expect("resources dir");
        let schools = OverlaySchoolsCatalog::load(&dir).expect("load overlay-schools.json");
        assert!(schools.colored_schools.len() >= 18);
    }

    #[test]
    fn parse_hex_rgb_rejects_non_ascii_and_invalid_hex() {
        assert_eq!(parse_hex_rgb("#7c96b4"), Some(0x7c96b4));
        assert_eq!(parse_hex_rgb(" 7C96B4 "), Some(0x7c96b4));
        for bad in ["#ff000红", "1测试2", "红绿", "+12345", "#11223344", "#zzzzzz"] {
            assert_eq!(parse_hex_rgb(bad), None, "parse_hex_rgb({bad:?})");
        }
    }
}
