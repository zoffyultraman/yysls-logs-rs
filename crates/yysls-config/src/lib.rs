use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Expected byte-exact SHA-256 digests from YyslsLogs 0.5.7 upstream configs & protobuf descriptors
/// (preserved byte-exact in YyslsLogs 0.5.11 for legacy/historical fights).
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

/// Expected game-data manifest SHA-256 and byte-exact config digests for YyslsLogs 0.5.11
/// 2026-12-25 HD patch (`config/rdps-20261225/*`).
pub const RDPS_20261225_MANIFEST_SHA256: &str =
    "fd03a960ec1d04795e420cb9f11eb40c6d3bd5d673409edac2821660de43c78d";
pub const EXPECTED_RDPS_20261225_ROUTE_SHA256: &str =
    "0eb12f5ddd7abc14be71217f9cc40fd2a3810871b9b0d3ea8771afab965e7e8e";
pub const EXPECTED_RDPS_20261225_GAME_DATA_PROFILES_SHA256: &str =
    "d7166ecd9ae275ceaf0cbe9bfc8a8e58bc31ef461802cbf5e2865340d86d8f41";
pub const EXPECTED_RDPS_20261225_POLICY_SHA256: &str =
    "7c207096720add39772176a85e21fce8915ff1b1af303728689451fdbdc74ada";
pub const EXPECTED_RDPS_20261225_DAMAGE_COMPOSITION_SHA256: &str =
    "3c90977a27b7523aad387fe8514728caae77b8067474fb16a95db58dfeee32a8";
pub const EXPECTED_RDPS_20261225_ATTACK_WEIGHTS_SHA256: &str =
    "1c1a4b381bc5a50ccfbf06e53af112e11fd1cca2891b074516b036e5a6a79101";
pub const EXPECTED_RDPS_20261225_KUNGFU_CHANNELS_SHA256: &str =
    "a92545193a4173730961825a2c8fb6c4baeaef4a601c11b2104a86fbd49ff0f5";
pub const EXPECTED_RDPS_20261225_PERSONAL_BASELINES_SHA256: &str =
    "151462ae771732fbcd7131a6699f169d63f4f47265dd1d3e312978d275986b02";
pub const EXPECTED_RDPS_20261225_DISPLAY_SHA256: &str =
    "3564798d16b07002bba08b3a72b4057121a51734f25067b6b3c677ebeaa13363";
pub const EXPECTED_RDPS_20261225_REGISTRY_SHA256: &str =
    "a3720e03a54ec64ba7a6303770a4f082b23cc32c966a554441f393266cd876f1";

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

#[derive(Debug, Deserialize)]
struct RdpsRouteHeader {
    #[serde(rename = "policyId")]
    policy_id: String,
    #[serde(rename = "manifestSha256")]
    manifest_sha256: String,
    #[serde(rename = "policySha256")]
    policy_sha256: String,
}

#[derive(Debug, Deserialize)]
struct RdpsVersionedPolicyHeader {
    id: String,
    #[serde(rename = "manifestSha256")]
    manifest_sha256: String,
}

/// Verify upstream byte-exact SHA-256 invariants for descriptors, legacy rDPS sub-configs,
/// and pinned 2026-12-25 rDPS configs + `route.json` cross-verification.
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
        (
            "config/rdps-20261225/route.json",
            EXPECTED_RDPS_20261225_ROUTE_SHA256,
        ),
        (
            "config/rdps-20261225/game-data-profiles.json",
            EXPECTED_RDPS_20261225_GAME_DATA_PROFILES_SHA256,
        ),
        (
            "config/rdps-20261225/rdps-simple-v1.json",
            EXPECTED_RDPS_20261225_POLICY_SHA256,
        ),
        (
            "config/rdps-20261225/rd-damage-composition.json",
            EXPECTED_RDPS_20261225_DAMAGE_COMPOSITION_SHA256,
        ),
        (
            "config/rdps-20261225/attack-source-weights.json",
            EXPECTED_RDPS_20261225_ATTACK_WEIGHTS_SHA256,
        ),
        (
            "config/rdps-20261225/kungfu-attribute-channels.json",
            EXPECTED_RDPS_20261225_KUNGFU_CHANNELS_SHA256,
        ),
        (
            "config/rdps-20261225/personal-buff-baselines.json",
            EXPECTED_RDPS_20261225_PERSONAL_BASELINES_SHA256,
        ),
        (
            "config/rdps-20261225/display.json",
            EXPECTED_RDPS_20261225_DISPLAY_SHA256,
        ),
        (
            "config/rdps-20261225/registry.json",
            EXPECTED_RDPS_20261225_REGISTRY_SHA256,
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

    let route_path = resources_dir.join("config/rdps-20261225/route.json");
    let route_bytes = std::fs::read(&route_path)
        .with_context(|| format!("missing {}", route_path.display()))?;
    let route: RdpsRouteHeader = serde_json::from_slice(&route_bytes)
        .context("failed to parse config/rdps-20261225/route.json")?;

    let v49_policy_path = resources_dir.join("config/rdps-20261225/rdps-simple-v1.json");
    let v49_policy_bytes = std::fs::read(&v49_policy_path)
        .with_context(|| format!("missing {}", v49_policy_path.display()))?;
    let v49_policy_sha256 = hex::encode(Sha256::digest(&v49_policy_bytes));
    let v49_header: RdpsVersionedPolicyHeader = serde_json::from_slice(&v49_policy_bytes)
        .context("failed to parse config/rdps-20261225/rdps-simple-v1.json header")?;

    let display = RdpsDisplayOverlay::load(resources_dir)
        .context("failed to load config/rdps-20261225/display.json")?;

    let cross_error = if route.manifest_sha256 != RDPS_20261225_MANIFEST_SHA256 {
        Some(format!(
            "config/rdps-20261225/route.json manifestSha256 mismatch: expected {}, got {}",
            RDPS_20261225_MANIFEST_SHA256, route.manifest_sha256
        ))
    } else if route.policy_sha256 != v49_policy_sha256 {
        Some(format!(
            "config/rdps-20261225/route.json policySha256 mismatch: expected {}, got {}",
            route.policy_sha256, v49_policy_sha256
        ))
    } else if v49_header.id != route.policy_id {
        Some(format!(
            "config/rdps-20261225/rdps-simple-v1.json id mismatch: route expects {}, got {}",
            route.policy_id, v49_header.id
        ))
    } else if v49_header.manifest_sha256 != route.manifest_sha256 {
        Some(format!(
            "config/rdps-20261225/rdps-simple-v1.json manifestSha256 mismatch: route expects {}, got {}",
            route.manifest_sha256, v49_header.manifest_sha256
        ))
    } else if display.manifest_sha256 != route.manifest_sha256 {
        Some(format!(
            "config/rdps-20261225/display.json manifestSha256 mismatch: route expects {}, got {}",
            route.manifest_sha256, display.manifest_sha256
        ))
    } else {
        None
    };

    if let Some(error) = cross_error {
        return Ok(DigestVerificationReport {
            policy_id: header.id,
            policy_sha256,
            all_verified: false,
            checked_files: checks.len(),
            error: Some(error),
        });
    }

    Ok(DigestVerificationReport {
        policy_id: header.id,
        policy_sha256,
        all_verified: true,
        checked_files: checks.len(),
        error: None,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct DisplayKungfuEntry {
    pub id: u32,
    pub name: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(rename = "weaponType", default)]
    pub weapon_type: Option<u32>,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub placeholder: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DisplaySkillMapping {
    #[serde(rename = "kungfuIds", default)]
    pub kungfu_ids: Vec<i64>,
    #[serde(default)]
    pub channel: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RdpsDisplayOverlayFile {
    #[serde(rename = "manifestSha256")]
    manifest_sha256: String,
    #[serde(default)]
    kungfu: BTreeMap<String, DisplayKungfuEntry>,
    #[serde(default)]
    skills: BTreeMap<String, DisplaySkillMapping>,
    #[serde(default)]
    calcpoints: BTreeMap<String, DisplaySkillMapping>,
    #[serde(rename = "buffNames", default)]
    buff_names: BTreeMap<String, String>,
    #[serde(rename = "monitorExtras", default)]
    monitor_extras: BTreeMap<String, OverlayBuffSpec>,
}

/// Versioned display overlay loaded from `config/rdps-20261225/display.json`.
#[derive(Debug, Clone, Default)]
pub struct RdpsDisplayOverlay {
    pub manifest_sha256: String,
    pub kungfu: FxHashMap<i64, SchoolPresentation>,
    pub skills: FxHashMap<i64, DisplaySkillMapping>,
    pub calcpoints: FxHashMap<i64, DisplaySkillMapping>,
    pub buff_names: BTreeMap<u32, String>,
    pub monitor_extras: BTreeMap<String, OverlayBuffSpec>,
}

impl RdpsDisplayOverlay {
    pub fn load(resources_dir: &Path) -> Result<Self> {
        let path = resources_dir.join("config/rdps-20261225/display.json");
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let parsed: RdpsDisplayOverlayFile = serde_json::from_str(&raw)
            .context("failed to parse config/rdps-20261225/display.json")?;
        if parsed.manifest_sha256 != RDPS_20261225_MANIFEST_SHA256 {
            bail!(
                "config/rdps-20261225/display.json manifestSha256 mismatch: expected {}, got {}",
                RDPS_20261225_MANIFEST_SHA256,
                parsed.manifest_sha256
            );
        }

        let mut kungfu = FxHashMap::default();
        for (k, entry) in parsed.kungfu {
            if entry.placeholder {
                continue;
            }
            if let Ok(kf_id) = k.parse::<i64>() {
                let color_rgb = entry
                    .color
                    .as_deref()
                    .and_then(parse_hex_rgb)
                    .unwrap_or(0x7c96b4);
                kungfu.insert(
                    kf_id,
                    SchoolPresentation {
                        id: entry.id,
                        name: entry.name,
                        color_rgb,
                    },
                );
            }
        }

        let mut skills = FxHashMap::default();
        for (sk_str, mapping) in parsed.skills {
            if let Ok(sk_id) = sk_str.parse::<i64>() {
                skills.insert(sk_id, mapping);
            }
        }

        let mut calcpoints = FxHashMap::default();
        for (cp_str, mapping) in parsed.calcpoints {
            if let Ok(cp_id) = cp_str.parse::<i64>() {
                calcpoints.insert(cp_id, mapping);
            }
        }

        let mut buff_names = BTreeMap::new();
        for (id_str, name) in parsed.buff_names {
            if let Ok(id) = id_str.parse::<u32>() {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    buff_names.insert(id, trimmed.to_string());
                }
            }
        }

        Ok(Self {
            manifest_sha256: parsed.manifest_sha256,
            kungfu,
            skills,
            calcpoints,
            buff_names,
            monitor_extras: parsed.monitor_extras,
        })
    }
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
    fn from_by_id(by_id: FxHashMap<u32, String>) -> Self {
        let raw_count = by_id.len();
        let mut by_name: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for (&id, name) in &by_id {
            by_name.entry(name.clone()).or_default().push(id);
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

        Self {
            raw_count,
            entries,
            by_id,
        }
    }

    pub fn load(resources_dir: &Path) -> Result<Self> {
        let path = resources_dir.join("config/monitor-buff-names.json");
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let parsed: MonitorBuffNamesFile =
            serde_json::from_str(&raw).context("failed to parse monitor-buff-names.json")?;

        let mut by_id: FxHashMap<u32, String> = FxHashMap::default();
        for (id_str, name) in parsed.names {
            if let Ok(id) = id_str.parse::<u32>() {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    by_id.insert(id, trimmed.to_string());
                }
            }
        }

        Ok(Self::from_by_id(by_id))
    }

    /// Load `monitor-buff-names.json` overlaid with `config/rdps-20261225/display.json`
    /// (`buffNames` + `monitorExtras` display names), re-folding groups by Chinese name.
    pub fn load_with_20261225_overlay(resources_dir: &Path) -> Result<Self> {
        let base = Self::load(resources_dir)?;
        let display = RdpsDisplayOverlay::load(resources_dir)?;

        let mut by_id = base.by_id;
        for (id, name) in display.buff_names {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                by_id.insert(id, trimmed.to_string());
            }
        }
        for (id_str, spec) in &display.monitor_extras {
            if let Ok(id) = id_str.parse::<u32>() {
                let trimmed = spec.name.trim();
                if !trimmed.is_empty() {
                    by_id.insert(id, trimmed.to_string());
                }
            }
        }

        Ok(Self::from_by_id(by_id))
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
    skills: FxHashMap<String, i64>,
}

#[derive(Debug, Deserialize)]
struct SchoolRawEntry {
    id: u32,
    name: String,
    color: Option<String>,
    placeholder: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchoolPresentation {
    pub id: u32,
    pub name: String,
    pub color_rgb: u32,
}

#[derive(Debug, Clone, Default)]
pub struct OverlaySchoolsCatalog {
    pub total_entries: usize,
    pub colored_schools: Vec<SchoolPresentation>,
    by_key: FxHashMap<i64, SchoolPresentation>,
    by_skill: FxHashMap<i64, SchoolPresentation>,
    display_20261225: Option<RdpsDisplayOverlay>,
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
        let mut by_key: FxHashMap<i64, SchoolPresentation> = FxHashMap::default();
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
            if let Ok(key_num) = k.parse::<i64>() {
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
            by_key,
            by_skill,
            display_20261225: None,
        })
    }

    pub fn load_with_20261225_overlay(resources_dir: &Path) -> Result<Self> {
        let mut catalog = Self::load(resources_dir)?;
        catalog.display_20261225 = Some(RdpsDisplayOverlay::load(resources_dir)?);
        Ok(catalog)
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

    /// Game-data-versioned school display lookup mirroring `rdps-versions.cjs::displaySchool`
    /// and `school-display-feed.cjs`.
    pub fn lookup_skill_for_game_data(
        &self,
        game_data_sha: Option<&str>,
        raw_skill_id: Option<i64>,
        raw_calcpoint_id: Option<i64>,
        current_kungfu: Option<i64>,
    ) -> Option<SchoolPresentation> {
        let Some(display) = self
            .display_20261225
            .as_ref()
            .filter(|d| game_data_sha == Some(d.manifest_sha256.as_str()))
        else {
            return self.lookup_skill(raw_skill_id, raw_calcpoint_id).cloned();
        };

        let s = raw_skill_id.and_then(|sk| display.skills.get(&sk));
        let c = raw_calcpoint_id.and_then(|cp| display.calcpoints.get(&cp));
        if s.is_none() && c.is_none() {
            if let Some(pres) = current_kungfu.and_then(|kf| display.kungfu.get(&kf)) {
                return Some(pres.clone());
            }
            if raw_calcpoint_id.is_some_and(|cp| display.skills.contains_key(&cp.div_euclid(100))) {
                return None;
            }
            return self.lookup_skill(raw_skill_id, raw_calcpoint_id).cloned();
        }

        let ids: Vec<i64> = match (s, c) {
            (Some(s_map), Some(c_map)) => s_map
                .kungfu_ids
                .iter()
                .copied()
                .filter(|id| c_map.kungfu_ids.contains(id))
                .collect(),
            (Some(map), None) | (None, Some(map)) => map.kungfu_ids.clone(),
            (None, None) => unreachable!(),
        };

        let key = if ids.len() == 1 {
            Some(ids[0])
        } else {
            current_kungfu.filter(|kf| ids.contains(kf))
        };

        key.and_then(|k| {
            display
                .kungfu
                .get(&k)
                .or_else(|| self.by_key.get(&k))
                .cloned()
        })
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

    pub fn with_20261225_extras(&self, display: &RdpsDisplayOverlay) -> Self {
        let mut merged = self.clone();
        for (id, spec) in &display.monitor_extras {
            merged.buffs.insert(id.clone(), spec.clone());
        }
        merged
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
        assert_eq!(report.checked_files, 14);

        let v49_policy_sha =
            sha256_file(&dir.join("config/rdps-20261225/rdps-simple-v1.json"))
                .expect("rdps-20261225/rdps-simple-v1.json should exist");
        assert_eq!(v49_policy_sha, EXPECTED_RDPS_20261225_POLICY_SHA256);

        let route: RdpsRouteHeader = serde_json::from_str(
            &std::fs::read_to_string(dir.join("config/rdps-20261225/route.json"))
                .expect("route.json should exist"),
        )
        .expect("route.json should parse");
        assert_eq!(route.policy_id, "yysls-cn-simple-rdps-20261225-v49");
        assert_eq!(route.manifest_sha256, RDPS_20261225_MANIFEST_SHA256);
        assert_eq!(route.policy_sha256, v49_policy_sha);
    }

    #[test]
    fn rdps_20261225_display_overlay_and_buffs_extras() {
        let dir = resolve_resources_dir().expect("resources dir");
        let display =
            RdpsDisplayOverlay::load(&dir).expect("load config/rdps-20261225/display.json");
        assert_eq!(display.manifest_sha256, RDPS_20261225_MANIFEST_SHA256);
        assert_eq!(display.skills.len(), 72);
        assert_eq!(display.calcpoints.len(), 131);
        assert_eq!(display.buff_names.len(), 78);
        assert_eq!(display.monitor_extras.len(), 2);

        let kf_20802 = display.kungfu.get(&20802).expect("20802 kungfu entry");
        assert_eq!(kf_20802.id, 20802);
        assert_eq!(kf_20802.name, "苍江忽渺");
        assert_eq!(kf_20802.color_rgb, 0xe18d65);

        let kf_21101 = display.kungfu.get(&21101).expect("21101 kungfu entry");
        assert_eq!(kf_21101.id, 21101);
        assert_eq!(kf_21101.name, "九衢龙见");
        assert_eq!(kf_21101.color_rgb, 0xce7456);

        let base_buffs = OverlayBuffsConfig::load(&dir).expect("load overlay-buffs.json");
        assert!(!base_buffs.buffs.contains_key("200280"));
        assert!(!base_buffs.buffs.contains_key("200281"));

        let hd_buffs = base_buffs.with_20261225_extras(&display);
        assert_eq!(hd_buffs.buffs.len(), base_buffs.buffs.len() + 2);
        assert!(!base_buffs.buffs.contains_key("200280"));

        let b280 = hd_buffs.buffs.get("200280").expect("200280 in hd_buffs");
        assert_eq!(b280.slot, "shuogu");
        assert_eq!(b280.name, "烁鼓");
        assert_eq!(b280.variant, "+15% 攻击");

        let b281 = hd_buffs.buffs.get("200281").expect("200281 in hd_buffs");
        assert_eq!(b281.slot, "shuogu");
        assert_eq!(b281.name, "烁鼓");
        assert_eq!(b281.variant, "自身强化 +21% 攻击");
    }

    #[test]
    fn monitor_buff_catalog_loads_and_searches_chinese_and_id() {
        let dir = resolve_resources_dir().expect("resources dir");
        let cat = MonitorBuffCatalog::load(&dir).expect("load monitor-buff-names.json");
        assert!(
            cat.raw_count >= 12_000,
            "expected >=12k raw buffs, got {}",
            cat.raw_count
        );
        let hits = cat.search("烁鼓", 10);
        assert!(!hits.is_empty(), "expected matches for 烁鼓");
        let id_hits = cat.search("10208233", 10);
        assert!(!id_hits.is_empty(), "expected match for 10208233");
        assert!(cat.search("烁鼓", 0).is_empty());
        assert!(cat.search("10208233", 0).is_empty());
        assert!(cat.search("", 0).is_empty());
    }

    #[test]
    fn monitor_buff_catalog_20261225_overlay_merges_and_refolds() {
        let dir = resolve_resources_dir().expect("resources dir");
        let base = MonitorBuffCatalog::load(&dir).expect("load legacy catalog");
        let hd =
            MonitorBuffCatalog::load_with_20261225_overlay(&dir).expect("load 20261225 catalog");

        assert_eq!(base.name_of(10245460), Some("断石"));
        assert_eq!(base.name_of(10245461), Some("断石"));
        assert_eq!(base.name_of(21000281), None);
        assert_eq!(base.name_of(404017), None);
        assert_eq!(base.name_of(200280), None);

        assert_eq!(hd.raw_count, base.raw_count + 38);
        assert_eq!(hd.name_of(21000281), Some("迷津"));
        assert_eq!(hd.name_of(404017), Some("泉威"));
        assert_eq!(hd.name_of(10280211), Some("覆泽"));
        assert_eq!(hd.name_of(10280221), Some("覆泽"));
        assert_eq!(hd.name_of(10250136), Some("幻鸣·固"));
        assert_eq!(hd.name_of(10275230), Some("浮梁一夜"));
        assert_eq!(hd.name_of(10245460), Some("疏防"));
        assert_eq!(hd.name_of(10245461), Some("疏防"));
        assert_eq!(hd.name_of(200280), Some("烁鼓"));
        assert_eq!(hd.name_of(200281), Some("烁鼓"));

        let shufang = hd
            .search("疏防", 10)
            .into_iter()
            .find(|e| e.display_name == "疏防")
            .expect("folded 疏防 group");
        assert_eq!(shufang.ids, vec![10245460, 10245461]);

        assert!(
            !hd.search("断石", 10)
                .into_iter()
                .any(|e| e.display_name == "断石"),
            "10245460/10245461 should be re-folded out of 断石"
        );

        let shuogu = hd
            .search("烁鼓", 10)
            .into_iter()
            .find(|e| e.display_name == "烁鼓")
            .expect("folded 烁鼓 group");
        assert!(shuogu.ids.contains(&200280));
        assert!(shuogu.ids.contains(&200281));
        assert!(shuogu.ids.contains(&200216));

        let mijin = hd
            .search("迷津", 10)
            .into_iter()
            .find(|e| e.display_name == "迷津")
            .expect("folded 迷津 group");
        assert_eq!(mijin.ids, vec![21000281]);

        let fuze = hd
            .search("覆泽", 10)
            .into_iter()
            .find(|e| e.display_name == "覆泽")
            .expect("folded 覆泽 group");
        assert_eq!(fuze.ids, vec![10280211, 10280221]);
    }

    #[test]
    fn overlay_schools_catalog_loads_colored_schools() {
        let dir = resolve_resources_dir().expect("resources dir");
        let schools = OverlaySchoolsCatalog::load(&dir).expect("load overlay-schools.json");
        assert!(schools.colored_schools.len() >= 18);
    }

    #[test]
    fn overlay_schools_catalog_20261225_versioned_lookup() {
        let dir = resolve_resources_dir().expect("resources dir");
        let schools = OverlaySchoolsCatalog::load_with_20261225_overlay(&dir)
            .expect("load overlay-schools with 20261225 overlay");
        let hd_sha = Some(RDPS_20261225_MANIFEST_SHA256);
        let legacy_sha =
            Some("34ee586c00000000000000000000000000000000000000000000000000000000");

        let kf_20802 = schools
            .lookup_skill_for_game_data(hd_sha, Some(20802001), None, None)
            .expect("20802 skill should resolve under 20261225");
        assert_eq!(kf_20802.id, 20802);
        assert_eq!(kf_20802.name, "苍江忽渺");
        assert_eq!(kf_20802.color_rgb, 0xe18d65);

        let kf_21101 = schools
            .lookup_skill_for_game_data(hd_sha, Some(21101001), None, None)
            .expect("21101 skill should resolve under 20261225");
        assert_eq!(kf_21101.id, 21101);
        assert_eq!(kf_21101.name, "九衢龙见");
        assert_eq!(kf_21101.color_rgb, 0xce7456);

        // Shared 横刀 skills must NOT falsely fall back to 20801 when current_kungfu is absent.
        assert_eq!(
            schools.lookup_skill_for_game_data(hd_sha, Some(20801010), None, None),
            None
        );
        assert_eq!(
            schools.lookup_skill_for_game_data(hd_sha, Some(20801011), None, None),
            None
        );

        // Shared 横刀 skill disambiguated by current_kungfu resolves via legacy by_key or display.kungfu.
        let disambig_20801 = schools
            .lookup_skill_for_game_data(hd_sha, Some(20801010), None, Some(20801))
            .expect("shared skill disambiguated to 20801");
        assert_eq!(disambig_20801.id, 20801);
        assert_eq!(disambig_20801.name, "斩雪刀法");

        let disambig_20802 = schools
            .lookup_skill_for_game_data(hd_sha, Some(20801010), None, Some(20802))
            .expect("shared skill disambiguated to 20802");
        assert_eq!(disambig_20802.id, 20802);
        assert_eq!(disambig_20802.name, "苍江忽渺");

        // Unsafe calcpoint / 100 prefix fallback into shared display.skills is blocked.
        assert_eq!(
            schools.lookup_skill_for_game_data(hd_sha, None, Some(2080101199), None),
            None
        );

        // Conflicting skill + calcpoint produces empty intersection -> None.
        assert_eq!(
            schools.lookup_skill_for_game_data(
                hd_sha,
                Some(20802001),
                Some(2110100101),
                Some(20802)
            ),
            None
        );

        // Unmapped skill falls back to display.kungfu when current_kungfu is a new 20261225 kungfu.
        let kf_fallback = schools
            .lookup_skill_for_game_data(hd_sha, Some(99999999), None, Some(20802))
            .expect("display.kungfu fallback for 20802");
        assert_eq!(kf_fallback.id, 20802);
        assert_eq!(kf_fallback.name, "苍江忽渺");

        // Unrelated legacy skill still resolves cleanly under 20261225.
        let legacy_skill_in_hd = schools
            .lookup_skill_for_game_data(hd_sha, Some(10201101), None, None)
            .expect("legacy skill under 20261225");
        assert_eq!(legacy_skill_in_hd.id, 10201);
        assert_eq!(legacy_skill_in_hd.name, "九曲惊神枪");

        // Legacy fights (None or non-20261225 game_data_sha) remain completely unaffected.
        for gd in [None, legacy_sha] {
            assert_eq!(
                schools.lookup_skill_for_game_data(gd, Some(20802001), None, None),
                None
            );
            assert_eq!(
                schools.lookup_skill_for_game_data(gd, Some(21101001), None, None),
                None
            );
            let leg_20801 = schools
                .lookup_skill_for_game_data(gd, Some(20801011), None, None)
                .expect("legacy 20801011 resolves to 斩雪刀法");
            assert_eq!(leg_20801.id, 20801);
            assert_eq!(leg_20801.name, "斩雪刀法");

            let leg_prefix = schools
                .lookup_skill_for_game_data(gd, None, Some(2080101199), None)
                .expect("legacy prefix fallback still works for legacy fights");
            assert_eq!(leg_prefix.id, 20801);
        }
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
