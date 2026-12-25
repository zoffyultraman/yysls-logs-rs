use anyhow::{Context, Result, bail};
use rustc_hash::{FxHashMap, FxHashSet};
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

        // Mirror upstream `buff-groups.cjs:15-16` (`buffs[id]?.name || raw.names[id]`):
        // union `config/overlay-buffs.json` (best-effort if absent) so overlay-only buffs
        // such as Blood Sacrifice `1870156` ("血祭") resolve by ID and fold by display name.
        if let Ok(overlay_buffs) = OverlayBuffsConfig::load(resources_dir) {
            for (id_str, spec) in overlay_buffs.buffs {
                if let Ok(id) = id_str.parse::<u32>() {
                    let trimmed = spec.name.trim();
                    if !trimmed.is_empty() {
                        by_id.insert(id, trimmed.to_string());
                    }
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

#[derive(Debug, Deserialize)]
struct KungfuChannelsFile {
    #[serde(rename = "byKungfu", default)]
    by_kungfu: FxHashMap<String, KungfuChannelBaseEntry>,
    #[serde(rename = "bySkill", default)]
    by_skill: FxHashMap<String, KungfuChannelSkillEntry>,
    #[serde(rename = "byCalcpoint", default)]
    by_calcpoint: FxHashMap<String, KungfuChannelSkillEntry>,
}

#[derive(Debug, Deserialize)]
struct KungfuChannelBaseEntry {
    #[serde(rename = "baseKungfuId")]
    base_kungfu_id: i64,
}

#[derive(Debug, Deserialize)]
struct KungfuChannelSkillEntry {
    #[serde(rename = "kungfuIds", default)]
    kungfu_ids: Vec<i64>,
}

const DEFAULT_SCHOOL_COLOR_RGB: u32 = 0x7c96b4;

/// Distinct non-gray display colors for playable schools whose `overlay-schools.json`
/// entry carries `"color": null` (applied at load time without modifying byte-exact resources).
fn fallback_school_color_rgb(school_id: u32) -> Option<u32> {
    match school_id {
        20902 => Some(0xe5a95c), // 悬身拳法 (破竹·樽)
        20503 => Some(0x68b8c9), // 断水双诀 (破竹·樽)
        20304 => Some(0x7fd68a), // 明川药典 variant (matches 10301)
        20305 => Some(0x4fbf9a), // 青山执笔 variant (matches 10302)
        _ => None,
    }
}

/// Verified dangling `10003` skills, missing weapon skills & exclusive placeholder-mapped skills
/// observed in 2026-12-25 raid captures (only applied when not already mapped in
/// `overlay-schools.json`).
const VERIFIED_SKILL_REMEDIATIONS: &[(i64, i64)] = &[
    // Dangling school ID 10003 (prologue 无名剑法; channels also list sword placeholders 10103/10107,
    // never 10101 积矩九剑)
    (20201006, 10102),   // 无名剑法
    (20201201, 10102),   // 无名剑法
    (20201202, 10102),   // 无名剑法
    (20201203, 10102),   // 无名剑法
    (6100000117, 10102), // 无名剑法
    // Missing weapon skills
    (20101101, 10201),  // 九曲惊神枪 (alongside 20101105/06/07 -> 10201)
    (20201108, 10102),  // 无名剑法 (alongside 20201107/10/13 -> 10102)
    (20201109, 10102),  // 无名剑法
    (20201111, 10102),  // 无名剑法
    (20201112, 10102),  // 无名剑法
    (20301123, 10301),  // 明川药典 (heal skill alongside 20301120/21/22/25/26 -> 10301)
    (20301124, 10301),  // 明川药典
    (20503002, 20503),  // 断水双诀 (alongside 20503006/07/101..207 -> 20503)
    (20503003, 20503),  // 断水双诀
    // Placeholder-mapped skills verified exclusive to one school in production captures
    (20901005, 20901),  // 天志垂象 (cp 2090112001 / 2090100501; placeholder 20900 in overlay-schools)
    (20901120, 20901),  // 天志垂象 (calcpoint prefix for 2090112001)
    (209010041, 20901), // 天志垂象 (cp 2090100411/12; placeholder 20900 in overlay-schools)
    (209020061, 20902), // 悬身拳法 (cp 2090200602; placeholder 20900; 20902006300..304 -> 20902)
    (20601005, 20601),  // 九重春色 (cp 2060100501; placeholder 20600; 20601005300..304 -> 20601)
];

fn collect_ambiguous_display_ids(
    display: &RdpsDisplayOverlay,
    skills: &mut FxHashSet<i64>,
    calcpoints: &mut FxHashSet<i64>,
) {
    for (&sk_id, mapping) in &display.skills {
        if mapping.kungfu_ids.len() > 1 {
            skills.insert(sk_id);
        }
    }
    for (&cp_id, mapping) in &display.calcpoints {
        if mapping.kungfu_ids.len() > 1 {
            calcpoints.insert(cp_id);
            if cp_id >= 100 {
                skills.insert(cp_id / 100);
            }
        }
    }
}

fn unique_school_for_kungfu_ids<'a>(
    kungfu_ids: &[i64],
    kf_to_base: &FxHashMap<i64, i64>,
    by_key: &'a FxHashMap<i64, SchoolPresentation>,
    placeholder_keys: &FxHashSet<i64>,
) -> Option<&'a SchoolPresentation> {
    let mut matched: Option<&'a SchoolPresentation> = None;
    for &kf_id in kungfu_ids {
        if placeholder_keys.contains(&kf_id) {
            return None;
        }
        let Some(&base_id) = kf_to_base.get(&kf_id) else {
            continue;
        };
        if placeholder_keys.contains(&base_id) {
            return None;
        }
        let Some(pres) = by_key.get(&base_id) else {
            continue;
        };
        match matched {
            None => matched = Some(pres),
            Some(prev) if prev.id == pres.id => {}
            Some(_) => return None,
        }
    }
    matched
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
    by_calcpoint: FxHashMap<i64, SchoolPresentation>,
    non_healer_channel_skills: FxHashSet<i64>,
    non_healer_channel_calcpoints: FxHashSet<i64>,
    display_20261225: Option<RdpsDisplayOverlay>,
}

impl OverlaySchoolsCatalog {
    fn is_healer_school_id(id: i64) -> bool {
        matches!(
            id,
            10301
                | 20304
                | 20602
                | 103010..=103015
                | 206020..=206025
                | 10301010..=10301042
                | 20602010..=20602032
        )
    }

    fn has_non_healer_kungfu(kungfu_ids: &[i64], kf_to_base: &FxHashMap<i64, i64>) -> bool {
        kungfu_ids.iter().any(|&kf_id| {
            let resolved = kf_to_base.get(&kf_id).copied().unwrap_or(kf_id);
            !Self::is_healer_school_id(resolved)
        })
    }

    fn is_excluded_heal_skill_id(id: i64) -> bool {
        matches!(
            id,
            10305999
                | 20301008..=20301021
                | 20301089..=20301098
                | 20301103
                | 20301105
                | 20302109
                | 20302120
                | 20305104
                | 20305106
                | 20602089..=20602098
        )
    }

    fn is_non_healer_skill(&self, skill_id: i64) -> bool {
        Self::is_excluded_heal_skill_id(skill_id)
            || self.non_healer_channel_skills.contains(&skill_id)
    }

    fn is_non_healer_calcpoint(&self, cp_id: i64) -> bool {
        self.non_healer_channel_calcpoints.contains(&cp_id)
            || (cp_id > 0 && self.is_non_healer_skill(cp_id / 100))
    }

    /// Returns `true` when `key` identifies a healer school (`明川药典` `10301`/`20304` or
    /// `千香引魂蛊` `20602`, including variant keys or exact Chinese school names).
    pub fn is_healer_school_key(key: &str) -> bool {
        let trimmed = key.trim();
        if matches!(
            trimmed,
            "10301" | "20304" | "20602" | "明川药典" | "千香引魂蛊"
        ) {
            return true;
        }
        trimmed
            .parse::<i64>()
            .is_ok_and(Self::is_healer_school_id)
    }

    fn load_internal(
        resources_dir: &Path,
        display_20261225: Option<RdpsDisplayOverlay>,
    ) -> Result<Self> {
        let path = resources_dir.join("config/overlay-schools.json");
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let parsed: OverlaySchoolsFile =
            serde_json::from_str(&raw).context("failed to parse overlay-schools.json")?;
        let total_entries = parsed.schools.len();
        let mut unique: BTreeMap<u32, SchoolPresentation> = BTreeMap::new();
        let mut by_key: FxHashMap<i64, SchoolPresentation> = FxHashMap::default();
        let mut placeholder_keys: FxHashSet<i64> = FxHashSet::default();
        for (k, entry) in parsed.schools {
            if entry.placeholder {
                placeholder_keys.insert(i64::from(entry.id));
                if let Ok(key_num) = k.parse::<i64>() {
                    placeholder_keys.insert(key_num);
                }
                continue;
            }
            let resolved_color = entry
                .color
                .as_deref()
                .and_then(parse_hex_rgb)
                .or_else(|| fallback_school_color_rgb(entry.id));
            let rgb = resolved_color.unwrap_or(DEFAULT_SCHOOL_COLOR_RGB);
            let pres = SchoolPresentation {
                id: entry.id,
                name: entry.name,
                color_rgb: rgb,
            };
            if resolved_color.is_some() {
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

        // Collect ambiguous shared skills/calcpoints from 20261225 display overlay (e.g. shared 横刀
        // skills like 20801010 and calcpoint prefix 20801001) so runtime remediation never forces
        // them into a single school.
        let mut ambiguous_skills: FxHashSet<i64> = FxHashSet::default();
        let mut ambiguous_calcpoints: FxHashSet<i64> = FxHashSet::default();
        if let Some(d) = display_20261225.as_ref() {
            collect_ambiguous_display_ids(d, &mut ambiguous_skills, &mut ambiguous_calcpoints);
        } else if let Ok(d) = RdpsDisplayOverlay::load(resources_dir) {
            collect_ambiguous_display_ids(&d, &mut ambiguous_skills, &mut ambiguous_calcpoints);
        }

        // Runtime remediation from `config/kungfu-attribute-channels.json` (best-effort if absent):
        // resolves unambiguous non-placeholder skills/calcpoints (e.g. 2038001 -> 10101 积矩九剑)
        // and records any skill/calcpoint carrying non-healer `kungfuIds` for `lookup_heal_school`.
        let mut by_calcpoint = FxHashMap::default();
        let mut non_healer_channel_skills = FxHashSet::default();
        let mut non_healer_channel_calcpoints = FxHashSet::default();
        let channels_path = resources_dir.join("config/kungfu-attribute-channels.json");
        if let Ok(channels_raw) = std::fs::read_to_string(&channels_path) {
            if let Ok(channels) = serde_json::from_str::<KungfuChannelsFile>(&channels_raw) {
                let mut kf_to_base: FxHashMap<i64, i64> = FxHashMap::default();
                for (kf_str, entry) in channels.by_kungfu {
                    if let Ok(kf_id) = kf_str.parse::<i64>() {
                        kf_to_base.insert(kf_id, entry.base_kungfu_id);
                    }
                }
                for (sk_str, entry) in channels.by_skill {
                    let Ok(sk_id) = sk_str.parse::<i64>() else {
                        continue;
                    };
                    if Self::has_non_healer_kungfu(&entry.kungfu_ids, &kf_to_base) {
                        non_healer_channel_skills.insert(sk_id);
                    }
                    if by_skill.contains_key(&sk_id) || ambiguous_skills.contains(&sk_id) {
                        continue;
                    }
                    if let Some(pres) = unique_school_for_kungfu_ids(
                        &entry.kungfu_ids,
                        &kf_to_base,
                        &by_key,
                        &placeholder_keys,
                    ) {
                        by_skill.insert(sk_id, pres.clone());
                    }
                }
                for (cp_str, entry) in channels.by_calcpoint {
                    let Ok(cp_id) = cp_str.parse::<i64>() else {
                        continue;
                    };
                    if Self::has_non_healer_kungfu(&entry.kungfu_ids, &kf_to_base) {
                        non_healer_channel_calcpoints.insert(cp_id);
                    }
                    if ambiguous_calcpoints.contains(&cp_id) {
                        continue;
                    }
                    if let Some(pres) = unique_school_for_kungfu_ids(
                        &entry.kungfu_ids,
                        &kf_to_base,
                        &by_key,
                        &placeholder_keys,
                    ) {
                        by_calcpoint.insert(cp_id, pres.clone());
                    }
                }
            }
        }

        for &(sk_id, school_key) in VERIFIED_SKILL_REMEDIATIONS {
            if !by_skill.contains_key(&sk_id) && !ambiguous_skills.contains(&sk_id) {
                if let Some(pres) = by_key.get(&school_key) {
                    by_skill.insert(sk_id, pres.clone());
                }
            }
        }

        Ok(Self {
            total_entries,
            colored_schools: unique.into_values().collect(),
            by_key,
            by_skill,
            by_calcpoint,
            non_healer_channel_skills,
            non_healer_channel_calcpoints,
            display_20261225,
        })
    }

    pub fn load(resources_dir: &Path) -> Result<Self> {
        Self::load_internal(resources_dir, None)
    }

    pub fn load_with_20261225_overlay(resources_dir: &Path) -> Result<Self> {
        let display = RdpsDisplayOverlay::load(resources_dir)?;
        Self::load_internal(resources_dir, Some(display))
    }

    /// Look up `SchoolPresentation` by numeric school key (including 2026-12-25 overlay keys)
    /// or exact Chinese display name.
    pub fn presentation_for_key(&self, key: &str) -> Option<SchoolPresentation> {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(num) = trimmed.parse::<i64>() {
            return self
                .by_key
                .get(&num)
                .or_else(|| self.display_20261225.as_ref().and_then(|d| d.kungfu.get(&num)))
                .cloned();
        }
        self.colored_schools
            .iter()
            .find(|s| s.name == trimmed)
            .cloned()
            .or_else(|| {
                self.display_20261225
                    .as_ref()
                    .and_then(|d| d.kungfu.values().find(|s| s.name == trimmed).cloned())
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
            if let Some(p) = self.by_calcpoint.get(&cp) {
                return Some(p);
            }
            if cp > 0 {
                if let Some(p) = self.by_skill.get(&(cp / 100)) {
                    return Some(p);
                }
            }
        }
        None
    }

    /// Resolve a healer school (`明川药典` `10301`/`20304` or `千香引魂蛊` `20602`) from a skill
    /// or calcpoint ID. Non-healer and shared multi-school fan/umbrella skills always return `None`.
    pub fn lookup_heal_school(
        &self,
        raw_skill_id: Option<i64>,
        raw_calcpoint_id: Option<i64>,
    ) -> Option<SchoolPresentation> {
        if raw_skill_id.is_some_and(|sk| self.is_non_healer_skill(sk))
            || raw_calcpoint_id.is_some_and(|cp| self.is_non_healer_calcpoint(cp))
        {
            return None;
        }
        if let Some(pres) = self.lookup_skill(raw_skill_id, raw_calcpoint_id) {
            return Self::is_healer_school_id(pres.id as i64).then(|| pres.clone());
        }
        // Verified healer-only prefix fallback for unmapped heal sub-skills (strictly excludes
        // shared fan/umbrella combat/finisher slots such as 20301001..021, 20301089..099,
        // 20301103..106, and 20602089..099).
        let candidates = [
            raw_skill_id,
            raw_calcpoint_id.filter(|&cp| cp > 0).map(|cp| cp / 100),
        ];
        for cand in candidates.into_iter().flatten() {
            let school_key = match cand {
                20301050..=20301088
                | 20301100..=20301102
                | 20301107..=20301299
                | 20304000..=20304999 => Some(10301),
                20602050..=20602088 | 20602100..=20602299 => Some(20602),
                _ => None,
            };
            if let Some(key) = school_key {
                if let Some(pres) = self.by_key.get(&key) {
                    return Some(pres.clone());
                }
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
    fn overlay_schools_catalog_remediation_colors_and_heal_schools() {
        let dir = resolve_resources_dir().expect("resources dir");
        let schools = OverlaySchoolsCatalog::load_with_20261225_overlay(&dir)
            .expect("load overlay-schools with 20261225 overlay");
        let hd_sha = Some(RDPS_20261225_MANIFEST_SHA256);

        // 1. Dangling school ID 10003 remediated via kungfu-attribute-channels.json -> 无名剑法 (10102)
        for sk in [20201006, 20201201, 20201202, 20201203] {
            let p = schools
                .lookup_skill(Some(sk), None)
                .unwrap_or_else(|| panic!("skill {sk} should resolve to 无名剑法"));
            assert_eq!(p.id, 10102);
            assert_eq!(p.name, "无名剑法");
            assert_eq!(p.color_rgb, 0x8fc7ee);
            let p_hd = schools
                .lookup_skill_for_game_data(hd_sha, Some(sk), None, None)
                .expect("20201006 family should also resolve under 20261225");
            assert_eq!(p_hd.id, 10102);
        }

        // 2. Missing weapon skills remediated
        let spear = schools
            .lookup_skill(Some(20101101), Some(2010110101))
            .expect("20101101 should resolve to 九曲惊神枪");
        assert_eq!(spear.id, 10201);
        assert_eq!(spear.name, "九曲惊神枪");

        for sk in [20201108, 20201109, 20201111, 20201112] {
            let p = schools
                .lookup_skill(Some(sk), None)
                .unwrap_or_else(|| panic!("skill {sk} should resolve to 无名剑法"));
            assert_eq!(p.id, 10102);
            assert_eq!(p.name, "无名剑法");
        }

        for sk in [20503002, 20503003] {
            let p = schools
                .lookup_skill(Some(sk), None)
                .unwrap_or_else(|| panic!("skill {sk} should resolve to 断水双诀"));
            assert_eq!(p.id, 20503);
            assert_eq!(p.name, "断水双诀");
            assert_ne!(p.color_rgb, DEFAULT_SCHOOL_COLOR_RGB);
        }

        // 3. Exclusive placeholder-mapped skills remediated
        let fist_20901 = schools
            .lookup_skill(Some(20901005), Some(2090112001))
            .expect("20901005 should resolve to 天志垂象");
        assert_eq!(fist_20901.id, 20901);
        assert_eq!(fist_20901.name, "天志垂象");

        let fist_20901_b = schools
            .lookup_skill(Some(209010041), None)
            .expect("209010041 should resolve to 天志垂象");
        assert_eq!(fist_20901_b.id, 20901);

        let fist_20902 = schools
            .lookup_skill(Some(209020061), Some(2090200602))
            .expect("209020061 should resolve to 悬身拳法");
        assert_eq!(fist_20902.id, 20902);
        assert_eq!(fist_20902.name, "悬身拳法");
        assert_ne!(fist_20902.color_rgb, DEFAULT_SCHOOL_COLOR_RGB);

        let umbrella_20601 = schools
            .lookup_skill(Some(20601005), Some(2060100501))
            .expect("20601005 should resolve to 九重春色");
        assert_eq!(umbrella_20601.id, 20601);
        assert_eq!(umbrella_20601.name, "九重春色");

        // Shared umbrella basic attack stays None unless calcpoint disambiguates
        assert_eq!(schools.lookup_skill(Some(20601001), Some(2060100101)), None);
        let umbrella_cp = schools
            .lookup_skill(Some(20601001), Some(2060111201))
            .expect("20601001 with 2060111201 calcpoint resolves via cp/100 to 九重春色");
        assert_eq!(umbrella_cp.id, 20601);

        // Unambiguous calcpoint from kungfu-attribute-channels.json resolves even when rawSkillId <= 0
        let bleed_cp = schools
            .lookup_skill(Some(-1), Some(2038001))
            .expect("calcpoint 2038001 should resolve to 积矩九剑");
        assert_eq!(bleed_cp.id, 10101);
        assert_eq!(bleed_cp.name, "积矩九剑");

        // Shared 横刀 20801010 remains None (never falsely forced to 20801)
        assert_eq!(schools.lookup_skill(Some(20801010), None), None);

        // 4. Distinct non-gray colors for 20902 (悬身拳法) & 20503 (断水双诀) and presentation_for_key
        let p_20902 = schools
            .presentation_for_key("20902")
            .expect("presentation for 20902");
        assert_eq!(p_20902.name, "悬身拳法");
        assert_ne!(p_20902.color_rgb, DEFAULT_SCHOOL_COLOR_RGB);

        let p_20503 = schools
            .presentation_for_key("20503")
            .expect("presentation for 20503");
        assert_eq!(p_20503.name, "断水双诀");
        assert_ne!(p_20503.color_rgb, DEFAULT_SCHOOL_COLOR_RGB);
        assert_ne!(p_20902.color_rgb, p_20503.color_rgb);

        let p_20802 = schools
            .presentation_for_key("20802")
            .expect("presentation for 20261225 overlay key 20802");
        assert_eq!(p_20802.name, "苍江忽渺");

        // 5. Healer school keys & lookup_heal_school
        assert!(OverlaySchoolsCatalog::is_healer_school_key("10301"));
        assert!(OverlaySchoolsCatalog::is_healer_school_key("20304"));
        assert!(OverlaySchoolsCatalog::is_healer_school_key("20602"));
        assert!(OverlaySchoolsCatalog::is_healer_school_key("明川药典"));
        assert!(OverlaySchoolsCatalog::is_healer_school_key("千香引魂蛊"));
        assert!(!OverlaySchoolsCatalog::is_healer_school_key("10101"));
        assert!(!OverlaySchoolsCatalog::is_healer_school_key("10302"));
        assert!(!OverlaySchoolsCatalog::is_healer_school_key("20601"));

        for sk in [20301126, 20301055, 20301120, 20301101, 20301123] {
            let heal = schools
                .lookup_heal_school(Some(sk), None)
                .unwrap_or_else(|| panic!("heal skill {sk} should resolve to 明川药典"));
            assert_eq!(heal.id, 10301);
            assert_eq!(heal.name, "明川药典");
        }
        // Unlisted 明川药典 heal sub-skill resolves via verified heal prefix fallback
        let heal_prefix = schools
            .lookup_heal_school(Some(20301129), None)
            .expect("unlisted 20301129 heal skill should resolve to 明川药典");
        assert_eq!(heal_prefix.id, 10301);

        let heal_umbrella = schools
            .lookup_heal_school(Some(20602103), Some(2060210301))
            .expect("20602103 should resolve to 千香引魂蛊");
        assert_eq!(heal_umbrella.id, 20602);
        assert_eq!(heal_umbrella.name, "千香引魂蛊");

        // Non-healer fan & DPS skills must return None from lookup_heal_school
        assert_eq!(schools.lookup_heal_school(Some(20301001), None), None);
        assert_eq!(schools.lookup_heal_school(Some(20301106), None), None);
        assert_eq!(schools.lookup_heal_school(Some(20201006), None), None);
        assert_eq!(schools.lookup_heal_school(Some(20601005), None), None);
    }

    #[test]
    fn monitor_buff_catalog_includes_overlay_buffs_xueji_1870156() {
        let dir = resolve_resources_dir().expect("resources dir");
        let base = MonitorBuffCatalog::load(&dir).expect("load base catalog");
        let hd =
            MonitorBuffCatalog::load_with_20261225_overlay(&dir).expect("load 20261225 catalog");

        for cat in [&base, &hd] {
            assert_eq!(cat.name_of(1870156), Some("血祭"));
            let id_hits = cat.search("1870156", 10);
            assert!(
                id_hits
                    .iter()
                    .any(|e| e.display_name == "血祭" && e.ids.contains(&1870156)),
                "expected 1870156 search to match folded 血祭 group"
            );
            let xueji = cat
                .search("血祭", 10)
                .into_iter()
                .find(|e| e.display_name == "血祭")
                .expect("folded 血祭 group");
            assert!(xueji.ids.contains(&1870156));
            assert!(xueji.ids.contains(&1002093));
        }
    }

    #[test]
    fn overlay_schools_placeholder_and_ambiguous_skills_return_none() {
        let dir = resolve_resources_dir().expect("resources dir");
        let legacy = OverlaySchoolsCatalog::load(&dir).expect("load legacy overlay-schools");
        let schools = OverlaySchoolsCatalog::load_with_20261225_overlay(&dir)
            .expect("load overlay-schools with 20261225 overlay");
        let hd_sha = Some(RDPS_20261225_MANIFEST_SHA256);

        let shared_placeholder_skills = [
            20500999, 20700101, 20700102, 20800999, 20900999, 21000999, 20801001, 20801002,
            20801003, 20801004, 20801005, 20801006, 20801007, 20801008, 20801009,
        ];
        for sk in shared_placeholder_skills {
            assert_eq!(
                legacy.lookup_skill(Some(sk), None),
                None,
                "legacy lookup_skill({sk}) must not force placeholder skill into one school"
            );
            assert_eq!(
                schools.lookup_skill(Some(sk), None),
                None,
                "lookup_skill({sk}) must not force placeholder skill into one school"
            );
            assert_eq!(
                schools.lookup_skill_for_game_data(hd_sha, Some(sk), None, None),
                None,
                "20261225 lookup_skill_for_game_data({sk}) must remain None without current_kungfu"
            );
        }

        // Ambiguous calcpoints 2080100111/2080100112 ([20801, 20802]) disambiguate via current_kungfu
        assert_eq!(
            schools.lookup_skill_for_game_data(hd_sha, Some(20801001), Some(2080100111), None),
            None
        );
        let cangjiang = schools
            .lookup_skill_for_game_data(hd_sha, Some(20801001), Some(2080100111), Some(20802))
            .expect("20801001/2080100111 with current_kungfu 20802 should resolve to 苍江忽渺");
        assert_eq!(cangjiang.id, 20802);
        assert_eq!(cangjiang.name, "苍江忽渺");

        let zhanxue = schools
            .lookup_skill_for_game_data(hd_sha, Some(20801001), Some(2080100112), Some(20801))
            .expect("20801001/2080100112 with current_kungfu 20801 should resolve to 斩雪刀法");
        assert_eq!(zhanxue.id, 20801);
        assert_eq!(zhanxue.name, "斩雪刀法");
    }

    #[test]
    fn lookup_heal_school_excludes_shared_fan_umbrella_skills() {
        let dir = resolve_resources_dir().expect("resources dir");
        let schools = OverlaySchoolsCatalog::load_with_20261225_overlay(&dir)
            .expect("load overlay-schools with 20261225 overlay");

        let shared_non_healer_ids = [
            10305999, 20301008, 20301009, 20301010, 20301011, 20301013, 20301014, 20301017,
            20301019, 20301020, 20301021, 20301089, 20301090, 20301096, 20301098, 20301099,
            20301103, 20301104, 20301105, 20301106, 20302109, 20302120, 20305104, 20305106,
            20602089, 20602095, 20602098, 20602099,
        ];
        for sk in shared_non_healer_ids {
            assert_eq!(
                schools.lookup_heal_school(Some(sk), None),
                None,
                "shared fan/umbrella skill {sk} must return None from lookup_heal_school"
            );
            assert_eq!(
                schools.lookup_heal_school(None, Some(sk * 100 + 1)),
                None,
                "calcpoint under shared fan/umbrella skill {sk} must return None from lookup_heal_school"
            );
        }

        // True 明川药典 (10301 / 20304) and 千香引魂蛊 (20602) heal skills still resolve cleanly
        for sk in [
            20301051, 20301055, 20301088, 20301101, 20301102, 20301107, 20301120, 20301123,
            20301124, 20301126, 20301129, 20301252,
        ] {
            let heal = schools
                .lookup_heal_school(Some(sk), None)
                .unwrap_or_else(|| panic!("true heal skill {sk} should resolve to 明川药典"));
            assert_eq!(heal.id, 10301);
            assert_eq!(heal.name, "明川药典");
        }
        for sk in [20304001, 20304055, 20304126] {
            let heal = schools
                .lookup_heal_school(Some(sk), None)
                .unwrap_or_else(|| panic!("true heal variant {sk} should resolve to 明川药典"));
            assert_eq!(heal.id, 20304);
            assert_eq!(heal.name, "明川药典");
        }
        let heal_20304_fallback = schools
            .lookup_heal_school(Some(20304199), None)
            .expect("unlisted 20304199 should fall back to 明川药典");
        assert_eq!(heal_20304_fallback.id, 10301);

        for sk in [20602050, 20602088, 20602101, 20602103, 20602133, 20602201, 20602250] {
            let heal = schools
                .lookup_heal_school(Some(sk), None)
                .unwrap_or_else(|| panic!("true heal umbrella skill {sk} should resolve to 千香引魂蛊"));
            assert_eq!(heal.id, 20602);
            assert_eq!(heal.name, "千香引魂蛊");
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
