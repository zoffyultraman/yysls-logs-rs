//! Immutable domain policy bundle loaded and SHA-256-verified from `resources/config/` and `resources/evidence/`.

use anyhow::{Context, Result, bail};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::RwLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use yysls_proto::streams::EncounterIdentityContext;
use yysls_types::ActorId;

#[derive(Debug, Clone, Deserialize)]
pub struct AttributionBaselinesFile {
    #[serde(rename = "activeProfileId")]
    pub active_profile_id: String,
    pub profiles: BTreeMap<String, BaselineProfile>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BaselineProfile {
    pub label: String,
    #[serde(rename = "physicalPenetration")]
    pub physical_penetration: f64,
    #[serde(rename = "attributePenetration")]
    pub attribute_penetration: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DamageCompositionFile {
    pub id: String,
    #[serde(rename = "byLiupai")]
    pub by_liupai: BTreeMap<String, DamageCompositionRow>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DamageCompositionRow {
    #[serde(rename = "liupaiName")]
    pub liupai_name: String,
    pub physical: f64,
    pub attribute: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AttackWeightsFile {
    pub id: String,
    #[serde(rename = "byLiupai")]
    pub by_liupai: BTreeMap<String, AttackWeightRow>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AttackWeightRow {
    #[serde(rename = "liupaiName")]
    pub liupai_name: String,
    pub physical: f64,
    pub attribute: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GameDataProfilesFile {
    #[serde(rename = "versionedRuleIds")]
    pub versioned_rule_ids: Vec<String>,
    pub profiles: BTreeMap<String, GameDataProfileEntry>,
    #[serde(rename = "calcpointClasses", default)]
    pub calcpoint_classes: BTreeMap<String, CalcpointClassVersion>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GameDataProfileEntry {
    pub id: String,
    #[serde(rename = "ruleOverrides")]
    pub rule_overrides: BTreeMap<String, GameDataRuleOverride>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GameDataRuleOverride {
    #[serde(rename = "defensePerStack")]
    pub defense_per_stack: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CalcpointClassVersion {
    pub preset: usize,
    #[serde(rename = "byManifest")]
    pub by_manifest: BTreeMap<String, i64>,
}

/// 3-state immutable game-data identity matching upstream `game-data-version.cjs`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum GameDataIdentity {
    #[default]
    LegacyUnversioned,
    ExplicitUnknown,
    Manifest(String),
}

impl GameDataIdentity {
    pub fn from_live_manifest(sha: Option<String>) -> Self {
        match sha {
            Some(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    Self::ExplicitUnknown
                } else {
                    Self::Manifest(trimmed.to_string())
                }
            }
            None => Self::ExplicitUnknown,
        }
    }

    pub fn from_optional_legacy(sha: Option<String>) -> Self {
        match sha {
            Some(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    Self::LegacyUnversioned
                } else {
                    Self::Manifest(trimmed.to_string())
                }
            }
            None => Self::LegacyUnversioned,
        }
    }

    pub fn from_manifest_json(game_data: Option<&serde_json::Value>) -> Self {
        let Some(val) = game_data else {
            return Self::LegacyUnversioned;
        };
        match val
            .as_object()
            .and_then(|obj| obj.get("manifestSha256"))
            .and_then(|v| v.as_str())
            .map(str::trim)
        {
            Some(s) if !s.is_empty() => Self::Manifest(s.to_string()),
            _ => Self::ExplicitUnknown,
        }
    }

    pub fn as_manifest_sha256(&self) -> Option<&str> {
        match self {
            Self::Manifest(sha) => Some(sha.as_str()),
            Self::LegacyUnversioned | Self::ExplicitUnknown => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct KungfuChannelsFile {
    #[serde(rename = "byLiupai")]
    pub by_liupai: BTreeMap<String, LiupaiInfo>,
    #[serde(rename = "byKungfu")]
    pub by_kungfu: BTreeMap<String, KungfuChannelRow>,
    #[serde(rename = "bySkill", default)]
    pub by_skill: BTreeMap<String, KungfuIdList>,
    #[serde(rename = "byCalcpoint", default)]
    pub by_calcpoint: BTreeMap<String, KungfuIdList>,
    #[serde(rename = "placeholderKungfuIds", default)]
    pub placeholder_kungfu_ids: Vec<i64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct LiupaiInfo {
    #[serde(rename = "liupaiId")]
    pub liupai_id: u16,
    #[serde(rename = "liupaiName")]
    pub liupai_name: String,
    pub channel: String,
    #[serde(rename = "attributeName")]
    pub attribute_name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KungfuChannelRow {
    #[serde(rename = "liupaiId")]
    pub liupai_id: u16,
    pub channel: String,
    #[serde(rename = "attributeName")]
    pub attribute_name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KungfuIdList {
    #[serde(rename = "kungfuIds")]
    pub kungfu_ids: Vec<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AttributePenetrationSpec {
    pub channel: String,
    pub points: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SharedRule {
    pub name: String,
    pub holder: String,
    pub family: String,
    pub pool: Option<String>,
    #[serde(default)]
    pub rate: f64,
    #[serde(rename = "dotRatePerStack")]
    pub dot_rate_per_stack: Option<f64>,
    #[serde(rename = "dotConditionalRatePerStack")]
    pub dot_conditional_rate_per_stack: Option<f64>,
    #[serde(rename = "specialCalcpointId")]
    pub special_calcpoint_id: Option<i64>,
    #[serde(rename = "specialRatePerStack")]
    pub special_rate_per_stack: Option<f64>,
    #[serde(rename = "conditionalRate")]
    pub conditional_rate: Option<f64>,
    #[serde(default)]
    pub kungfu: Vec<i64>,
    #[serde(rename = "conditionalSchoolIds", default)]
    pub conditional_school_ids: Vec<u16>,
    #[serde(rename = "maxStacks")]
    pub max_stacks: Option<i64>,
    pub levels: Option<Vec<i64>>,
    #[serde(default)]
    pub priority: f64,
    #[serde(rename = "providerOnly", default)]
    pub provider_only: bool,
    #[serde(rename = "requiresWeak", default)]
    pub requires_weak: bool,
    #[serde(rename = "requiresNormalDamage", default)]
    pub requires_normal_damage: bool,
    #[serde(rename = "requiresResourceSuccess", default)]
    pub requires_resource_success: bool,
    #[serde(rename = "resourceChangeResource")]
    pub resource_change_resource: Option<i64>,
    #[serde(rename = "replacesPersonalBaseline", default)]
    pub replaces_personal_baseline: bool,
    #[serde(rename = "creditProviderId")]
    pub credit_provider_id: Option<String>,
    #[serde(rename = "resistancePerStack")]
    pub resistance_per_stack: Option<f64>,
    #[serde(rename = "fullStackResistance")]
    pub full_stack_resistance: Option<f64>,
    #[serde(rename = "defensePerStack")]
    pub defense_per_stack: Option<f64>,
    #[serde(rename = "attributeResistanceReduction")]
    pub attribute_resistance_reduction: Option<f64>,
    #[serde(rename = "attributePenetration")]
    pub attribute_penetration: Option<AttributePenetrationSpec>,
    #[serde(rename = "attackChannels", default)]
    pub attack_channels: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MechanicProviderConfig {
    pub name: String,
    #[serde(rename = "ruleIds")]
    pub rule_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FixedEncounterSchoolConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(rename = "unknownHpDamageType")]
    pub unknown_hp_damage_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PinnedSubConfig {
    pub file: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RdpsPolicyFile {
    pub id: String,
    pub enabled: bool,
    pub label: String,
    #[serde(rename = "defenseDamageGainPerPoint")]
    pub defense_damage_gain_per_point: f64,
    #[serde(rename = "allocationPolicy")]
    pub allocation_policy: String,
    #[serde(rename = "fixedEncounterSchool", default)]
    pub fixed_encounter_school: FixedEncounterSchoolConfig,
    #[serde(rename = "mechanicProviders", default)]
    pub mechanic_providers: BTreeMap<String, MechanicProviderConfig>,
    pub rules: BTreeMap<String, SharedRule>,
    #[serde(rename = "damageComposition")]
    pub damage_composition: PinnedSubConfig,
    #[serde(rename = "attackSourceWeights")]
    pub attack_source_weights: PinnedSubConfig,
    #[serde(rename = "gameDataProfiles")]
    pub game_data_profiles: PinnedSubConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScopedCatalogFile {
    pub entries: Vec<ScopedCatalogEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScopedCatalogEntry {
    #[serde(rename = "bossName")]
    pub boss_name: String,
    #[serde(rename = "dungeonName", default)]
    pub dungeon_name: Option<String>,
    #[serde(rename = "nameSource")]
    pub name_source: String,
    #[serde(rename = "match")]
    pub matcher: ScopedMatchTuple,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScopedMatchTuple {
    #[serde(rename = "dungeonSid")]
    pub dungeon_sid: i64,
    #[serde(rename = "dungeonGameId")]
    pub dungeon_game_id: i64,
    #[serde(rename = "statisticNpcNo")]
    pub statistic_npc_no: i64,
    #[serde(rename = "npcTemplateNo")]
    pub npc_template_no: i64,
    #[serde(rename = "customValueId")]
    pub custom_value_id: Option<i64>,
    #[serde(rename = "serialId")]
    pub serial_id: i64,
    #[serde(rename = "dungeonSerialId")]
    pub dungeon_serial_id: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EncounterDifficultyInfo {
    pub mode: String,
    #[serde(default)]
    pub variant: Option<String>,
    pub basis: String,
    #[serde(rename = "buffNo", default, skip_serializing_if = "Option::is_none")]
    pub buff_no: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EncounterDisplayEntry {
    #[serde(rename = "bossName")]
    pub boss_name: String,
    #[serde(rename = "match")]
    pub matcher: ScopedMatchTuple,
    #[serde(default)]
    pub difficulty: Option<EncounterDifficultyInfo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EncounterDisplayProfile {
    #[serde(rename = "schemaProfileIds")]
    pub schema_profile_ids: Vec<String>,
    pub entries: Vec<EncounterDisplayEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SplitHpFakeTuple {
    #[serde(rename = "npcTemplateNo")]
    pub npc_template_no: i64,
    #[serde(rename = "customValueId")]
    pub custom_value_id: Option<i64>,
    #[serde(rename = "serialId")]
    pub serial_id: i64,
    #[serde(rename = "dungeonSerialId")]
    pub dungeon_serial_id: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SplitHpRule {
    #[serde(rename = "dungeonSid")]
    pub dungeon_sid: i64,
    #[serde(rename = "dungeonGameId")]
    pub dungeon_game_id: i64,
    #[serde(rename = "statisticNpcNo")]
    pub statistic_npc_no: i64,
    pub fake: SplitHpFakeTuple,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EncounterDisplayNamesFile {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub profiles: BTreeMap<String, EncounterDisplayProfile>,
    #[serde(rename = "splitHp", default)]
    pub split_hp: Vec<SplitHpRule>,
}

#[derive(Debug, Clone)]
pub struct ResolvedBossIdentity {
    pub boss_name: String,
    pub dungeon_name: Option<String>,
    pub boss_actor_hash: ActorId,
    pub display_only: bool,
    pub difficulty: Option<EncounterDifficultyInfo>,
}

pub fn format_difficulty_name(name: &str, mode: &str) -> String {
    let base = if name.trim().is_empty() {
        "未命名首领"
    } else {
        name
    };
    let stripped = strip_difficulty_suffix(base);
    if mode == "challenge" {
        format!("{stripped}（挑战模式）")
    } else {
        format!("{stripped}（普通模式）")
    }
}

/// Live overlay display title preserving race-challenge (`挑战竞速`) & race-basic (`普通竞速`)
/// variants from `encounter-display-names.json`.
pub fn format_difficulty_label(name: &str, mode: &str, variant: Option<&str>) -> String {
    let base = if name.trim().is_empty() {
        "未命名首领"
    } else {
        name
    };
    let stripped = strip_difficulty_suffix(base);
    match variant {
        Some("race-challenge") => format!("{stripped}（挑战竞速）"),
        Some("race-basic") => {
            if mode == "challenge" {
                format!("{stripped}（挑战竞速）")
            } else {
                format!("{stripped}（普通竞速）")
            }
        }
        _ => {
            if mode == "challenge" {
                format!("{stripped}（挑战模式）")
            } else {
                format!("{stripped}（普通模式）")
            }
        }
    }
}

fn strip_difficulty_suffix(name: &str) -> &str {
    name.strip_suffix("（普通模式）")
        .or_else(|| name.strip_suffix("（挑战模式）"))
        .or_else(|| name.strip_suffix("（普通竞速）"))
        .or_else(|| name.strip_suffix("（挑战竞速）"))
        .unwrap_or(name)
}

#[derive(Debug, Clone, Deserialize)]
pub struct PersonalBuffBaselinesRaw {
    #[serde(rename = "combatMode", default)]
    pub combat_mode: Option<String>,
    #[serde(rename = "hitConditions", default)]
    pub hit_conditions: Option<HitConditionsRaw>,
    pub rules: BTreeMap<String, serde_json::Value>,
    pub calcpoints: BTreeMap<String, serde_json::Value>,
    #[serde(rename = "skillClasses", default)]
    pub skill_classes: BTreeMap<String, i64>,
    #[serde(rename = "schemaProfiles", default)]
    pub schema_profiles: BTreeMap<String, serde_json::Value>,
    #[serde(rename = "versionedRuleIds", default)]
    pub versioned_rule_ids: Vec<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HitConditionsRaw {
    #[serde(rename = "archerWeakpointFlags", default)]
    pub archer_weakpoint_flags: Vec<u64>,
}

/// Complete verified domain policy context shared across live rDPS & offline preparsing.
pub struct DomainContext {
    pub policy: RdpsPolicyFile,
    pub policy_sha256: String,
    pub rules_by_id: FxHashMap<u32, SharedRule>,
    pub challenge_buff_ids: FxHashSet<u32>,
    pub active_baseline: BaselineProfile,
    pub damage_composition: FxHashMap<u16, DamageCompositionRow>,
    pub damage_composition_id: String,
    pub attack_weights: FxHashMap<u16, AttackWeightRow>,
    pub attack_weights_id: String,
    pub game_data: GameDataProfilesFile,
    pub kungfu_channels: KungfuChannelsFile,
    pub liupai_by_id: FxHashMap<u16, LiupaiInfo>,
    pub personal_buffs: PersonalBuffBaselinesRaw,
    pub personal_buff_ids: FxHashSet<u32>,
    pub context_buff_ids: FxHashSet<u32>,
    pub absence_buff_ids: FxHashSet<u32>,
    pub own_absence_buff_ids: FxHashSet<u32>,
    pub source_bound_stack_ids: FxHashSet<u32>,
    pub versioned_calcpoints: FxHashSet<String>,
    pub scoped_catalog: ScopedCatalogFile,
    pub display_names: EncounterDisplayNamesFile,
    pub validated_presets: FxHashSet<usize>,
    pub schema_profile_counts: BTreeMap<String, usize>,
    pub schema_presets_by_game_data: BTreeMap<String, FxHashSet<usize>>,
    verified_remote_presets: RwLock<FxHashSet<usize>>,
    verified_remote_presets_by_game_data: RwLock<BTreeMap<String, FxHashSet<usize>>>,
    local_runtime_preset: AtomicUsize,
}

impl DomainContext {
    pub fn load(resources_dir: &Path) -> Result<Self> {
        let read_checked = |rel: &str, expected_sha: Option<&str>| -> Result<(Vec<u8>, String)> {
            let p = resources_dir.join(rel);
            let bytes = std::fs::read(&p).with_context(|| format!("missing {}", p.display()))?;
            let actual = hex::encode(Sha256::digest(&bytes));
            if let Some(exp) = expected_sha {
                if actual != exp {
                    bail!("SHA-256 mismatch for {rel}: expected {exp}, got {actual}");
                }
            }
            Ok((bytes, actual))
        };

        let (policy_bytes, policy_sha256) = read_checked("config/rdps-simple-v1.json", None)?;
        let policy: RdpsPolicyFile = serde_json::from_slice(&policy_bytes)?;

        let (comp_bytes, _) = read_checked(
            &policy.damage_composition.file,
            Some(&policy.damage_composition.sha256),
        )?;
        let comp_file: DamageCompositionFile = serde_json::from_slice(&comp_bytes)?;

        let (atk_bytes, _) = read_checked(
            &policy.attack_source_weights.file,
            Some(&policy.attack_source_weights.sha256),
        )?;
        let atk_file: AttackWeightsFile = serde_json::from_slice(&atk_bytes)?;

        let (gd_bytes, _) = read_checked(
            &policy.game_data_profiles.file,
            Some(&policy.game_data_profiles.sha256),
        )?;
        let game_data: GameDataProfilesFile = serde_json::from_slice(&gd_bytes)?;

        let (base_bytes, _) = read_checked("config/attribution-baselines.json", None)?;
        let baselines: AttributionBaselinesFile = serde_json::from_slice(&base_bytes)?;
        let active_baseline = baselines
            .profiles
            .get(&baselines.active_profile_id)
            .cloned()
            .context("missing active baseline profile")?;

        let (kf_bytes, _) = read_checked("config/kungfu-attribute-channels.json", None)?;
        let kungfu_channels: KungfuChannelsFile = serde_json::from_slice(&kf_bytes)?;

        let (pb_bytes, _) = read_checked("config/personal-buff-baselines.json", None)?;
        let personal_buffs: PersonalBuffBaselinesRaw = serde_json::from_slice(&pb_bytes)?;

        let (sc_bytes, _) = read_checked("evidence/p1/encounter-retest/scoped-catalog.json", None)?;
        let scoped_catalog: ScopedCatalogFile = serde_json::from_slice(&sc_bytes)?;

        let (dn_bytes, _) = read_checked("config/encounter-display-names.json", None)?;
        let display_names: EncounterDisplayNamesFile = serde_json::from_slice(&dn_bytes)?;

        let (sp_bytes, _) = read_checked("config/schema-profiles.json", None)?;
        let sp_val: serde_json::Value = serde_json::from_slice(&sp_bytes)?;
        let mut validated_presets = FxHashSet::default();
        let mut schema_profile_counts = BTreeMap::new();
        if let Some(obj) = sp_val.get("profiles").and_then(|v| v.as_object()) {
            for (prof_id, p) in obj {
                if let Some(c) = p.get("count").and_then(|v| v.as_u64()) {
                    validated_presets.insert(c as usize);
                    schema_profile_counts.insert(prof_id.clone(), c as usize);
                }
            }
        }
        let mut schema_presets_by_game_data: BTreeMap<String, FxHashSet<usize>> = BTreeMap::new();
        if let Some(by_gd) = sp_val.get("byGameDataSha256").and_then(|v| v.as_object()) {
            for (sha, mapping) in by_gd {
                let mut set = FxHashSet::default();
                if let Some(m) = mapping.as_object() {
                    for id_val in m.values() {
                        if let Some(id_str) = id_val.as_str() {
                            if let Some(&cnt) = schema_profile_counts.get(id_str) {
                                set.insert(cnt);
                            }
                        }
                    }
                }
                schema_presets_by_game_data.insert(sha.clone(), set);
            }
        }

        let mut rules_by_id = FxHashMap::default();
        let mut challenge_buff_ids = FxHashSet::default();
        for (k, r) in &policy.rules {
            if let Ok(id) = k.parse::<u32>() {
                if r.family == "xueji" {
                    challenge_buff_ids.insert(id);
                }
                rules_by_id.insert(id, r.clone());
            }
        }

        let mut damage_composition = FxHashMap::default();
        for (k, v) in comp_file.by_liupai {
            if let Ok(id) = k.parse::<u16>() {
                damage_composition.insert(id, v);
            }
        }

        let mut attack_weights = FxHashMap::default();
        for (k, v) in atk_file.by_liupai {
            if let Ok(id) = k.parse::<u16>() {
                attack_weights.insert(id, v);
            }
        }

        let mut liupai_by_id = FxHashMap::default();
        for (k, v) in &kungfu_channels.by_liupai {
            if let Ok(id) = k.parse::<u16>() {
                liupai_by_id.insert(id, v.clone());
            }
        }

        let mut personal_buff_ids = FxHashSet::default();
        let mut context_buff_ids = FxHashSet::default();
        let mut absence_buff_ids = FxHashSet::default();
        let mut own_absence_buff_ids = FxHashSet::default();
        let mut source_bound_stack_ids = FxHashSet::default();

        for (k, rule_val) in &personal_buffs.rules {
            if let Ok(id) = k.parse::<u32>() {
                personal_buff_ids.insert(id);
                let sb = rule_val.get("sourceBound").and_then(|v| v.as_bool()) == Some(true);
                let ms = rule_val.get("maxStacks").and_then(|v| v.as_i64()).unwrap_or(1);
                if sb && ms > 1 {
                    source_bound_stack_ids.insert(id);
                }
            }
            collect_rule_context_ids(
                rule_val,
                &mut context_buff_ids,
                &mut absence_buff_ids,
                &mut own_absence_buff_ids,
            );
        }

        let mut versioned_calcpoints = FxHashSet::default();
        for prof in personal_buffs.schema_profiles.values() {
            if let Some(overrides) = prof.get("ruleOverrides").and_then(|v| v.as_object()) {
                for rule_val in overrides.values() {
                    collect_rule_context_ids(
                        rule_val,
                        &mut context_buff_ids,
                        &mut absence_buff_ids,
                        &mut own_absence_buff_ids,
                    );
                }
            }
            if let Some(cp_ov) = prof.get("calcpointOverrides").and_then(|v| v.as_object()) {
                for cp_id in cp_ov.keys() {
                    versioned_calcpoints.insert(cp_id.clone());
                }
            }
        }

        Ok(Self {
            policy,
            policy_sha256,
            rules_by_id,
            challenge_buff_ids,
            active_baseline,
            damage_composition,
            damage_composition_id: comp_file.id,
            attack_weights,
            attack_weights_id: atk_file.id,
            game_data,
            kungfu_channels,
            liupai_by_id,
            personal_buffs,
            personal_buff_ids,
            context_buff_ids,
            absence_buff_ids,
            own_absence_buff_ids,
            source_bound_stack_ids,
            versioned_calcpoints,
            scoped_catalog,
            display_names,
            validated_presets,
            schema_profile_counts,
            schema_presets_by_game_data,
            verified_remote_presets: RwLock::new(FxHashSet::default()),
            verified_remote_presets_by_game_data: RwLock::new(BTreeMap::new()),
            local_runtime_preset: AtomicUsize::new(0),
        })
    }

    /// True if `preset` is recognized either from built-in `schema-profiles.json`,
    /// an Ed25519-verified remote decoder profile, or the active local-runtime schema.
    pub fn is_preset_validated(&self, preset: usize) -> bool {
        if preset == 0 {
            return false;
        }
        if self.validated_presets.contains(&preset) {
            return true;
        }
        if self.local_runtime_preset.load(Ordering::Acquire) == preset {
            return true;
        }
        self.verified_remote_presets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&preset)
    }

    /// True if `preset` is cryptographically verified for `gd_sha` (built-in or Ed25519-verified
    /// remote profile). Strictly excludes `local_runtime_preset`.
    pub fn is_verified_preset_for_game_data(&self, gd_sha: &str, preset: usize) -> bool {
        if preset == 0 {
            return false;
        }
        let trimmed = gd_sha.trim();
        let gd_norm: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            Cow::Borrowed(trimmed)
        };
        if self
            .schema_presets_by_game_data
            .get(gd_norm.as_ref())
            .is_some_and(|set| set.contains(&preset))
        {
            return true;
        }
        self.verified_remote_presets_by_game_data
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(gd_norm.as_ref())
            .is_some_and(|set| set.contains(&preset))
    }

    /// Admit an Ed25519-verified remote schema preset (and optional 64-hex game-data MANIFEST SHA-256).
    pub fn admit_verified_remote_preset(&self, preset: usize, gd_sha: Option<&str>) {
        if !(1..=100_000).contains(&preset) {
            return;
        }
        self.verified_remote_presets
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(preset);
        if let Some(gd) = gd_sha {
            let trimmed = gd.trim();
            if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                let normalized = trimmed.to_ascii_lowercase();
                self.verified_remote_presets_by_game_data
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .entry(normalized)
                    .or_default()
                    .insert(preset);
            }
        }
    }

    /// Set or clear the active local-runtime-only schema preset (`None` or out-of-bounds clears to `0`).
    pub fn set_local_runtime_preset(&self, preset: Option<usize>) {
        let val = preset.filter(|p| (1..=100_000).contains(p)).unwrap_or(0);
        self.local_runtime_preset.store(val, Ordering::Release);
    }

    pub fn resolve_shared_rule(
        &self,
        buff_no: u32,
        game_data: &GameDataIdentity,
    ) -> Option<SharedRule> {
        let base = self.rules_by_id.get(&buff_no)?;
        let id_str = buff_no.to_string();
        if !self.game_data.versioned_rule_ids.contains(&id_str) {
            return Some(base.clone());
        }
        match game_data {
            GameDataIdentity::LegacyUnversioned => Some(base.clone()),
            GameDataIdentity::ExplicitUnknown => None,
            GameDataIdentity::Manifest(hash) => {
                let prof = self.game_data.profiles.get(hash)?;
                let ov = prof.rule_overrides.get(&id_str)?;
                let mut cloned = base.clone();
                cloned.defense_per_stack = Some(ov.defense_per_stack);
                Some(cloned)
            }
        }
    }

    pub fn resolve_calcpoint_class(
        &self,
        raw_calcpoint_id: Option<i64>,
        schema_preset: Option<usize>,
        game_data: &GameDataIdentity,
        original: Option<i64>,
    ) -> Option<i64> {
        let Some(cp_id) = raw_calcpoint_id else {
            return original;
        };
        let key = cp_id.to_string();
        let Some(row) = self.game_data.calcpoint_classes.get(&key) else {
            return original;
        };
        match game_data {
            GameDataIdentity::LegacyUnversioned => original,
            GameDataIdentity::ExplicitUnknown => None,
            GameDataIdentity::Manifest(hash) => {
                if schema_preset != Some(row.preset) {
                    return None;
                }
                row.by_manifest.get(hash).copied()
            }
        }
    }

    pub fn resolve_encounter_school(
        &self,
        raw_skill_id: Option<i64>,
        raw_calcpoint_id: Option<i64>,
        current_kungfu: Option<i64>,
    ) -> Option<LiupaiInfo> {
        let mut kf_ids = Vec::new();
        if let Some(sk) = raw_skill_id.filter(|&id| id > 0) {
            if let Some(list) = self.kungfu_channels.by_skill.get(&sk.to_string()) {
                kf_ids.extend_from_slice(&list.kungfu_ids);
            }
        }
        if let Some(cp) = raw_calcpoint_id.filter(|&id| id > 0) {
            if let Some(list) = self.kungfu_channels.by_calcpoint.get(&cp.to_string()) {
                kf_ids.extend_from_slice(&list.kungfu_ids);
            }
        }

        let resolved_ids: Vec<i64> = if !kf_ids.is_empty() {
            kf_ids.retain(|id| !self.kungfu_channels.placeholder_kungfu_ids.contains(id));
            kf_ids.sort_unstable();
            kf_ids.dedup();
            kf_ids
        } else if let Some(cur) = current_kungfu.filter(|&id| id > 0) {
            vec![cur]
        } else {
            return None;
        };

        if resolved_ids.is_empty() {
            return None;
        }

        let mut channels = FxHashSet::default();
        let mut liupais = FxHashSet::default();
        for id in &resolved_ids {
            let row = self.kungfu_channels.by_kungfu.get(&id.to_string())?;
            if row.channel.len() != 1 || !matches!(row.channel.as_bytes()[0], b'A'..=b'E') {
                return None;
            }
            channels.insert(row.channel.as_str());
            liupais.insert(row.liupai_id);
        }
        if channels.len() != 1 || liupais.len() != 1 {
            return None;
        }
        let liupai_id = *liupais.iter().next()?;
        self.liupai_by_id.get(&liupai_id).cloned()
    }

    /// Strict 7-field scoped boss identity for `targetBoss` attribution (`scoped-catalog.json` ONLY).
    pub fn resolve_attribution_boss(
        &self,
        ctx: &EncounterIdentityContext,
        statistic_npc_no: i64,
    ) -> Option<ResolvedBossIdentity> {
        if !self.is_preset_validated(ctx.preset) {
            return None;
        }
        let mut matches = Vec::new();
        for entry in &self.scoped_catalog.entries {
            let m = &entry.matcher;
            if ctx.dungeon_sid != Some(m.dungeon_sid)
                || ctx.dungeon_game_id != Some(m.dungeon_game_id)
                || statistic_npc_no != m.statistic_npc_no
            {
                continue;
            }
            for npc in &ctx.npcs {
                if npc.npc_template_no == Some(m.npc_template_no)
                    && npc.custom_value_id == m.custom_value_id
                    && npc.serial_id == Some(m.serial_id)
                    && npc.dungeon_serial_id == m.dungeon_serial_id
                {
                    matches.push(ResolvedBossIdentity {
                        boss_name: entry.boss_name.clone(),
                        dungeon_name: entry.dungeon_name.clone(),
                        boss_actor_hash: npc.actor_hash,
                        display_only: false,
                        difficulty: None,
                    });
                }
            }
        }
        if matches.len() == 1 {
            matches.pop()
        } else {
            None
        }
    }

    /// Presentation-only display name resolver matching `encounter-display-name.cjs`
    /// plus verified supplemental entries for encounters not yet listed in upstream 0.5.7.
    pub fn resolve_display_identity(
        &self,
        ctx: &EncounterIdentityContext,
        statistic_npc_no: i64,
        game_data_manifest_sha256: Option<&str>,
    ) -> Option<ResolvedBossIdentity> {
        if let Some(existing) = self.resolve_attribution_boss(ctx, statistic_npc_no) {
            return Some(existing);
        }
        if let Some(sha) = game_data_manifest_sha256 {
            if let Some(profile) = self.display_names.profiles.get(sha) {
                let preset_allowed = profile.schema_profile_ids.iter().any(|id| {
                    self.schema_profile_counts.get(id).copied() == Some(ctx.preset)
                });
                if preset_allowed {
                    let mut matches = Vec::new();
                    for entry in &profile.entries {
                        let m = &entry.matcher;
                        if ctx.dungeon_sid != Some(m.dungeon_sid)
                            || ctx.dungeon_game_id != Some(m.dungeon_game_id)
                            || statistic_npc_no != m.statistic_npc_no
                        {
                            continue;
                        }
                        for npc in &ctx.npcs {
                            if npc.npc_template_no == Some(m.npc_template_no)
                                && npc.custom_value_id == m.custom_value_id
                                && npc.serial_id == Some(m.serial_id)
                                && npc.dungeon_serial_id == m.dungeon_serial_id
                            {
                                let mode = entry
                                    .difficulty
                                    .as_ref()
                                    .map(|d| d.mode.as_str())
                                    .unwrap_or("normal");
                                matches.push(ResolvedBossIdentity {
                                    boss_name: format_difficulty_name(&entry.boss_name, mode),
                                    dungeon_name: None,
                                    boss_actor_hash: npc.actor_hash,
                                    display_only: true,
                                    difficulty: entry.difficulty.clone(),
                                });
                            }
                        }
                    }
                    if matches.len() == 1 {
                        return matches.pop();
                    }
                }
            }
        }

        // Verified supplemental display-only tuples (keeps upstream JSON files byte-exact
        // and never alters `resolve_attribution_boss` / rDPS calculation).
        struct SupplementalBossTuple {
            boss_name: &'static str,
            dungeon_sid: i64,
            dungeon_game_id: i64,
            statistic_npc_no: i64,
            npc_template_no: i64,
            custom_value_id: Option<i64>,
            serial_id: i64,
            dungeon_serial_id: i64,
            mode: &'static str,
            variant: &'static str,
        }
        const SUPPLEMENTAL: &[SupplementalBossTuple] = &[
            // 沧流走虺（五人本）老二：观潮客
            SupplementalBossTuple {
                boss_name: "观潮客",
                dungeon_sid: 207,
                dungeon_game_id: 490,
                statistic_npc_no: 136,
                npc_template_no: 75000180,
                custom_value_id: None,
                serial_id: 2,
                dungeon_serial_id: 2,
                mode: "normal",
                variant: "normal",
            },
            // 枕月（普通竞速）
            SupplementalBossTuple {
                boss_name: "枕月",
                dungeon_sid: 262,
                dungeon_game_id: 603,
                statistic_npc_no: 152,
                npc_template_no: 117000001,
                custom_value_id: Some(1170000011),
                serial_id: 2,
                dungeon_serial_id: 2,
                mode: "normal",
                variant: "race-basic",
            },
            // 枕月（挑战竞速）
            SupplementalBossTuple {
                boss_name: "枕月",
                dungeon_sid: 260,
                dungeon_game_id: 602,
                statistic_npc_no: 152,
                npc_template_no: 117000001,
                custom_value_id: Some(1170000012),
                serial_id: 2,
                dungeon_serial_id: 2,
                mode: "challenge",
                variant: "race-challenge",
            },
        ];

        let mut sup_matches = Vec::new();
        for entry in SUPPLEMENTAL {
            if ctx.dungeon_sid != Some(entry.dungeon_sid)
                || ctx.dungeon_game_id != Some(entry.dungeon_game_id)
                || statistic_npc_no != entry.statistic_npc_no
            {
                continue;
            }
            for npc in &ctx.npcs {
                if npc.npc_template_no == Some(entry.npc_template_no)
                    && npc.custom_value_id == entry.custom_value_id
                    && npc.serial_id == Some(entry.serial_id)
                    && npc.dungeon_serial_id == entry.dungeon_serial_id
                {
                    sup_matches.push(ResolvedBossIdentity {
                        boss_name: format_difficulty_name(entry.boss_name, entry.mode),
                        dungeon_name: None,
                        boss_actor_hash: npc.actor_hash,
                        display_only: true,
                        difficulty: Some(EncounterDifficultyInfo {
                            mode: entry.mode.to_string(),
                            variant: Some(entry.variant.to_string()),
                            basis: "supplemental-display-catalog".to_string(),
                            buff_no: None,
                        }),
                    });
                }
            }
        }
        if sup_matches.len() == 1 {
            return sup_matches.pop();
        }

        // Mid-instance presentation-only fallback: when attached after `SpaceData` creation
        // (`dungeon_sid` and `dungeon_game_id` absent), unambiguous race/challenge Boss NPCs
        // can still be identified by `(statistic_npc_no, npc_template_no, custom_value_id)`
        // where `custom_value_id` is non-null (e.g. `233000132` -> 观澜使 挑战竞速).
        if ctx.dungeon_sid.is_none() && ctx.dungeon_game_id.is_none() {
            let mut mid_matches = Vec::new();
            if let Some(sha) = game_data_manifest_sha256 {
                if let Some(profile) = self.display_names.profiles.get(sha) {
                    for entry in &profile.entries {
                        let m = &entry.matcher;
                        if statistic_npc_no != m.statistic_npc_no || m.custom_value_id.is_none() {
                            continue;
                        }
                        for npc in &ctx.npcs {
                            if npc.npc_template_no == Some(m.npc_template_no)
                                && npc.custom_value_id == m.custom_value_id
                            {
                                let mode = entry
                                    .difficulty
                                    .as_ref()
                                    .map(|d| d.mode.as_str())
                                    .unwrap_or("normal");
                                mid_matches.push(ResolvedBossIdentity {
                                    boss_name: format_difficulty_name(&entry.boss_name, mode),
                                    dungeon_name: None,
                                    boss_actor_hash: npc.actor_hash,
                                    display_only: true,
                                    difficulty: entry.difficulty.clone(),
                                });
                            }
                        }
                    }
                }
            }
            for entry in SUPPLEMENTAL {
                if statistic_npc_no != entry.statistic_npc_no || entry.custom_value_id.is_none() {
                    continue;
                }
                for npc in &ctx.npcs {
                    if npc.npc_template_no == Some(entry.npc_template_no)
                        && npc.custom_value_id == entry.custom_value_id
                    {
                        mid_matches.push(ResolvedBossIdentity {
                            boss_name: format_difficulty_name(entry.boss_name, entry.mode),
                            dungeon_name: None,
                            boss_actor_hash: npc.actor_hash,
                            display_only: true,
                            difficulty: Some(EncounterDifficultyInfo {
                                mode: entry.mode.to_string(),
                                variant: Some(entry.variant.to_string()),
                                basis: "supplemental-mid-instance-npc".to_string(),
                                buff_no: None,
                            }),
                        });
                    }
                }
            }
            if mid_matches.len() == 1 {
                return mid_matches.pop();
            }
        }
        None
    }

    /// Presentation-only fallback boss name by `statisticNpcNo` (for mid-fight attach before
    /// `SpaceData` arrives, or new difficulty variants of known bosses). Never used for rDPS.
    pub fn display_name_by_npc_no(&self, statistic_npc_no: i64) -> Option<String> {
        let strip_mode = |name: &str| -> String {
            name.strip_suffix("（普通模式）")
                .or_else(|| name.strip_suffix("（挑战模式）"))
                .or_else(|| name.strip_suffix("（普通竞速）"))
                .unwrap_or(name)
                .to_string()
        };
        if statistic_npc_no == 136 {
            return Some("观潮客".to_string());
        }
        for entry in &self.scoped_catalog.entries {
            if entry.matcher.statistic_npc_no == statistic_npc_no {
                return Some(strip_mode(&entry.boss_name));
            }
        }
        for prof in self.display_names.profiles.values() {
            for entry in &prof.entries {
                if entry.matcher.statistic_npc_no == statistic_npc_no {
                    return Some(strip_mode(&entry.boss_name));
                }
            }
        }
        None
    }

    pub fn resource_change_rules(&self) -> FxHashMap<u32, i64> {
        let mut out = FxHashMap::default();
        for (&id, rule) in &self.rules_by_id {
            if rule.requires_resource_success {
                if let Some(rc) = rule.resource_change_resource {
                    out.insert(id, rc);
                }
            }
        }
        out
    }
}

fn collect_rule_context_ids(
    rule: &serde_json::Value,
    context_ids: &mut FxHashSet<u32>,
    absence_ids: &mut FxHashSet<u32>,
    own_absence_ids: &mut FxHashSet<u32>,
) {
    if let Some(parts) = rule.get("components").and_then(|v| v.as_array()) {
        for p in parts {
            if let Some(cond) = p.get("condition") {
                collect_cond_ids(cond, context_ids, absence_ids, own_absence_ids);
            }
        }
    } else if let Some(cond) = rule.get("condition") {
        collect_cond_ids(cond, context_ids, absence_ids, own_absence_ids);
    }
}

fn collect_cond_ids(
    c: &serde_json::Value,
    context_ids: &mut FxHashSet<u32>,
    absence_ids: &mut FxHashSet<u32>,
    own_absence_ids: &mut FxHashSet<u32>,
) {
    for key in ["sourceBuffs", "targetBuffs"] {
        if let Some(arr) = c.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(no) = item.get("buffNo").and_then(|v| v.as_u64()) {
                    context_ids.insert(no as u32);
                }
            }
        }
    }
    if let Some(arr) = c.get("sourceOwnBuffsAbsent").and_then(|v| v.as_array()) {
        for v in arr {
            if let Some(no) = v.as_u64() {
                context_ids.insert(no as u32);
                own_absence_ids.insert(no as u32);
            }
        }
    }
    if let Some(arr) = c.get("sourceBuffsAbsent").and_then(|v| v.as_array()) {
        for v in arr {
            if let Some(no) = v.as_u64() {
                context_ids.insert(no as u32);
                absence_ids.insert(no as u32);
            }
        }
    }
    for key in ["all", "any"] {
        if let Some(arr) = c.get(key).and_then(|v| v.as_array()) {
            for node in arr {
                collect_cond_ids(node, context_ids, absence_ids, own_absence_ids);
            }
        }
    }
}
