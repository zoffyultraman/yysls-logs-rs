//! Versioned Protobuf property index dictionary (`schema-profiles.json` + `schema-index-*.json`).

use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const SUPPLEMENTAL_INDEX_SHA256: &str =
    "99d39fc6da4f13fb35bf976e74ba371e8eac29a09bce0e47a554c2652842f853";

/// Core Protobuf property names required by `streams.rs` decoders plus the
/// universal leading runtime-vector anchors (`ABR_AVOID_PROB`, `ACR_PROB`),
/// verified present across all historical builds (`10207`, `10269`, `10487`).
///
/// Synthetic attribute names emitted by `streams.rs` (`SELF_HP_SHIELD`,
/// `TOTAL_HP_SHIELD`, `COMBAT_RESOURCE_53`, `CONTROLLED`) are intentionally
/// excluded because they are synthesized from other paths and never appear
/// in the game's property schema index table.
pub const REQUIRED_CORE_SCHEMA_KEYS: &[&str] = &[
    // Universal leading runtime-vector anchors
    "ABR_AVOID_PROB",
    "ACR_PROB",
    // Real `attr.*` keys from `TRACKED_ATTRIBUTES` (21 keys)
    "W_DEF",
    "W_ATK_PEN_RDC",
    "W_ATK_PEN",
    "CORRECTABLE_W_ATK_PEN_RDC",
    "CORRECTABLE_W_ATK_PEN",
    "ATK_PEN_CORRECT_PARA",
    "MIN_W_ATK",
    "MAX_W_ATK",
    "W_ATK_IGR",
    "W_ATK_IGR_RDC",
    "W_ATK_SCALE",
    "W_DEF_SCALE",
    "PRO_DEF_A",
    "PRO_DEF_B",
    "PRO_DEF_C",
    "PRO_DEF_D",
    "PRO_DEF_E",
    "HP",
    "HP_MAX",
    "FINAL_EFFECTIVE_CRI_PROB",
    "FINAL_EFFECTIVE_BASH_PROB",
    // Non-attribute property path keys decoded by `streams.rs` (37 keys)
    "salt",
    "attr",
    "dynamic_attr",
    "buffs_data",
    "ac_buffs",
    "oc_buffs",
    "oc_flags",
    "oc_flags_src",
    "buff_ctrl",
    "bid",
    "hp_shield",
    "res_changed_record",
    "No",
    "level",
    "charge_level",
    "duration",
    "start_ts",
    "fromid",
    "skill_id",
    "dungeon",
    "dungeon_sid",
    "dungeon_game_id",
    "dungeon_finish",
    "is_in_boss_battle",
    "npcs",
    "custom_value_id",
    "serial_id",
    "base",
    "nickname",
    "team",
    "players_base",
    "loading_data",
    "player_data",
    "combat_stat",
    "combat_stat_detail",
    "own_skill_detail",
    "name",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SchemaSource {
    Builtin,
    RemoteSigned,
    LocalRuntime,
}

impl SchemaSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::RemoteSigned => "remote-signed",
            Self::LocalRuntime => "local-runtime-schema",
        }
    }

    pub fn is_upload_eligible(self) -> bool {
        matches!(self, Self::Builtin | Self::RemoteSigned)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoderProof {
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
struct SchemaProfilesFile {
    profiles: BTreeMap<String, SchemaProfileMeta>,
    #[serde(rename = "byClientSha256", default)]
    by_client_sha256: BTreeMap<String, String>,
    #[serde(rename = "byGameDataSha256", default)]
    by_game_data_sha256: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(rename = "legacyReplayProfileId")]
    legacy_replay_profile_id: String,
}

#[derive(Debug, Deserialize)]
struct SchemaProfileMeta {
    file: String,
    sha256: String,
    count: usize,
}

#[derive(Debug, Deserialize)]
struct IndexNamesFile {
    rows: Vec<IndexNameRow>,
}

#[derive(Debug, Deserialize)]
struct IndexNameRow {
    index: u32,
    name: String,
}

#[derive(Debug, Serialize)]
struct CanonicalIndexNamesFile<'a> {
    rows: Vec<CanonicalIndexNameRow<'a>>,
}

#[derive(Debug, Serialize)]
struct CanonicalIndexNameRow<'a> {
    index: u32,
    name: &'a str,
}

#[derive(Debug, Clone)]
pub struct SchemaDictionary {
    pub profile_id: String,
    pub preset_count: usize,
    pub sha256: String,
    pub source: SchemaSource,
    by_index: FxHashMap<u32, String>,
    by_name: FxHashMap<String, u32>,
}

impl SchemaDictionary {
    pub fn load_for_build(
        resources_dir: &Path,
        client_sha256: Option<&str>,
        game_data_sha256: Option<&str>,
    ) -> Result<Self> {
        let profiles_path = resources_dir.join("config/schema-profiles.json");
        let raw = std::fs::read_to_string(&profiles_path)
            .with_context(|| format!("failed to read {}", profiles_path.display()))?;
        let cfg: SchemaProfilesFile = serde_json::from_str(&raw)?;

        let profile_id = match (game_data_sha256, client_sha256) {
            (Some(gd), Some(cli)) => {
                if let Some(exact) = cfg.by_game_data_sha256.get(gd).and_then(|m| m.get(cli)) {
                    exact.clone()
                } else if let Some(gd_map) = cfg.by_game_data_sha256.get(gd) {
                    // When a hotfixed `yysls.exe` shares the exact same HD `MANIFEST` SHA-256
                    // and all known clients for that `MANIFEST` agree on a single schema profile,
                    // safely reuse that unique `MANIFEST`-matched schema dictionary.
                    let unique: std::collections::BTreeSet<&String> = gd_map.values().collect();
                    if unique.len() == 1 {
                        (*unique.iter().next().unwrap()).clone()
                    } else {
                        bail!("unknown (gameData={gd}, client={cli}) schema profile pair");
                    }
                } else {
                    bail!("unknown (gameData={gd}, client={cli}) schema profile pair");
                }
            }
            (Some(gd), None) => {
                if let Some(gd_map) = cfg.by_game_data_sha256.get(gd) {
                    let unique: std::collections::BTreeSet<&String> = gd_map.values().collect();
                    if unique.len() == 1 {
                        (*unique.iter().next().unwrap()).clone()
                    } else {
                        bail!("ambiguous gameData={gd} schema profile without client sha256");
                    }
                } else {
                    bail!("unknown gameData={gd} schema profile");
                }
            }
            (None, Some(cli)) => cfg
                .by_client_sha256
                .get(cli)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown client schema profile {cli}"))?,
            (None, None) => cfg.legacy_replay_profile_id.clone(),
        };

        let meta = cfg
            .profiles
            .get(&profile_id)
            .with_context(|| format!("missing profile definition {profile_id}"))?;
        let dict_path = resources_dir.join(&meta.file);
        let bytes = std::fs::read(&dict_path)
            .with_context(|| format!("failed to read schema dictionary {}", dict_path.display()))?;
        Self::from_bytes_with_source(
            profile_id,
            meta.count,
            &meta.sha256,
            &bytes,
            SchemaSource::Builtin,
        )
    }

    /// Construct a verified `SchemaDictionary` from raw JSON bytes (e.g., from an
    /// Ed25519-verified remote `decoder-profiles` envelope).
    pub fn from_bytes(
        profile_id: String,
        preset_count: usize,
        expected_sha256: &str,
        bytes: &[u8],
    ) -> Result<Self> {
        Self::from_bytes_with_source(
            profile_id,
            preset_count,
            expected_sha256,
            bytes,
            SchemaSource::RemoteSigned,
        )
    }

    /// Construct a verified `SchemaDictionary` from raw JSON bytes with an explicit `SchemaSource`.
    pub fn from_bytes_with_source(
        profile_id: String,
        preset_count: usize,
        expected_sha256: &str,
        bytes: &[u8],
        source: SchemaSource,
    ) -> Result<Self> {
        let actual_sha = hex::encode(Sha256::digest(bytes));
        if actual_sha != expected_sha256 {
            bail!(
                "schema dictionary SHA-256 mismatch for {profile_id}: expected {expected_sha256}, got {actual_sha}"
            );
        }

        let parsed: IndexNamesFile = serde_json::from_slice(bytes)?;
        let row_count = parsed.rows.len();
        let mut by_index = FxHashMap::default();
        let mut by_name = FxHashMap::default();
        for row in parsed.rows {
            if (row.index as usize) >= preset_count {
                bail!(
                    "schema index {} out of bounds (count={preset_count})",
                    row.index
                );
            }
            if by_index.insert(row.index, row.name.clone()).is_some() {
                bail!("duplicate property schema index {}", row.index);
            }
            by_name.insert(row.name, row.index);
        }

        if by_index.len() != row_count {
            bail!("duplicate property schema index detected");
        }

        Ok(Self {
            profile_id,
            preset_count,
            sha256: actual_sha,
            source,
            by_index,
            by_name,
        })
    }

    /// Construct a local-only `SchemaDictionary` from an ordered runtime property name vector
    /// extracted read-only from live game memory.
    ///
    /// Strictly validates `9_000..=100_000` length, `names[0] == ""`, strict ASCII ordering,
    /// `[A-Za-z0-9_]` (`1..=128`) charset, and presence of all `REQUIRED_CORE_SCHEMA_KEYS`,
    /// computes a deterministic SHA-256 over canonical `{"rows":[...]}` JSON, and hard-wires
    /// `SchemaSource::LocalRuntime`.
    pub fn from_runtime_names(profile_id: String, names: Vec<String>) -> Result<Self> {
        const MIN_RUNTIME_ENTRIES: usize = 9_000;
        const MAX_RUNTIME_ENTRIES: usize = 100_000;
        const MAX_NAME_LEN: usize = 128;

        if !(MIN_RUNTIME_ENTRIES..=MAX_RUNTIME_ENTRIES).contains(&names.len()) {
            bail!(
                "runtime schema dictionary length {} outside allowed range {}..={}",
                names.len(),
                MIN_RUNTIME_ENTRIES,
                MAX_RUNTIME_ENTRIES
            );
        }
        if !names[0].is_empty() {
            bail!(
                "runtime schema dictionary row 0 must be empty, got {:?}",
                names[0]
            );
        }

        for i in 1..names.len() {
            let name = &names[i];
            if name.is_empty() || name.len() > MAX_NAME_LEN {
                bail!(
                    "runtime schema dictionary row {i} length {} outside 1..={MAX_NAME_LEN}",
                    name.len()
                );
            }
            if !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                bail!("runtime schema dictionary row {i} ({name:?}) contains invalid characters");
            }
            if names[i - 1].as_bytes() >= name.as_bytes() {
                bail!(
                    "runtime schema dictionary is not strictly ASCII-sorted at index {i}: {:?} >= {:?}",
                    names[i - 1],
                    name
                );
            }
        }

        for &required in REQUIRED_CORE_SCHEMA_KEYS {
            if names
                .binary_search_by(|s| s.as_str().cmp(required))
                .is_err()
            {
                bail!("runtime schema dictionary missing required core key '{required}'");
            }
        }

        let canonical_rows: Vec<CanonicalIndexNameRow<'_>> = names
            .iter()
            .enumerate()
            .map(|(i, name)| CanonicalIndexNameRow {
                index: i as u32,
                name: name.as_str(),
            })
            .collect();
        let canonical_json = serde_json::to_vec(&CanonicalIndexNamesFile {
            rows: canonical_rows,
        })?;
        let sha256 = hex::encode(Sha256::digest(&canonical_json));

        let preset_count = names.len();
        let mut by_index = FxHashMap::default();
        by_index.reserve(preset_count);
        let mut by_name = FxHashMap::default();
        by_name.reserve(preset_count);
        for (i, name) in names.into_iter().enumerate() {
            let idx = i as u32;
            by_index.insert(idx, name.clone());
            by_name.insert(name, idx);
        }

        Ok(Self {
            profile_id,
            preset_count,
            sha256,
            source: SchemaSource::LocalRuntime,
            by_index,
            by_name,
        })
    }

    pub fn name_of(&self, index: u32) -> Option<&str> {
        self.by_index.get(&index).map(|s| s.as_str())
    }

    pub fn index_of(&self, name: &str) -> Option<u32> {
        self.by_name.get(name).copied()
    }
}
