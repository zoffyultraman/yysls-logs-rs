//! Versioned Protobuf property index dictionary (`schema-profiles.json` + `schema-index-*.json`).

use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const SUPPLEMENTAL_INDEX_SHA256: &str =
    "99d39fc6da4f13fb35bf976e74ba371e8eac29a09bce0e47a554c2652842f853";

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

#[derive(Debug, Clone)]
pub struct SchemaDictionary {
    pub profile_id: String,
    pub preset_count: usize,
    pub sha256: String,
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
                } else if let Some(cli_exact) = cfg.by_client_sha256.get(cli) {
                    cli_exact.clone()
                } else {
                    bail!("unknown (gameData={gd}, client={cli}) schema profile pair");
                }
            }
            (_, Some(cli)) => cfg
                .by_client_sha256
                .get(cli)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown client schema profile {cli}"))?,
            _ => cfg.legacy_replay_profile_id.clone(),
        };

        let meta = cfg
            .profiles
            .get(&profile_id)
            .with_context(|| format!("missing profile definition {profile_id}"))?;
        let dict_path = resources_dir.join(&meta.file);
        let bytes = std::fs::read(&dict_path)
            .with_context(|| format!("failed to read schema dictionary {}", dict_path.display()))?;
        Self::from_bytes(profile_id, meta.count, &meta.sha256, &bytes)
    }

    /// Construct a verified `SchemaDictionary` from raw JSON bytes (e.g., from disk or an
    /// Ed25519-verified remote `decoder-profiles` envelope).
    pub fn from_bytes(
        profile_id: String,
        preset_count: usize,
        expected_sha256: &str,
        bytes: &[u8],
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
