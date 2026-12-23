//! Game executable SHA-256 and HD game-data `MANIFEST` fingerprinting.
//!
//! 1:1 Rust port of `resources/tools/game-data-profile.cjs`.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameDataProfile {
    #[serde(rename = "manifestSha256")]
    pub manifest_sha256: Option<String>,
}

/// Stream-hash any file into lowercase 64-hex SHA-256.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Locate `<game_root>/LocalData/Patch/HD/v2/MANIFEST` from `.../Engine/Binaries/Win64r[h]/yysls.exe`,
/// supporting both standard installs and `LocalData/Patch/BinPatch` copies.
pub fn manifest_path_for_exe(exe: &Path) -> Result<(PathBuf, PathBuf)> {
    let norm = exe.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let valid_layout = lower.ends_with("/engine/binaries/win64r/yysls.exe")
        || lower.ends_with("/engine/binaries/win64rh/yysls.exe");
    if !valid_layout {
        bail!("unsupported_game_install_layout: {}", exe.display());
    }

    // exe -> Win64r[h] -> Binaries -> Engine -> binaries_root
    let binaries_root = exe
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::parent)
        .context("unsupported_game_install_layout")?;

    let br_lower = binaries_root
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let root = if br_lower.ends_with("/localdata/patch/binpatch") {
        binaries_root
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .context("unsupported_game_install_layout")?
            .to_path_buf()
    } else {
        binaries_root.to_path_buf()
    };

    let manifest = root
        .join("LocalData")
        .join("Patch")
        .join("HD")
        .join("v2")
        .join("MANIFEST");
    Ok((root, manifest))
}

/// Safely read and hash the game's HD `MANIFEST`, returning `None` if absent or unreadable.
pub fn read_game_data_profile(exe: &Path) -> GameDataProfile {
    let Ok((root, file)) = manifest_path_for_exe(exe) else {
        return GameDataProfile {
            manifest_sha256: None,
        };
    };
    let (Ok(real_root), Ok(real_file)) = (fs::canonicalize(&root), fs::canonicalize(&file)) else {
        return GameDataProfile {
            manifest_sha256: None,
        };
    };
    if !real_file.starts_with(&real_root) {
        return GameDataProfile {
            manifest_sha256: None,
        };
    }
    let Ok(before) = fs::metadata(&real_file) else {
        return GameDataProfile {
            manifest_sha256: None,
        };
    };
    if !before.is_file() || before.len() == 0 || before.len() > MAX_MANIFEST_BYTES {
        return GameDataProfile {
            manifest_sha256: None,
        };
    }
    let Ok(bytes) = fs::read(&real_file) else {
        return GameDataProfile {
            manifest_sha256: None,
        };
    };
    let Ok(after) = fs::metadata(&real_file) else {
        return GameDataProfile {
            manifest_sha256: None,
        };
    };
    if bytes.len() as u64 != before.len()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return GameDataProfile {
            manifest_sha256: None,
        };
    }
    GameDataProfile {
        manifest_sha256: Some(hex::encode(Sha256::digest(&bytes))),
    }
}

pub fn assert_same_game_data(before: &GameDataProfile, after: &GameDataProfile) -> Result<()> {
    if before.manifest_sha256 != after.manifest_sha256 {
        bail!("初始化期间游戏数据补丁发生变化，请等待重新初始化");
    }
    Ok(())
}
