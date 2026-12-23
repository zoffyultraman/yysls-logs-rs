//! Active-session-safe cache cleanup, settings, and package lineage tracking.
//!
//! 1:1 Rust port of `resources/package-generator/cache-cleanup.cjs`.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use yysls_storage::session_store::atomic_write_json;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploaderSettings {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "localPreparse")]
    pub local_preparse: bool,
    #[serde(rename = "uploadPreparse")]
    pub upload_preparse: bool,
    #[serde(rename = "autoCleanPackages")]
    pub auto_clean_packages: bool,
    #[serde(rename = "autoCleanSessions")]
    pub auto_clean_sessions: bool,
}

impl Default for UploaderSettings {
    fn default() -> Self {
        Self {
            schema_version: 1,
            local_preparse: true,
            upload_preparse: true,
            auto_clean_packages: false,
            auto_clean_sessions: false,
        }
    }
}

pub fn read_uploader_settings(data_dir: &Path) -> UploaderSettings {
    let p = data_dir.join("uploader-settings.json");
    let Ok(raw) = fs::read(&p) else {
        return UploaderSettings::default();
    };
    let Ok(mut s) = serde_json::from_slice::<UploaderSettings>(&raw) else {
        return UploaderSettings::default();
    };
    if s.schema_version != 1 {
        return UploaderSettings::default();
    }
    if !s.auto_clean_packages {
        s.auto_clean_sessions = false;
    }
    s
}

pub fn save_uploader_settings(data_dir: &Path, mut s: UploaderSettings) -> Result<UploaderSettings> {
    s.schema_version = 1;
    if !s.auto_clean_packages {
        s.auto_clean_sessions = false;
    }
    atomic_write_json(&data_dir.join("uploader-settings.json"), &s)?;
    Ok(s)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageLineageEntry {
    #[serde(rename = "sessionId")]
    pub session_id: String,
    #[serde(rename = "sessionDir")]
    pub session_dir: String,
    #[serde(rename = "originalCapture")]
    pub original_capture: String,
    #[serde(rename = "fullSession")]
    pub full_session: bool,
    pub size: u64,
    #[serde(rename = "mtimeMs")]
    pub mtime_ms: i64,
    #[serde(rename = "recordedAt")]
    pub recorded_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LineageStore {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    entries: BTreeMap<String, PackageLineageEntry>,
}

fn normalize_key(file: &Path) -> String {
    fs::canonicalize(file)
        .unwrap_or_else(|_| file.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase()
}

fn mtime_ms(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn record_package_lineage(
    data_dir: &Path,
    pkg_file: &Path,
    session_id: &str,
    session_dir: &Path,
    original_capture: &Path,
    full_session: bool,
) {
    let Ok(st) = fs::metadata(pkg_file) else { return };
    let path = data_dir.join("package-lineage.json");
    let mut store = fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<LineageStore>(&b).ok())
        .filter(|s| s.schema_version == 1)
        .unwrap_or(LineageStore {
            schema_version: 1,
            entries: BTreeMap::new(),
        });
    if store.entries.len() > 500 {
        let remove_count = store.entries.len() - 400;
        let keys: Vec<String> = store.entries.keys().take(remove_count).cloned().collect();
        for k in keys {
            store.entries.remove(&k);
        }
    }
    store.entries.insert(
        normalize_key(pkg_file),
        PackageLineageEntry {
            session_id: session_id.to_string(),
            session_dir: session_dir.to_string_lossy().to_string(),
            original_capture: original_capture.to_string_lossy().to_string(),
            full_session,
            size: st.len(),
            mtime_ms: mtime_ms(&st),
            recorded_at: chrono::Utc::now().timestamp_millis(),
        },
    );
    let _ = atomic_write_json(&path, &store);
}

pub fn lookup_package_lineage(data_dir: &Path, pkg_file: &Path) -> Option<PackageLineageEntry> {
    let st = fs::symlink_metadata(pkg_file).ok()?;
    if !st.is_file() || st.file_type().is_symlink() {
        return None;
    }
    let store: LineageStore =
        serde_json::from_slice(&fs::read(data_dir.join("package-lineage.json")).ok()?).ok()?;
    if store.schema_version != 1 {
        return None;
    }
    let entry = store.entries.get(&normalize_key(pkg_file))?;
    if entry.size != st.len() || (entry.mtime_ms - mtime_ms(&st)).abs() > 2 {
        return None;
    }
    Some(entry.clone())
}

#[derive(Debug, Clone, Default)]
pub struct CleanupOutcome {
    pub package_deleted: bool,
    pub session_deleted: bool,
    pub note: Option<String>,
}

fn has_symlink_inside(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else { return true };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { return true };
        if ft.is_symlink() {
            return true;
        }
        if ft.is_dir() && has_symlink_inside(&entry.path()) {
            return true;
        }
    }
    false
}

fn is_session_active(data_dir: &Path, session_dir: &Path, original_capture: &Path) -> bool {
    if !original_capture.join("completion.json").is_file() {
        return true;
    }
    let svc_path = data_dir.join("service.json");
    if let Ok(raw) = fs::read(&svc_path) {
        if let Ok(svc) = serde_json::from_slice::<Value>(&raw) {
            if let Some(latest) = svc.get("latestPath").and_then(|v| v.as_str()) {
                let s_low = session_dir.to_string_lossy().to_ascii_lowercase();
                let l_low = latest.to_ascii_lowercase();
                if l_low.starts_with(&s_low) {
                    return true;
                }
            }
        }
    }
    false
}

/// Safely delete uploaded `.yylogs` package and (only if explicitly enabled & inactive) raw session.
pub fn cleanup_after_completed_upload(
    file: &Path,
    partial_override: bool,
    data_dir: &Path,
    roots: &[PathBuf],
    settings: &UploaderSettings,
) -> CleanupOutcome {
    let mut out = CleanupOutcome::default();
    if !settings.auto_clean_packages {
        return out;
    }
    if partial_override {
        out.note = Some("仅上传部分场次，已保留原完整包与本地记录".to_string());
        return out;
    }
    let lineage = lookup_package_lineage(data_dir, file);
    let is_yylogs = file
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yylogs"));
    if !is_yylogs {
        return out;
    }
    if let Ok(st) = fs::symlink_metadata(file) {
        if st.is_file() && !st.file_type().is_symlink() {
            match fs::remove_file(file) {
                Ok(()) => out.package_deleted = true,
                Err(e) => {
                    out.note = Some(format!("删除本地上传包失败：{e}"));
                    return out;
                }
            }
        }
    }

    if settings.auto_clean_sessions {
        if let Some(lin) = lineage {
            if !lin.full_session {
                out.note = Some("已清理上传包；因生成时仅勾选部分场次，保留原始会话".to_string());
                return out;
            }
            let sdir = PathBuf::from(&lin.session_dir);
            let ocap = PathBuf::from(&lin.original_capture);
            if is_session_active(data_dir, &sdir, &ocap) {
                out.note =
                    Some("已清理上传包；原始会话仍在采集或未结束，已自动保护".to_string());
                return out;
            }
            let valid_root = sdir.parent().is_some_and(|p| {
                let p_low = p.to_string_lossy().to_ascii_lowercase();
                roots
                    .iter()
                    .any(|r| r.to_string_lossy().to_ascii_lowercase() == p_low)
            });
            if valid_root
                && sdir.join("capture").is_dir()
                && !fs::symlink_metadata(&sdir)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(true)
                && !has_symlink_inside(&sdir)
            {
                if fs::remove_dir_all(&sdir).is_ok() {
                    out.session_deleted = true;
                    out.note = Some("已自动清理本地上传包与对应原始会话".to_string());
                    return out;
                }
            }
        }
    }
    if out.package_deleted {
        out.note = Some("已自动清理本地上传包缓存".to_string());
    }
    out
}
