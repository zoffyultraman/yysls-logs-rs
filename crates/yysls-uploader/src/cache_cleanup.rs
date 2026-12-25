//! Active-session-safe cache cleanup, settings, and package lineage tracking.
//!
//! 1:1 Rust port of `resources/package-generator/cache-cleanup.cjs`.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;
use yysls_storage::session_store::{
    atomic_remove_dir_via_tombstone, atomic_write_json, normalize_windows_path,
};

const PRUNING_TOMBSTONE_PREFIX: &str = ".pruning-";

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
    let unprefixed = normalize_windows_path(file);
    let resolved = normalize_windows_path(&fs::canonicalize(&unprefixed).unwrap_or(unprefixed));
    let s = resolved.to_string_lossy();
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s.to_string()
    }
}

fn has_parent_dir_component(p: &Path) -> bool {
    p.components().any(|c| matches!(c, Component::ParentDir))
}

fn is_pruning_tombstone_path(p: &Path) -> bool {
    p.components().any(|c| {
        matches!(
            c,
            Component::Normal(seg) if seg.to_string_lossy().starts_with(PRUNING_TOMBSTONE_PREFIX)
        )
    })
}

fn normalized_path_components(p: &Path) -> Vec<String> {
    let unprefixed = normalize_windows_path(p);
    let resolved = normalize_windows_path(&fs::canonicalize(&unprefixed).unwrap_or(unprefixed));
    resolved
        .components()
        .map(|c| {
            let s = c.as_os_str().to_string_lossy().to_string();
            if cfg!(windows) {
                s.to_ascii_lowercase()
            } else {
                s
            }
        })
        .collect()
}

fn normalized_path_eq(a: &Path, b: &Path) -> bool {
    let ca = normalized_path_components(a);
    let cb = normalized_path_components(b);
    !ca.is_empty() && ca == cb
}

fn path_starts_with_normalized(child: &Path, parent: &Path) -> bool {
    let c_parts = normalized_path_components(child);
    let p_parts = normalized_path_components(parent);
    !p_parts.is_empty()
        && c_parts.len() >= p_parts.len()
        && c_parts[..p_parts.len()] == p_parts[..]
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    const STILL_ACTIVE: u32 = 259; // STATUS_PENDING
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

#[cfg(not(windows))]
fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    Path::new("/proc").join(pid.to_string()).exists()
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
        let mut by_age: Vec<(i64, String)> = store
            .entries
            .iter()
            .map(|(k, v)| (v.recorded_at, k.clone()))
            .collect();
        by_age.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, k) in by_age.into_iter().take(remove_count) {
            store.entries.remove(&k);
        }
    }
    let norm_session_dir = normalize_windows_path(session_dir);
    let norm_original_capture = normalize_windows_path(original_capture);
    store.entries.insert(
        normalize_key(pkg_file),
        PackageLineageEntry {
            session_id: session_id.to_string(),
            session_dir: norm_session_dir.to_string_lossy().to_string(),
            original_capture: norm_original_capture.to_string_lossy().to_string(),
            full_session,
            size: st.len(),
            mtime_ms: mtime_ms(&st),
            recorded_at: chrono::Utc::now().timestamp_millis(),
        },
    );
    let _ = atomic_write_json(&path, &store);
}

fn remove_package_lineage_by_key(data_dir: &Path, key: &str) {
    let path = data_dir.join("package-lineage.json");
    let Ok(raw) = fs::read(&path) else {
        return;
    };
    let Ok(mut store) = serde_json::from_slice::<LineageStore>(&raw) else {
        return;
    };
    if store.schema_version != 1 {
        return;
    }
    if store.entries.remove(key).is_some() {
        let _ = atomic_write_json(&path, &store);
    }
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
    match fs::symlink_metadata(&svc_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true, // fail closed on I/O or permission error
        Ok(_) => {}
    }
    let Ok(raw) = fs::read(&svc_path) else {
        return true; // fail closed when service.json exists but cannot be read
    };
    let Ok(svc) = serde_json::from_slice::<Value>(&raw) else {
        return true; // fail closed when service.json is corrupt or partially written
    };
    if let Some(pid) = svc
        .get("pid")
        .and_then(|v| v.as_u64())
        .and_then(|p| u32::try_from(p).ok())
    {
        if !is_process_alive(pid) {
            return false;
        }
    }
    if let Some(latest) = svc
        .get("latestPath")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        if path_starts_with_normalized(Path::new(latest), session_dir) {
            return true;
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
    let pkg_key = normalize_key(file);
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
                Ok(()) => {
                    out.package_deleted = true;
                    remove_package_lineage_by_key(data_dir, &pkg_key);
                }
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
            let sdir = normalize_windows_path(Path::new(&lin.session_dir));
            let ocap = normalize_windows_path(Path::new(&lin.original_capture));
            if has_parent_dir_component(&sdir) || has_parent_dir_component(&ocap) {
                out.note = Some("已清理上传包；会话路径包含非法上级目录引用，已跳过清理".to_string());
                return out;
            }
            if is_pruning_tombstone_path(&sdir) || is_pruning_tombstone_path(&ocap) {
                if out.package_deleted {
                    out.note = Some("已自动清理本地上传包缓存".to_string());
                }
                return out;
            }
            if is_session_active(data_dir, &sdir, &ocap) {
                out.note =
                    Some("已清理上传包；原始会话仍在采集或未结束，已自动保护".to_string());
                return out;
            }
            let valid_root = sdir
                .parent()
                .is_some_and(|p| roots.iter().any(|r| normalized_path_eq(p, r)));
            if valid_root
                && sdir.join("capture").is_dir()
                && fs::symlink_metadata(&sdir)
                    .map(|m| m.is_dir() && !m.file_type().is_symlink())
                    .unwrap_or(false)
                && !has_symlink_inside(&sdir)
            {
                if atomic_remove_dir_via_tombstone(&sdir).is_ok() {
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
