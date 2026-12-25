//! Session directory discovery, `capture-location.json`, versioned `IdentityCache`,
//! and buffered `LedgerWriter` matching upstream `%APPDATA%\YyslsLogs\` compatibility.

use crate::yylogs_pack::strip_utf8_bom;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);
pub const PRUNING_TOMBSTONE_PREFIX: &str = ".pruning-";

/// Strip Windows extended-length verbatim path prefixes (`\\?\UNC\` -> `\\`, `\\?\` -> ``).
pub fn normalize_windows_path(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(after_prefix) = s.strip_prefix(r"\\?\") {
        if after_prefix.len() >= 4
            && after_prefix.is_char_boundary(4)
            && after_prefix[..4].eq_ignore_ascii_case(r"UNC\")
        {
            PathBuf::from(format!(r"\\{}", &after_prefix[4..]))
        } else {
            PathBuf::from(after_prefix)
        }
    } else {
        path.to_path_buf()
    }
}

fn probe_dir_writable(dir: &Path) -> bool {
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".yylogs-write-probe-{}-{seq}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub const IDENTITY_SOURCES: [&str; 5] = [
    "wire.match.players_data.nickname",
    "wire.avatar.base.nickname",
    "wire.combat_stat_detail.name",
    "wire.loading_data.player_data.nickname",
    "wire.team.players_base.nickname",
];

/// Default legacy data directory (`%APPDATA%\YyslsLogs`) for shared user configs & identity cache.
pub fn default_data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("YyslsLogs");
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("YyslsLogs")
}

/// Default portable combat logs directory right inside the program's directory: `<exe_dir>\logs`.
/// Automatically created if missing; falls back to `%APPDATA%\YyslsLogs\sessions` only if the
/// executable folder cannot be resolved, created, or written to.
pub fn portable_logs_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let logs_dir = normalize_windows_path(&dir.join("logs"));
            if fs::create_dir_all(&logs_dir).is_ok() && probe_dir_writable(&logs_dir) {
                return logs_dir;
            }
        }
    }
    let fallback = normalize_windows_path(&default_data_dir().join("sessions"));
    let _ = fs::create_dir_all(&fallback);
    fallback
}

/// Ordered capture roots:
/// 1. `<exe_dir>\logs` (primary write & scan root right inside the program directory)
/// 2. Any legacy/custom roots from `<data_dir>\capture-location.json` and `<data_dir>\sessions`
///    (deduplicated so older recordings remain discoverable in the Uploader Workbench).
pub fn resolve_session_roots(data_dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut seen_keys: Vec<String> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        let norm = normalize_windows_path(&p);
        let canon = normalize_windows_path(
            &fs::canonicalize(&norm).unwrap_or_else(|_| norm.clone()),
        );
        let key = canon
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        if !seen_keys.iter().any(|existing| existing == &key) {
            seen_keys.push(key);
            out.push(norm);
        }
    };

    push_unique(portable_logs_dir());
    if let Ok(extra) = load_capture_locations(data_dir) {
        for root in extra {
            push_unique(root);
        }
    }
    push_unique(data_dir.join("sessions"));
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CaptureLocationFile {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    roots: Vec<String>,
}

/// Read configured capture session roots from `<data_dir>/capture-location.json`.
pub fn load_capture_locations(data_dir: &Path) -> Result<Vec<PathBuf>> {
    let path = data_dir.join("capture-location.json");
    if !path.is_file() {
        return Ok(vec![data_dir.join("sessions")]);
    }
    let raw = fs::read(&path)?;
    let parsed: CaptureLocationFile =
        serde_json::from_slice(strip_utf8_bom(&raw)).context("记录目录设置无效")?;
    if parsed.schema_version != 1
        || parsed.roots.is_empty()
        || parsed.roots.iter().any(|r| !Path::new(r).is_absolute())
    {
        bail!("记录目录设置无效");
    }
    Ok(parsed.roots.into_iter().map(PathBuf::from).collect())
}

/// Atomically select a new primary capture location, matching `capture-location.cjs`.
pub fn select_capture_location(data_dir: &Path, folder: &Path) -> Result<PathBuf> {
    if !folder.is_absolute() {
        bail!("请选择完整目录");
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let probe = folder.join(format!(".yylogs-{}-{nanos}", std::process::id()));
    {
        let _ = OpenOptions::new().write(true).create_new(true).open(&probe)?;
    }
    let _ = fs::remove_file(&probe);

    let norm_folder = normalize_windows_path(folder);
    let selected =
        normalize_windows_path(&fs::canonicalize(&norm_folder).unwrap_or(norm_folder));
    let loc_file = data_dir.join("capture-location.json");
    let previous = match load_capture_locations(data_dir) {
        Ok(list) => list,
        Err(_) => {
            if loc_file.is_file() {
                let backup =
                    data_dir.join(format!("capture-location.json.invalid-{nanos}"));
                let _ = fs::copy(&loc_file, backup);
            }
            vec![data_dir.join("sessions")]
        }
    };

    let sel_lower = selected.to_string_lossy().to_ascii_lowercase();
    let mut roots = vec![selected.to_string_lossy().to_string()];
    for item in previous {
        let norm = normalize_windows_path(&item);
        let s = norm.to_string_lossy().to_string();
        if s.to_ascii_lowercase() != sel_lower {
            roots.push(s);
        }
    }

    fs::create_dir_all(data_dir)?;
    atomic_write_json(
        &loc_file,
        &CaptureLocationFile {
            schema_version: 1,
            roots,
        },
    )?;
    Ok(selected)
}

#[derive(Debug, Clone)]
pub struct DiscoveredSession {
    pub name: String,
    pub session_dir: PathBuf,
    pub capture_dir: PathBuf,
    pub has_battle_index: bool,
    pub statistics_only: bool,
    pub local_only_schema: bool,
    pub modified_ms: i64,
}

fn read_manifest_local_only_flag(capture_dir: &Path) -> bool {
    let path = capture_dir.join("manifest.json");
    let Ok(meta) = fs::metadata(&path) else {
        return false;
    };
    if meta.len() > 2 * 1024 * 1024 {
        return false;
    }
    let Ok(bytes) = fs::read(&path) else {
        return false;
    };
    let Ok(doc) = serde_json::from_slice::<Value>(strip_utf8_bom(&bytes)) else {
        return false;
    };
    crate::yylogs_pack::assert_upload_eligible_manifest(Some(&doc)).is_err()
}

/// Scan all configured session roots for capture directories.
pub fn scan_sessions(roots: &[PathBuf]) -> Vec<DiscoveredSession> {
    let mut out = Vec::new();
    for root in roots {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(PRUNING_TOMBSTONE_PREFIX) {
                continue;
            }
            let session_dir = entry.path();
            let capture_dir = session_dir.join("capture");
            if !capture_dir.is_dir() {
                continue;
            }
            let has_index = capture_dir.join("battles/index.jsonl").is_file();
            let has_stats = capture_dir.join("statistics.jsonl").is_file();
            if !has_index && !has_stats {
                continue;
            }
            let local_only_schema = read_manifest_local_only_flag(&capture_dir);
            let modified_ms = fs::metadata(&capture_dir)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            out.push(DiscoveredSession {
                name,
                session_dir,
                capture_dir,
                has_battle_index: has_index,
                statistics_only: !has_index && has_stats,
                local_only_schema,
                modified_ms,
            });
        }
    }
    out.sort_by(|a, b| b.modified_ms.cmp(&a.modified_ms).then(b.name.cmp(&a.name)));
    out
}

fn dir_size_and_mtime(root: &Path) -> (u64, SystemTime) {
    let mut total: u64 = 0;
    let mut newest_file_mtime: Option<SystemTime> = None;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                if let Ok(meta) = entry.metadata() {
                    total = total.saturating_add(meta.len());
                    if let Ok(modified) = meta.modified() {
                        newest_file_mtime = Some(match newest_file_mtime {
                            Some(prev) if prev >= modified => prev,
                            _ => modified,
                        });
                    }
                }
            }
        }
    }
    let mtime = newest_file_mtime
        .or_else(|| fs::metadata(root).ok().and_then(|m| m.modified().ok()))
        .unwrap_or(UNIX_EPOCH);
    (total, mtime)
}

fn same_session_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let na = normalize_windows_path(&fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf()));
    let nb = normalize_windows_path(&fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf()));
    if cfg!(windows) {
        na.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .eq_ignore_ascii_case(nb.to_string_lossy().trim_end_matches(['\\', '/']))
    } else {
        na == nb
    }
}

fn next_pruning_tombstone_path(logs_root: &Path, raw_name: &OsStr) -> PathBuf {
    let mut base_name = OsString::from(PRUNING_TOMBSTONE_PREFIX);
    base_name.push(raw_name);
    let base = logs_root.join(&base_name);
    if fs::symlink_metadata(&base).is_err() {
        return base;
    }
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut candidate_name = base_name.clone();
        candidate_name.push(format!(".{pid}.{seq}"));
        let candidate = logs_root.join(candidate_name);
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut fallback_name = base_name;
    fallback_name.push(format!(".{pid}.{nanos}"));
    logs_root.join(fallback_name)
}

/// Atomically rename `dir` to a unique sibling `.pruning-<name>` tombstone directory
/// and then delete the tombstone recursively.
///
/// On Windows, open handles inside `dir` lacking `FILE_SHARE_DELETE` fail the initial
/// `fs::rename` atomically before any child files (such as `capture/completion.json`)
/// are unlinked, preventing corrupted half-deleted zombie session directories.
pub fn atomic_remove_dir_via_tombstone(dir: &Path) -> std::io::Result<()> {
    let Some(raw_name) = dir.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot remove directory without file name",
        ));
    };
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tombstone = next_pruning_tombstone_path(parent, raw_name);
    fs::rename(dir, &tombstone)?;
    fs::remove_dir_all(&tombstone)
}

/// Prune the oldest completed session directories under `logs_root` when total disk usage
/// exceeds `max_total_bytes`.
///
/// Behavior & protections:
/// - First attempts best-effort cleanup of any leftover `.pruning-*` tombstone directories from
///   previous runs.
/// - Only counts real session directories (direct child directories containing a `capture`
///   subdirectory) toward `total_bytes`, `sessions`, and `keep_recent` — ignoring utility folders
///   such as `logs/packages/`, loose files, symlinks, and junctions.
/// - Protects the `keep_recent` most recently modified session directories, `active_session_dir`
///   (if provided), and any session lacking `capture/completion.json`.
/// - Atomically renames each eligible session to a sibling `.pruning-<name>` tombstone before
///   calling `remove_dir_all`, so open handles (Uploader Workbench / AV on Windows) fail the
///   rename atomically without partially mutating or stripping `completion.json`.
///
/// Returns `(deleted_count, freed_bytes)`.
pub fn prune_old_completed_sessions(
    logs_root: &Path,
    max_total_bytes: u64,
    keep_recent: usize,
    active_session_dir: Option<&Path>,
) -> (usize, u64) {
    let Ok(rd) = fs::read_dir(logs_root) else {
        return (0, 0);
    };

    struct SessionEntry {
        path: PathBuf,
        name: String,
        size: u64,
        mtime: SystemTime,
    }

    let mut sessions: Vec<SessionEntry> = Vec::new();
    let mut total_bytes: u64 = 0;

    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(PRUNING_TOMBSTONE_PREFIX) {
            let _ = fs::remove_dir_all(&path);
            continue;
        }
        let capture_dir = path.join("capture");
        if !fs::symlink_metadata(&capture_dir).is_ok_and(|m| m.file_type().is_dir()) {
            continue;
        }
        let (size, mtime) = dir_size_and_mtime(&path);
        total_bytes = total_bytes.saturating_add(size);
        sessions.push(SessionEntry {
            path,
            name,
            size,
            mtime,
        });
    }

    if total_bytes <= max_total_bytes || sessions.len() <= keep_recent {
        return (0, 0);
    }

    sessions.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| b.name.cmp(&a.name)));

    let mut deleted_count: usize = 0;
    let mut freed_bytes: u64 = 0;

    for entry in sessions[keep_recent..].iter().rev() {
        if total_bytes <= max_total_bytes {
            break;
        }
        if active_session_dir.is_some_and(|active| same_session_path(active, &entry.path)) {
            continue;
        }
        if !entry.path.join("capture").join("completion.json").is_file() {
            continue;
        }
        if atomic_remove_dir_via_tombstone(&entry.path).is_ok() {
            total_bytes = total_bytes.saturating_sub(entry.size);
            deleted_count += 1;
            freed_bytes = freed_bytes.saturating_add(entry.size);
        }
    }

    (deleted_count, freed_bytes)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityRecord {
    #[serde(rename = "idHash")]
    pub id_hash: String,
    pub name: String,
    #[serde(rename = "nameSource")]
    pub name_source: String,
    #[serde(rename = "observedAt", default)]
    pub observed_at: String,
    #[serde(rename = "fromIdentityCache", default)]
    pub from_identity_cache: bool,
    #[serde(rename = "identityRecovery", default, skip_serializing_if = "Option::is_none")]
    pub identity_recovery: Option<String>,
}

pub fn is_valid_identity_record(row: &IdentityRecord) -> bool {
    row.id_hash.len() == 16
        && row
            .id_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && !row.name.trim().is_empty()
        && row.name.len() <= 256
        && !row
            .name
            .chars()
            .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f)
        && IDENTITY_SOURCES.contains(&row.name_source.as_str())
}

/// Versioned player nickname cache (`identity-cache/<clientBuildSha256>.json`), 1:1 port of `identity-cache.cjs`.
pub struct IdentityCache {
    pub file: PathBuf,
    pub version_file: Option<PathBuf>,
    pub client_build_sha256: String,
    pub names: HashMap<String, IdentityRecord>,
    pub recovered_from_cache: usize,
    pub recovered_from_history: usize,
    last_read_ms: i64,
    last_history_ms: i64,
}

impl IdentityCache {
    pub fn new(file: PathBuf, client_build_sha256: &str) -> Self {
        let valid_sha = client_build_sha256.len() == 64
            && client_build_sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let version_file = if valid_sha {
            file.parent()
                .map(|p| p.join("identity-cache").join(format!("{client_build_sha256}.json")))
        } else {
            None
        };
        Self {
            file,
            version_file,
            client_build_sha256: client_build_sha256.to_string(),
            names: HashMap::new(),
            recovered_from_cache: 0,
            recovered_from_history: 0,
            last_read_ms: i64::MIN,
            last_history_ms: i64::MIN,
        }
    }

    pub fn observe_live(&mut self, rec: IdentityRecord) -> bool {
        if !is_valid_identity_record(&rec) {
            return false;
        }
        if let Some(prev) = self.names.get(&rec.id_hash) {
            if prev.observed_at >= rec.observed_at && !prev.from_identity_cache {
                return false;
            }
        }
        self.names.insert(rec.id_hash.clone(), rec);
        true
    }

    fn merge(&mut self, rows: &[IdentityRecord], origin: &str) -> bool {
        let mut changed = false;
        for row in rows {
            if !is_valid_identity_record(row) {
                continue;
            }
            if let Some(prev) = self.names.get(&row.id_hash) {
                if prev.observed_at >= row.observed_at {
                    continue;
                }
            }
            let mut merged = row.clone();
            merged.from_identity_cache = true;
            merged.identity_recovery = Some(origin.to_string());
            self.names.insert(merged.id_hash.clone(), merged);
            if origin == "history" {
                self.recovered_from_history += 1;
            } else {
                self.recovered_from_cache += 1;
            }
            changed = true;
        }
        changed
    }

    pub fn recover(&mut self, now_ms: i64, needed: &[String], force: bool) -> bool {
        let Some(version_file) = self.version_file.clone() else {
            return false;
        };
        if !force && now_ms.saturating_sub(self.last_read_ms) < 5_000 {
            return false;
        }
        self.last_read_ms = now_ms;
        let mut changed = false;

        for candidate in [&self.file.clone(), &version_file] {
            if let Ok(bytes) = fs::read(candidate) {
                if let Ok(doc) = serde_json::from_slice::<Value>(strip_utf8_bom(&bytes)) {
                    if doc.get("clientBuildSha256").and_then(|v| v.as_str())
                        == Some(self.client_build_sha256.as_str())
                    {
                        if let Some(arr) = doc.get("names") {
                            if let Ok(rows) = serde_json::from_value::<Vec<IdentityRecord>>(arr.clone()) {
                                changed = self.merge(&rows, "cache") || changed;
                            }
                        }
                    }
                }
            }
        }

        // Cross-build cache recovery: character actor hashes (SHA-256 of server entity ID)
        // are stable across game client hotfixes, so merging sibling `identity-cache/*.json`
        // files immediately recovers the player's own nickname and past teammates after updates.
        if let Some(cache_dir) = version_file.parent() {
            if let Ok(rd) = fs::read_dir(cache_dir) {
                let mut sibling_files: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_file()
                            && p.extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                            && p != &version_file
                    })
                    .collect();
                sibling_files.sort();
                for sib in sibling_files {
                    if let Ok(bytes) = fs::read(&sib) {
                        if let Ok(doc) = serde_json::from_slice::<Value>(strip_utf8_bom(&bytes)) {
                            if let Some(arr) = doc.get("names") {
                                if let Ok(rows) =
                                    serde_json::from_value::<Vec<IdentityRecord>>(arr.clone())
                                {
                                    changed = self.merge(&rows, "cache") || changed;
                                }
                            }
                        }
                    }
                }
            }
        }

        let missing = self.names.is_empty() || needed.iter().any(|id| !self.names.contains_key(id));
        if missing && now_ms.saturating_sub(self.last_history_ms) >= 30_000 {
            self.last_history_ms = now_ms;
            if let Some(sessions_dir) = self.file.parent().map(|p| p.join("sessions")) {
                if let Ok(rd) = fs::read_dir(&sessions_dir) {
                    let mut dirs: Vec<String> = rd
                        .flatten()
                        .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
                        .map(|e| e.file_name().to_string_lossy().to_string())
                        .collect();
                    dirs.sort();
                    dirs.reverse();
                    dirs.truncate(64);
                    for name in dirs {
                        let dir = sessions_dir.join(name);
                        let Ok(cfg_bytes) = fs::read(dir.join("session.private.json")) else {
                            continue;
                        };
                        let Ok(cfg) = serde_json::from_slice::<Value>(strip_utf8_bom(&cfg_bytes)) else {
                            continue;
                        };
                        if cfg.get("clientBuildSha256").and_then(|v| v.as_str())
                            != Some(self.client_build_sha256.as_str())
                        {
                            continue;
                        }
                        let Ok(man_bytes) = fs::read(dir.join("capture/manifest.json")) else {
                            continue;
                        };
                        let Ok(manifest) = serde_json::from_slice::<Value>(strip_utf8_bom(&man_bytes)) else {
                            continue;
                        };
                        let expected_cfg_sha = hex::encode(Sha256::digest(&cfg_bytes));
                        if manifest.get("configSha256").and_then(|v| v.as_str())
                            != Some(expected_cfg_sha.as_str())
                        {
                            continue;
                        }
                        let Ok(id_bytes) = fs::read(dir.join("capture/identities.json")) else {
                            continue;
                        };
                        let Ok(id_doc) = serde_json::from_slice::<Value>(strip_utf8_bom(&id_bytes)) else {
                            continue;
                        };
                        if id_doc.pointer("/source/sessionId") != manifest.get("sessionId")
                            || id_doc.pointer("/source/mode").and_then(|v| v.as_str()) != Some("live")
                        {
                            continue;
                        }
                        if let Some(arr) = id_doc.get("names") {
                            if let Ok(rows) = serde_json::from_value::<Vec<IdentityRecord>>(arr.clone()) {
                                changed = self.merge(&rows, "history") || changed;
                            }
                        }
                    }
                }
            }
        }
        changed
    }

    pub fn publish(&self) -> Result<()> {
        let Some(ref version_file) = self.version_file else {
            return Ok(());
        };
        if self.names.is_empty() {
            return Ok(());
        }
        let mut valid_rows: Vec<&IdentityRecord> = self
            .names
            .values()
            .filter(|r| is_valid_identity_record(r))
            .collect();
        if valid_rows.is_empty() {
            return Ok(());
        }
        valid_rows.sort_by(|a, b| a.observed_at.cmp(&b.observed_at));
        if valid_rows.len() > 10_000 {
            valid_rows = valid_rows.split_off(valid_rows.len() - 10_000);
        }
        if let Some(parent) = version_file.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        atomic_write_json(
            version_file,
            &json!({
                "clientBuildSha256": self.client_build_sha256,
                "names": valid_rows,
            }),
        )
    }
}

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Atomic JSON writer using unique sibling temp file + non-destructive rename with Windows retry.
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os: OsString = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    let bytes = serde_json::to_vec(value)?;
    let mut guard = TempFileGuard::new(tmp.clone());
    {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_data().ok();
    }
    let mut last_err = None;
    for attempt in 0..8 {
        match fs::rename(&tmp, path) {
            Ok(()) => {
                guard.disarm();
                return Ok(());
            }
            Err(e) => {
                let retryable = matches!(e.kind(), std::io::ErrorKind::PermissionDenied)
                    || matches!(e.raw_os_error(), Some(5 | 32 | 33));
                last_err = Some(e);
                if !retryable || attempt == 7 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
    Err(last_err.unwrap().into())
}

/// Buffered multi-file JSONL append writer (64 KiB buffer per file, matching `ledger-writer.cjs`).
pub struct LedgerWriter {
    files: HashMap<PathBuf, BufWriter<File>>,
}

impl Default for LedgerWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl LedgerWriter {
    pub fn new() -> Self {
        Self {
            files: HashMap::new(),
        }
    }

    pub fn append_line(&mut self, path: &Path, line: &str) -> Result<()> {
        if !self.files.contains_key(path) {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let f = OpenOptions::new().create(true).append(true).open(path)?;
            self.files
                .insert(path.to_path_buf(), BufWriter::with_capacity(64 * 1024, f));
        }
        let w = self.files.get_mut(path).unwrap();
        w.write_all(line.as_bytes())?;
        if !line.ends_with('\n') {
            w.write_all(b"\n")?;
        }
        Ok(())
    }

    pub fn append_json<T: Serialize>(&mut self, path: &Path, value: &T) -> Result<()> {
        let s = serde_json::to_string(value)?;
        self.append_line(path, &s)
    }

    pub fn flush(&mut self) -> Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        for w in self.files.values_mut() {
            if let Err(e) = w.flush() {
                if first_err.is_none() {
                    first_err = Some(e.into());
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn close_file(&mut self, path: &Path) -> Result<()> {
        if let Some(mut w) = self.files.remove(path) {
            w.flush()?;
        }
        Ok(())
    }

    pub fn close_dir(&mut self, dir: &Path) -> Result<()> {
        let keys: Vec<PathBuf> = self
            .files
            .keys()
            .filter(|path| path.starts_with(dir))
            .cloned()
            .collect();
        let mut first_err: Option<anyhow::Error> = None;
        for key in keys {
            if let Some(mut w) = self.files.remove(&key) {
                if let Err(e) = w.flush() {
                    if first_err.is_none() {
                        first_err = Some(e.into());
                    }
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn close(&mut self) -> Result<()> {
        let res = self.flush();
        self.files.clear();
        res
    }
}

impl Drop for LedgerWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_session_roots_prioritizes_portable_logs_dir() {
        let tmp = std::env::temp_dir().join(format!(
            "yysls_roots_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let roots = resolve_session_roots(&tmp);
        assert!(!roots.is_empty());
        assert_eq!(roots[0], portable_logs_dir());
        assert!(roots[0].ends_with("logs"));
        assert!(roots.iter().any(|r| r == &tmp.join("sessions")));
        let _ = fs::remove_dir_all(&tmp);
    }
}
