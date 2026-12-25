//! Native GitHub Releases hot-updater (`热更新`) for `yysls-logs-rs`.
//!
//! Versioning convention:
//! - Release baseline: `1.0.0`
//! - Major / feature update ("大版本"): bump 2nd digit (`MINOR + 1`, `PATCH = 0`), e.g. `1.0.0 -> 1.1.0`
//! - Patch / bugfix update ("小版本"): bump 3rd digit (`PATCH + 1`), e.g. `1.0.0 -> 1.0.1`
//!
//! Update pipeline:
//! 1. Query `https://api.github.com/repos/zoffyultraman/yysls-logs-rs/releases/latest`
//! 2. Compare SemVer `(major, minor, patch)` against `env!("CARGO_PKG_VERSION")`
//! 3. Stream-download single-layer `yysls-logs-rs-win-x64.zip` and verify `.sha256` digest when present
//! 4. Extract purely in Rust (with zip-slip protection) into `%TEMP%\yysls-logs-update-<pid>\stage\`
//! 5. Validate staged `yysls-logs.exe` and `resources/config/rdps-simple-v1.json`
//! 6. Launch the staged `yysls-logs.exe --apply-update ...` GUI binary directly (zero `cmd.exe`,
//!    zero `findstr`, zero black console window, native UTF-16 Windows paths), gracefully quit,
//!    wait on parent PID via Win32 `WaitForSingleObject`, replace files (preserving custom
//!    `theme.json` & `%APPDATA%\YyslsLogs\*`), relaunch the installed binary, and clean up temp!

use crate::logging::log_line;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELEASES_PAGE_URL: &str = "https://github.com/zoffyultraman/yysls-logs-rs/releases";
const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/zoffyultraman/yysls-logs-rs/releases/latest";
const ASSET_ZIP_NAME: &str = "yysls-logs-rs-win-x64.zip";
const ASSET_SHA_NAME: &str = "yysls-logs-rs-win-x64.zip.sha256";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseUpdateInfo {
    pub version: String,
    pub tag_name: String,
    pub zip_url: String,
    pub sha256_url: Option<String>,
    pub html_url: String,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateUiState {
    Idle,
    Checking,
    UpToDate,
    Available(ReleaseUpdateInfo),
    Downloading { version: String, progress_pct: u8 },
    Applying { version: String },
    Failed(String),
}

#[derive(Debug, Deserialize)]
struct GithubReleaseApi {
    tag_name: String,
    html_url: Option<String>,
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GithubAssetApi>,
}

#[derive(Debug, Deserialize)]
struct GithubAssetApi {
    name: String,
    browser_download_url: String,
}

/// Parse `"v1.2.3"`, `"1.2.3"`, or `"0.1.0-alpha.0"` into `(major, minor, patch)`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` iff `remote` is strictly newer than `current` (ignoring leading `v`).
/// A stable release `1.0.0` is also considered newer than a pre-release `1.0.0-alpha.0`.
pub fn is_newer_version(current: &str, remote: &str) -> bool {
    let (Some(cur), Some(rem)) = (parse_semver(current), parse_semver(remote)) else {
        return false;
    };
    if rem != cur {
        return rem > cur;
    }
    let cur_pre = current.contains('-');
    let rem_pre = remote.contains('-');
    cur_pre && !rem_pre
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(format!("yysls-logs-rs/{CURRENT_VERSION}"))
        .build()
        .context("failed to initialize HTTP client")
}

/// Query GitHub Releases for a newer stable build.
/// Returns `Ok(None)` when already up to date or no release has been published yet.
pub fn check_latest_release() -> Result<Option<ReleaseUpdateInfo>> {
    let client = build_http_client(15)?;
    let resp = client
        .get(LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .context("无法连接 GitHub 检查更新（请检查网络或代理）")?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        bail!("GitHub Release 查询失败: HTTP {}", resp.status());
    }

    let rel: GithubReleaseApi = resp.json().context("解析 GitHub Release 元数据失败")?;
    if rel.draft || rel.prerelease {
        return Ok(None);
    }
    if !is_newer_version(CURRENT_VERSION, &rel.tag_name) {
        return Ok(None);
    }

    let zip_asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(ASSET_ZIP_NAME))
        .or_else(|| {
            rel.assets.iter().find(|a| {
                let lower = a.name.to_ascii_lowercase();
                lower.ends_with(".zip") && lower.contains("win-x64")
            })
        })
        .context("新版本尚未上传 Windows x64 压缩包制品")?;

    let sha_asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(ASSET_SHA_NAME))
        .or_else(|| {
            rel.assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".sha256"))
        });

    let clean_ver = rel
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    let notes = rel
        .body
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(6)
        .collect::<Vec<_>>()
        .join("\n");

    Ok(Some(ReleaseUpdateInfo {
        version: clean_ver,
        tag_name: rel.tag_name,
        zip_url: zip_asset.browser_download_url.clone(),
        sha256_url: sha_asset.map(|a| a.browser_download_url.clone()),
        html_url: rel
            .html_url
            .unwrap_or_else(|| RELEASES_PAGE_URL.to_string()),
        notes,
    }))
}

struct TempDirCleanupGuard {
    dir: Option<PathBuf>,
}

impl TempDirCleanupGuard {
    fn new(dir: PathBuf) -> Self {
        Self { dir: Some(dir) }
    }

    fn disarm(&mut self) {
        self.dir = None;
    }
}

impl Drop for TempDirCleanupGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take() {
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

/// Download release zip, verify SHA-256 digest (when published), extract safely in pure Rust,
/// and return the staged root directory containing `yysls-logs.exe` and `resources/`.
pub fn download_and_stage_update<F>(
    info: &ReleaseUpdateInfo,
    mut on_progress: F,
) -> Result<PathBuf>
where
    F: FnMut(u8),
{
    let work_dir = std::env::temp_dir().join(format!("yysls-logs-update-{}", std::process::id()));
    if work_dir.exists() {
        let _ = fs::remove_dir_all(&work_dir);
    }
    fs::create_dir_all(&work_dir).context("创建临时更新目录失败")?;
    // Automatically delete `work_dir` on any error/panic; disarmed only after staging succeeds.
    // Declared before any handles inside `work_dir` so all file handles close before `Drop` runs.
    let mut work_dir_guard = TempDirCleanupGuard::new(work_dir.clone());

    let zip_path = work_dir.join("update.zip");
    let client = build_http_client(180)?;

    // Required SHA-256 manifest fetch whenever the release published a `.sha256` asset
    let expected_sha = resolve_expected_sha256_with(
        info.sha256_url.as_deref(),
        Duration::from_millis(500),
        |sha_url| {
            let r = client
                .get(sha_url)
                .send()
                .context("请求 .sha256 校验文件失败")?;
            if !r.status().is_success() {
                bail!("HTTP {}", r.status());
            }
            r.text().context("读取 .sha256 校验内容失败")
        },
    )?;

    log_line(&format!(
        "Updater: downloading {} from {}",
        info.tag_name, info.zip_url
    ));
    on_progress(1);
    let mut resp = client
        .get(&info.zip_url)
        .send()
        .context("下载新版本压缩包失败")?;
    if !resp.status().is_success() {
        bail!("下载新版本失败: HTTP {}", resp.status());
    }

    let total_bytes = resp.content_length().unwrap_or(0);
    let mut out_file = File::create(&zip_path).context("写入临时更新包失败")?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_pct: u8 = 1;
    let mut buf = [0u8; 64 * 1024];

    loop {
        let n = resp.read(&mut buf).context("读取更新包数据流中断")?;
        if n == 0 {
            break;
        }
        out_file.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        downloaded += n as u64;
        if total_bytes > 0 {
            let pct = ((downloaded as f64 / total_bytes as f64) * 85.0)
                .round()
                .clamp(1.0, 85.0) as u8;
            if pct > last_pct {
                last_pct = pct;
                on_progress(pct);
            }
        }
    }
    out_file.flush()?;
    drop(out_file);

    let actual_sha = hex::encode(hasher.finalize());
    if let Some(exp) = expected_sha {
        if !actual_sha.eq_ignore_ascii_case(&exp) {
            bail!("更新包 SHA-256 校验失败（期望 {exp}，实际 {actual_sha}）");
        }
        log_line(&format!("Updater: SHA-256 verified OK ({actual_sha})"));
    }

    on_progress(90);
    let stage_dir = work_dir.join("stage");
    extract_zip_safely(&zip_path, &stage_dir)?;
    on_progress(98);

    let payload_root = locate_staged_root(&stage_dir)
        .context("更新包结构校验失败：未找到 yysls-logs.exe 或 resources/config")?;
    on_progress(100);
    work_dir_guard.disarm();
    Ok(payload_root)
}

fn resolve_expected_sha256_with<F>(
    sha256_url: Option<&str>,
    retry_delay: Duration,
    mut fetch_once: F,
) -> Result<Option<String>>
where
    F: FnMut(&str) -> Result<String>,
{
    let Some(sha_url) = sha256_url else {
        return Ok(None);
    };
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..2 {
        match fetch_once(sha_url) {
            Ok(text) => {
                if let Some(sha) = parse_sha256_text(&text) {
                    return Ok(Some(sha));
                }
                last_err = Some(anyhow::anyhow!(".sha256 校验文件格式无效"));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
        if attempt == 0 && !retry_delay.is_zero() {
            std::thread::sleep(retry_delay);
        }
    }
    bail!(
        "获取或解析更新包 SHA-256 校验文件失败（已重试）：{}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "未知错误".to_string())
    );
}

pub fn parse_sha256_text(text: &str) -> Option<String> {
    let token = text.split_whitespace().next()?.trim();
    if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn extract_zip_safely(zip_path: &Path, dst_dir: &Path) -> Result<()> {
    fs::create_dir_all(dst_dir)?;
    let file = File::open(zip_path).context("无法打开下载的更新包")?;
    let mut archive = zip::ZipArchive::new(file).context("更新包 ZIP 格式无效")?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let Some(rel_path) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            continue;
        };
        let out_path = dst_dir.join(rel_path);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&out_path)?;
            std::io::copy(&mut entry, &mut out)?;
        }
    }
    Ok(())
}

fn locate_staged_root(stage_dir: &Path) -> Option<PathBuf> {
    let is_valid = |p: &Path| {
        p.join("yysls-logs.exe").is_file()
            && p.join("resources/config/rdps-simple-v1.json").is_file()
    };
    if is_valid(stage_dir) {
        return Some(stage_dir.to_path_buf());
    }
    if let Ok(rd) = fs::read_dir(stage_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && is_valid(&p) {
                return Some(p);
            }
        }
    }
    None
}

/// Spawn the newly staged GUI executable (`%TEMP%\yysls-logs-update-<pid>\stage\yysls-logs.exe`)
/// in `--apply-update` mode so the entire self-replacement runs in pure Rust with native UTF-16
/// Windows APIs (`WaitForSingleObject` on parent PID, retry-safe file copy, zero `cmd.exe` /
/// `findstr` pipe hangs, and zero black console windows).
pub fn spawn_self_replace_and_relaunch(staged_root: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let cur_exe = std::env::current_exe().context("无法获取当前程序路径")?;
        let install_dir = cur_exe
            .parent()
            .context("无法获取当前安装目录")?
            .to_path_buf();
        let staged_exe = staged_root.join("yysls-logs.exe");
        if !staged_exe.is_file() {
            bail!("暂存目录中未找到新版 yysls-logs.exe");
        }
        let pid = std::process::id();
        let cleanup_dir = staged_root
            .ancestors()
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("yysls-logs-update"))
            })
            .map(Path::to_path_buf)
            .unwrap_or_else(|| staged_root.parent().unwrap_or(staged_root).to_path_buf());

        std::process::Command::new(&staged_exe)
            .arg("--apply-update")
            .arg("--wait-pid")
            .arg(pid.to_string())
            .arg("--source")
            .arg(staged_root.as_os_str())
            .arg("--target")
            .arg(install_dir.as_os_str())
            .arg("--cleanup")
            .arg(cleanup_dir.as_os_str())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .context("启动新版热更新进程失败")?;
        log_line(&format!(
            "Updater: launched pure-Rust GUI helper {}",
            staged_exe.display()
        ));
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = staged_root;
        bail!("self-update is only supported on Windows")
    }
}

/// Inspect process CLI args before logging or single-instance mutex acquisition:
/// - `--apply-update`: wait for old process PID to exit, copy staged files into install dir,
///   relaunch installed `yysls-logs.exe --cleanup-update-dir ...`, and return `true` to exit.
/// - `--cleanup-update-dir <dir>`: spawn background cleanup thread and return `false` to continue.
pub fn maybe_handle_updater_cli() -> bool {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();

    if args.iter().any(|a| a == "--apply-update") {
        let wait_pid = arg_after(&args, "--wait-pid")
            .and_then(|v| v.to_str())
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let source = arg_after(&args, "--source").map(PathBuf::from);
        let target = arg_after(&args, "--target").map(PathBuf::from);
        let cleanup = arg_after(&args, "--cleanup").map(PathBuf::from);

        if let (Some(src), Some(dst)) = (source, target) {
            if let Err(e) = apply_update_and_relaunch(wait_pid, &src, &dst, cleanup.as_deref()) {
                append_helper_log(&dst, &format!("Updater helper FAILED: {e:#}"));
                show_blocking_error_dialog(
                    "燕云 Logs · 自动热更新失败",
                    &format!(
                        "替换更新文件时发生错误：\n{e:#}\n\n请确认已退出旧版程序，或前往 GitHub Releases 手动解压覆盖。"
                    ),
                );
            }
        }
        return true;
    }

    if let Some(dir) = arg_after(&args, "--cleanup-update-dir").map(PathBuf::from) {
        let is_safe_temp = dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("yysls-logs-update"));
        if is_safe_temp {
            std::thread::Builder::new()
                .name("yysls-update-cleanup".into())
                .spawn(move || {
                    std::thread::sleep(Duration::from_millis(1500));
                    for _ in 0..12 {
                        if !dir.exists() || fs::remove_dir_all(&dir).is_ok() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                })
                .ok();
        }
    }

    false
}

fn arg_after<'a>(args: &'a [std::ffi::OsString], flag: &str) -> Option<&'a std::ffi::OsStr> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_os_str())
}

fn apply_update_and_relaunch(
    wait_pid: u32,
    source: &Path,
    target: &Path,
    cleanup: Option<&Path>,
) -> Result<()> {
    wait_for_pid_exit(wait_pid, 15_000);
    apply_staged_files(source, target)?;
    append_helper_log(
        target,
        &format!("Updater helper: applied v{CURRENT_VERSION} cleanly, relaunching..."),
    );

    let new_exe = target.join("yysls-logs.exe");
    let mut cmd = std::process::Command::new(&new_exe);
    cmd.current_dir(target)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(dir) = cleanup {
        cmd.arg("--cleanup-update-dir").arg(dir.as_os_str());
    }
    cmd.spawn().context("重启新版 yysls-logs.exe 失败")?;
    Ok(())
}

#[cfg(windows)]
fn wait_for_pid_exit(pid: u32, timeout_ms: u32) {
    if pid == 0 {
        return;
    }
    unsafe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};
        const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if !handle.is_null() {
            let _ = WaitForSingleObject(handle, timeout_ms);
            CloseHandle(handle);
        }
    }
    // Brief grace window for Windows/Defender to release executable file locks cleanly.
    std::thread::sleep(Duration::from_millis(250));
}

#[cfg(not(windows))]
fn wait_for_pid_exit(_pid: u32, _timeout_ms: u32) {}

/// Copy all staged update payload files into `target` with retry resilience while preserving
/// user-customized `theme.json` and external `%APPDATA%\YyslsLogs\*` data.
///
/// Backs up existing `yysls-logs.exe` and `resources/` before overwriting and rolls back
/// automatically on any mid-copy error so a failed upgrade never leaves a mixed-version install.
pub fn apply_staged_files(source: &Path, target: &Path) -> Result<()> {
    apply_staged_files_with(source, target, copy_dir_recursive)
}

fn restore_dir_from_backup(backup_res: &Path, dst_res: &Path) {
    if fs::remove_dir_all(dst_res).is_ok() && fs::rename(backup_res, dst_res).is_ok() {
        return;
    }
    let _ = copy_dir_recursive(backup_res, dst_res);
}

fn apply_staged_files_with<F>(source: &Path, target: &Path, copy_resources: F) -> Result<()>
where
    F: FnOnce(&Path, &Path) -> Result<()>,
{
    let src_exe = source.join("yysls-logs.exe");
    if !src_exe.is_file() {
        bail!("暂存目录中未找到新版 yysls-logs.exe");
    }

    fs::create_dir_all(target).context("无法创建目标安装目录")?;

    let backup_dir = target.join(format!(
        ".yysls-update-backup-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    fs::create_dir_all(&backup_dir).context("创建热更新备份目录失败")?;
    let _backup_guard = TempDirCleanupGuard::new(backup_dir.clone());

    let dst_exe = target.join("yysls-logs.exe");
    let had_exe = dst_exe.is_file();
    let backup_exe = backup_dir.join("yysls-logs.exe");
    if had_exe {
        copy_file_with_retry(&dst_exe, &backup_exe, 5, 100)
            .context("备份旧版 yysls-logs.exe 失败")?;
    }

    let src_res = source.join("resources");
    let dst_res = target.join("resources");
    let has_src_res = src_res.is_dir();
    let had_res = dst_res.is_dir();
    let backup_res = backup_dir.join("resources");
    if has_src_res && had_res {
        copy_dir_recursive(&dst_res, &backup_res).context("备份旧版 resources 资源目录失败")?;
    }

    // Critical transactional updates (`yysls-logs.exe` + `resources/`):
    // roll back both if either step fails.
    let mut resources_touched = false;
    let critical_res: Result<()> = (|| {
        // Main binary (required; retry up to ~7s for AV/OS file lock release)
        copy_file_with_retry(&src_exe, &dst_exe, 35, 200)
            .context("替换 yysls-logs.exe 失败")?;

        // Sync `resources/` tree
        if has_src_res {
            resources_touched = true;
            copy_resources(&src_res, &dst_res).context("更新 resources 资源目录失败")?;
        }
        Ok(())
    })();

    if let Err(err) = critical_res {
        if resources_touched {
            if had_res {
                restore_dir_from_backup(&backup_res, &dst_res);
            } else {
                let _ = fs::remove_dir_all(&dst_res);
            }
        }
        if had_exe {
            let _ = copy_file_with_retry(&backup_exe, &dst_exe, 10, 100);
        } else {
            let _ = fs::remove_file(&dst_exe);
        }
        return Err(err);
    }

    // Uploader shim (optional; don't abort whole upgrade if user left uploader open)
    let src_uploader = source.join("yylogs上传器.exe");
    if src_uploader.is_file() {
        if let Err(e) = copy_file_with_retry(
            &src_uploader,
            &target.join("yylogs上传器.exe"),
            6,
            150,
        ) {
            append_helper_log(target, &format!("Updater helper warning (uploader): {e:#}"));
        }
    }

    for doc in ["README.md", "LICENSE"] {
        let src_doc = source.join(doc);
        if src_doc.is_file() {
            let _ = copy_file_with_retry(&src_doc, &target.join(doc), 5, 100);
        }
    }

    // Preserve user's existing `theme.json`
    let src_theme = source.join("theme.json");
    let dst_theme = target.join("theme.json");
    if src_theme.is_file() && !dst_theme.exists() {
        let _ = copy_file_with_retry(&src_theme, &dst_theme, 5, 100);
    }

    Ok(())
}

fn copy_file_with_retry(src: &Path, dst: &Path, attempts: u32, delay_ms: u64) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut last_err = None;
    for attempt in 0..attempts.max(1) {
        match fs::copy(src, dst) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt + 1 < attempts {
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
            }
        }
    }
    Err(last_err.unwrap().into())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if file_type.is_file() {
            copy_file_with_retry(&from, &to, 10, 100)?;
        }
    }
    Ok(())
}

fn append_helper_log(target_dir: &Path, msg: &str) {
    let path = target_dir.join("yysls-logs.log");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
        let _ = writeln!(f, "[{ts}] {msg}");
    }
}

fn show_blocking_error_dialog(title_str: &str, body_str: &str) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            MB_ICONERROR, MB_OK, MB_TOPMOST, MessageBoxW,
        };
        let title: Vec<u16> = title_str
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let body: Vec<u16> = body_str
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        MessageBoxW(
            std::ptr::null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR | MB_TOPMOST,
        );
    }
    #[cfg(not(windows))]
    {
        let _ = (title_str, body_str);
    }
}

/// Show a non-blocking Win32 Yes/No dialog asking whether to apply an available hot-update.
pub fn prompt_update_available_async(
    info: ReleaseUpdateInfo,
    on_confirm: impl FnOnce() + Send + 'static,
) {
    #[cfg(windows)]
    {
        std::thread::Builder::new()
            .name("yysls-update-prompt".into())
            .spawn(move || unsafe {
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    IDYES, MB_ICONINFORMATION, MB_TOPMOST, MB_YESNO, MessageBoxW,
                };
                let title: Vec<u16> = format!("燕云 Logs · 发现新版本 v{}\0", info.version)
                    .encode_utf16()
                    .collect();
                let notes_block = if info.notes.is_empty() {
                    String::new()
                } else {
                    format!("\n\n更新内容：\n{}", info.notes)
                };
                let body: Vec<u16> = format!(
                    "检测到新版本 v{}（当前版本 v{}）。{}\n\n是否立即自动下载并热更新？（更新完成后将自动重启，保留你的布局与配置）\0",
                    info.version, CURRENT_VERSION, notes_block
                )
                .encode_utf16()
                .collect();
                let ret = MessageBoxW(
                    std::ptr::null_mut(),
                    body.as_ptr(),
                    title.as_ptr(),
                    MB_YESNO | MB_ICONINFORMATION | MB_TOPMOST,
                );
                if ret == IDYES {
                    on_confirm();
                }
            })
            .ok();
    }
    #[cfg(not(windows))]
    {
        let _ = (info, on_confirm);
    }
}

/// Show a non-blocking Win32 info popup for manual update check results (up-to-date or error).
pub fn show_update_notice_async(title_str: String, body_str: String, open_releases_on_yes: bool) {
    #[cfg(windows)]
    {
        std::thread::Builder::new()
            .name("yysls-update-notice".into())
            .spawn(move || unsafe {
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    IDYES, MB_ICONINFORMATION, MB_OK, MB_TOPMOST, MB_YESNO, MessageBoxW,
                };
                let title: Vec<u16> = title_str
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let body: Vec<u16> = body_str
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let flags = if open_releases_on_yes {
                    MB_YESNO | MB_ICONINFORMATION | MB_TOPMOST
                } else {
                    MB_OK | MB_ICONINFORMATION | MB_TOPMOST
                };
                let ret = MessageBoxW(std::ptr::null_mut(), body.as_ptr(), title.as_ptr(), flags);
                if open_releases_on_yes && ret == IDYES {
                    crate::win32_overlay::open_url_in_browser(RELEASES_PAGE_URL);
                }
            })
            .ok();
    }
    #[cfg(not(windows))]
    {
        let _ = (title_str, body_str, open_releases_on_yes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn semver_rules_support_major_minor_patch_bumps() {
        assert_eq!(parse_semver("v1.0.0"), Some((1, 0, 0)));
        assert_eq!(parse_semver("1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver("0.1.0-alpha.0"), Some((0, 1, 0)));

        // Patch ("小版本" +1)
        assert!(is_newer_version("1.0.0", "v1.0.1"));
        assert!(!is_newer_version("1.0.1", "v1.0.0"));
        assert!(!is_newer_version("1.0.0", "v1.0.0"));

        // Minor ("大版本" 2nd digit +1)
        assert!(is_newer_version("1.0.9", "v1.1.0"));
        assert!(is_newer_version("1.1.0", "v1.2.0"));

        // Pre-release to stable
        assert!(is_newer_version("1.0.0-alpha.0", "v1.0.0"));
        assert!(is_newer_version("0.1.0-alpha.0", "v1.0.0"));
    }

    #[test]
    fn parse_sha256_extracts_valid_64_hex() {
        let h = "a".repeat(64);
        assert_eq!(
            parse_sha256_text(&format!("{h}  yysls-logs-rs-win-x64.zip\n")),
            Some(h)
        );
        assert_eq!(parse_sha256_text("not-a-hash"), None);
    }

    #[test]
    fn resolve_expected_sha256_retries_once_and_fails_closed() {
        let valid = "b".repeat(64);

        // No published .sha256 asset -> Ok(None) without fetching
        let mut calls = 0usize;
        let none_res = resolve_expected_sha256_with(None, Duration::ZERO, |_| {
            calls += 1;
            Ok(valid.clone())
        })
        .unwrap();
        assert_eq!(none_res, None);
        assert_eq!(calls, 0);

        // First attempt fails, second succeeds -> recovers cleanly
        let mut calls = 0usize;
        let recovered =
            resolve_expected_sha256_with(Some("https://example/test.sha256"), Duration::ZERO, |_| {
                calls += 1;
                if calls == 1 {
                    bail!("transient network error");
                }
                Ok(format!("{valid}  yysls-logs-rs-win-x64.zip\n"))
            })
            .unwrap();
        assert_eq!(recovered, Some(valid.clone()));
        assert_eq!(calls, 2);

        // Persistent fetch failure -> retries once (2 total attempts) then errors
        let mut calls = 0usize;
        let err_fetch =
            resolve_expected_sha256_with(Some("https://example/test.sha256"), Duration::ZERO, |_| {
                calls += 1;
                bail!("HTTP 503");
            });
        assert!(err_fetch.is_err());
        assert_eq!(calls, 2);

        // Malformed .sha256 body -> retries once then errors (never silently skips verification)
        let mut calls = 0usize;
        let err_parse =
            resolve_expected_sha256_with(Some("https://example/test.sha256"), Duration::ZERO, |_| {
                calls += 1;
                Ok("<html>bad gateway</html>".to_string())
            });
        assert!(err_parse.is_err());
        assert_eq!(calls, 2);
    }

    #[test]
    fn extracts_single_layer_update_zip_safely() {
        let dir = std::env::temp_dir().join(format!(
            "yysls_updater_test_{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("test.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file("yysls-logs.exe", opts).unwrap();
            zw.write_all(b"MZ_FAKE_EXE").unwrap();
            zw.start_file("resources/config/rdps-simple-v1.json", opts)
                .unwrap();
            zw.write_all(b"{}").unwrap();
            zw.finish().unwrap();
        }
        let stage = dir.join("stage");
        extract_zip_safely(&zip_path, &stage).unwrap();
        let root = locate_staged_root(&stage).expect("valid staged root");
        assert_eq!(root, stage);
        assert_eq!(fs::read(root.join("yysls-logs.exe")).unwrap(), b"MZ_FAKE_EXE");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_staged_files_replaces_binaries_and_preserves_user_theme() {
        let base = std::env::temp_dir().join(format!(
            "yysls_apply_test_{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let src = base.join("stage");
        let dst = base.join("install");
        fs::create_dir_all(src.join("resources/config")).unwrap();
        fs::create_dir_all(dst.join("resources/config")).unwrap();

        fs::write(src.join("yysls-logs.exe"), b"NEW_EXE_1_0_2").unwrap();
        fs::write(src.join("yylogs上传器.exe"), b"NEW_SHIM").unwrap();
        fs::write(src.join("LICENSE"), b"GPL3").unwrap();
        fs::write(src.join("README.md"), b"NEW_README").unwrap();
        fs::write(src.join("theme.json"), b"{\"default\":true}").unwrap();
        fs::write(src.join("resources/config/rdps-simple-v1.json"), b"{\"v\":2}").unwrap();

        fs::write(dst.join("yysls-logs.exe"), b"OLD_EXE_1_0_0").unwrap();
        fs::write(dst.join("theme.json"), b"{\"custom\":true}").unwrap();
        fs::write(dst.join("resources/config/rdps-simple-v1.json"), b"{\"v\":1}").unwrap();

        apply_staged_files(&src, &dst).unwrap();

        assert_eq!(fs::read(dst.join("yysls-logs.exe")).unwrap(), b"NEW_EXE_1_0_2");
        assert_eq!(fs::read(dst.join("yylogs上传器.exe")).unwrap(), b"NEW_SHIM");
        assert_eq!(fs::read(dst.join("LICENSE")).unwrap(), b"GPL3");
        assert_eq!(fs::read(dst.join("README.md")).unwrap(), b"NEW_README");
        assert_eq!(fs::read(dst.join("theme.json")).unwrap(), b"{\"custom\":true}");
        assert_eq!(
            fs::read(dst.join("resources/config/rdps-simple-v1.json")).unwrap(),
            b"{\"v\":2}"
        );
        // Backup directory is cleaned up after successful apply.
        let leftover_backups: Vec<_> = fs::read_dir(&dst)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(".yysls-update-backup-"))
            })
            .collect();
        assert!(leftover_backups.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn apply_staged_files_rolls_back_exe_and_resources_on_mid_copy_error() {
        let base = std::env::temp_dir().join(format!(
            "yysls_apply_rollback_{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let src = base.join("stage");
        let dst = base.join("install");
        fs::create_dir_all(src.join("resources/config")).unwrap();
        fs::create_dir_all(dst.join("resources/config")).unwrap();

        fs::write(src.join("yysls-logs.exe"), b"NEW_EXE_2_0_0").unwrap();
        fs::write(src.join("resources/config/rdps-simple-v1.json"), b"{\"v\":2}").unwrap();

        fs::write(dst.join("yysls-logs.exe"), b"OLD_EXE_1_0_0").unwrap();
        fs::write(dst.join("theme.json"), b"{\"custom\":true}").unwrap();
        fs::write(dst.join("resources/config/rdps-simple-v1.json"), b"{\"v\":1}").unwrap();

        let res = apply_staged_files_with(&src, &dst, |_src_res, dst_res| {
            // Simulate partial overwrite + newly created file before mid-copy error
            fs::write(dst_res.join("config/rdps-simple-v1.json"), b"{\"v\":2_PARTIAL}")?;
            fs::write(dst_res.join("config/new-unreleased.json"), b"partial")?;
            bail!("simulated AV lock during resources copy");
        });
        assert!(res.is_err());

        // Both exe and resources must be rolled back to exact pre-upgrade state,
        // newly introduced partial files removed, and backup dir cleaned up.
        assert_eq!(fs::read(dst.join("yysls-logs.exe")).unwrap(), b"OLD_EXE_1_0_0");
        assert_eq!(
            fs::read(dst.join("resources/config/rdps-simple-v1.json")).unwrap(),
            b"{\"v\":1}"
        );
        assert!(!dst.join("resources/config/new-unreleased.json").exists());
        assert_eq!(fs::read(dst.join("theme.json")).unwrap(), b"{\"custom\":true}");
        let leftover_backups: Vec<_> = fs::read_dir(&dst)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(".yysls-update-backup-"))
            })
            .collect();
        assert!(leftover_backups.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn temp_dir_cleanup_guard_deletes_on_error_and_preserves_when_disarmed() {
        let base = std::env::temp_dir().join(format!(
            "yysls_guard_test_{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let armed_dir = base.join("armed");
        let disarmed_dir = base.join("disarmed");
        fs::create_dir_all(&armed_dir).unwrap();
        fs::write(armed_dir.join("update.zip"), b"partial").unwrap();
        fs::create_dir_all(&disarmed_dir).unwrap();
        fs::write(disarmed_dir.join("update.zip"), b"ok").unwrap();

        {
            let _guard = TempDirCleanupGuard::new(armed_dir.clone());
            let mut ok_guard = TempDirCleanupGuard::new(disarmed_dir.clone());
            ok_guard.disarm();
        }

        assert!(!armed_dir.exists());
        assert!(disarmed_dir.join("update.zip").is_file());
        let _ = fs::remove_dir_all(&base);
    }
}
