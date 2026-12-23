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
//! 4. Extract purely in Rust (with zip-slip protection) into `%TEMP%\yysls-logs-update\stage\`
//! 5. Validate staged `yysls-logs.exe` and `resources/config/rdps-simple-v1.json`
//! 6. Launch hidden atomic self-replace script (`apply_update.cmd`), gracefully quit, replace files
//!    (preserving custom `theme.json` & `%APPDATA%\YyslsLogs\*`), and auto-relaunch the new version!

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

/// Download release zip, verify SHA-256 digest (when published), extract safely in pure Rust,
/// and return the staged root directory containing `yysls-logs.exe` and `resources/`.
pub fn download_and_stage_update<F>(
    info: &ReleaseUpdateInfo,
    mut on_progress: F,
) -> Result<PathBuf>
where
    F: FnMut(u8),
{
    let work_dir = std::env::temp_dir().join("yysls-logs-update");
    if work_dir.exists() {
        let _ = fs::remove_dir_all(&work_dir);
    }
    fs::create_dir_all(&work_dir).context("创建临时更新目录失败")?;

    let zip_path = work_dir.join("update.zip");
    let client = build_http_client(180)?;

    // Optional SHA-256 manifest fetch
    let expected_sha = if let Some(ref sha_url) = info.sha256_url {
        match client.get(sha_url).send() {
            Ok(r) if r.status().is_success() => {
                let text = r.text().unwrap_or_default();
                parse_sha256_text(&text)
            }
            _ => None,
        }
    } else {
        None
    };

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
    Ok(payload_root)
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

/// Spawn a detached hidden Windows updater script that waits for the current process to exit,
/// replaces executables and `resources/` (preserving user `theme.json` & `%APPDATA%\YyslsLogs`),
/// relaunches `yysls-logs.exe`, and cleans up the temp staging directory.
pub fn spawn_self_replace_and_relaunch(staged_root: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        let cur_exe = std::env::current_exe().context("无法获取当前程序路径")?;
        let install_dir = cur_exe
            .parent()
            .context("无法获取当前安装目录")?
            .to_path_buf();
        let pid = std::process::id();
        let work_dir = std::env::temp_dir().join("yysls-logs-update");
        let script_path = work_dir.join("apply_update.cmd");

        let stage_str = staged_root.display().to_string();
        let dst_str = install_dir.display().to_string();
        let exe_str = cur_exe.display().to_string();
        let work_str = work_dir.display().to_string();

        // Use UTF-8 codepage so Chinese install paths and `yylogs上传器.exe` copy cleanly.
        let script = format!(
            "@echo off\r\n\
             chcp 65001 >nul\r\n\
             setlocal\r\n\
             set \"PID={pid}\"\r\n\
             set \"SRC={stage_str}\"\r\n\
             set \"DST={dst_str}\"\r\n\
             set \"EXE={exe_str}\"\r\n\
             set /a TRIES=0\r\n\
             :waitloop\r\n\
             tasklist /FI \"PID eq %PID%\" 2>nul | findstr /R /C:\" %PID% \" >nul\r\n\
             if errorlevel 1 goto do_copy\r\n\
             set /a TRIES+=1\r\n\
             if %TRIES% GEQ 20 goto do_copy\r\n\
             ping -n 2 127.0.0.1 >nul\r\n\
             goto waitloop\r\n\
             :do_copy\r\n\
             copy /Y \"%SRC%\\yysls-logs.exe\" \"%DST%\\yysls-logs.exe\" >nul\r\n\
             if exist \"%SRC%\\yylogs上传器.exe\" copy /Y \"%SRC%\\yylogs上传器.exe\" \"%DST%\\yylogs上传器.exe\" >nul\r\n\
             if exist \"%SRC%\\README.md\" copy /Y \"%SRC%\\README.md\" \"%DST%\\README.md\" >nul\r\n\
             if not exist \"%DST%\\theme.json\" if exist \"%SRC%\\theme.json\" copy /Y \"%SRC%\\theme.json\" \"%DST%\\theme.json\" >nul\r\n\
             robocopy \"%SRC%\\resources\" \"%DST%\\resources\" /E /NFL /NDL /NJH /NJS /NP >nul\r\n\
             start \"\" \"%EXE%\"\r\n\
             ping -n 2 127.0.0.1 >nul\r\n\
             rmdir /S /Q \"{work_str}\" >nul 2>&1\r\n"
        );
        fs::write(&script_path, script.as_bytes()).context("写入热更新脚本失败")?;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        std::process::Command::new("cmd.exe")
            .args(["/C", &script_path.display().to_string()])
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn()
            .context("启动热更新替换进程失败")?;
        log_line(&format!(
            "Updater: launched self-replace script {}",
            script_path.display()
        ));
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = staged_root;
        bail!("self-update is only supported on Windows")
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
}
