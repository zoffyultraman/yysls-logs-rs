//! Native Rust Npcap official downloader, Win32 `WinVerifyTrust` Authenticode verifier,
//! and UAC-elevated `ShellExecuteW("runas")` launcher (replaces `capture-setup.cjs` + PowerShell).

use anyhow::{Context, Result, bail};
use reqwest::blocking::Client;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const NPCAP_OFFICIAL_PAGE: &str = "https://npcap.com/#download";
const MIN_INSTALLER_BYTES: usize = 100_000;
const MAX_INSTALLER_BYTES: usize = 32 * 1024 * 1024;
const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;

/// Extract official `https://npcap.com/dist/npcap-X.Y.Z.exe` URL from `npcap.com` HTML.
pub fn parse_npcap_installer_url(html: &str) -> Result<String> {
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(pos) = lower[search_from..].find("dist/npcap-") {
        let abs = search_from + pos;
        let tail_lower = &lower[abs..];
        if let Some(end) = tail_lower.find(".exe") {
            let candidate = &html[abs..abs + end + 4];
            let ver = &candidate["dist/npcap-".len()..candidate.len() - 4];
            if !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                return Ok(format!("https://npcap.com/{candidate}"));
            }
        }
        search_from = abs + 11;
    }
    bail!("未找到官方驱动下载，请从 Npcap 官网安装。")
}

/// Download the official Npcap installer, verify Windows Authenticode + publisher, and return its path.
pub fn download_and_verify_npcap_installer(data_dir: &Path) -> Result<PathBuf> {
    // Allow normal redirects on the homepage HTML fetch, while keeping Policy::none() on the .exe download.
    let page_client = Client::builder().timeout(Duration::from_secs(30)).build()?;
    let dl_client = Client::builder()
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    let page_resp = page_client
        .get("https://npcap.com/")
        .send()
        .context("无法连接 Npcap 官网")?;
    if !page_resp.status().is_success() {
        bail!("无法连接 Npcap 官网 (HTTP {})", page_resp.status().as_u16());
    }
    let mut html_bytes = Vec::new();
    page_resp
        .take((MAX_PAGE_BYTES + 1) as u64)
        .read_to_end(&mut html_bytes)?;
    if html_bytes.len() > MAX_PAGE_BYTES {
        bail!("Npcap 官网页面响应过大");
    }
    let html = String::from_utf8_lossy(&html_bytes);
    let url = parse_npcap_installer_url(&html)?;
    if !url
        .to_ascii_lowercase()
        .starts_with("https://npcap.com/dist/npcap-")
    {
        bail!("驱动下载来源不符");
    }

    let bin_resp = dl_client.get(&url).send().context("驱动下载失败")?;
    if !bin_resp.status().is_success() {
        bail!("驱动下载失败 (HTTP {})", bin_resp.status().as_u16());
    }

    let filename = url
        .rsplit('/')
        .next()
        .filter(|s| {
            !s.is_empty()
                && !s.contains('\\')
                && !s.contains("..")
                && Path::new(s)
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        })
        .unwrap_or("npcap-installer.exe");
    let dl_dir = data_dir.join("downloads");
    fs::create_dir_all(&dl_dir)?;
    let out_path = dl_dir.join(filename);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let part_path = dl_dir.join(format!("{filename}.{}.{nanos}.part", std::process::id()));

    struct PartFileGuard {
        path: PathBuf,
        active: bool,
    }
    impl Drop for PartFileGuard {
        fn drop(&mut self) {
            if self.active {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
    let mut part_guard = PartFileGuard {
        path: part_path.clone(),
        active: true,
    };

    let written = {
        let mut out_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part_path)?;
        let mut limited = bin_resp.take((MAX_INSTALLER_BYTES + 1) as u64);
        let n = std::io::copy(&mut limited, &mut out_file)?;
        out_file.flush()?;
        n
    };
    if written < MIN_INSTALLER_BYTES as u64 || written > MAX_INSTALLER_BYTES as u64 {
        bail!("驱动安装包大小异常 ({written} bytes)");
    }

    verify_npcap_authenticode(&part_path)?;

    if let Err(e) = fs::rename(&part_path, &out_path) {
        if out_path.exists() {
            let _ = fs::remove_file(&out_path);
            fs::rename(&part_path, &out_path)?;
        } else {
            return Err(e.into());
        }
    }
    part_guard.active = false;
    Ok(out_path)
}

/// Verify Windows Authenticode trust via `WinVerifyTrust` AND actual PKCS#7 signer certificate publisher.
#[cfg(windows)]
pub fn verify_npcap_authenticode(file: &Path) -> Result<()> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
        CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM, CertCloseStore,
        CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose,
        CryptMsgGetParam, CryptQueryObject, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
    };
    use windows_sys::core::GUID;

    let wide_path: Vec<u16> = file
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        // 1. OS-level Authenticode verification (WINTRUST_ACTION_GENERIC_VERIFY_V2)
        let mut action_guid = GUID {
            data1: 0x00aa_c56b,
            data2: 0xcd44,
            data3: 0x11d0,
            data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
        };
        let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = wide_path.as_ptr();

        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file_info;
        data.dwStateAction = WTD_STATEACTION_VERIFY;

        let status = WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action_guid,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action_guid,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
        if status != 0 {
            bail!("驱动的数字签名未通过 Windows 信任验证 (0x{status:08x})，请从 Npcap 官网安装。");
        }

        // 2. Verify actual PKCS#7 signer certificate belongs to Insecure.Com / Nmap Software
        let mut hstore: HCERTSTORE = null_mut();
        let mut hmsg = null_mut();
        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut hstore,
            &mut hmsg,
            null_mut(),
        );
        if ok == 0 || hstore.is_null() || hmsg.is_null() {
            if !hmsg.is_null() {
                CryptMsgClose(hmsg as _);
            }
            if !hstore.is_null() {
                CertCloseStore(hstore, 0);
            }
            bail!("无法读取驱动签名证书，请从 Npcap 官网安装。");
        }

        let mut publisher_ok = false;
        let mut cb_signer_info: u32 = 0;
        if CryptMsgGetParam(
            hmsg as _,
            CMSG_SIGNER_INFO_PARAM,
            0,
            null_mut(),
            &mut cb_signer_info,
        ) != 0
            && (cb_signer_info as usize) >= std::mem::size_of::<CMSG_SIGNER_INFO>()
        {
            let mut signer_buf =
                vec![0u64; (cb_signer_info as usize).div_ceil(std::mem::size_of::<u64>())];
            if CryptMsgGetParam(
                hmsg as _,
                CMSG_SIGNER_INFO_PARAM,
                0,
                signer_buf.as_mut_ptr().cast(),
                &mut cb_signer_info,
            ) != 0
            {
                let signer_info: CMSG_SIGNER_INFO =
                    std::ptr::read_unaligned(signer_buf.as_ptr().cast());
                let mut cert_info: CERT_INFO = std::mem::zeroed();
                cert_info.Issuer = signer_info.Issuer;
                cert_info.SerialNumber = signer_info.SerialNumber;

                let cert = CertFindCertificateInStore(
                    hstore,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_SUBJECT_CERT,
                    (&cert_info as *const CERT_INFO).cast(),
                    null(),
                );
                if !cert.is_null() {
                    let mut name_buf = [0u16; 256];
                    let len = CertGetNameStringW(
                        cert,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        null(),
                        name_buf.as_mut_ptr(),
                        name_buf.len() as u32,
                    );
                    CertFreeCertificateContext(cert);
                    if len > 1 {
                        let s = String::from_utf16_lossy(&name_buf[..(len as usize - 1)]);
                        let low = s.to_ascii_lowercase();
                        if low.contains("insecure.com") || low.contains("nmap software") {
                            publisher_ok = true;
                        }
                    }
                }
            }
        }

        CryptMsgClose(hmsg as _);
        CertCloseStore(hstore, 0);

        if !publisher_ok {
            bail!("驱动签名发布者与 Nmap / Insecure.Com 不符，已拒绝安装。");
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn verify_npcap_authenticode(_file: &Path) -> Result<()> {
    Ok(())
}

/// Open a URL or executable via Win32 `ShellExecuteW` (`"open"` or `"runas"` for UAC elevation).
#[cfg(windows)]
pub fn shell_execute_open(target: &str, runas: bool) -> Result<()> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb: Vec<u16> = (if runas { "runas" } else { "open" })
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let file: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        ) as isize
    };
    if rc <= 32 {
        bail!("ShellExecuteW 失败 (code={rc})");
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn shell_execute_open(_target: &str, _runas: bool) -> Result<()> {
    Ok(())
}
