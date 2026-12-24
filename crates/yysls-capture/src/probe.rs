//! Runtime dynamic Npcap (`wpcap.dll`) probe and adapter enumeration.

use anyhow::Result;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct NpcapAdapter {
    pub name: String,
    pub description: String,
    pub is_loopback: bool,
}

#[derive(Debug, Clone)]
pub struct NpcapProbeReport {
    pub dll_found: bool,
    pub dll_path: Option<String>,
    pub lib_version: Option<String>,
    pub admin_only: Option<bool>,
    pub is_elevated: bool,
    pub adapters: Vec<NpcapAdapter>,
    pub error: Option<String>,
}

impl NpcapProbeReport {
    pub fn summary_line(&self) -> String {
        if !self.dll_found {
            return "Npcap 未安装（未找到 wpcap.dll）".to_string();
        }
        if self.admin_only == Some(true) && !self.is_elevated {
            return "Npcap 已安装（限制管理员访问，需提权重启）".to_string();
        }
        if let Some(err) = &self.error {
            return format!("Npcap 检测异常: {err}");
        }
        format!(
            "Npcap 就绪 · {} 个抓包网卡{}",
            self.adapters.len(),
            if self.is_elevated { " · 管理员" } else { "" }
        )
    }
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *const c_char,
    description: *const c_char,
    addresses: *mut c_void,
    flags: u32,
}

const PCAP_IF_LOOPBACK: u32 = 0x0000_0001;

pub fn locate_wpcap_dll() -> Option<PathBuf> {
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let npcap = PathBuf::from(&sysroot).join("System32\\Npcap\\wpcap.dll");
        if npcap.is_file() {
            return Some(npcap);
        }
        let sys32 = PathBuf::from(&sysroot).join("System32\\wpcap.dll");
        if sys32.is_file() {
            return Some(sys32);
        }
    }
    None
}

#[cfg(windows)]
pub(crate) unsafe fn load_wpcap_library(dll_path: &Path) -> Result<libloading::Library> {
    const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
    let lib = unsafe { libloading::os::windows::Library::load_with_flags(dll_path, flags) }
        .map(Into::into)?;
    Ok(lib)
}

#[cfg(not(windows))]
pub(crate) unsafe fn load_wpcap_library(dll_path: &Path) -> Result<libloading::Library> {
    let lib = unsafe { libloading::Library::new(dll_path) }?;
    Ok(lib)
}

pub fn probe_npcap() -> NpcapProbeReport {
    let admin_only = query_npcap_admin_only();
    let is_elevated = is_process_elevated();

    let Some(dll_path) = locate_wpcap_dll() else {
        return NpcapProbeReport {
            dll_found: false,
            dll_path: None,
            lib_version: None,
            admin_only,
            is_elevated,
            adapters: Vec::new(),
            error: Some("System32\\Npcap\\wpcap.dll not found".to_string()),
        };
    };

    let dll_path_str = dll_path.to_string_lossy().to_string();
    unsafe {
        let lib = match load_wpcap_library(&dll_path) {
            Ok(l) => l,
            Err(e) => {
                return NpcapProbeReport {
                    dll_found: true,
                    dll_path: Some(dll_path_str),
                    lib_version: None,
                    admin_only,
                    is_elevated,
                    adapters: Vec::new(),
                    error: Some(format!("failed to load wpcap.dll: {e}")),
                };
            }
        };

        let lib_version = lib
            .get::<unsafe extern "C" fn() -> *const c_char>(b"pcap_lib_version\0")
            .ok()
            .and_then(|sym| {
                let ptr = sym();
                if ptr.is_null() {
                    None
                } else {
                    Some(CStr::from_ptr(ptr).to_string_lossy().into_owned())
                }
            });

        let findalldevs = match lib.get::<
            unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int,
        >(b"pcap_findalldevs\0")
        {
            Ok(sym) => sym,
            Err(e) => {
                return NpcapProbeReport {
                    dll_found: true,
                    dll_path: Some(dll_path_str),
                    lib_version,
                    admin_only,
                    is_elevated,
                    adapters: Vec::new(),
                    error: Some(format!("missing pcap_findalldevs: {e}")),
                };
            }
        };

        let freealldevs =
            match lib.get::<unsafe extern "C" fn(*mut PcapIf)>(b"pcap_freealldevs\0") {
                Ok(sym) => sym,
                Err(e) => {
                    return NpcapProbeReport {
                        dll_found: true,
                        dll_path: Some(dll_path_str),
                        lib_version,
                        admin_only,
                        is_elevated,
                        adapters: Vec::new(),
                        error: Some(format!("missing pcap_freealldevs: {e}")),
                    };
                }
            };

        let mut head: *mut PcapIf = std::ptr::null_mut();
        let mut errbuf = [0 as c_char; 512];
        let rc = findalldevs(&mut head, errbuf.as_mut_ptr());
        if rc != 0 {
            let msg = CStr::from_ptr(errbuf.as_ptr())
                .to_string_lossy()
                .into_owned();
            return NpcapProbeReport {
                dll_found: true,
                dll_path: Some(dll_path_str),
                lib_version,
                admin_only,
                is_elevated,
                adapters: Vec::new(),
                error: Some(format!("pcap_findalldevs failed ({rc}): {msg}")),
            };
        }

        let mut adapters = Vec::new();
        let mut cur = head;
        while !cur.is_null() {
            let item = &*cur;
            let name = if item.name.is_null() {
                String::new()
            } else {
                CStr::from_ptr(item.name).to_string_lossy().into_owned()
            };
            let description = if item.description.is_null() {
                String::new()
            } else {
                CStr::from_ptr(item.description)
                    .to_string_lossy()
                    .into_owned()
            };
            let is_loopback = (item.flags & PCAP_IF_LOOPBACK) != 0
                || name.to_ascii_lowercase().contains("loopback");
            if !name.is_empty() {
                adapters.push(NpcapAdapter {
                    name,
                    description,
                    is_loopback,
                });
            }
            cur = item.next;
        }
        if !head.is_null() {
            freealldevs(head);
        }

        NpcapProbeReport {
            dll_found: true,
            dll_path: Some(dll_path_str),
            lib_version,
            admin_only,
            is_elevated,
            adapters,
            error: None,
        }
    }
}

#[cfg(windows)]
fn query_npcap_admin_only() -> Option<bool> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };

    let subkey: Vec<u16> = "SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters\0"
        .encode_utf16()
        .collect();
    let value_name: Vec<u16> = "AdminOnly\0".encode_utf16().collect();

    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }

        let mut value_type: REG_VALUE_TYPE = 0;
        let mut data: u32 = 0;
        let mut data_len: u32 = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut data_len,
        );
        RegCloseKey(hkey);

        if rc == 0 && value_type == REG_DWORD {
            Some(data != 0)
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
fn query_npcap_admin_only() -> Option<bool> {
    None
}

#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut out_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut out_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_process_elevated() -> bool {
    false
}
