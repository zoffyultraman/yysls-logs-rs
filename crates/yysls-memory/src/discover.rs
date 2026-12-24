//! Pure-Rust Win32 game process, TCP/UDP socket, and Npcap adapter route discovery.
//!
//! 1:1 native replacement for `resources/scripts/windows/p2-discover.ps1` (zero PowerShell!).

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use yysls_proto::kcp::RemoteEndpoint;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TcpFlow {
    #[serde(rename = "clientAddress")]
    pub client_address: Ipv4Addr,
    #[serde(rename = "clientPort")]
    pub client_port: u16,
    #[serde(rename = "serverAddress")]
    pub server_address: Ipv4Addr,
    #[serde(rename = "serverPort")]
    pub server_port: u16,
    #[serde(default)]
    pub loopback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UdpEndpoint {
    #[serde(rename = "clientAddress")]
    pub client_address: Ipv4Addr,
    #[serde(rename = "clientPort")]
    pub client_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceSelection {
    pub interface: String,
    #[serde(rename = "interfaceIndex")]
    pub interface_index: Option<u32>,
    pub method: String,
    pub flow: TcpFlow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpRoute {
    pub interface: String,
    pub method: String,
    pub endpoint: UdpEndpoint,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectionCounts {
    pub established: usize,
    pub ipv4: usize,
    pub ipv6: usize,
    pub loopback: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredGame {
    pub pid: u32,
    #[serde(rename = "processStartFiletime")]
    pub process_start_filetime: u64,
    #[serde(rename = "processStartUtc")]
    pub process_start_utc: String,
    #[serde(rename = "imageBase")]
    pub image_base: u64,
    #[serde(rename = "modulePath")]
    pub module_path: PathBuf,
    pub flows: Vec<TcpFlow>,
    pub interfaces: Vec<String>,
    #[serde(rename = "interfaceSelection")]
    pub interface_selection: Vec<InterfaceSelection>,
    #[serde(rename = "udpEndpoints")]
    pub udp_endpoints: Vec<UdpEndpoint>,
    #[serde(rename = "udpRoutes")]
    pub udp_routes: Vec<UdpRoute>,
    #[serde(rename = "routeErrors")]
    pub route_errors: Vec<String>,
    #[serde(rename = "connectionCounts")]
    pub connection_counts: ConnectionCounts,
}

#[derive(Debug, Clone)]
pub enum DiscoveryStatus {
    WaitingGame,
    Running(DiscoveredGame),
    AccessError(String),
}

#[cfg(not(windows))]
pub fn discover_game(
    _bound_pid: Option<u32>,
    _expected_start_ft: Option<u64>,
    _udp_remote: Option<RemoteEndpoint>,
) -> DiscoveryStatus {
    DiscoveryStatus::WaitingGame
}

#[cfg(windows)]
pub fn discover_game(
    bound_pid: Option<u32>,
    expected_start_ft: Option<u64>,
    udp_remote: Option<RemoteEndpoint>,
) -> DiscoveryStatus {
    match discover_game_win32(bound_pid, expected_start_ft, udp_remote) {
        Ok(status) => status,
        Err(e) => DiscoveryStatus::AccessError(e.to_string()),
    }
}

#[cfg(windows)]
fn discover_game_win32(
    bound_pid: Option<u32>,
    expected_start_ft: Option<u64>,
    udp_remote: Option<RemoteEndpoint>,
) -> anyhow::Result<DiscoveryStatus> {
    use anyhow::bail;
    use chrono::DateTime;
    use std::collections::BTreeSet;
    use std::ffi::CStr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, INVALID_HANDLE_VALUE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, GetBestInterfaceEx, GetExtendedTcpTable, GetExtendedUdpTable,
        IP_ADAPTER_ADDRESSES_LH, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR, SOCKADDR_IN,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, PROCESSENTRY32W, Process32FirstW,
        Process32NextW, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
        QueryFullProcessImageNameW,
    };

    const MIB_TCP_STATE_ESTAB: u32 = 5;
    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_PPP: u32 = 23;

    // 1. Find yysls.exe PID
    let pid = unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            bail!("CreateToolhelp32Snapshot(SNAPPROCESS) failed");
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found: Option<u32> = None;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let len = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..len]);
                let is_yysls = name.eq_ignore_ascii_case("yysls.exe");
                if let Some(target_pid) = bound_pid {
                    if pe.th32ProcessID == target_pid {
                        if !is_yysls {
                            CloseHandle(snap);
                            bail!("Selected game process changed");
                        }
                        found = Some(pe.th32ProcessID);
                        break;
                    }
                } else if is_yysls {
                    found = Some(pe.th32ProcessID);
                    break;
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        match found {
            Some(id) => id,
            None => return Ok(DiscoveryStatus::WaitingGame),
        }
    };

    // 2. Open read-only process handle to get creation time & full image path
    let (start_ft, start_utc, module_path) = unsafe {
        let handle = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid);
        if handle.is_null() {
            bail!("Game process is inaccessible; administrator launch required");
        }
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = creation;
        let mut kernel = creation;
        let mut user = creation;
        let ok_time = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        let mut path_buf = vec![0u16; 1024];
        let mut path_len = path_buf.len() as u32;
        let ok_name = QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut path_len);
        CloseHandle(handle);

        if ok_time == 0 {
            bail!("GetProcessTimes failed");
        }
        let ft = ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
        if let Some(exp) = expected_start_ft {
            if ft != exp {
                bail!("Selected game process changed");
            }
        }
        // Windows FILETIME epoch: 1601-01-01; Unix epoch delta: 11644473600 seconds
        let unix_100ns = ft.saturating_sub(116_444_736_000_000_000);
        let secs = (unix_100ns / 10_000_000) as i64;
        let nanos = ((unix_100ns % 10_000_000) * 100) as u32;
        let utc = DateTime::from_timestamp(secs, nanos)
            .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .unwrap_or_default();

        if ok_name == 0 {
            bail!("QueryFullProcessImageNameW failed");
        }
        let path_str = String::from_utf16_lossy(&path_buf[..path_len as usize]);
        (ft, utc, PathBuf::from(path_str))
    };

    // 3. Get main module ImageBase via Toolhelp SNAPMODULE
    let image_base = unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE {
            bail!("Game module is inaccessible; administrator launch required");
        }
        let mut me: MODULEENTRY32W = std::mem::zeroed();
        me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        let ok = Module32FirstW(snap, &mut me);
        CloseHandle(snap);
        if ok == 0 {
            bail!("Module32FirstW failed");
        }
        me.modBaseAddr as u64
    };

    // 4. Enumerate IPv4 ESTABLISHED TCP flows owned by game PID
    let mut flows = Vec::new();
    let mut established_count = 0usize;
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size > 0 {
            let mut buf = vec![0u8; size as usize + 4096];
            let mut buf_size = buf.len() as u32;
            if GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut buf_size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == NO_ERROR
            {
                let table = &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
                let count = table.dwNumEntries as usize;
                let rows_ptr = table.table.as_ptr();
                let max_rows = (buf.len()
                    .saturating_sub(std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table)))
                    / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
                for i in 0..count.min(max_rows) {
                    let row = &*rows_ptr.add(i);
                    if row.dwOwningPid == pid && row.dwState == MIB_TCP_STATE_ESTAB {
                        established_count += 1;
                        let client_address = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                        let client_port = u16::from_be(row.dwLocalPort as u16);
                        let server_address = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                        let server_port = u16::from_be(row.dwRemotePort as u16);
                        let loopback = server_address.is_loopback();
                        flows.push(TcpFlow {
                            client_address,
                            client_port,
                            server_address,
                            server_port,
                            loopback,
                        });
                    }
                }
            }
        }
    }

    // 5. Enumerate IPv4 UDP endpoints owned by game PID
    let mut udp_endpoints = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size > 0 {
            let mut buf = vec![0u8; size as usize + 4096];
            let mut buf_size = buf.len() as u32;
            if GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut buf_size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == NO_ERROR
            {
                let table = &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>());
                let count = table.dwNumEntries as usize;
                let rows_ptr = table.table.as_ptr();
                let max_rows = (buf.len()
                    .saturating_sub(std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table)))
                    / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
                for i in 0..count.min(max_rows) {
                    let row = &*rows_ptr.add(i);
                    if row.dwOwningPid == pid {
                        let client_address = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                        let client_port = u16::from_be(row.dwLocalPort as u16);
                        if client_port > 0 {
                            udp_endpoints.push(UdpEndpoint {
                                client_address,
                                client_port,
                            });
                        }
                    }
                }
            }
        }
    }

    // 6. Snapshot active IPv4 adapters via GetAdaptersAddresses
    #[derive(Clone)]
    struct AdapterInfo {
        if_index: u32,
        guid: String,
        if_type: u32,
        is_up: bool,
        has_mac: bool,
        ipv4_addrs: Vec<Ipv4Addr>,
    }

    let adapters = unsafe {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut buf_len: u32 = 32 * 1024;
        let mut buf = vec![0u8; buf_len as usize];
        let mut rc = GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut buf_len,
        );
        if rc == ERROR_INSUFFICIENT_BUFFER {
            buf.resize(buf_len as usize + 4096, 0);
            buf_len = buf.len() as u32;
            rc = GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut buf_len,
            );
        }
        let mut list = Vec::new();
        if rc == NO_ERROR {
            let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            while !cur.is_null() {
                let a = &*cur;
                let if_index = a.Anonymous1.Anonymous.IfIndex;
                let guid = if a.AdapterName.is_null() {
                    String::new()
                } else {
                    CStr::from_ptr(a.AdapterName.cast())
                        .to_string_lossy()
                        .into_owned()
                };
                let mut ipv4_addrs = Vec::new();
                let mut ua = a.FirstUnicastAddress;
                while !ua.is_null() {
                    let u = &*ua;
                    if !u.Address.lpSockaddr.is_null()
                        && (*u.Address.lpSockaddr).sa_family == AF_INET
                    {
                        let sin = &*(u.Address.lpSockaddr.cast::<SOCKADDR_IN>());
                        ipv4_addrs.push(Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes()));
                    }
                    ua = u.Next;
                }
                list.push(AdapterInfo {
                    if_index,
                    guid,
                    if_type: a.IfType,
                    is_up: a.OperStatus == IfOperStatusUp,
                    has_mac: a.PhysicalAddressLength > 0,
                    ipv4_addrs,
                });
                cur = a.Next;
            }
        }
        list
    };

    let resolve_flow_adapter = |flow: &TcpFlow| -> anyhow::Result<InterfaceSelection> {
        if flow.server_address.is_loopback() {
            return Ok(InterfaceSelection {
                interface: "\\Device\\NPF_Loopback".to_string(),
                interface_index: None,
                method: "game-owned-loopback".to_string(),
                flow: flow.clone(),
            });
        }
        let best_idx = unsafe {
            let mut sin: SOCKADDR_IN = std::mem::zeroed();
            sin.sin_family = AF_INET;
            sin.sin_port = flow.server_port.to_be();
            sin.sin_addr = IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(flow.server_address.octets()),
                },
            };
            let mut idx: u32 = 0;
            let rc = GetBestInterfaceEx((&sin as *const SOCKADDR_IN).cast::<SOCKADDR>(), &mut idx);
            if rc == NO_ERROR { Some(idx) } else { None }
        };

        let up: Vec<&AdapterInfo> = adapters.iter().filter(|a| a.is_up).collect();
        let mut matched: Vec<&AdapterInfo> = best_idx
            .map(|idx| up.iter().copied().filter(|a| a.if_index == idx).collect())
            .unwrap_or_default();
        let mut method = "bound-flow-route";

        if matched.len() != 1 && !flow.client_address.is_unspecified() {
            let by_local: Vec<&AdapterInfo> = up
                .iter()
                .copied()
                .filter(|a| a.ipv4_addrs.contains(&flow.client_address))
                .collect();
            if by_local.len() == 1 {
                matched = by_local;
                method = "unique-local-address";
            }
        }

        // PPPoE carrier fallback matching p2-discover.ps1
        let is_ppp_route = best_idx.is_some_and(|idx| {
            up.iter()
                .any(|a| a.if_index == idx && a.if_type == IF_TYPE_PPP)
        });
        if (matched.is_empty() || (matched.len() == 1 && !matched[0].has_mac)) && is_ppp_route {
            let physical_eth: Vec<&AdapterInfo> = up
                .iter()
                .copied()
                .filter(|a| a.has_mac && a.if_type == IF_TYPE_ETHERNET_CSMACD)
                .collect();
            if physical_eth.len() == 1 {
                matched = physical_eth;
                method = "pppoe-ethernet";
            }
        }

        if matched.len() != 1 || matched[0].guid.is_empty() {
            bail!("Cannot uniquely select game capture adapter; refusing all-adapter capture");
        }
        let trimmed_guid = matched[0].guid.trim_matches(|c| c == '{' || c == '}');
        Ok(InterfaceSelection {
            interface: format!("\\Device\\NPF_{{{trimmed_guid}}}"),
            interface_index: Some(matched[0].if_index),
            method: method.to_string(),
            flow: flow.clone(),
        })
    };

    let mut interface_selection = Vec::new();
    let mut route_errors = Vec::new();
    let mut unique_interfaces = BTreeSet::new();

    for flow in &flows {
        match resolve_flow_adapter(flow) {
            Ok(sel) => {
                unique_interfaces.insert(sel.interface.clone());
                interface_selection.push(sel);
            }
            Err(e) => route_errors.push(e.to_string()),
        }
    }

    let mut udp_routes = Vec::new();
    if let Some(remote) = udp_remote {
        for ep in &udp_endpoints {
            let probe_flow = TcpFlow {
                client_address: ep.client_address,
                client_port: ep.client_port,
                server_address: remote.address,
                server_port: remote.port,
                loopback: remote.address.is_loopback(),
            };
            match resolve_flow_adapter(&probe_flow) {
                Ok(sel) => udp_routes.push(UdpRoute {
                    interface: sel.interface,
                    method: sel.method,
                    endpoint: ep.clone(),
                }),
                Err(e) => route_errors.push(e.to_string()),
            }
        }
    }

    let loopback_count = flows.iter().filter(|f| f.loopback).count();
    let ipv4_count = flows.len();

    Ok(DiscoveryStatus::Running(DiscoveredGame {
        pid,
        process_start_filetime: start_ft,
        process_start_utc: start_utc,
        image_base,
        module_path,
        flows,
        interfaces: unique_interfaces.into_iter().collect(),
        interface_selection,
        udp_endpoints,
        udp_routes,
        route_errors,
        connection_counts: ConnectionCounts {
            established: established_count,
            ipv4: ipv4_count,
            ipv6: 0,
            loopback: loopback_count,
        },
    }))
}
