//! Bounded, strictly read-only Lua 5.3+ & native RC4 state reader.
//!
//! 1:1 Rust port of `resources/tools/p2_state_reader.py` and `resources/tools/p2-read-state.py`:
//! - Read-only `OpenProcess(0x0410)` (`PROCESS_VM_READ | PROCESS_QUERY_INFORMATION`)
//! - Strict address bounds (`65536 <= addr < 0x7fff_ffff_ffff`), max `1040` bytes/read,
//!   max `4 MiB` total bytes per session
//! - Zero memory writes, zero scans, zero hooks, zero code injection.

use crate::decoder_profiles::{ClientBuildProfile, parse_hex_rva};
use anyhow::{Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use yysls_proto::kcp::RemoteEndpoint;
use yysls_proto::rc4::Rc4State;

const MIN_ADDR: u64 = 65_536;
const MAX_ADDR: u64 = 0x7fff_ffff_ffff;
const MAX_SINGLE_READ: usize = 1_040;
const MAX_SESSION_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportProtocol {
    #[serde(rename = "TCP")]
    Tcp,
    #[serde(rename = "KCP")]
    Kcp,
}

#[derive(Debug, Clone)]
pub enum StateReadFailure {
    ConnectionNotReady(String),
    StructureMismatch(String),
    AccessDenied(String),
    Other(String),
}

impl std::fmt::Display for StateReadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectionNotReady(m)
            | Self::StructureMismatch(m)
            | Self::AccessDenied(m)
            | Self::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for StateReadFailure {}

#[derive(Debug, Clone)]
pub struct ConnectionReadiness {
    pub transport_protocol: TransportProtocol,
    pub remote_endpoint: Option<RemoteEndpoint>,
}

#[derive(Debug, Clone)]
pub struct Rc4SnapshotResult {
    pub transport_protocol: TransportProtocol,
    pub remote_endpoint: Option<RemoteEndpoint>,
    pub rc4_state: Rc4State,
    pub raw_object: Vec<u8>,
    pub expected_vtable: u64,
    pub snapshot_at_ms: i64,
    pub snapshot_at_utc: String,
    pub total_bytes_read: usize,
}

/// Abstract read-only process memory source (real Win32 process or synthetic test image).
pub trait MemoryReader {
    fn read_exact(&mut self, addr: u64, len: usize) -> Result<Vec<u8>>;
}

/// Wrapper enforcing the exact upstream safety bounds on every read.
pub struct BoundedMemoryReader<R: MemoryReader> {
    inner: R,
    total_read: usize,
}

impl<R: MemoryReader> BoundedMemoryReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            total_read: 0,
        }
    }

    pub fn total_bytes_read(&self) -> usize {
        self.total_read
    }

    pub fn read(&mut self, addr: u64, len: usize, purpose: &str) -> Result<Vec<u8>, StateReadFailure> {
        if !(MIN_ADDR..MAX_ADDR).contains(&addr)
            || len == 0
            || len > MAX_SINGLE_READ
            || self.total_read.saturating_add(len) > MAX_SESSION_BYTES
        {
            return Err(StateReadFailure::StructureMismatch(format!(
                "Bounded read rejected at 0x{addr:x} ({len}B) for {purpose}"
            )));
        }
        self.total_read += len;
        self.inner
            .read_exact(addr, len)
            .map_err(|e| StateReadFailure::StructureMismatch(format!("Read failed ({purpose}): {e}")))
    }
}

#[cfg(windows)]
pub struct Win32ProcessReader {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Win32ProcessReader {
    pub fn open_readonly(pid: u32) -> Result<Self, StateReadFailure> {
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
        };
        let access = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION; // 0x0410
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            return Err(StateReadFailure::AccessDenied(
                "只读进程访问被拒绝；请以管理员权限启动采集器".to_string(),
            ));
        }
        Ok(Self { handle })
    }

    pub(crate) fn raw_handle(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle
    }
}

#[cfg(windows)]
impl Drop for Win32ProcessReader {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

#[cfg(windows)]
impl MemoryReader for Win32ProcessReader {
    fn read_exact(&mut self, addr: u64, len: usize) -> Result<Vec<u8>> {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        let mut buf = vec![0u8; len];
        let mut got: usize = 0;
        let ok = unsafe {
            ReadProcessMemory(
                self.handle,
                addr as *const core::ffi::c_void,
                buf.as_mut_ptr().cast(),
                len,
                &mut got,
            )
        };
        if ok == 0 || got != len {
            bail!("ReadProcessMemory failed at 0x{addr:x} ({got}/{len})");
        }
        Ok(buf)
    }
}

fn u64_le(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
}

fn u32_le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}

fn i32_le(data: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}

fn u16_le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(data[off..off + 2].try_into().unwrap())
}

fn require(cond: bool, stage: &str) -> Result<(), StateReadFailure> {
    if !cond {
        return Err(StateReadFailure::StructureMismatch(format!(
            "连接结构校验未通过：{stage}"
        )));
    }
    Ok(())
}

fn is_nil(val: Option<(u64, u8)>) -> bool {
    match val {
        None => true,
        Some((_, tt)) => tt == 0,
    }
}

/// Lua 5.3+ exact short-string hash matching `p2_state_reader.py`.
pub fn lua_string_hash(seed: u32, key: &[u8]) -> u32 {
    let mut hs = seed ^ (key.len() as u32);
    for &c in key.iter().rev() {
        let step = (hs << 5).wrapping_add(hs >> 2).wrapping_add(c as u32);
        hs ^= step;
    }
    hs
}

pub struct LuaStateReader<'a, R: MemoryReader> {
    reader: BoundedMemoryReader<R>,
    base: u64,
    profile: &'a ClientBuildProfile,
    seed: u32,
}

impl<'a, R: MemoryReader> LuaStateReader<'a, R> {
    pub fn new(inner: R, image_base: u64, profile: &'a ClientBuildProfile) -> Self {
        Self {
            reader: BoundedMemoryReader::new(inner),
            base: image_base,
            profile,
            seed: 0,
        }
    }

    fn lookup(&mut self, table_addr: u64, key: &str) -> Result<Option<(u64, u8)>, StateReadFailure> {
        let encoded = key.as_bytes();
        let mut h = self.reader.read(table_addr, 40, &format!("Table header for {key}"))?;
        require(h[8] == 5 || h[8] == 12, &format!("table type for {key}"))?;

        let (lg, nodes) = if h[8] == 12 {
            let dict_ptr = u64_le(&h, 32);
            h = self
                .reader
                .read(dict_ptr, 40, &format!("Custom instance dict for {key}"))?;
            require(h[8] == 26, &format!("instance dictionary type for {key}"))?;
            (h[20], u64_le(&h, 24))
        } else {
            (h[17], u64_le(&h, 32))
        };

        require(lg <= 24, &format!("hash size for {key}"))?;
        let count = 1usize << lg;
        let hs = lua_string_hash(self.seed, encoded);
        let mut index = (hs as usize) & (count - 1);
        let mut seen = HashSet::new();

        for _ in 0..64 {
            require(index < count && seen.insert(index), &format!("hash chain for {key}"))?;
            let node = self.reader.read(
                nodes.saturating_add((24 * index) as u64),
                24,
                &format!("Exact {key} hashchain node"),
            )?;
            if node[9] == 0x44 {
                let sp = u64_le(&node, 16);
                let st = self
                    .reader
                    .read(sp, 32, &format!("Exact {key} candidate string header"))?;
                if st[8] == 4 && st[17] as usize == encoded.len() {
                    let sbytes = self.reader.read(
                        sp.saturating_add(32),
                        encoded.len(),
                        &format!("Exact {key} string equality"),
                    )?;
                    if sbytes == encoded {
                        return Ok(Some((u64_le(&node, 0), node[8])));
                    }
                }
            }
            let delta = i32_le(&node, 12);
            if delta == 0 {
                return Ok(None);
            }
            let next_i = (index as isize) + (delta as isize);
            require(next_i >= 0, &format!("negative hash chain index for {key}"))?;
            index = next_i as usize;
        }
        Err(StateReadFailure::StructureMismatch(format!(
            "Exact hashchain bound reached for {key}"
        )))
    }

    fn read_short_string(
        &mut self,
        val: Option<(u64, u8)>,
        limit: usize,
        purpose: &str,
    ) -> Result<Option<String>, StateReadFailure> {
        let Some((ptr, tt)) = val else {
            return Ok(None);
        };
        if tt != 0x44 {
            return Ok(None);
        }
        let h = self.reader.read(ptr, 32, &format!("{purpose} string header"))?;
        let slen = h[17] as usize;
        require(h[8] == 4 && slen > 0 && slen <= limit, &format!("{purpose} string length"))?;
        let bytes = self
            .reader
            .read(ptr.saturating_add(32), slen, &format!("{purpose} value"))?;
        let s = String::from_utf8(bytes)
            .map_err(|_| StateReadFailure::StructureMismatch(format!("non-ASCII {purpose}")))?;
        Ok(Some(s))
    }

    fn walk_to_asio_object(
        &mut self,
    ) -> Result<(Vec<u8>, TransportProtocol, Option<RemoteEndpoint>), StateReadFailure> {
        for guard in &self.profile.code_guards {
            let rva = parse_hex_rva(&guard.rva)
                .map_err(|e| StateReadFailure::StructureMismatch(e.to_string()))?;
            let expected = hex::decode(&guard.bytes)
                .map_err(|e| StateReadFailure::StructureMismatch(e.to_string()))?;
            let actual = self.reader.read(
                self.base.saturating_add(rva),
                expected.len(),
                &format!("Exact build code guard {}", guard.purpose),
            )?;
            require(actual == expected, &format!("build code: {}", guard.purpose))?;
        }

        let lua_root_rva = parse_hex_rva(&self.profile.state_offsets.lua_root_rva)
            .map_err(|e| StateReadFailure::StructureMismatch(e.to_string()))?;
        let root = self
            .reader
            .read(self.base.saturating_add(lua_root_rva), 16, "luaRootRva")?;
        let state = self.reader.read(u64_le(&root, 8), 64, "lua_State header")?;
        let g = self
            .reader
            .read(u64_le(&state, 32), 112, "global_State registry & seed")?;
        self.seed = u32_le(&g, 96);
        let registry = u64_le(&g, 64);
        require(g[72] == 0x45, "registry type")?;

        let reg_hdr = self.reader.read(registry, 40, "registry header")?;
        require(reg_hdr[8] == 5 && u32_le(&reg_hdr, 20) >= 2, "registry globals array")?;
        let gv = self
            .reader
            .read(u64_le(&reg_hdr, 24).saturating_add(16), 16, "registry globals[2]")?;
        require(gv[8] == 0x45, "globals type")?;

        let mut game = self.lookup(u64_le(&gv, 0), "G")?;
        if is_nil(game) {
            let loaded = self.lookup(registry, "_LOADED")?;
            require(!is_nil(loaded) && loaded.unwrap().1 == 0x45, "loaded modules type")?;
            game = self.lookup(loaded.unwrap().0, "hexm.client.G")?;
        }
        require(!is_nil(game) && game.unwrap().1 == 0x45, "G type")?;

        let net = self.lookup(game.unwrap().0, "net")?;
        require(
            !is_nil(net) && matches!(net.unwrap().1, 0x45 | 0x4c),
            "G.net type",
        )?;
        let net_ptr = net.unwrap().0;

        let proto_val = self.lookup(net_ptr, "cur_protocol")?;
        let proto_str = self.read_short_string(proto_val, 16, "cur_protocol")?;
        let transport_protocol = match proto_str.as_deref() {
            None | Some("TCP") => TransportProtocol::Tcp,
            Some("KCP") => TransportProtocol::Kcp,
            Some(other) => {
                return Err(StateReadFailure::StructureMismatch(format!(
                    "unsupported transport protocol: {other}"
                )));
            }
        };

        let asio = self.lookup(net_ptr, "_asio_gate_client")?;
        if is_nil(asio) {
            return Err(StateReadFailure::ConnectionNotReady(
                "角色连接尚未建立；请进入角色，正在切换或重连时会自动等待".to_string(),
            ));
        }
        let (asio_ptr, asio_tag) = asio.unwrap();
        require(
            asio_tag == 0x4c,
            &format!("G.net._asio_gate_client type (tag=0x{asio_tag:x})"),
        )?;

        let native_type: u16 = if let Some(ref rule) = self.profile.rpc_handler_type {
            let rva = parse_hex_rva(&rule.registered_rva)
                .map_err(|e| StateReadFailure::StructureMismatch(e.to_string()))?;
            let reg = self.reader.read(
                self.base.saturating_add(rva),
                2,
                "Registered rpc_handler type",
            )?;
            let actual = u16_le(&reg, 0);
            require(actual == rule.expected, "Registered rpc_handler type mismatch")?;
            rule.expected
        } else {
            19
        };
        require(native_type > 0, "profile rpc_handler type")?;

        let obj = self
            .reader
            .read(asio_ptr, 80, &format!("Asio rpc_handler type {native_type}"))?;
        require(
            obj[8] == 12 && u64_le(&obj, 48) >= 16 && u16_le(&obj, 64) == native_type,
            &format!("rpc_handler type {native_type}"),
        )?;

        let remote_endpoint = if transport_protocol == TransportProtocol::Kcp {
            let ip_val = self.lookup(asio_ptr, "ip")?;
            let ip_str = self
                .read_short_string(ip_val, 64, "KCP remote IP")?
                .ok_or_else(|| StateReadFailure::StructureMismatch("missing KCP remote IP".into()))?;
            let port_val = self.lookup(asio_ptr, "port")?;
            require(
                !is_nil(port_val)
                    && port_val.unwrap().1 == 3
                    && port_val.unwrap().0 > 0
                    && port_val.unwrap().0 < 65536,
                "KCP remote endpoint",
            )?;
            let address: Ipv4Addr = ip_str
                .parse()
                .map_err(|_| StateReadFailure::StructureMismatch("KCP IPv4 endpoint".into()))?;
            Some(RemoteEndpoint {
                address,
                port: port_val.unwrap().0 as u16,
            })
        } else {
            None
        };

        Ok((obj, transport_protocol, remote_endpoint))
    }

    /// Lightweight pre-flight check equivalent to `p2-read-state.py --check-connection`.
    pub fn check_connection(&mut self) -> Result<ConnectionReadiness, StateReadFailure> {
        let (_, transport_protocol, remote_endpoint) = self.walk_to_asio_object()?;
        Ok(ConnectionReadiness {
            transport_protocol,
            remote_endpoint,
        })
    }

    /// Full bounded read extracting the exact `0x410`-byte inbound RC4 object & validated `Rc4State`.
    pub fn snapshot_rc4(&mut self) -> Result<Rc4SnapshotResult, StateReadFailure> {
        let (obj, transport_protocol, remote_endpoint) = self.walk_to_asio_object()?;

        let wrapper_rva = parse_hex_rva(&self.profile.state_offsets.wrapper_vtable_rva)
            .map_err(|e| StateReadFailure::StructureMismatch(e.to_string()))?;
        let rc4_rva = parse_hex_rva(&self.profile.state_offsets.rc4_vtable_rva)
            .map_err(|e| StateReadFailure::StructureMismatch(e.to_string()))?;

        let handler = self.reader.read(u64_le(&obj, 72), 32, "rpc_handler impl+8")?;
        let conn_impl = self.reader.read(u64_le(&handler, 8), 144, "conn_impl transform+0x50")?;
        let transform = self.reader.read(u64_le(&conn_impl, 80), 48, "transform inbound+0x10")?;
        let wrapper = self.reader.read(u64_le(&transform, 16), 16, "inbound wrapper")?;
        require(
            u64_le(&wrapper, 0) == self.base.saturating_add(wrapper_rva),
            "inbound wrapper vtable",
        )?;

        let expected_vtable = self.base.saturating_add(rc4_rva);
        let now = Utc::now();
        let raw_object = self
            .reader
            .read(u64_le(&wrapper, 8), 1040, "inbound RC4 object (0x410)")?;
        let rc4_state = Rc4State::from_native_object(&raw_object, Some(expected_vtable))
            .map_err(|e| StateReadFailure::StructureMismatch(format!("cipher validation: {e}")))?;

        Ok(Rc4SnapshotResult {
            transport_protocol,
            remote_endpoint,
            rc4_state,
            raw_object,
            expected_vtable,
            snapshot_at_ms: now.timestamp_millis(),
            snapshot_at_utc: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            total_bytes_read: self.reader.total_bytes_read(),
        })
    }
}
