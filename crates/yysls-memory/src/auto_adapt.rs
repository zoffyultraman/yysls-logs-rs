//! Automatic read-only adaptation for new `yysls.exe` builds not yet published in
//! `client-build.json` or the remote `decoder-profiles` endpoint.
//!
//! Safety guarantees:
//! - Strictly read-only (`PROCESS_VM_READ | PROCESS_QUERY_INFORMATION`, zero writes/hooks)
//! - Zero `.text` scanning (reads only PE section headers from disk + spiral page reads of `.data`
//!   around the historical `luaRootRva` offset + targeted `.rdata` check for `rpcHandlerType`)
//! - Mathematically proven via exact Lua 5.3 hash lookup of `G` -> `net` -> `_asio_gate_client`,
//!   `.rdata` vtable bounds, and full 256-element RC4 S-box permutation validation
//! - Caches adapted profile to `<data_dir>/local-adapted-profiles/<imageSha256>.json` so all
//!   subsequent runs use normal single-chain bounded reads with zero scanning.

use crate::decoder_profiles::{ClientBuildProfile, RpcHandlerTypeSpec, StateOffsets, parse_hex_rva};
use crate::state_reader::{MemoryReader, lua_string_hash};
use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use yysls_proto::rc4::Rc4State;

const PAGE_SIZE: u64 = 4096;
const MIN_USER_ADDR: u64 = 0x1_0000;
const MAX_USER_ADDR: u64 = 0x7fff_ffff_ffff;

/// Historical `.data`-relative offset of `luaRootRva` from `cn-20261213-r67308-win64rh`
/// (`0x86e9ef8 - 0x7a59000 = 0xC90EF8`). Used only as spiral starting center.
pub const DEFAULT_LUA_ROOT_DATA_HINT: u64 = 0x00C9_0EF8;

/// Historical `.rdata`-relative offset of `rpcHandlerType.registeredRva` from `cn-20261213-r67308`
/// (`0x5bc7654 - 0x55db000 = 0x5EC654`). Used only as spiral starting center.
pub const DEFAULT_RPC_TYPE_RDATA_HINT: u64 = 0x005E_C654;

/// Maximum `.data` scan radius in Pass 1 (vtable-preceded root slots) before falling back to full `.data`.
const FAST_PASS_RADIUS: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct PeSection {
    pub va: u64,
    pub vsize: u64,
}

impl PeSection {
    pub fn contains_rva(&self, rva: u64) -> bool {
        rva >= self.va && rva < self.va.saturating_add(self.vsize)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PeSectionLayout {
    pub image_size: u64,
    pub rdata: PeSection,
    pub data: PeSection,
}

#[derive(Debug, Clone)]
pub enum AutoAdaptOutcome {
    /// All offsets (`luaRootRva`, `wrapperVtableRva`, `rc4VtableRva`, and optional `rpcHandlerType`)
    /// verified against the live Lua state and RC4 permutation.
    Adapted(ClientBuildProfile),
    /// `luaRootRva` was uniquely proven via `G.net`, but `_asio_gate_client` is currently `nil`
    /// (user is on login/character-select screen).
    WaitingCharacter { lua_root_rva: u64 },
    /// Lua VM is not yet initialized in this process.
    NotReady(String),
}

/// Parse PE64 section headers strictly from the first 4 KiB of the on-disk executable.
pub fn read_pe_section_layout(exe_path: &Path) -> Result<PeSectionLayout> {
    let mut f = File::open(exe_path)
        .with_context(|| format!("failed to open {} for PE header read", exe_path.display()))?;
    let mut hdr = vec![0u8; 4096];
    let n = f.read(&mut hdr)?;
    hdr.truncate(n);
    parse_pe_section_layout(&hdr)
}

pub fn parse_pe_section_layout(hdr: &[u8]) -> Result<PeSectionLayout> {
    if hdr.len() < 0x100 || &hdr[0..2] != b"MZ" {
        bail!("not a valid PE executable (missing MZ)");
    }
    let lfanew = u32_le(hdr, 0x3C) as usize;
    if lfanew + 24 > hdr.len() || &hdr[lfanew..lfanew + 4] != b"PE\0\0" {
        bail!("invalid PE signature");
    }
    let num_sections = u16_le(hdr, lfanew + 6) as usize;
    let opt_size = u16_le(hdr, lfanew + 20) as usize;
    let opt_off = lfanew + 24;
    if opt_off + opt_size > hdr.len() || opt_size < 0x40 {
        bail!("PE optional header truncated");
    }
    let magic = u16_le(hdr, opt_off);
    if magic != 0x20B {
        bail!("expected PE32+ (64-bit) image, got magic 0x{magic:x}");
    }
    let image_size = u32_le(hdr, opt_off + 56) as u64;
    let sec_off = opt_off + opt_size;
    if sec_off + num_sections * 40 > hdr.len() {
        bail!("PE section table truncated");
    }

    let mut rdata: Option<PeSection> = None;
    let mut data: Option<PeSection> = None;

    for i in 0..num_sections {
        let o = sec_off + i * 40;
        let name_raw = &hdr[o..o + 8];
        let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(8);
        let name = std::str::from_utf8(&name_raw[..name_end]).unwrap_or("");
        let vsize = u32_le(hdr, o + 8) as u64;
        let va = u32_le(hdr, o + 12) as u64;
        if name == ".rdata" {
            rdata = Some(PeSection { va, vsize });
        } else if name == ".data" {
            data = Some(PeSection { va, vsize });
        }
    }

    Ok(PeSectionLayout {
        image_size,
        rdata: rdata.context("PE image missing .rdata section")?,
        data: data.context("PE image missing .data section")?,
    })
}

fn u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn i32_le(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}

fn is_heap_ptr(addr: u64, image_base: u64, image_size: u64) -> bool {
    addr >= MIN_USER_ADDR
        && addr < MAX_USER_ADDR
        && (addr & 7) == 0
        && !(addr >= image_base && addr < image_base.saturating_add(image_size))
}

fn spiral_page_rvas(sec: PeSection, hint_rel: u64, max_radius: Option<u64>) -> Vec<u64> {
    let start_page = sec.va & !(PAGE_SIZE - 1);
    let end_rva = sec.va.saturating_add(sec.vsize);
    if end_rva <= start_page {
        return Vec::new();
    }
    let total_pages = ((end_rva - start_page + PAGE_SIZE - 1) / PAGE_SIZE) as isize;
    let clamped_hint = hint_rel.min(sec.vsize.saturating_sub(1));
    let center_idx = (((sec.va + clamped_hint) - start_page) / PAGE_SIZE) as isize;
    let max_step = match max_radius {
        Some(r) => ((r / PAGE_SIZE) as isize).min(total_pages),
        None => total_pages,
    };

    let mut out = Vec::new();
    if center_idx >= 0 && center_idx < total_pages {
        out.push(start_page + (center_idx as u64) * PAGE_SIZE);
    }
    for step in 1..=max_step {
        let hi = center_idx + step;
        if hi >= 0 && hi < total_pages {
            out.push(start_page + (hi as u64) * PAGE_SIZE);
        }
        let lo = center_idx - step;
        if lo >= 0 && lo < total_pages {
            out.push(start_page + (lo as u64) * PAGE_SIZE);
        }
    }
    out
}

fn lookup_lua_key<R: MemoryReader>(
    reader: &mut R,
    seed: u32,
    table_addr: u64,
    key: &str,
) -> Option<(u64, u8)> {
    let encoded = key.as_bytes();
    let mut h = reader.read_exact(table_addr, 40).ok()?;
    if h[8] != 5 && h[8] != 12 {
        return None;
    }
    let (lg, nodes) = if h[8] == 12 {
        let dict_ptr = u64_le(&h, 32);
        h = reader.read_exact(dict_ptr, 40).ok()?;
        if h[8] != 26 {
            return None;
        }
        (h[20], u64_le(&h, 24))
    } else {
        (h[17], u64_le(&h, 32))
    };
    if lg > 24 || nodes < MIN_USER_ADDR || nodes >= MAX_USER_ADDR {
        return None;
    }
    let count = 1usize << lg;
    let hs = lua_string_hash(seed, encoded);
    let mut index = (hs as usize) & (count - 1);
    let mut seen = HashSet::new();

    for _ in 0..64 {
        if index >= count || !seen.insert(index) {
            return None;
        }
        let node = reader
            .read_exact(nodes.saturating_add((24 * index) as u64), 24)
            .ok()?;
        if node[9] == 0x44 {
            let sp = u64_le(&node, 16);
            if let Ok(st) = reader.read_exact(sp, 32) {
                if st[8] == 4 && st[17] as usize == encoded.len() {
                    if let Ok(sbytes) = reader.read_exact(sp.saturating_add(32), encoded.len()) {
                        if sbytes == encoded {
                            return Some((u64_le(&node, 0), node[8]));
                        }
                    }
                }
            }
        }
        let delta = i32_le(&node, 12);
        if delta == 0 {
            return None;
        }
        let next_i = (index as isize) + (delta as isize);
        if next_i < 0 {
            return None;
        }
        index = next_i as usize;
    }
    None
}

/// Verify whether `state_ptr` is the real `lua_State*` holding `G.net` (returns `(seed, net_ptr)`).
fn verify_lua_state_candidate<R: MemoryReader>(
    reader: &mut R,
    state_ptr: u64,
    image_base: u64,
    image_size: u64,
) -> Option<(u32, u64)> {
    let state = reader.read_exact(state_ptr, 64).ok()?;
    let g_ptr = u64_le(&state, 32);
    if g_ptr == state_ptr || !is_heap_ptr(g_ptr, image_base, image_size) {
        return None;
    }
    let g = reader.read_exact(g_ptr, 112).ok()?;
    if g[72] != 0x45 {
        return None;
    }
    let seed = u32_le(&g, 96);
    let registry = u64_le(&g, 64);
    if !is_heap_ptr(registry, image_base, image_size) {
        return None;
    }
    let reg_hdr = reader.read_exact(registry, 40).ok()?;
    if reg_hdr[8] != 5 || u32_le(&reg_hdr, 20) < 2 {
        return None;
    }
    let arr_ptr = u64_le(&reg_hdr, 24);
    if !is_heap_ptr(arr_ptr, image_base, image_size) {
        return None;
    }
    let gv = reader.read_exact(arr_ptr.saturating_add(16), 16).ok()?;
    if gv[8] != 0x45 {
        return None;
    }
    let globals_ptr = u64_le(&gv, 0);
    if !is_heap_ptr(globals_ptr, image_base, image_size) {
        return None;
    }

    let mut game = lookup_lua_key(reader, seed, globals_ptr, "G");
    if game.is_none() || game.unwrap().1 == 0 {
        let loaded = lookup_lua_key(reader, seed, registry, "_LOADED")?;
        if loaded.1 != 0x45 {
            return None;
        }
        game = lookup_lua_key(reader, seed, loaded.0, "hexm.client.G");
    }
    let (game_ptr, game_tag) = game?;
    if game_tag != 0x45 {
        return None;
    }
    let (net_ptr, net_tag) = lookup_lua_key(reader, seed, game_ptr, "net")?;
    if !matches!(net_tag, 0x45 | 0x4c) {
        return None;
    }
    Some((seed, net_ptr))
}

fn find_rpc_handler_type_in_rdata<R: MemoryReader>(
    reader: &mut R,
    image_base: u64,
    rdata: PeSection,
    expected_type: u16,
) -> Option<u64> {
    // Full 50-byte anchor observed identically across all builds in client-build.json:
    // u32(expected_type) + "dispatch_rpc\0\0\0\0getpeername\0\0\0\0\0enable_compressor"
    let mut full_anchor = Vec::with_capacity(50);
    full_anchor.extend_from_slice(&(expected_type as u32).to_le_bytes());
    full_anchor.extend_from_slice(b"dispatch_rpc\0\0\0\0getpeername\0\0\0\0\0enable_compressor");

    let mut short_anchor = Vec::with_capacity(17);
    short_anchor.extend_from_slice(&(expected_type as u32).to_le_bytes());
    short_anchor.extend_from_slice(b"dispatch_rpc\0");

    let pages = spiral_page_rvas(rdata, DEFAULT_RPC_TYPE_RDATA_HINT, None);
    let mut short_fallback: Option<u64> = None;

    for page_rva in pages {
        // Read 4 KiB + 64 bytes overlap to catch anchors crossing a page boundary
        let buf = match reader
            .read_exact(image_base.saturating_add(page_rva), (PAGE_SIZE + 64) as usize)
            .or_else(|_| reader.read_exact(image_base.saturating_add(page_rva), PAGE_SIZE as usize))
        {
            Ok(b) => b,
            Err(_) => continue,
        };
        if let Some(pos) = find_subslice(&buf, &full_anchor) {
            let rva = page_rva + pos as u64;
            if rdata.contains_rva(rva) {
                return Some(rva);
            }
        }
        if short_fallback.is_none() {
            if let Some(pos) = find_subslice(&buf, &short_anchor) {
                let rva = page_rva + pos as u64;
                if rdata.contains_rva(rva) {
                    short_fallback = Some(rva);
                }
            }
        }
    }
    short_fallback
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Core pure-logic auto-adapter operating on any `MemoryReader` (real Win32 process or synthetic test).
pub fn auto_adapt_from_reader<R: MemoryReader>(
    reader: &mut R,
    image_base: u64,
    image_sha256: &str,
    layout: &PeSectionLayout,
) -> Result<AutoAdaptOutcome> {
    let rdata_start_va = image_base.saturating_add(layout.rdata.va);
    let rdata_end_va = rdata_start_va.saturating_add(layout.rdata.vsize);

    let mut found_lua: Option<(u64, u32, u64)> = None;

    // Pass 1: fast spiral near historical `.data` offset checking slots preceded by `.rdata` vtable or 0
    // Pass 2: full `.data` spiral checking every aligned heap pointer
    'search: for pass in 0..2 {
        let pages = if pass == 0 {
            spiral_page_rvas(
                layout.data,
                DEFAULT_LUA_ROOT_DATA_HINT,
                Some(FAST_PASS_RADIUS),
            )
        } else {
            spiral_page_rvas(layout.data, DEFAULT_LUA_ROOT_DATA_HINT, None)
        };

        for page_rva in pages {
            let Ok(page) = reader.read_exact(image_base.saturating_add(page_rva), PAGE_SIZE as usize)
            else {
                continue;
            };
            // Each qword at offset `off` is tested as `*(luaRoot + 8)` (`lua_State*`),
            // so `lua_root_rva = page_rva + off - 8`.
            for off in (0..page.len()).step_by(8) {
                let state_rva = page_rva + off as u64;
                if state_rva < layout.data.va + 8 || !layout.data.contains_rva(state_rva) {
                    continue;
                }
                let state_ptr = u64_le(&page, off);
                if !is_heap_ptr(state_ptr, image_base, layout.image_size) {
                    continue;
                }
                if pass == 0 && off >= 8 {
                    let prev_qword = u64_le(&page, off - 8);
                    let looks_like_root = prev_qword == 0
                        || ((prev_qword & 7) == 0
                            && prev_qword >= rdata_start_va
                            && prev_qword < rdata_end_va);
                    if !looks_like_root {
                        continue;
                    }
                }
                if let Some((seed, net_ptr)) =
                    verify_lua_state_candidate(reader, state_ptr, image_base, layout.image_size)
                {
                    found_lua = Some((state_rva - 8, seed, net_ptr));
                    break 'search;
                }
            }
        }
    }

    let Some((lua_root_rva, seed, net_ptr)) = found_lua else {
        return Ok(AutoAdaptOutcome::NotReady(
            "未在游戏数据段中定位到已初始化的 Lua 根节点（等待游戏加载完成）".to_string(),
        ));
    };

    // Inspect G.net._asio_gate_client
    let asio = lookup_lua_key(reader, seed, net_ptr, "_asio_gate_client");
    let Some((asio_ptr, asio_tag)) = asio.filter(|(_, tt)| *tt != 0) else {
        return Ok(AutoAdaptOutcome::WaitingCharacter { lua_root_rva });
    };
    if asio_tag != 0x4c {
        bail!("新版客户端 _asio_gate_client 类型异常 (tag=0x{asio_tag:x})");
    }

    let obj = reader
        .read_exact(asio_ptr, 80)
        .context("failed to read _asio_gate_client native header")?;
    if obj[8] != 12 || u64_le(&obj, 48) < 16 {
        bail!("新版客户端 _asio_gate_client 实例布局不符");
    }
    let native_type = u16_le(&obj, 64);
    if native_type == 0 || native_type >= 1024 {
        bail!("新版客户端 rpc_handler native_type 异常 ({native_type})");
    }

    // Walk native pointer chain directly to inbound wrapper & RC4 object
    let handler_ptr = u64_le(&obj, 72);
    let handler = reader
        .read_exact(handler_ptr, 32)
        .context("failed to read rpc_handler impl")?;
    let conn_impl = reader
        .read_exact(u64_le(&handler, 8), 144)
        .context("failed to read conn_impl")?;
    let transform = reader
        .read_exact(u64_le(&conn_impl, 80), 48)
        .context("failed to read transform")?;
    let wrapper = reader
        .read_exact(u64_le(&transform, 16), 16)
        .context("failed to read inbound wrapper")?;

    let wrapper_vt_va = u64_le(&wrapper, 0);
    if (wrapper_vt_va & 7) != 0 || wrapper_vt_va < rdata_start_va || wrapper_vt_va >= rdata_end_va {
        bail!("新版客户端 wrapper vtable 不在 .rdata 范围内 (0x{wrapper_vt_va:x})");
    }
    let wrapper_vtable_rva = wrapper_vt_va - image_base;

    let cipher = reader
        .read_exact(u64_le(&wrapper, 8), 1040)
        .context("failed to read inbound RC4 object")?;
    let rc4_vt_va = u64_le(&cipher, 0);
    if (rc4_vt_va & 7) != 0 || rc4_vt_va < rdata_start_va || rc4_vt_va >= rdata_end_va {
        bail!("新版客户端 RC4 vtable 不在 .rdata 范围内 (0x{rc4_vt_va:x})");
    }
    let rc4_vtable_rva = rc4_vt_va - image_base;

    // Mathematical proof: 256-entry RC4 S-box permutation + valid i, j
    Rc4State::from_native_object(&cipher, Some(rc4_vt_va))
        .context("新版客户端 RC4 对象 S-box 排列校验失败")?;

    // Locate rpcHandlerType.registeredRva in `.rdata`
    let rpc_handler_type =
        find_rpc_handler_type_in_rdata(reader, image_base, layout.rdata, native_type).map(|rva| {
            RpcHandlerTypeSpec {
                registered_rva: format!("0x{rva:x}"),
                expected: native_type,
            }
        });
    if native_type != 19 && rpc_handler_type.is_none() {
        bail!("新版客户端未能定位 rpcHandlerType({native_type}) 的 .rdata 注册表位置");
    }

    let short_sha = &image_sha256[..image_sha256.len().min(8)];
    let profile = ClientBuildProfile {
        id: format!("local-auto-{short_sha}"),
        image_sha256: image_sha256.to_string(),
        state_offsets: StateOffsets {
            lua_root_rva: format!("0x{lua_root_rva:x}"),
            wrapper_vtable_rva: format!("0x{wrapper_vtable_rva:x}"),
            rc4_vtable_rva: format!("0x{rc4_vtable_rva:x}"),
        },
        rpc_handler_type,
        code_guards: Vec::new(),
    };

    Ok(AutoAdaptOutcome::Adapted(profile))
}

/// Local cache path `<data_dir>/local-adapted-profiles/<imageSha256>.json`.
pub fn local_adapted_profile_path(data_dir: &Path, image_sha256: &str) -> PathBuf {
    data_dir
        .join("local-adapted-profiles")
        .join(format!("{image_sha256}.json"))
}

pub fn load_cached_adapted_profile(
    data_dir: &Path,
    image_sha256: &str,
) -> Option<ClientBuildProfile> {
    let path = local_adapted_profile_path(data_dir, image_sha256);
    let raw = fs::read(&path).ok()?;
    let prof: ClientBuildProfile = serde_json::from_slice(&raw).ok()?;
    if prof.image_sha256 != image_sha256 {
        return None;
    }
    parse_hex_rva(&prof.state_offsets.lua_root_rva).ok()?;
    parse_hex_rva(&prof.state_offsets.wrapper_vtable_rva).ok()?;
    parse_hex_rva(&prof.state_offsets.rc4_vtable_rva).ok()?;
    if let Some(ref rht) = prof.rpc_handler_type {
        parse_hex_rva(&rht.registered_rva).ok()?;
        if rht.expected == 0 {
            return None;
        }
    }
    Some(prof)
}

pub fn save_cached_adapted_profile(data_dir: &Path, profile: &ClientBuildProfile) -> Result<PathBuf> {
    let path = local_adapted_profile_path(data_dir, &profile.image_sha256);
    yysls_storage::session_store::atomic_write_json(&path, profile)?;
    Ok(path)
}

pub fn remove_cached_adapted_profile(data_dir: &Path, image_sha256: &str) {
    let path = local_adapted_profile_path(data_dir, image_sha256);
    let _ = fs::remove_file(path);
}

#[cfg(windows)]
pub fn auto_adapt_process_win32(
    pid: u32,
    image_base: u64,
    module_path: &Path,
    image_sha256: &str,
) -> Result<AutoAdaptOutcome> {
    use crate::state_reader::Win32ProcessReader;
    let layout = read_pe_section_layout(module_path)?;
    let mut proc = Win32ProcessReader::open_readonly(pid).map_err(|e| anyhow::anyhow!("{e}"))?;
    auto_adapt_from_reader(&mut proc, image_base, image_sha256, &layout)
}

#[cfg(not(windows))]
pub fn auto_adapt_process_win32(
    _pid: u32,
    _image_base: u64,
    _module_path: &Path,
    _image_sha256: &str,
) -> Result<AutoAdaptOutcome> {
    bail!("auto_adapt_process_win32 is Windows-only")
}
