//! Bounded, strictly READ-ONLY local runtime property schema extractor (Part 2 / Tier 5).
//!
//! Safety & trust-separation guarantees:
//! - Strictly read-only (`OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)` with RAII
//!   handle close via `Win32ProcessReader`, `VirtualQueryEx`, `ReadProcessMemory` — zero writes,
//!   zero hooks, zero injection).
//! - Strict overall time budget (`<= 2.5s`) and bounded memory reads (`<= 256 MiB` per region,
//!   `<= 1.5 GiB` total Stage 2 scan).
//! - Every candidate MUST pass `SchemaDictionary::from_runtime_names` (strict ASCII sort `0..N-1`,
//!   `names[0] == ""`, `[A-Za-z0-9_]` charset, all 59 `REQUIRED_CORE_SCHEMA_KEYS`, and
//!   `source == SchemaSource::LocalRuntime`).
//! - Caches validated local schemas strictly under
//!   `<data_dir>/local-runtime-schemas/<clientSha>_<manifestSha>.json` — completely separate from
//!   Ed25519-verified `<data_dir>/decoder-profiles/`, and never eligible for upload.

#[cfg(windows)]
use crate::auto_adapt::read_pe_section_layout;
use crate::auto_adapt::PeSectionLayout;
use crate::decoder_profiles::{ClientBuildProfile, is_valid_sha256, parse_hex_rva};
use crate::state_reader::{LuaStateReader, MemoryReader, StateReadFailure};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use yysls_proto::{SchemaDictionary, SchemaSource};

const PAGE_SIZE: u64 = 4096;
const MIN_USER_ADDR: u64 = 0x1_0000;
const MAX_USER_ADDR: u64 = 0x7fff_ffff_ffff;

const MIN_SCHEMA_COUNT: usize = 9_000;
const MAX_SCHEMA_COUNT: usize = 50_000;
const MAX_NAME_LEN: usize = 128;

#[cfg(windows)]
const OVERALL_SCAN_BUDGET: Duration = Duration::from_millis(2_500);
const STAGE1_SCAN_BUDGET: Duration = Duration::from_millis(1_200);
const STAGE1_DATA_CHUNK_BYTES: usize = 64 * 1024;
const STAGE1_ONE_HOP_BYTES: usize = 0x200;
const STAGE1_MAX_ONE_HOP_PTRS: usize = 32_768;

const STAGE2_MAX_REGION_BYTES: usize = 256 * 1024 * 1024;
const STAGE2_MAX_SCAN_BYTES: usize = 1_536 * 1024 * 1024;
const STAGE2_CHUNK_BYTES: usize = 1024 * 1024;
const STAGE2_SUBCHUNK_BYTES: usize = 64 * 1024;
const STAGE2_OVERLAP_BYTES: usize = 128;
const STAGE2_MAX_ANCHOR_PTRS: usize = 64;
const STAGE2_MIN_PTR_ARRAY_REGION_BYTES: usize = 64 * 1024;

const ANCHOR_1_STR: &str = "ABR_AVOID_PROB";
const ANCHOR_1_BYTES: &[u8] = b"ABR_AVOID_PROB\0";
const ANCHOR_2_STR: &str = "ACR_PROB";
const ANCHOR_2_BYTES: &[u8] = b"ACR_PROB\0";

#[derive(Debug, Clone)]
pub enum RuntimeSchemaOutcome {
    Extracted(SchemaDictionary),
    NotReady(String),
    Unavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    pub base: u64,
    pub size: usize,
}

/// Extension over `MemoryReader` that also enumerates private RW regions for Stage 2 anchor scans.
pub trait RegionMemoryReader: MemoryReader {
    fn enumerate_private_rw_regions(&mut self) -> Vec<MemoryRegion>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalRuntimeSchemaCacheFile {
    format: u32,
    source: String,
    #[serde(rename = "imageSha256")]
    image_sha256: String,
    #[serde(
        rename = "manifestSha256",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    manifest_sha256: Option<String>,
    count: usize,
    names: Vec<String>,
}

fn build_local_profile_id(
    image_sha256: &str,
    game_data_manifest_sha256: Option<&str>,
    count: usize,
) -> String {
    let short_cli = &image_sha256[..image_sha256.len().min(8)];
    if let Some(m) = game_data_manifest_sha256.filter(|s| !s.is_empty()) {
        let short_m = &m[..m.len().min(6)];
        format!("local-runtime-{short_cli}-{short_m}-preset{count}")
    } else {
        format!("local-runtime-{short_cli}-preset{count}")
    }
}

/// Strictly isolated local-only cache path:
/// `<data_dir>/local-runtime-schemas/<clientSha>_<manifestSha>.json`.
pub fn local_runtime_schema_cache_path(
    data_dir: &Path,
    image_sha256: &str,
    game_data_manifest_sha256: Option<&str>,
) -> Option<PathBuf> {
    if !is_valid_sha256(image_sha256) {
        return None;
    }
    let manifest_part = match game_data_manifest_sha256 {
        Some(m) if is_valid_sha256(m) => m,
        Some(_) => return None,
        None => "none",
    };
    Some(
        data_dir
            .join("local-runtime-schemas")
            .join(format!("{image_sha256}_{manifest_part}.json")),
    )
}

/// Load and strictly validate a cached local runtime schema dictionary via
/// `SchemaDictionary::from_runtime_names`.
pub fn load_cached_runtime_schema(
    data_dir: &Path,
    image_sha256: &str,
    game_data_manifest_sha256: Option<&str>,
) -> Option<SchemaDictionary> {
    let path = local_runtime_schema_cache_path(data_dir, image_sha256, game_data_manifest_sha256)?;
    let raw = fs::read(&path).ok()?;
    let doc: LocalRuntimeSchemaCacheFile = serde_json::from_slice(&raw).ok()?;
    if doc.format != 1
        || doc.source != "local-runtime-schema"
        || doc.image_sha256 != image_sha256
        || doc.manifest_sha256.as_deref() != game_data_manifest_sha256
        || doc.count != doc.names.len()
    {
        return None;
    }
    let profile_id = build_local_profile_id(image_sha256, game_data_manifest_sha256, doc.count);
    let dict = SchemaDictionary::from_runtime_names(profile_id, doc.names).ok()?;
    if dict.source != SchemaSource::LocalRuntime {
        return None;
    }
    Some(dict)
}

/// Atomically persist a validated local runtime schema to `<data_dir>/local-runtime-schemas/`.
pub fn save_cached_runtime_schema(
    data_dir: &Path,
    image_sha256: &str,
    game_data_manifest_sha256: Option<&str>,
    names: &[String],
) -> Result<PathBuf> {
    let Some(path) =
        local_runtime_schema_cache_path(data_dir, image_sha256, game_data_manifest_sha256)
    else {
        bail!("invalid image/manifest SHA-256 for local runtime schema cache");
    };
    let doc = LocalRuntimeSchemaCacheFile {
        format: 1,
        source: "local-runtime-schema".to_string(),
        image_sha256: image_sha256.to_string(),
        manifest_sha256: game_data_manifest_sha256.map(|s| s.to_string()),
        count: names.len(),
        names: names.to_vec(),
    };
    yysls_storage::session_store::atomic_write_json(&path, &doc)?;
    Ok(path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ElementLayout {
    MsvcStdString32,
    CStrPtr8,
    LuaTStringPtr8,
    Slice16,
    SliceCap24,
}

impl ElementLayout {
    const fn stride(self) -> usize {
        match self {
            Self::MsvcStdString32 => 32,
            Self::CStrPtr8 | Self::LuaTStringPtr8 => 8,
            Self::Slice16 => 16,
            Self::SliceCap24 => 24,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MsvcStdString32 => 1,
            Self::CStrPtr8 => 2,
            Self::LuaTStringPtr8 => 3,
            Self::Slice16 => 4,
            Self::SliceCap24 => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorKind {
    CString,
    LuaTString,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AnchorHit {
    addr: u64,
    kind: AnchorKind,
}

enum InternalExtractOutcome {
    Extracted {
        dict: SchemaDictionary,
        #[cfg_attr(not(windows), allow(dead_code))]
        names: Vec<String>,
    },
    NotReady(String),
    Unavailable(String),
}

struct BorrowingReader<'a, R: MemoryReader>(&'a mut R);

impl<'a, R: MemoryReader> MemoryReader for BorrowingReader<'a, R> {
    fn read_exact(&mut self, addr: u64, len: usize) -> Result<Vec<u8>> {
        self.0.read_exact(addr, len)
    }
}

fn u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn is_valid_user_addr(addr: u64) -> bool {
    (MIN_USER_ADDR..MAX_USER_ADDR).contains(&addr)
}

fn is_heap_ptr(addr: u64, image_base: u64, image_size: u64) -> bool {
    is_valid_user_addr(addr)
        && (addr & 7) == 0
        && !(addr >= image_base && addr < image_base.saturating_add(image_size))
}

fn is_valid_schema_name_bytes(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_NAME_LEN
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Page-aware bounded read up to `max_len` bytes, falling back gracefully near unmapped page
/// boundaries or compact synthetic test buffers.
fn read_up_to<R: MemoryReader>(reader: &mut R, addr: u64, max_len: usize) -> Option<Vec<u8>> {
    if !is_valid_user_addr(addr) || max_len == 0 {
        return None;
    }
    let page_rem = (PAGE_SIZE - (addr & (PAGE_SIZE - 1))) as usize;
    let first = max_len.min(page_rem);
    if let Ok(buf) = reader.read_exact(addr, first) {
        return Some(buf);
    }
    for &fallback in &[1024usize, 512, 256, 128, 64, 32, 24, 16, 8, 1] {
        if fallback < first {
            if let Ok(buf) = reader.read_exact(addr, fallback) {
                return Some(buf);
            }
        }
    }
    None
}

fn read_cstr_bounded<R: MemoryReader>(
    reader: &mut R,
    ptr: u64,
    max_len: usize,
) -> Option<String> {
    if !is_valid_user_addr(ptr) {
        return None;
    }
    let limit = max_len + 1;
    let page_rem = (PAGE_SIZE - (ptr & (PAGE_SIZE - 1))) as usize;
    let first_want = limit.min(page_rem);
    if let Ok(mut bytes) = reader.read_exact(ptr, first_want) {
        if let Some(nul) = bytes.iter().position(|&b| b == 0) {
            return std::str::from_utf8(&bytes[..nul])
                .ok()
                .map(|s| s.to_string());
        }
        if bytes.len() < limit {
            let rest_len = limit - bytes.len();
            if let Some(next_addr) = ptr.checked_add(bytes.len() as u64) {
                if let Ok(rest) = reader.read_exact(next_addr, rest_len) {
                    bytes.extend_from_slice(&rest);
                    if let Some(nul) = bytes.iter().position(|&b| b == 0) {
                        return std::str::from_utf8(&bytes[..nul])
                            .ok()
                            .map(|s| s.to_string());
                    }
                }
            }
        }
        return None;
    }

    // Fallback for compact buffers (e.g. near the end of a synthetic memory chunk) where
    // `first_want` overshoots the end of the allocation: read shrinking chunks until NUL.
    let mut bytes = Vec::new();
    let mut cur = ptr;
    let mut step = (first_want / 2).max(1);
    while bytes.len() < limit && step >= 1 {
        let want = step.min(limit - bytes.len());
        if let Ok(chunk) = reader.read_exact(cur, want) {
            if let Some(nul) = chunk.iter().position(|&b| b == 0) {
                bytes.extend_from_slice(&chunk[..nul]);
                return std::str::from_utf8(&bytes).ok().map(|s| s.to_string());
            }
            bytes.extend_from_slice(&chunk);
            cur = cur.checked_add(want as u64)?;
        } else {
            step /= 2;
        }
    }
    None
}

/// Decode Lua 5.3 `TString*` matching `state_reader.rs` offsets (`tt@+8`, `shrlen@+17`, bytes@+32).
fn read_lua_tstring<R: MemoryReader>(reader: &mut R, ptr: u64) -> Option<String> {
    if !is_valid_user_addr(ptr) {
        return None;
    }
    let hdr = reader.read_exact(ptr, 32).ok()?;
    let slen = match hdr[8] {
        0x04 => hdr[17] as usize,
        0x14 => {
            let lng = u64_le(&hdr, 24);
            if lng == 0 || lng > MAX_NAME_LEN as u64 {
                return None;
            }
            lng as usize
        }
        _ => return None,
    };
    if slen > MAX_NAME_LEN {
        return None;
    }
    if slen == 0 {
        return Some(String::new());
    }
    let data_addr = ptr.checked_add(32)?;
    let bytes = reader.read_exact(data_addr, slen).ok()?;
    std::str::from_utf8(&bytes).ok().map(|s| s.to_string())
}

/// Decode MSVC x64 `std::string` (32B: 16B SSO/ptr, 8B size, 8B cap).
fn decode_msvc_string<R: MemoryReader>(reader: &mut R, raw32: &[u8]) -> Option<String> {
    if raw32.len() < 32 {
        return None;
    }
    let size_u64 = u64_le(raw32, 16);
    let cap_u64 = u64_le(raw32, 24);
    if size_u64 > MAX_NAME_LEN as u64 || cap_u64 < 15 || cap_u64 > 4096 || size_u64 > cap_u64 {
        return None;
    }
    let size = size_u64 as usize;
    if cap_u64 <= 15 {
        if raw32[size] != 0 {
            return None;
        }
        return std::str::from_utf8(&raw32[..size])
            .ok()
            .map(|s| s.to_string());
    }
    let ptr = u64_le(raw32, 0);
    if size == 0 {
        if ptr == 0 || is_valid_user_addr(ptr) {
            return Some(String::new());
        }
        return None;
    }
    if !is_valid_user_addr(ptr) {
        return None;
    }
    let bytes = reader.read_exact(ptr, size).ok()?;
    std::str::from_utf8(&bytes).ok().map(|s| s.to_string())
}

fn decode_slice16<R: MemoryReader>(reader: &mut R, raw16: &[u8]) -> Option<String> {
    if raw16.len() < 16 {
        return None;
    }
    let ptr = u64_le(raw16, 0);
    let len_u64 = u64_le(raw16, 8);
    if len_u64 > MAX_NAME_LEN as u64 {
        return None;
    }
    if len_u64 == 0 {
        return Some(String::new());
    }
    if !is_valid_user_addr(ptr) {
        return None;
    }
    let bytes = reader.read_exact(ptr, len_u64 as usize).ok()?;
    std::str::from_utf8(&bytes).ok().map(|s| s.to_string())
}

fn decode_slice24<R: MemoryReader>(reader: &mut R, raw24: &[u8]) -> Option<String> {
    if raw24.len() < 24 {
        return None;
    }
    let ptr = u64_le(raw24, 0);
    let len_u64 = u64_le(raw24, 8);
    let cap_u64 = u64_le(raw24, 16);
    if len_u64 > MAX_NAME_LEN as u64 || cap_u64 < len_u64 || cap_u64 > 65_536 {
        return None;
    }
    if len_u64 == 0 {
        return Some(String::new());
    }
    if !is_valid_user_addr(ptr) {
        return None;
    }
    let bytes = reader.read_exact(ptr, len_u64 as usize).ok()?;
    std::str::from_utf8(&bytes).ok().map(|s| s.to_string())
}

fn decode_element<R: MemoryReader>(
    reader: &mut R,
    raw: &[u8],
    layout: ElementLayout,
) -> Option<String> {
    match layout {
        ElementLayout::MsvcStdString32 => decode_msvc_string(reader, raw),
        ElementLayout::CStrPtr8 => {
            if raw.len() < 8 {
                return None;
            }
            read_cstr_bounded(reader, u64_le(raw, 0), MAX_NAME_LEN)
        }
        ElementLayout::LuaTStringPtr8 => {
            if raw.len() < 8 {
                return None;
            }
            read_lua_tstring(reader, u64_le(raw, 0))
        }
        ElementLayout::Slice16 => decode_slice16(reader, raw),
        ElementLayout::SliceCap24 => decode_slice24(reader, raw),
    }
}

/// Ultra-fast anchor pre-filter: checks element `[1] == "ABR_AVOID_PROB"`,
/// `[0] == ""`, and `[2] == "ACR_PROB"` from an already-fetched `3 * stride` header buffer.
fn matches_anchors_from_head<R: MemoryReader>(
    reader: &mut R,
    head: &[u8],
    layout: ElementLayout,
) -> bool {
    let stride = layout.stride();
    if head.len() < stride * 3 {
        return false;
    }
    // Cheap zero-syscall structural filter on element [1] before any pointer dereference.
    match layout {
        ElementLayout::MsvcStdString32 => {
            if u64_le(head, stride + 16) != ANCHOR_1_STR.len() as u64 {
                return false;
            }
        }
        ElementLayout::Slice16 => {
            if u64_le(head, stride + 8) != ANCHOR_1_STR.len() as u64 {
                return false;
            }
        }
        ElementLayout::SliceCap24 => {
            let len = u64_le(head, stride + 8);
            let cap = u64_le(head, stride + 16);
            if len != ANCHOR_1_STR.len() as u64 || cap < len || cap > 65_536 {
                return false;
            }
        }
        ElementLayout::CStrPtr8 | ElementLayout::LuaTStringPtr8 => {
            if !is_valid_user_addr(u64_le(head, 0))
                || !is_valid_user_addr(u64_le(head, stride))
                || !is_valid_user_addr(u64_le(head, stride * 2))
            {
                return false;
            }
        }
    }

    if decode_element(reader, &head[stride..stride * 2], layout).as_deref() != Some(ANCHOR_1_STR) {
        return false;
    }
    if decode_element(reader, &head[0..stride], layout).as_deref() != Some("") {
        return false;
    }
    decode_element(reader, &head[stride * 2..stride * 3], layout).as_deref() == Some(ANCHOR_2_STR)
}

fn read_bulk_chunked<R: MemoryReader>(
    reader: &mut R,
    start_va: u64,
    total_bytes: usize,
    deadline: Instant,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(total_bytes);
    let mut off = 0usize;
    const BULK_CHUNK: usize = 256 * 1024;
    while off < total_bytes {
        if Instant::now() >= deadline {
            return None;
        }
        let want = (total_bytes - off).min(BULK_CHUNK);
        let addr = start_va.checked_add(off as u64)?;
        let chunk = reader.read_exact(addr, want).ok()?;
        out.extend_from_slice(&chunk);
        off += want;
    }
    Some(out)
}

fn extract_fixed_count_array<R: MemoryReader>(
    reader: &mut R,
    begin_va: u64,
    count: usize,
    layout: ElementLayout,
    pre_head: Option<&[u8]>,
    deadline: Instant,
) -> Option<Vec<String>> {
    if !(MIN_SCHEMA_COUNT..=MAX_SCHEMA_COUNT).contains(&count) || !is_valid_user_addr(begin_va) {
        return None;
    }
    if Instant::now() >= deadline {
        return None;
    }
    let stride = layout.stride();
    let owned_head;
    let head = match pre_head {
        Some(h) if h.len() >= stride * 3 => h,
        _ => {
            owned_head = reader.read_exact(begin_va, stride * 3).ok()?;
            &owned_head
        }
    };
    if !matches_anchors_from_head(reader, head, layout) {
        return None;
    }

    let total_bytes = count.checked_mul(stride)?;
    let full = read_bulk_chunked(reader, begin_va, total_bytes, deadline)?;
    let mut names = Vec::with_capacity(count);
    for i in 0..count {
        if (i & 0xFF) == 0 && Instant::now() >= deadline {
            return None;
        }
        let elem = &full[i * stride..(i + 1) * stride];
        let s = decode_element(reader, elem, layout)?;
        if i == 0 {
            if !s.is_empty() {
                return None;
            }
        } else {
            if !is_valid_schema_name_bytes(s.as_bytes()) {
                return None;
            }
            let prev: &String = names.last().unwrap();
            if s.as_bytes() <= prev.as_bytes() {
                return None;
            }
        }
        names.push(s);
    }
    Some(names)
}

/// Forward scan an array starting at `begin_va` when exact length is unknown (Stage 2).
fn extract_forward_array<R: MemoryReader>(
    reader: &mut R,
    begin_va: u64,
    layout: ElementLayout,
    deadline: Instant,
) -> Option<Vec<String>> {
    extract_forward_array_with_now(reader, begin_va, layout, deadline, Instant::now)
}

fn extract_forward_array_with_now<R: MemoryReader, F: FnMut() -> Instant>(
    reader: &mut R,
    begin_va: u64,
    layout: ElementLayout,
    deadline: Instant,
    mut now: F,
) -> Option<Vec<String>> {
    if !is_valid_user_addr(begin_va) || now() >= deadline {
        return None;
    }
    let stride = layout.stride();
    let head = reader.read_exact(begin_va, stride * 3).ok()?;
    if !matches_anchors_from_head(reader, &head, layout) {
        return None;
    }

    let mut names = Vec::with_capacity(11_000);
    names.push(String::new());
    names.push(ANCHOR_1_STR.to_string());
    names.push(ANCHOR_2_STR.to_string());

    const BATCH_ELEMS: usize = 256;
    let mut idx = 3usize;
    while idx < MAX_SCHEMA_COUNT {
        if now() >= deadline {
            return None;
        }
        let remain = MAX_SCHEMA_COUNT - idx;
        let batch_n = remain.min(BATCH_ELEMS);
        let Some(batch_va) = begin_va.checked_add((idx * stride) as u64) else {
            break;
        };
        if let Ok(chunk) = reader.read_exact(batch_va, batch_n * stride) {
            let mut ended = false;
            for j in 0..batch_n {
                if (j & 0x3F) == 0 && now() >= deadline {
                    return None;
                }
                let raw = &chunk[j * stride..(j + 1) * stride];
                let Some(s) = decode_element(reader, raw, layout) else {
                    ended = true;
                    break;
                };
                if !is_valid_schema_name_bytes(s.as_bytes())
                    || s.as_bytes() <= names.last().unwrap().as_bytes()
                {
                    ended = true;
                    break;
                }
                names.push(s);
            }
            if ended {
                break;
            }
            idx += batch_n;
        } else {
            // Near a page/region boundary: step 1 element at a time so tail entries are never lost.
            while idx < MAX_SCHEMA_COUNT {
                if (idx & 0x3F) == 0 && now() >= deadline {
                    return None;
                }
                let Some(elem_va) = begin_va.checked_add((idx * stride) as u64) else {
                    break;
                };
                let Ok(raw) = reader.read_exact(elem_va, stride) else {
                    break;
                };
                let Some(s) = decode_element(reader, &raw, layout) else {
                    break;
                };
                if !is_valid_schema_name_bytes(s.as_bytes())
                    || s.as_bytes() <= names.last().unwrap().as_bytes()
                {
                    break;
                }
                names.push(s);
                idx += 1;
            }
            break;
        }
    }

    if names.len() >= MIN_SCHEMA_COUNT {
        Some(names)
    } else {
        None
    }
}

/// Forward scan a tightly packed contiguous NUL-terminated C-string pool:
/// `\0ABR_AVOID_PROB\0ACR_PROB\0...`
fn extract_forward_cstr_pool<R: MemoryReader>(
    reader: &mut R,
    anchor1_va: u64,
    deadline: Instant,
) -> Option<Vec<String>> {
    extract_forward_cstr_pool_with_now(reader, anchor1_va, deadline, Instant::now)
}

fn extract_forward_cstr_pool_with_now<R: MemoryReader, F: FnMut() -> Instant>(
    reader: &mut R,
    anchor1_va: u64,
    deadline: Instant,
    mut now: F,
) -> Option<Vec<String>> {
    let pre_va = anchor1_va.checked_sub(1)?;
    if !is_valid_user_addr(pre_va) || now() >= deadline {
        return None;
    }
    let probe_len = 1 + ANCHOR_1_BYTES.len() + ANCHOR_2_BYTES.len();
    let probe = reader.read_exact(pre_va, probe_len).ok()?;
    if probe[0] != 0
        || &probe[1..1 + ANCHOR_1_BYTES.len()] != ANCHOR_1_BYTES
        || &probe[1 + ANCHOR_1_BYTES.len()..] != ANCHOR_2_BYTES
    {
        return None;
    }

    let mut names = Vec::with_capacity(11_000);
    names.push(String::new());
    let mut cur_va = anchor1_va;
    let mut pending: Vec<u8> = Vec::new();
    let mut done = false;

    while !done && names.len() < MAX_SCHEMA_COUNT {
        if now() >= deadline {
            return None;
        }
        let chunk = match reader.read_exact(cur_va, STAGE2_SUBCHUNK_BYTES) {
            Ok(b) => b,
            Err(_) => match read_up_to(reader, cur_va, 4096) {
                Some(b) if !b.is_empty() => b,
                _ => break,
            },
        };
        cur_va = match cur_va.checked_add(chunk.len() as u64) {
            Some(v) => v,
            None => break,
        };
        pending.extend_from_slice(&chunk);

        let mut start = 0usize;
        while let Some(rel_nul) = pending[start..].iter().position(|&b| b == 0) {
            let slice = &pending[start..start + rel_nul];
            if !is_valid_schema_name_bytes(slice) {
                done = true;
                break;
            }
            let Ok(s) = std::str::from_utf8(slice) else {
                done = true;
                break;
            };
            if s.as_bytes() <= names.last().unwrap().as_bytes() {
                done = true;
                break;
            }
            names.push(s.to_string());
            start += rel_nul + 1;
            if names.len() >= MAX_SCHEMA_COUNT {
                done = true;
                break;
            }
        }
        if start > 0 {
            pending.drain(..start);
        }
        if pending.len() > MAX_NAME_LEN + 1 {
            break;
        }
    }

    if names.len() >= MIN_SCHEMA_COUNT {
        Some(names)
    } else {
        None
    }
}

/// Forward scan a contiguous Lua 5.3 `TString` pool starting at `anchor1_tstr_va`.
fn extract_forward_tstring_pool<R: MemoryReader>(
    reader: &mut R,
    anchor1_tstr_va: u64,
    deadline: Instant,
) -> Option<Vec<String>> {
    extract_forward_tstring_pool_with_now(reader, anchor1_tstr_va, deadline, Instant::now)
}

fn extract_forward_tstring_pool_with_now<R: MemoryReader, F: FnMut() -> Instant>(
    reader: &mut R,
    anchor1_tstr_va: u64,
    deadline: Instant,
    mut now: F,
) -> Option<Vec<String>> {
    if !is_valid_user_addr(anchor1_tstr_va) || now() >= deadline {
        return None;
    }
    let first = read_lua_tstring(reader, anchor1_tstr_va)?;
    if first != ANCHOR_1_STR {
        return None;
    }

    // Find next contiguous `TString` ("ACR_PROB") within 0..=24 bytes after `32 + len + 1`.
    let base_next = anchor1_tstr_va.checked_add((32 + first.len() + 1) as u64)?;
    let mut second_va = None;
    for pad in 0u64..=24 {
        let cand = base_next.checked_add(pad)?;
        if (cand & 7) != 0 {
            continue;
        }
        if read_lua_tstring(reader, cand).as_deref() == Some(ANCHOR_2_STR) {
            second_va = Some(cand);
            break;
        }
    }
    let mut cur_va = second_va?;

    let mut names = Vec::with_capacity(11_000);
    names.push(String::new());
    names.push(first);
    names.push(ANCHOR_2_STR.to_string());

    let mut last_len = ANCHOR_2_STR.len();
    while names.len() < MAX_SCHEMA_COUNT {
        if (names.len() & 0x3F) == 0 && now() >= deadline {
            return None;
        }
        let Some(after) = cur_va.checked_add((32 + last_len + 1) as u64) else {
            break;
        };
        let mut found_next = None;
        for pad in 0u64..=24 {
            let Some(cand) = after.checked_add(pad) else {
                break;
            };
            if (cand & 7) != 0 {
                continue;
            }
            if let Some(s) = read_lua_tstring(reader, cand) {
                if is_valid_schema_name_bytes(s.as_bytes())
                    && s.as_bytes() > names.last().unwrap().as_bytes()
                {
                    found_next = Some((cand, s));
                    break;
                }
            }
        }
        let Some((next_va, next_s)) = found_next else {
            break;
        };
        last_len = next_s.len();
        cur_va = next_va;
        names.push(next_s);
    }

    if names.len() >= MIN_SCHEMA_COUNT {
        Some(names)
    } else {
        None
    }
}

fn verify_candidate_names(
    image_sha256: &str,
    game_data_manifest_sha256: Option<&str>,
    names: Vec<String>,
) -> Option<(SchemaDictionary, Vec<String>)> {
    let profile_id = build_local_profile_id(image_sha256, game_data_manifest_sha256, names.len());
    let dict = SchemaDictionary::from_runtime_names(profile_id, names.clone()).ok()?;
    if dict.source != SchemaSource::LocalRuntime {
        return None;
    }
    Some((dict, names))
}

fn try_probe_fixed_layout<R: MemoryReader>(
    reader: &mut R,
    begin_va: u64,
    count: usize,
    layout: ElementLayout,
    pre_head: Option<&[u8]>,
    image_sha256: &str,
    manifest_sha: Option<&str>,
    seen: &mut HashSet<(u64, usize, u8)>,
    deadline: Instant,
) -> Option<(SchemaDictionary, Vec<String>)> {
    if !seen.insert((begin_va, count, layout.tag())) {
        return None;
    }
    let names = extract_fixed_count_array(reader, begin_va, count, layout, pre_head, deadline)?;
    verify_candidate_names(image_sha256, manifest_sha, names)
}

fn try_probe_all_layouts_for_count<R: MemoryReader>(
    reader: &mut R,
    begin_va: u64,
    count: usize,
    image_sha256: &str,
    manifest_sha: Option<&str>,
    seen: &mut HashSet<(u64, usize, u8)>,
    deadline: Instant,
) -> Option<(SchemaDictionary, Vec<String>)> {
    if !(MIN_SCHEMA_COUNT..=MAX_SCHEMA_COUNT).contains(&count) || !is_valid_user_addr(begin_va) {
        return None;
    }
    // Single 96-byte read covers 3 elements of every supported layout (max stride = 32 -> 96B).
    let head = reader
        .read_exact(begin_va, 96)
        .or_else(|_| reader.read_exact(begin_va, 24))
        .ok()?;
    for layout in [
        ElementLayout::MsvcStdString32,
        ElementLayout::SliceCap24,
        ElementLayout::Slice16,
        ElementLayout::CStrPtr8,
        ElementLayout::LuaTStringPtr8,
    ] {
        if head.len() >= layout.stride() * 3 {
            if let Some(found) = try_probe_fixed_layout(
                reader,
                begin_va,
                count,
                layout,
                Some(&head),
                image_sha256,
                manifest_sha,
                seen,
                deadline,
            ) {
                return Some(found);
            }
        }
    }
    None
}

/// Scan a buffer (either a `.data` chunk or a 1-hop heap object) for `{begin, end, cap}` and
/// `{data, count}` vector headers across all 4 element layouts.
fn scan_buffer_for_vector_headers<R: MemoryReader>(
    reader: &mut R,
    buf: &[u8],
    image_sha256: &str,
    manifest_sha: Option<&str>,
    seen: &mut HashSet<(u64, usize, u8)>,
    deadline: Instant,
) -> Option<(SchemaDictionary, Vec<String>)> {
    let mut pos = 0usize;
    while pos + 16 <= buf.len() {
        if (pos & 0x3FF) == 0 && Instant::now() >= deadline {
            return None;
        }
        let b = u64_le(buf, pos);
        if is_valid_user_addr(b) && (b & 7) == 0 {
            let second = u64_le(buf, pos + 8);
            // 1. Check {begin, end, cap} triple
            if pos + 24 <= buf.len() {
                let c = u64_le(buf, pos + 16);
                if second > b && c >= second && c < MAX_USER_ADDR {
                    let diff = second - b;
                    if diff >= (MIN_SCHEMA_COUNT as u64) * 8
                        && diff <= (MAX_SCHEMA_COUNT as u64) * 32
                    {
                        for (stride, layouts) in [
                            (32u64, &[ElementLayout::MsvcStdString32][..]),
                            (24u64, &[ElementLayout::SliceCap24][..]),
                            (16u64, &[ElementLayout::Slice16][..]),
                            (
                                8u64,
                                &[ElementLayout::CStrPtr8, ElementLayout::LuaTStringPtr8][..],
                            ),
                        ] {
                            if diff % stride == 0 {
                                let count = (diff / stride) as usize;
                                if (MIN_SCHEMA_COUNT..=MAX_SCHEMA_COUNT).contains(&count) {
                                    for &layout in layouts {
                                        if let Some(found) = try_probe_fixed_layout(
                                            reader,
                                            b,
                                            count,
                                            layout,
                                            None,
                                            image_sha256,
                                            manifest_sha,
                                            seen,
                                            deadline,
                                        ) {
                                            return Some(found);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // 2. Check {data, count} pair
            if (MIN_SCHEMA_COUNT as u64..=MAX_SCHEMA_COUNT as u64).contains(&second) {
                if let Some(found) = try_probe_all_layouts_for_count(
                    reader,
                    b,
                    second as usize,
                    image_sha256,
                    manifest_sha,
                    seen,
                    deadline,
                ) {
                    return Some(found);
                }
            }
        }
        pos += 8;
    }
    None
}

fn find_anchor_positions(haystack: &[u8], needle: &[u8], out: &mut Vec<usize>) {
    out.clear();
    if needle.is_empty() || haystack.len() < needle.len() {
        return;
    }
    let first = needle[0];
    let nlen = needle.len();
    let limit = haystack.len() - nlen;
    let mut pos = 0usize;
    while pos <= limit {
        let Some(rel) = haystack[pos..=limit].iter().position(|&b| b == first) else {
            break;
        };
        let idx = pos + rel;
        if &haystack[idx..idx + nlen] == needle {
            out.push(idx);
            pos = idx + nlen;
        } else {
            pos = idx + 1;
        }
    }
}

fn try_anchor_pointer_ref<R: MemoryReader>(
    reader: &mut R,
    ref_va: u64,
    anchor: AnchorHit,
    image_sha256: &str,
    manifest_sha: Option<&str>,
    seen_forward: &mut HashSet<(u64, u8)>,
    deadline: Instant,
) -> Option<(SchemaDictionary, Vec<String>)> {
    let mut try_layout = |begin_va: u64, layout: ElementLayout| -> Option<(SchemaDictionary, Vec<String>)> {
        if !seen_forward.insert((begin_va, layout.tag())) {
            return None;
        }
        let names = extract_forward_array(reader, begin_va, layout, deadline)?;
        verify_candidate_names(image_sha256, manifest_sha, names)
    };

    match anchor.kind {
        AnchorKind::LuaTString => {
            if let Some(begin) = ref_va.checked_sub(8) {
                if let Some(found) = try_layout(begin, ElementLayout::LuaTStringPtr8) {
                    return Some(found);
                }
            }
        }
        AnchorKind::CString => {
            if let Some(begin) = ref_va.checked_sub(8) {
                if let Some(found) = try_layout(begin, ElementLayout::CStrPtr8) {
                    return Some(found);
                }
            }
            if let Some(begin) = ref_va.checked_sub(16) {
                if let Some(found) = try_layout(begin, ElementLayout::Slice16) {
                    return Some(found);
                }
            }
            if let Some(begin) = ref_va.checked_sub(24) {
                if let Some(found) = try_layout(begin, ElementLayout::SliceCap24) {
                    return Some(found);
                }
            }
            // Non-SSO heap-backed MSVC std::string vector where element [1] points to heap char*.
            if let Some(begin) = ref_va.checked_sub(32) {
                if let Some(found) = try_layout(begin, ElementLayout::MsvcStdString32) {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn scan_chunk_for_anchor_ptrs<R: MemoryReader>(
    reader: &mut R,
    chunk_va: u64,
    buf: &[u8],
    anchors: &[AnchorHit],
    image_sha256: &str,
    manifest_sha: Option<&str>,
    seen_forward: &mut HashSet<(u64, u8)>,
    deadline: Instant,
) -> Option<(SchemaDictionary, Vec<String>)> {
    if anchors.is_empty() || buf.len() < 8 {
        return None;
    }
    let mut pos = 0usize;
    while pos + 8 <= buf.len() {
        if (pos & 0x3FFF) == 0 && Instant::now() >= deadline {
            return None;
        }
        let q = u64_le(buf, pos);
        if is_valid_user_addr(q) {
            for &anchor in anchors {
                if q == anchor.addr {
                    if let Some(ref_va) = chunk_va.checked_add(pos as u64) {
                        if let Some(found) = try_anchor_pointer_ref(
                            reader,
                            ref_va,
                            anchor,
                            image_sha256,
                            manifest_sha,
                            seen_forward,
                            deadline,
                        ) {
                            return Some(found);
                        }
                    }
                }
            }
        }
        pos += 8;
    }
    None
}

fn read_data_chunk_or_pages<R: MemoryReader>(
    reader: &mut R,
    chunk_va: u64,
    chunk_len: usize,
) -> Vec<(u64, Vec<u8>)> {
    if let Ok(buf) = reader.read_exact(chunk_va, chunk_len) {
        return vec![(chunk_va, buf)];
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < chunk_len {
        let len = (chunk_len - off).min(PAGE_SIZE as usize);
        if let Some(va) = chunk_va.checked_add(off as u64) {
            if let Ok(page) = reader.read_exact(va, len) {
                out.push((va, page));
            }
        }
        off += PAGE_SIZE as usize;
    }
    out
}

fn read_region_chunk_or_subchunks<R: MemoryReader>(
    reader: &mut R,
    chunk_va: u64,
    chunk_len: usize,
) -> Vec<(u64, Vec<u8>)> {
    if let Ok(buf) = reader.read_exact(chunk_va, chunk_len) {
        return vec![(chunk_va, buf)];
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < chunk_len {
        let len = (chunk_len - off).min(STAGE2_SUBCHUNK_BYTES + STAGE2_OVERLAP_BYTES);
        if let Some(va) = chunk_va.checked_add(off as u64) {
            if let Ok(sub) = reader.read_exact(va, len) {
                out.push((va, sub));
            }
        }
        off += STAGE2_SUBCHUNK_BYTES;
    }
    out
}

fn extract_runtime_schema_internal<R: RegionMemoryReader>(
    reader: &mut R,
    image_base: u64,
    image_sha256: &str,
    game_data_manifest_sha256: Option<&str>,
    layout: &PeSectionLayout,
    profile: &ClientBuildProfile,
    budget: Duration,
) -> InternalExtractOutcome {
    let start = Instant::now();
    let deadline = start + budget;
    let stage1_deadline = start + budget.min(STAGE1_SCAN_BUDGET);

    // Quick readiness check: if luaRootRva is readable and its lua_State* slot is explicitly NULL,
    // the game VM has not finished initializing yet.
    if let Ok(lua_root_rva) = parse_hex_rva(&profile.state_offsets.lua_root_rva) {
        if let Some(root_va) = image_base.checked_add(lua_root_rva) {
            if let Ok(root) = reader.read_exact(root_va, 16) {
                if u64_le(&root, 8) == 0 {
                    return InternalExtractOutcome::NotReady(
                        "游戏 Lua 运行环境尚未初始化，等待加载运行期协议字典".to_string(),
                    );
                }
            }
        }
    }

    // Check character-connection readiness BEFORE Stage 1/2 scanning so login/character-select
    // polling never triggers repeated multi-second heap scans while `_asio_gate_client == nil`.
    {
        let mut lua_reader = LuaStateReader::new(BorrowingReader(reader), image_base, profile);
        if let Err(StateReadFailure::ConnectionNotReady(_)) = lua_reader.check_connection() {
            return InternalExtractOutcome::NotReady(
                "角色连接尚未建立，等待进入角色后再探测运行期协议字典".to_string(),
            );
        }
    }

    let mut seen_fixed: HashSet<(u64, usize, u8)> = HashSet::new();
    let mut seen_forward: HashSet<(u64, u8)> = HashSet::new();

    // =========================================================================
    // Stage 1: `.data` vector header scan + 1-hop `.data` ptr -> heap object `0..0x200` scan
    // =========================================================================
    let mut one_hop_ptrs: Vec<u64> = Vec::new();
    let mut seen_one_hop: HashSet<u64> = HashSet::new();

    let data_base = image_base.saturating_add(layout.data.va);
    let data_size = layout.data.vsize as usize;
    let mut off = 0usize;
    while off < data_size {
        if Instant::now() >= stage1_deadline {
            break;
        }
        let chunk_len = (data_size - off).min(STAGE1_DATA_CHUNK_BYTES + 24);
        let chunk_va = data_base.saturating_add(off as u64);
        for (_va, buf) in read_data_chunk_or_pages(reader, chunk_va, chunk_len) {
            if let Some((dict, names)) = scan_buffer_for_vector_headers(
                reader,
                &buf,
                image_sha256,
                game_data_manifest_sha256,
                &mut seen_fixed,
                deadline,
            ) {
                return InternalExtractOutcome::Extracted { dict, names };
            }
            if one_hop_ptrs.len() < STAGE1_MAX_ONE_HOP_PTRS {
                let scan_end = buf.len().min(STAGE1_DATA_CHUNK_BYTES);
                let mut p = 0usize;
                while p + 8 <= scan_end {
                    let q = u64_le(&buf, p);
                    if is_heap_ptr(q, image_base, layout.image_size) && seen_one_hop.insert(q) {
                        one_hop_ptrs.push(q);
                        if one_hop_ptrs.len() >= STAGE1_MAX_ONE_HOP_PTRS {
                            break;
                        }
                    }
                    p += 8;
                }
            }
        }
        off = off.saturating_add(STAGE1_DATA_CHUNK_BYTES);
    }

    // Stage 1b: 1-hop `.data` ptr -> heap object `0..0x200` scan
    for (idx, obj_ptr) in one_hop_ptrs.into_iter().enumerate() {
        if (idx & 0x1F) == 0 && Instant::now() >= stage1_deadline {
            break;
        }
        let Some(obj_buf) = read_up_to(reader, obj_ptr, STAGE1_ONE_HOP_BYTES) else {
            continue;
        };
        if let Some((dict, names)) = scan_buffer_for_vector_headers(
            reader,
            &obj_buf,
            image_sha256,
            game_data_manifest_sha256,
            &mut seen_fixed,
            deadline,
        ) {
            return InternalExtractOutcome::Extracted { dict, names };
        }
    }

    // =========================================================================
    // Stage 2: Bounded private RW heap anchor scan ("ABR_AVOID_PROB\0")
    // =========================================================================
    let mut total_scanned = 0usize;
    let mut anchor_hits: Vec<AnchorHit> = Vec::new();
    let mut seen_anchors: HashSet<u64> = HashSet::new();
    let mut positions: Vec<usize> = Vec::new();

    if Instant::now() < deadline {
        let regions = reader.enumerate_private_rw_regions();

        // Stage 2 Pass 1: find "ABR_AVOID_PROB\0" and check inline MSVC SSO, contiguous
        // C-string / TString pools, and same-chunk pointer arrays.
        'pass1: for region in &regions {
            if region.size < 4096 || region.size > STAGE2_MAX_REGION_BYTES {
                continue;
            }
            let mut roff = 0usize;
            while roff < region.size {
                if Instant::now() >= deadline || total_scanned >= STAGE2_MAX_SCAN_BYTES {
                    break 'pass1;
                }
                let want = (region.size - roff).min(STAGE2_CHUNK_BYTES + STAGE2_OVERLAP_BYTES);
                let Some(chunk_va) = region.base.checked_add(roff as u64) else {
                    break;
                };
                for (seg_va, seg_buf) in read_region_chunk_or_subchunks(reader, chunk_va, want) {
                    total_scanned = total_scanned.saturating_add(seg_buf.len());
                    find_anchor_positions(&seg_buf, ANCHOR_1_BYTES, &mut positions);
                    if !positions.is_empty() {
                        let mut local_anchors: Vec<AnchorHit> = Vec::new();
                        for &hit_idx in &positions {
                            if Instant::now() >= deadline {
                                break 'pass1;
                            }
                            let Some(hit_va) = seg_va.checked_add(hit_idx as u64) else {
                                continue;
                            };

                            // 2A: Inline 32B MSVC std::string array (element [-1] == "", [+1] == "ACR_PROB")
                            if let Some(vec_begin) = hit_va.checked_sub(32) {
                                let looks_sso = if hit_idx + 32 <= seg_buf.len() {
                                    u64_le(&seg_buf, hit_idx + 16) == ANCHOR_1_STR.len() as u64
                                        && u64_le(&seg_buf, hit_idx + 24) == 15
                                } else {
                                    true
                                };
                                if looks_sso
                                    && seen_forward
                                        .insert((vec_begin, ElementLayout::MsvcStdString32.tag()))
                                {
                                    if let Some(names) = extract_forward_array(
                                        reader,
                                        vec_begin,
                                        ElementLayout::MsvcStdString32,
                                        deadline,
                                    ) {
                                        if let Some((dict, names)) = verify_candidate_names(
                                            image_sha256,
                                            game_data_manifest_sha256,
                                            names,
                                        ) {
                                            return InternalExtractOutcome::Extracted {
                                                dict,
                                                names,
                                            };
                                        }
                                    }
                                }
                            }

                            // 2B: Contiguous NUL-terminated C-string pool (\0ABR_AVOID_PROB\0ACR_PROB\0...)
                            if let Some(names) = extract_forward_cstr_pool(reader, hit_va, deadline)
                            {
                                if let Some((dict, names)) = verify_candidate_names(
                                    image_sha256,
                                    game_data_manifest_sha256,
                                    names,
                                ) {
                                    return InternalExtractOutcome::Extracted { dict, names };
                                }
                            }

                            // 2C: Lua 5.3 TString header at hit_va - 32 (tt=4, shrlen=14)
                            if let Some(tstr_va) = hit_va.checked_sub(32) {
                                let is_tstr = if hit_idx >= 32 {
                                    seg_buf[hit_idx - 32 + 8] == 0x04
                                        && seg_buf[hit_idx - 32 + 17] == ANCHOR_1_STR.len() as u8
                                } else if let Ok(hdr) = reader.read_exact(tstr_va, 32) {
                                    hdr[8] == 0x04 && hdr[17] == ANCHOR_1_STR.len() as u8
                                } else {
                                    false
                                };
                                if is_tstr {
                                    if let Some(names) =
                                        extract_forward_tstring_pool(reader, tstr_va, deadline)
                                    {
                                        if let Some((dict, names)) = verify_candidate_names(
                                            image_sha256,
                                            game_data_manifest_sha256,
                                            names,
                                        ) {
                                            return InternalExtractOutcome::Extracted {
                                                dict,
                                                names,
                                            };
                                        }
                                    }
                                    let hit = AnchorHit {
                                        addr: tstr_va,
                                        kind: AnchorKind::LuaTString,
                                    };
                                    local_anchors.push(hit);
                                    if anchor_hits.len() < STAGE2_MAX_ANCHOR_PTRS
                                        && seen_anchors.insert(tstr_va)
                                    {
                                        anchor_hits.push(hit);
                                    }
                                }
                            }

                            let c_hit = AnchorHit {
                                addr: hit_va,
                                kind: AnchorKind::CString,
                            };
                            local_anchors.push(c_hit);
                            if anchor_hits.len() < STAGE2_MAX_ANCHOR_PTRS
                                && seen_anchors.insert(hit_va)
                            {
                                anchor_hits.push(c_hit);
                            }
                        }

                        // 2D (local): check if a candidate pointer/slice array lives in the same chunk!
                        if let Some((dict, names)) = scan_chunk_for_anchor_ptrs(
                            reader,
                            seg_va,
                            &seg_buf,
                            &local_anchors,
                            image_sha256,
                            game_data_manifest_sha256,
                            &mut seen_forward,
                            deadline,
                        ) {
                            return InternalExtractOutcome::Extracted { dict, names };
                        }
                    }
                    if total_scanned >= STAGE2_MAX_SCAN_BYTES {
                        break 'pass1;
                    }
                }
                roff = roff.saturating_add(STAGE2_CHUNK_BYTES);
            }
        }

        // Stage 2 Pass 2: bounded cross-region reverse-pointer scan for collected anchor pointers
        // (catches pointer/slice arrays living in a separate heap region from the string pool).
        if !anchor_hits.is_empty()
            && Instant::now() < deadline
            && total_scanned < STAGE2_MAX_SCAN_BYTES
        {
            'pass2: for region in &regions {
                if region.size < STAGE2_MIN_PTR_ARRAY_REGION_BYTES
                    || region.size > STAGE2_MAX_REGION_BYTES
                {
                    continue;
                }
                let mut roff = 0usize;
                while roff < region.size {
                    if Instant::now() >= deadline || total_scanned >= STAGE2_MAX_SCAN_BYTES {
                        break 'pass2;
                    }
                    let want = (region.size - roff).min(STAGE2_CHUNK_BYTES);
                    let Some(chunk_va) = region.base.checked_add(roff as u64) else {
                        break;
                    };
                    for (seg_va, seg_buf) in read_region_chunk_or_subchunks(reader, chunk_va, want)
                    {
                        total_scanned = total_scanned.saturating_add(seg_buf.len());
                        if let Some((dict, names)) = scan_chunk_for_anchor_ptrs(
                            reader,
                            seg_va,
                            &seg_buf,
                            &anchor_hits,
                            image_sha256,
                            game_data_manifest_sha256,
                            &mut seen_forward,
                            deadline,
                        ) {
                            return InternalExtractOutcome::Extracted { dict, names };
                        }
                        if total_scanned >= STAGE2_MAX_SCAN_BYTES {
                            break 'pass2;
                        }
                    }
                    roff = roff.saturating_add(STAGE2_CHUNK_BYTES);
                }
            }
        }
    }

    let elapsed_ms = start.elapsed().as_millis();
    InternalExtractOutcome::Unavailable(format!(
        "在只读预算内（{elapsed_ms}ms）未在游戏内存中定位到通过校验的运行期协议字典"
    ))
}

/// Core pure-Rust multi-layout runtime schema extractor over any `RegionMemoryReader`
/// (real Win32 process or synthetic unit-test memory).
pub fn extract_runtime_schema_from_reader<R: RegionMemoryReader>(
    reader: &mut R,
    image_base: u64,
    image_sha256: &str,
    game_data_manifest_sha256: Option<&str>,
    layout: &PeSectionLayout,
    profile: &ClientBuildProfile,
    budget: Duration,
) -> RuntimeSchemaOutcome {
    match extract_runtime_schema_internal(
        reader,
        image_base,
        image_sha256,
        game_data_manifest_sha256,
        layout,
        profile,
        budget,
    ) {
        InternalExtractOutcome::Extracted { dict, .. } => RuntimeSchemaOutcome::Extracted(dict),
        InternalExtractOutcome::NotReady(msg) => RuntimeSchemaOutcome::NotReady(msg),
        InternalExtractOutcome::Unavailable(msg) => RuntimeSchemaOutcome::Unavailable(msg),
    }
}

#[cfg(windows)]
mod win32_impl {
    use super::*;
    use crate::state_reader::Win32ProcessReader;
    use windows_sys::Win32::Foundation::HANDLE;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_PRIVATE: u32 = 0x2_0000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_GUARD: u32 = 0x100;
    const PAGE_NOACCESS: u32 = 0x01;
    const MAX_ENUM_REGIONS: usize = 65_536;

    #[repr(C)]
    #[allow(dead_code)]
    pub(super) struct MemoryBasicInformation {
        pub(super) base_address: *mut core::ffi::c_void,
        pub(super) allocation_base: *mut core::ffi::c_void,
        pub(super) allocation_protect: u32,
        #[cfg(target_pointer_width = "64")]
        pub(super) partition_id: u16,
        pub(super) region_size: usize,
        pub(super) state: u32,
        pub(super) protect: u32,
        pub(super) mem_type: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualQueryEx(
            h_process: HANDLE,
            lp_address: *const core::ffi::c_void,
            lp_buffer: *mut MemoryBasicInformation,
            dw_length: usize,
        ) -> usize;
    }

    pub(super) struct Win32RegionReader {
        inner: Win32ProcessReader,
    }

    impl Win32RegionReader {
        pub(super) fn open_readonly(pid: u32) -> Result<Self, StateReadFailure> {
            Ok(Self {
                inner: Win32ProcessReader::open_readonly(pid)?,
            })
        }
    }

    impl MemoryReader for Win32RegionReader {
        fn read_exact(&mut self, addr: u64, len: usize) -> Result<Vec<u8>> {
            self.inner.read_exact(addr, len)
        }
    }

    impl RegionMemoryReader for Win32RegionReader {
        fn enumerate_private_rw_regions(&mut self) -> Vec<MemoryRegion> {
            let mut regions = Vec::new();
            let mut addr: u64 = MIN_USER_ADDR;
            while addr < MAX_USER_ADDR && regions.len() < MAX_ENUM_REGIONS {
                let mut mbi: MemoryBasicInformation = unsafe { std::mem::zeroed() };
                let ret = unsafe {
                    VirtualQueryEx(
                        self.inner.raw_handle(),
                        addr as *const core::ffi::c_void,
                        &mut mbi,
                        std::mem::size_of::<MemoryBasicInformation>(),
                    )
                };
                if ret == 0 {
                    break;
                }
                let base = mbi.base_address as u64;
                let rsize = mbi.region_size;
                if rsize == 0 {
                    break;
                }
                let next = base.saturating_add(rsize as u64);
                if next <= addr {
                    break;
                }
                if mbi.state == MEM_COMMIT
                    && mbi.mem_type == MEM_PRIVATE
                    && (mbi.protect & PAGE_READWRITE) != 0
                    && (mbi.protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
                    && (4096..=STAGE2_MAX_REGION_BYTES).contains(&rsize)
                {
                    regions.push(MemoryRegion { base, size: rsize });
                }
                addr = next;
            }
            regions
        }
    }
}

/// Strictly read-only local runtime schema extractor (Windows).
///
/// 1. Checks `<data_dir>/local-runtime-schemas/<clientSha>_<manifestSha>.json` first.
/// 2. Falls back to bounded (`<= 2.5s`) read-only Stage 1 (`.data` + 1-hop) and Stage 2
///    (private RW heap anchor) scanning across MSVC SSO `std::string`, `const char*`,
///    Lua 5.3 `TString*`, and 16B/24B string slices.
/// 3. Validates strictly via `SchemaDictionary::from_runtime_names` and atomically caches locally.
#[cfg(windows)]
pub fn try_extract_runtime_schema_win32(
    pid: u32,
    image_base: u64,
    module_path: &Path,
    image_sha256: &str,
    game_data_manifest_sha256: Option<&str>,
    profile: &ClientBuildProfile,
    data_dir: &Path,
) -> RuntimeSchemaOutcome {
    if let Some(cached) =
        load_cached_runtime_schema(data_dir, image_sha256, game_data_manifest_sha256)
    {
        return RuntimeSchemaOutcome::Extracted(cached);
    }

    let layout = match read_pe_section_layout(module_path) {
        Ok(l) => l,
        Err(e) => {
            return RuntimeSchemaOutcome::Unavailable(format!(
                "读取客户端 PE 区段头失败：{e}"
            ));
        }
    };

    let mut proc = match win32_impl::Win32RegionReader::open_readonly(pid) {
        Ok(p) => p,
        Err(e) => return RuntimeSchemaOutcome::Unavailable(e.to_string()),
    };

    match extract_runtime_schema_internal(
        &mut proc,
        image_base,
        image_sha256,
        game_data_manifest_sha256,
        &layout,
        profile,
        OVERALL_SCAN_BUDGET,
    ) {
        InternalExtractOutcome::Extracted { dict, names } => {
            let _ = save_cached_runtime_schema(
                data_dir,
                image_sha256,
                game_data_manifest_sha256,
                &names,
            );
            RuntimeSchemaOutcome::Extracted(dict)
        }
        InternalExtractOutcome::NotReady(msg) => RuntimeSchemaOutcome::NotReady(msg),
        InternalExtractOutcome::Unavailable(msg) => RuntimeSchemaOutcome::Unavailable(msg),
    }
}

#[cfg(not(windows))]
pub fn try_extract_runtime_schema_win32(
    _pid: u32,
    _image_base: u64,
    _module_path: &Path,
    _image_sha256: &str,
    _game_data_manifest_sha256: Option<&str>,
    _profile: &ClientBuildProfile,
    _data_dir: &Path,
) -> RuntimeSchemaOutcome {
    RuntimeSchemaOutcome::Unavailable("local runtime schema extraction is Windows-only".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto_adapt::PeSection;
    use crate::decoder_profiles::StateOffsets;
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct SyntheticRegionMemory {
        chunks: BTreeMap<u64, Vec<u8>>,
        private_regions: Vec<MemoryRegion>,
    }

    impl SyntheticRegionMemory {
        fn new() -> Self {
            Self {
                chunks: BTreeMap::new(),
                private_regions: Vec::new(),
            }
        }

        fn put(&mut self, addr: u64, bytes: Vec<u8>) {
            self.chunks.insert(addr, bytes);
        }

        fn put_private_region(&mut self, addr: u64, bytes: Vec<u8>) {
            let size = bytes.len();
            self.chunks.insert(addr, bytes);
            self.private_regions.push(MemoryRegion { base: addr, size });
        }
    }

    impl MemoryReader for SyntheticRegionMemory {
        fn read_exact(&mut self, addr: u64, len: usize) -> Result<Vec<u8>> {
            for (&base, data) in &self.chunks {
                if addr >= base {
                    let off = (addr - base) as usize;
                    if off.checked_add(len).is_some_and(|end| end <= data.len()) {
                        return Ok(data[off..off + len].to_vec());
                    }
                }
            }
            bail!("unmapped synthetic memory 0x{addr:x} len={len}");
        }
    }

    impl RegionMemoryReader for SyntheticRegionMemory {
        fn enumerate_private_rw_regions(&mut self) -> Vec<MemoryRegion> {
            self.private_regions.clone()
        }
    }

    fn build_valid_schema_names() -> Vec<String> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        set.insert(ANCHOR_1_STR.to_string());
        set.insert(ANCHOR_2_STR.to_string());
        for &key in yysls_proto::REQUIRED_CORE_SCHEMA_KEYS {
            set.insert(key.to_string());
        }
        // Mix short (<= 15B SSO) and long (> 15B heap) names strictly sorting after "ACR_PROB"
        for i in 0..4_500usize {
            set.insert(format!("K_{i:05}"));
        }
        for i in 0..4_600usize {
            set.insert(format!("SYNTH_LONG_PROPERTY_NAME_{i:05}"));
        }
        let mut names = Vec::with_capacity(set.len() + 1);
        names.push(String::new());
        names.extend(set);
        assert_eq!(names[0], "");
        assert_eq!(names[1], ANCHOR_1_STR);
        assert_eq!(names[2], ANCHOR_2_STR);
        assert!(names.len() >= MIN_SCHEMA_COUNT);
        names
    }

    fn dummy_layout() -> PeSectionLayout {
        PeSectionLayout {
            image_size: 0x0900_0000,
            rdata: PeSection {
                va: 0x0561_9000,
                vsize: 0x0010_0000,
            },
            data: PeSection {
                va: 0x07AA_3000,
                vsize: 0x0001_0000,
            },
        }
    }

    fn dummy_profile(image_sha: &str) -> ClientBuildProfile {
        ClientBuildProfile {
            id: "test-build".to_string(),
            image_sha256: image_sha.to_string(),
            state_offsets: StateOffsets {
                lua_root_rva: "0x7aa3f00".to_string(),
                wrapper_vtable_rva: "0x5620000".to_string(),
                rc4_vtable_rva: "0x5621000".to_string(),
            },
            rpc_handler_type: None,
            code_guards: Vec::new(),
        }
    }

    fn build_msvc_string_vec_bytes(
        names: &[String],
        heap_pool_va: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        let mut vec_buf = vec![0u8; names.len() * 32];
        let mut heap_pool = Vec::new();
        for (i, s) in names.iter().enumerate() {
            let off = i * 32;
            let bytes = s.as_bytes();
            if bytes.len() <= 15 {
                vec_buf[off..off + bytes.len()].copy_from_slice(bytes);
                vec_buf[off + bytes.len()] = 0;
                vec_buf[off + 16..off + 24].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
                vec_buf[off + 24..off + 32].copy_from_slice(&15u64.to_le_bytes());
            } else {
                let ptr = heap_pool_va + heap_pool.len() as u64;
                heap_pool.extend_from_slice(bytes);
                heap_pool.push(0);
                let cap = ((bytes.len() + 16) & !15) as u64 - 1;
                vec_buf[off..off + 8].copy_from_slice(&ptr.to_le_bytes());
                vec_buf[off + 16..off + 24].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
                vec_buf[off + 24..off + 32].copy_from_slice(&cap.to_le_bytes());
            }
        }
        (vec_buf, heap_pool)
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "yysls_rs_test_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn local_runtime_schema_cache_roundtrip_and_isolation() {
        let tmp = unique_temp_dir("cache");
        let names = build_valid_schema_names();
        let cli_sha = "a".repeat(64);
        let gd_sha = "b".repeat(64);

        let path = save_cached_runtime_schema(&tmp, &cli_sha, Some(&gd_sha), &names).unwrap();
        assert!(path.starts_with(tmp.join("local-runtime-schemas")));
        assert!(!tmp.join("decoder-profiles").exists());

        let loaded = load_cached_runtime_schema(&tmp, &cli_sha, Some(&gd_sha)).unwrap();
        assert_eq!(loaded.preset_count, names.len());
        assert_eq!(loaded.source, SchemaSource::LocalRuntime);
        assert!(!loaded.source.is_upload_eligible());
        assert_eq!(loaded.name_of(0), Some(""));
        assert_eq!(loaded.name_of(1), Some(ANCHOR_1_STR));
        assert_eq!(loaded.name_of(2), Some(ANCHOR_2_STR));
        assert!(loaded.index_of("is_in_boss_battle").is_some());

        // Different manifest sha does not collide
        let other_gd = "c".repeat(64);
        assert!(load_cached_runtime_schema(&tmp, &cli_sha, Some(&other_gd)).is_none());

        // Corrupted / unsorted cache is rejected
        let mut bad_names = names.clone();
        bad_names.swap(1, 2);
        save_cached_runtime_schema(&tmp, &cli_sha, Some(&gd_sha), &bad_names).unwrap();
        assert!(load_cached_runtime_schema(&tmp, &cli_sha, Some(&gd_sha)).is_none());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stage1_extracts_msvc_std_string_vector_from_data_header() {
        let names = build_valid_schema_names();
        let base: u64 = 0x1_4000_0000;
        let layout = dummy_layout();
        let cli_sha = "1".repeat(64);
        let prof = dummy_profile(&cli_sha);

        let vec_va: u64 = 0x2_1000_0000;
        let heap_va: u64 = 0x2_2000_0000;
        let (vec_buf, heap_pool) = build_msvc_string_vec_bytes(&names, heap_va);

        let mut mem = SyntheticRegionMemory::new();
        mem.put(vec_va, vec_buf);
        mem.put(heap_va, heap_pool);

        let mut data_sec = vec![0u8; layout.data.vsize as usize];
        let begin = vec_va;
        let end = vec_va + (names.len() * 32) as u64;
        let cap = end + 1024;
        data_sec[0x100..0x108].copy_from_slice(&begin.to_le_bytes());
        data_sec[0x108..0x110].copy_from_slice(&end.to_le_bytes());
        data_sec[0x110..0x118].copy_from_slice(&cap.to_le_bytes());
        // Mark luaRoot non-null so readiness pre-check proceeds
        data_sec[0xF08..0xF10].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());
        mem.put(base + layout.data.va, data_sec);

        let out = extract_runtime_schema_from_reader(
            &mut mem,
            base,
            &cli_sha,
            None,
            &layout,
            &prof,
            Duration::from_secs(2),
        );
        let RuntimeSchemaOutcome::Extracted(dict) = out else {
            panic!("expected Extracted, got {out:?}");
        };
        assert_eq!(dict.preset_count, names.len());
        assert_eq!(dict.source, SchemaSource::LocalRuntime);
        assert_eq!(dict.name_of(1), Some(ANCHOR_1_STR));
    }

    #[test]
    fn stage1_extracts_cstr_ptr_tstring_and_slice_layouts() {
        let names = build_valid_schema_names();
        let base: u64 = 0x1_4000_0000;
        let layout = dummy_layout();
        let cli_sha = "2".repeat(64);
        let prof = dummy_profile(&cli_sha);

        // 1. const char* (8B stride) via 1-hop .data ptr -> heap object +0x80 {begin, end, cap}
        {
            let str_pool_va: u64 = 0x2_3000_0000;
            let ptr_arr_va: u64 = 0x2_4000_0000;
            let obj_va: u64 = 0x2_5000_0000;
            let mut str_pool = Vec::new();
            let mut ptr_arr = Vec::with_capacity(names.len() * 8);
            for s in &names {
                let p = str_pool_va + str_pool.len() as u64;
                ptr_arr.extend_from_slice(&p.to_le_bytes());
                str_pool.extend_from_slice(s.as_bytes());
                str_pool.push(0);
            }
            let mut obj = vec![0u8; 0x200];
            let end = ptr_arr_va + ptr_arr.len() as u64;
            obj[0x80..0x88].copy_from_slice(&ptr_arr_va.to_le_bytes());
            obj[0x88..0x90].copy_from_slice(&end.to_le_bytes());
            obj[0x90..0x98].copy_from_slice(&(end + 64).to_le_bytes());

            let mut data_sec = vec![0u8; layout.data.vsize as usize];
            data_sec[0x200..0x208].copy_from_slice(&obj_va.to_le_bytes());
            data_sec[0xF08..0xF10].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());

            let mut mem = SyntheticRegionMemory::new();
            mem.put(str_pool_va, str_pool);
            mem.put(ptr_arr_va, ptr_arr);
            mem.put(obj_va, obj);
            mem.put(base + layout.data.va, data_sec);

            let out = extract_runtime_schema_from_reader(
                &mut mem,
                base,
                &cli_sha,
                None,
                &layout,
                &prof,
                Duration::from_secs(2),
            );
            let RuntimeSchemaOutcome::Extracted(dict) = out else {
                panic!("expected Extracted for CStrPtr8 1-hop, got {out:?}");
            };
            assert_eq!(dict.preset_count, names.len());
        }

        // 2. Lua 5.3 TString* (8B stride) via .data {data, count}
        {
            let tstr_pool_va: u64 = 0x2_6000_0000;
            let ptr_arr_va: u64 = 0x2_7000_0000;
            let mut pool = Vec::new();
            let mut ptr_arr = Vec::with_capacity(names.len() * 8);
            for s in &names {
                let p = tstr_pool_va + pool.len() as u64;
                ptr_arr.extend_from_slice(&p.to_le_bytes());
                let mut entry = vec![0u8; 32 + s.len() + 1];
                entry[8] = 0x04;
                entry[17] = s.len() as u8;
                entry[32..32 + s.len()].copy_from_slice(s.as_bytes());
                pool.extend_from_slice(&entry);
                while (pool.len() & 7) != 0 {
                    pool.push(0);
                }
            }
            let mut data_sec = vec![0u8; layout.data.vsize as usize];
            data_sec[0x300..0x308].copy_from_slice(&ptr_arr_va.to_le_bytes());
            data_sec[0x308..0x310].copy_from_slice(&(names.len() as u64).to_le_bytes());
            data_sec[0xF08..0xF10].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());

            let mut mem = SyntheticRegionMemory::new();
            mem.put(tstr_pool_va, pool);
            mem.put(ptr_arr_va, ptr_arr);
            mem.put(base + layout.data.va, data_sec);

            let out = extract_runtime_schema_from_reader(
                &mut mem,
                base,
                &cli_sha,
                None,
                &layout,
                &prof,
                Duration::from_secs(2),
            );
            let RuntimeSchemaOutcome::Extracted(dict) = out else {
                panic!("expected Extracted for LuaTStringPtr8, got {out:?}");
            };
            assert_eq!(dict.preset_count, names.len());
        }

        // 3. String slice {ptr, len} (16B stride) via .data {begin, end, cap}
        {
            let str_pool_va: u64 = 0x2_8000_0000;
            let slice_arr_va: u64 = 0x2_9000_0000;
            let mut pool = Vec::new();
            let mut slices = Vec::with_capacity(names.len() * 16);
            for s in &names {
                let p = if s.is_empty() {
                    0u64
                } else {
                    let addr = str_pool_va + pool.len() as u64;
                    pool.extend_from_slice(s.as_bytes());
                    addr
                };
                slices.extend_from_slice(&p.to_le_bytes());
                slices.extend_from_slice(&(s.len() as u64).to_le_bytes());
            }
            let mut data_sec = vec![0u8; layout.data.vsize as usize];
            let end = slice_arr_va + slices.len() as u64;
            data_sec[0x400..0x408].copy_from_slice(&slice_arr_va.to_le_bytes());
            data_sec[0x408..0x410].copy_from_slice(&end.to_le_bytes());
            data_sec[0x410..0x418].copy_from_slice(&end.to_le_bytes());
            data_sec[0xF08..0xF10].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());

            let mut mem = SyntheticRegionMemory::new();
            mem.put(str_pool_va, pool);
            mem.put(slice_arr_va, slices);
            mem.put(base + layout.data.va, data_sec);

            let out = extract_runtime_schema_from_reader(
                &mut mem,
                base,
                &cli_sha,
                None,
                &layout,
                &prof,
                Duration::from_secs(2),
            );
            let RuntimeSchemaOutcome::Extracted(dict) = out else {
                panic!("expected Extracted for Slice16, got {out:?}");
            };
            assert_eq!(dict.preset_count, names.len());
        }

        // 4. String slice {ptr, len, cap} (24B stride) via 1-hop heap object {data, count}
        {
            let str_pool_va: u64 = 0x2_A000_0000;
            let slice_arr_va: u64 = 0x2_B000_0000;
            let obj_va: u64 = 0x2_C000_0000;
            let mut pool = Vec::new();
            let mut slices = Vec::with_capacity(names.len() * 24);
            for s in &names {
                let p = if s.is_empty() {
                    0u64
                } else {
                    let addr = str_pool_va + pool.len() as u64;
                    pool.extend_from_slice(s.as_bytes());
                    addr
                };
                let len = s.len() as u64;
                slices.extend_from_slice(&p.to_le_bytes());
                slices.extend_from_slice(&len.to_le_bytes());
                slices.extend_from_slice(&(len + 8).to_le_bytes());
            }
            let mut obj = vec![0u8; 0x100];
            obj[0x40..0x48].copy_from_slice(&slice_arr_va.to_le_bytes());
            obj[0x48..0x50].copy_from_slice(&(names.len() as u64).to_le_bytes());

            let mut data_sec = vec![0u8; layout.data.vsize as usize];
            data_sec[0x500..0x508].copy_from_slice(&obj_va.to_le_bytes());
            data_sec[0xF08..0xF10].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());

            let mut mem = SyntheticRegionMemory::new();
            mem.put(str_pool_va, pool);
            mem.put(slice_arr_va, slices);
            mem.put(obj_va, obj);
            mem.put(base + layout.data.va, data_sec);

            let out = extract_runtime_schema_from_reader(
                &mut mem,
                base,
                &cli_sha,
                None,
                &layout,
                &prof,
                Duration::from_secs(2),
            );
            let RuntimeSchemaOutcome::Extracted(dict) = out else {
                panic!("expected Extracted for SliceCap24 1-hop, got {out:?}");
            };
            assert_eq!(dict.preset_count, names.len());
        }
    }

    #[test]
    fn stage2_extracts_heap_msvc_sso_cstr_pool_and_cross_region_tstring_array() {
        let names = build_valid_schema_names();
        let base: u64 = 0x1_4000_0000;
        let layout = dummy_layout();
        let cli_sha = "3".repeat(64);
        let prof = dummy_profile(&cli_sha);

        // 1. Inline 32B MSVC std::string array discovered purely by Stage 2 heap anchor scan
        {
            let region_va: u64 = 0x3_1000_0000;
            let heap_va: u64 = 0x3_2000_0000;
            let (mut vec_buf, heap_pool) = build_msvc_string_vec_bytes(&names, heap_va);
            // Append zeroed spare vector capacity after last entry
            vec_buf.extend_from_slice(&vec![0u8; 4096]);

            let mut mem = SyntheticRegionMemory::new();
            let mut data_sec = vec![0u8; layout.data.vsize as usize];
            data_sec[0xF08..0xF10].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());
            mem.put(base + layout.data.va, data_sec);
            mem.put_private_region(region_va, vec_buf);
            mem.put_private_region(heap_va, heap_pool);

            let out = extract_runtime_schema_from_reader(
                &mut mem,
                base,
                &cli_sha,
                None,
                &layout,
                &prof,
                Duration::from_secs(2),
            );
            let RuntimeSchemaOutcome::Extracted(dict) = out else {
                panic!("expected Stage 2 MSVC SSO Extracted, got {out:?}");
            };
            assert_eq!(dict.preset_count, names.len());
        }

        // 2. Contiguous C-string pool on private RW heap
        {
            let pool_va: u64 = 0x3_3000_0000;
            let mut pool = Vec::new();
            for s in &names {
                pool.extend_from_slice(s.as_bytes());
                pool.push(0);
            }
            pool.extend_from_slice(&[0u8; 4096]);

            let mut mem = SyntheticRegionMemory::new();
            let mut data_sec = vec![0u8; layout.data.vsize as usize];
            data_sec[0xF08..0xF10].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());
            mem.put(base + layout.data.va, data_sec);
            mem.put_private_region(pool_va, pool);

            let out = extract_runtime_schema_from_reader(
                &mut mem,
                base,
                &cli_sha,
                None,
                &layout,
                &prof,
                Duration::from_secs(2),
            );
            let RuntimeSchemaOutcome::Extracted(dict) = out else {
                panic!("expected Stage 2 C-string pool Extracted, got {out:?}");
            };
            assert_eq!(dict.preset_count, names.len());
        }

        // 3. Cross-region Lua 5.3 TString* array (strings in region A, pointers in region B)
        {
            let str_region_va: u64 = 0x3_4000_0000;
            let ptr_region_va: u64 = 0x3_5000_0000;
            let mut str_region = Vec::new();
            let mut ptr_region = vec![0u8; 1024]; // leading padding before array
            for (i, s) in names.iter().enumerate() {
                while (str_region.len() & 7) != 0 {
                    str_region.push(0xCC);
                }
                let addr = str_region_va + str_region.len() as u64;
                ptr_region.extend_from_slice(&addr.to_le_bytes());
                let mut entry = vec![0u8; 32 + s.len() + 1];
                entry[8] = 0x04;
                entry[17] = s.len() as u8;
                entry[32..32 + s.len()].copy_from_slice(s.as_bytes());
                str_region.extend_from_slice(&entry);
                // Add large irregular gaps so contiguous TString pool does NOT match, forcing Pass 2!
                str_region.extend_from_slice(&vec![0xCCu8; 64 + (i % 17) * 8]);
            }
            ptr_region.extend_from_slice(&[0u8; 4096]);

            let mut mem = SyntheticRegionMemory::new();
            let mut data_sec = vec![0u8; layout.data.vsize as usize];
            data_sec[0xF08..0xF10].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());
            mem.put(base + layout.data.va, data_sec);
            mem.put_private_region(str_region_va, str_region);
            mem.put_private_region(ptr_region_va, ptr_region);

            let out = extract_runtime_schema_from_reader(
                &mut mem,
                base,
                &cli_sha,
                None,
                &layout,
                &prof,
                Duration::from_secs(2),
            );
            let RuntimeSchemaOutcome::Extracted(dict) = out else {
                panic!("expected Stage 2 Pass 2 cross-region TString* Extracted, got {out:?}");
            };
            assert_eq!(dict.preset_count, names.len());
        }
    }

    #[test]
    fn rejects_sorted_table_missing_required_core_keys() {
        let base: u64 = 0x1_4000_0000;
        let layout = dummy_layout();
        let cli_sha = "4".repeat(64);
        let prof = dummy_profile(&cli_sha);

        // Formula-like sorted table starting with "", "ABR_AVOID_PROB", "ACR_PROB" but missing core keys!
        let mut fake_names = Vec::with_capacity(9_500);
        fake_names.push(String::new());
        fake_names.push(ANCHOR_1_STR.to_string());
        fake_names.push(ANCHOR_2_STR.to_string());
        for i in 0..9_500usize {
            fake_names.push(format!("FORMULA_STAT_{i:05}"));
        }

        let vec_va: u64 = 0x4_1000_0000;
        let heap_va: u64 = 0x4_2000_0000;
        let (vec_buf, heap_pool) = build_msvc_string_vec_bytes(&fake_names, heap_va);

        let mut data_sec = vec![0u8; layout.data.vsize as usize];
        let end = vec_va + (fake_names.len() * 32) as u64;
        data_sec[0x100..0x108].copy_from_slice(&vec_va.to_le_bytes());
        data_sec[0x108..0x110].copy_from_slice(&end.to_le_bytes());
        data_sec[0x110..0x118].copy_from_slice(&end.to_le_bytes());
        data_sec[0xF08..0xF10].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());

        let mut mem = SyntheticRegionMemory::new();
        mem.put(vec_va, vec_buf);
        mem.put(heap_va, heap_pool);
        mem.put(base + layout.data.va, data_sec);

        let out = extract_runtime_schema_from_reader(
            &mut mem,
            base,
            &cli_sha,
            None,
            &layout,
            &prof,
            Duration::from_secs(2),
        );
        assert!(matches!(out, RuntimeSchemaOutcome::Unavailable(_)));

        // Null lua_State* slot at luaRootRva + 8 returns NotReady cleanly without scanning
        let mut uninit_mem = SyntheticRegionMemory::new();
        uninit_mem.put(base + layout.data.va, vec![0u8; layout.data.vsize as usize]);
        let not_ready = extract_runtime_schema_from_reader(
            &mut uninit_mem,
            base,
            &cli_sha,
            None,
            &layout,
            &prof,
            Duration::from_secs(2),
        );
        assert!(matches!(not_ready, RuntimeSchemaOutcome::NotReady(_)));
    }

    #[test]
    fn stage2_forward_scanners_return_none_on_expired_deadline() {
        use std::cell::Cell;
        use std::rc::Rc;

        struct ExpiringAtAddrReader<'a> {
            inner: &'a mut SyntheticRegionMemory,
            trigger_min_va: u64,
            trigger_max_va: u64,
            expired_flag: Rc<Cell<bool>>,
        }

        impl<'a> MemoryReader for ExpiringAtAddrReader<'a> {
            fn read_exact(&mut self, addr: u64, len: usize) -> Result<Vec<u8>> {
                if !self.expired_flag.get()
                    && addr >= self.trigger_min_va
                    && addr < self.trigger_max_va
                {
                    self.expired_flag.set(true);
                }
                self.inner.read_exact(addr, len)
            }
        }

        // Build >14k strictly sorted schema names so >5,000 entries (>140 KiB) remain past MIN_SCHEMA_COUNT.
        let mut set: BTreeSet<String> = build_valid_schema_names().into_iter().skip(1).collect();
        for i in 0..5_000usize {
            set.insert(format!("zzz_tail_schema_entry_{i:05}"));
        }
        let mut names = Vec::with_capacity(set.len() + 1);
        names.push(String::new());
        names.extend(set);
        assert_eq!(names[0], "");
        assert_eq!(names[1], ANCHOR_1_STR);
        assert_eq!(names[2], ANCHOR_2_STR);
        assert!(names.len() >= MIN_SCHEMA_COUNT + 5_000);

        let mut mem = SyntheticRegionMemory::new();

        // 1. MSVC std::string array (padded for batch loop)
        let heap_va: u64 = 0x5_0000_0000;
        let vec_va: u64 = 0x5_1000_0000;
        let (mut vec_buf, heap_pool) = build_msvc_string_vec_bytes(&names, heap_va);
        vec_buf.extend_from_slice(&vec![0u8; 4096]);
        mem.put(heap_va, heap_pool);
        mem.put(vec_va, vec_buf);

        // 1b. Tight MSVC std::string array (no trailing padding -> exercises boundary 1-by-1 tail loop)
        let tight_names = names[..9_200].to_vec();
        let tight_heap_va: u64 = 0x5_0800_0000;
        let tight_va: u64 = 0x5_2000_0000;
        let (tight_buf, tight_heap) = build_msvc_string_vec_bytes(&tight_names, tight_heap_va);
        mem.put(tight_heap_va, tight_heap);
        mem.put(tight_va, tight_buf);

        // 2. Contiguous C-string pool
        let pool_va: u64 = 0x5_3000_0000;
        let mut cstr_pool = Vec::new();
        let mut cstr_off_9050 = 0usize;
        for (i, s) in names.iter().enumerate() {
            if i == 9_050 {
                cstr_off_9050 = cstr_pool.len();
            }
            cstr_pool.extend_from_slice(s.as_bytes());
            cstr_pool.push(0);
        }
        let cstr_pool_len = cstr_pool.len() as u64;
        cstr_pool.extend_from_slice(&[0u8; 4096]);
        mem.put(pool_va, cstr_pool);

        // 3. Contiguous Lua 5.3 TString pool (starting at names[1] = ANCHOR_1_STR)
        let tstr_va: u64 = 0x5_4000_0000;
        let mut tstr_pool = Vec::new();
        let mut tstr_off_9050 = 0usize;
        for (i, s) in names.iter().enumerate().skip(1) {
            if i == 9_050 {
                tstr_off_9050 = tstr_pool.len();
            }
            let mut entry = vec![0u8; 32 + s.len() + 1];
            entry[8] = 0x04;
            entry[17] = s.len() as u8;
            entry[32..32 + s.len()].copy_from_slice(s.as_bytes());
            tstr_pool.extend_from_slice(&entry);
            while (tstr_pool.len() & 7) != 0 {
                tstr_pool.push(0);
            }
        }
        let tstr_pool_len = tstr_pool.len() as u64;
        tstr_pool.extend_from_slice(&[0u8; 4096]);
        mem.put(tstr_va, tstr_pool);

        // Deterministic synthetic clock (zero wall-clock sleeps, zero CI timing flakiness).
        let base = Instant::now();
        let deadline = base + Duration::from_secs(1);

        // Sanity check: non-expired clock extracts full un-truncated tables on all 3 scanners.
        assert_eq!(
            extract_forward_array_with_now(
                &mut mem,
                vec_va,
                ElementLayout::MsvcStdString32,
                deadline,
                || base,
            )
            .map(|v| v.len()),
            Some(names.len())
        );
        assert_eq!(
            extract_forward_cstr_pool_with_now(&mut mem, pool_va + 1, deadline, || base)
                .map(|v| v.len()),
            Some(names.len())
        );
        assert_eq!(
            extract_forward_tstring_pool_with_now(&mut mem, tstr_va, deadline, || base)
                .map(|v| v.len()),
            Some(names.len())
        );

        // Already-expired deadline MUST return None on all 3 scanners (via both real & virtual clock).
        let expired = Instant::now();
        assert!(
            extract_forward_array(&mut mem, vec_va, ElementLayout::MsvcStdString32, expired)
                .is_none()
        );
        assert!(extract_forward_cstr_pool(&mut mem, pool_va + 1, expired).is_none());
        assert!(extract_forward_tstring_pool(&mut mem, tstr_va, expired).is_none());

        // Mid-scan expiry past MIN_SCHEMA_COUNT MUST return None (never a truncated Some(names)).
        {
            let expired_flag = Rc::new(Cell::new(false));
            let mut expiring = ExpiringAtAddrReader {
                inner: &mut mem,
                trigger_min_va: vec_va + (9_050 * 32) as u64,
                trigger_max_va: vec_va + (names.len() * 32) as u64,
                expired_flag: Rc::clone(&expired_flag),
            };
            let clock_flag = Rc::clone(&expired_flag);
            let res = extract_forward_array_with_now(
                &mut expiring,
                vec_va,
                ElementLayout::MsvcStdString32,
                deadline,
                move || if clock_flag.get() { deadline } else { base },
            );
            assert!(
                expired_flag.get(),
                "batch deadline expiry should have triggered"
            );
            assert!(
                res.is_none(),
                "expired batch scan must not return truncated names"
            );
        }
        {
            let expired_flag = Rc::new(Cell::new(false));
            let mut expiring = ExpiringAtAddrReader {
                inner: &mut mem,
                trigger_min_va: tight_va + (9_050 * 32) as u64,
                trigger_max_va: tight_va + (tight_names.len() * 32) as u64,
                expired_flag: Rc::clone(&expired_flag),
            };
            let clock_flag = Rc::clone(&expired_flag);
            let res = extract_forward_array_with_now(
                &mut expiring,
                tight_va,
                ElementLayout::MsvcStdString32,
                deadline,
                move || if clock_flag.get() { deadline } else { base },
            );
            assert!(
                expired_flag.get(),
                "tail loop deadline expiry should have triggered"
            );
            assert!(
                res.is_none(),
                "expired tail scan must not return truncated names"
            );
        }
        {
            let expired_flag = Rc::new(Cell::new(false));
            let mut expiring = ExpiringAtAddrReader {
                inner: &mut mem,
                trigger_min_va: pool_va + cstr_off_9050 as u64,
                trigger_max_va: pool_va + cstr_pool_len,
                expired_flag: Rc::clone(&expired_flag),
            };
            let clock_flag = Rc::clone(&expired_flag);
            let res = extract_forward_cstr_pool_with_now(
                &mut expiring,
                pool_va + 1,
                deadline,
                move || if clock_flag.get() { deadline } else { base },
            );
            assert!(
                expired_flag.get(),
                "cstr pool deadline expiry should have triggered"
            );
            assert!(
                res.is_none(),
                "expired cstr pool scan must not return truncated names"
            );
        }
        {
            let expired_flag = Rc::new(Cell::new(false));
            let mut expiring = ExpiringAtAddrReader {
                inner: &mut mem,
                trigger_min_va: tstr_va + tstr_off_9050 as u64,
                trigger_max_va: tstr_va + tstr_pool_len,
                expired_flag: Rc::clone(&expired_flag),
            };
            let clock_flag = Rc::clone(&expired_flag);
            let res = extract_forward_tstring_pool_with_now(
                &mut expiring,
                tstr_va,
                deadline,
                move || if clock_flag.get() { deadline } else { base },
            );
            assert!(
                expired_flag.get(),
                "tstring pool deadline expiry should have triggered"
            );
            assert!(
                res.is_none(),
                "expired tstring pool scan must not return truncated names"
            );
        }
    }

    #[cfg(all(windows, target_pointer_width = "64"))]
    #[test]
    fn memory_basic_information_x64_size_is_48() {
        assert_eq!(
            std::mem::size_of::<win32_impl::MemoryBasicInformation>(),
            48
        );
    }
}
