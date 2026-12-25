//! `YYLOGS1\n` container reader/writer, whitelist validator, and unified `SourceReader`
//! over capture directories and `.yylogs` / `.parsed.yylogs` packages.
//!
//! 1:1 Rust port of `resources/modules/contracts/import-format.mjs`,
//! `resources/modules/storage/upload-package.cjs`, and the container I/O parts of
//! `resources/modules/storage/battle-selection.cjs`.

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const YYLOGS_MAGIC: &[u8; 8] = b"YYLOGS1\n";
pub const PARSED_MODE: &str = "parsed-v1";
pub const PARSED_META_FILE: &str = "parsed/report-meta.json";
pub const REPORT_SCHEMA_VERSION: u32 = 1;

pub const SIDECARS: &[&str] = &[
    "fight-outcome-events.jsonl",
    "identities.json",
    "attribution-revisions.json",
    "damage-events.jsonl",
    "buff-events.jsonl",
    "settlement-details.jsonl",
    "encounter-events.jsonl",
    "attribute-events.jsonl",
    "auxiliary-number-tips.jsonl",
    "resource-states.jsonl",
];

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UploadFormatLimits {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "expandedFileBytes")]
    pub expanded_file_bytes: u64,
    #[serde(rename = "jsonBytes")]
    pub json_bytes: u64,
    #[serde(rename = "jsonlLineBytes")]
    pub jsonl_line_bytes: u64,
    #[serde(rename = "expandedPackageBytes")]
    pub expanded_package_bytes: u64,
    #[serde(rename = "manifestBytes")]
    pub manifest_bytes: u64,
    #[serde(rename = "fileCount")]
    pub file_count: usize,
}

impl Default for UploadFormatLimits {
    fn default() -> Self {
        Self {
            schema_version: 1,
            expanded_file_bytes: 8_589_934_592,
            json_bytes: 67_108_864,
            jsonl_line_bytes: 4_194_304,
            expanded_package_bytes: 17_179_869_184,
            manifest_bytes: 2_097_152,
            file_count: 20_000,
        }
    }
}

impl UploadFormatLimits {
    pub fn load(resources_dir: &Path) -> Result<Self> {
        let p = resources_dir.join("config/upload-format.json");
        let bytes = fs::read(&p).with_context(|| format!("missing {}", p.display()))?;
        let limits: Self = serde_json::from_slice(&bytes)?;
        Ok(limits)
    }
}

pub fn is_valid_battle_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 100
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn is_parsed_fight_file(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("parsed/fights/") else {
        return false;
    };
    let Some(num) = rest.strip_suffix(".jsonl") else {
        return false;
    };
    if num.is_empty() || num.len() > 4 {
        return false;
    }
    let bytes = num.as_bytes();
    bytes[0] >= b'1' && bytes[0] <= b'9' && bytes.iter().all(|b| b.is_ascii_digit())
}

pub fn is_parsed_analysis_file(name: &str) -> bool {
    if matches!(
        name,
        "battles/index.jsonl"
            | "identities.json"
            | "fight-outcome-events.jsonl"
            | PARSED_META_FILE
    ) || is_parsed_fight_file(name)
    {
        return true;
    }
    if let Some(rest) = name.strip_prefix("battles/") {
        if let Some(key) = rest.strip_suffix("/battle.json") {
            return is_valid_battle_key(key);
        }
    }
    false
}

pub fn is_analysis_file(name: &str) -> bool {
    if name == "battles/index.jsonl" || SIDECARS.contains(&name) {
        return true;
    }
    if let Some(rest) = name.strip_prefix("battles/") {
        for suffix in ["/battle.json", "/statistics.jsonl", "/snapshots.jsonl"] {
            if let Some(key) = rest.strip_suffix(suffix) {
                if is_valid_battle_key(key) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Reject sessions whose `capture/manifest.json` was produced with an unverified local
/// runtime schema dictionary (`local-runtime-schema`) or explicitly marked `uploadEligible: false`.
pub fn assert_upload_eligible_manifest(manifest: Option<&Value>) -> Result<()> {
    let Some(doc) = manifest else {
        return Ok(());
    };
    let is_local_only = doc
        .get("schemaSource")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("local-runtime-schema"))
        || doc
            .pointer("/propertySchemaProfile/source")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("local-runtime-schema"))
        || doc.get("uploadEligible").and_then(|v| v.as_bool()) == Some(false);
    if is_local_only {
        bail!("该会话使用本地运行期协议字典（仅本地浮窗），未获官网签名校验，禁止打包上传至官网");
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageFileEntry {
    pub path: String,
    pub size: u64,
    #[serde(rename = "rawSize")]
    pub raw_size: u64,
    pub encoding: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageManifest {
    pub format: String,
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(rename = "parserVersion", skip_serializing_if = "Option::is_none")]
    pub parser_version: Option<u32>,
    pub files: Vec<PackageFileEntry>,
}

#[derive(Debug, Clone)]
pub struct IndexedPackageEntry {
    pub entry: PackageFileEntry,
    pub offset: u64,
}

#[derive(Debug, Clone)]
pub struct YylogsPackageIndex {
    pub file: PathBuf,
    pub file_size: u64,
    pub mtime: Option<SystemTime>,
    pub manifest: PackageManifest,
    pub mode: String,
    pub payload_offset: u64,
    pub by_path: BTreeMap<String, IndexedPackageEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryWarning {
    pub file: String,
    #[serde(rename = "discardedIncompleteTailBytes")]
    pub discarded_incomplete_tail_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct PackageBuildResult {
    pub path: PathBuf,
    pub mode: String,
    pub files: usize,
    pub raw_bytes: u64,
    pub bytes: u64,
    pub manifest: PackageManifest,
    pub warnings: Vec<RecoveryWarning>,
}

pub fn assert_member_sizes(
    rel_path: &str,
    size: u64,
    raw_size: u64,
    encoding: &str,
    limits: &UploadFormatLimits,
) -> Result<()> {
    if rel_path.is_empty() {
        bail!("上传包文件路径无效。");
    }
    if encoding == "gzip" && size == 0 {
        bail!("{rel_path}：压缩文件大小无效。");
    }
    let maximum = if rel_path.ends_with(".json") {
        limits.json_bytes
    } else {
        limits.expanded_file_bytes
    };
    if raw_size > maximum {
        bail!(
            "{rel_path}：解压后 {raw_size} 字节，超过{}上限 {maximum} 字节。",
            if rel_path.ends_with(".json") {
                " JSON 元数据"
            } else {
                "单个日志"
            }
        );
    }
    Ok(())
}

pub fn open_package_index(file: &Path, limits: &UploadFormatLimits) -> Result<YylogsPackageIndex> {
    let meta = fs::metadata(file).with_context(|| format!("cannot stat {}", file.display()))?;
    let file_size = meta.len();
    let mtime = meta.modified().ok();

    let mut f = File::open(file).with_context(|| format!("cannot open {}", file.display()))?;
    if file_size < 12 {
        bail!("不是有效的 yylogs 压缩包");
    }
    let mut prefix = [0u8; 12];
    f.read_exact(&mut prefix)?;
    if &prefix[0..8] != YYLOGS_MAGIC {
        bail!("不是有效的 yylogs 压缩包");
    }
    let manifest_len = u32::from_le_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]) as u64;
    if manifest_len == 0
        || manifest_len > limits.manifest_bytes
        || 12u64.saturating_add(manifest_len) > file_size
    {
        bail!("压缩包清单无效");
    }

    let mut header = vec![0u8; manifest_len as usize];
    f.read_exact(&mut header)?;
    let manifest: PackageManifest =
        serde_json::from_slice(&header).context("压缩包清单 JSON 无效")?;
    let is_parsed = manifest.mode.as_deref() == Some(PARSED_MODE);
    if manifest.format != "yysls-upload"
        || manifest.version != 1
        || (manifest.mode.is_some() && !is_parsed)
        || manifest.files.is_empty()
        || manifest.files.len() > limits.file_count
    {
        bail!("压缩包版本无效");
    }

    let payload_offset = 12 + manifest_len;
    let mut cursor = payload_offset;
    let mut by_path = BTreeMap::new();
    let mut seen_lower = BTreeSet::new();
    let mut total_raw = 0u64;

    for entry in &manifest.files {
        let valid_path = if is_parsed {
            is_parsed_analysis_file(&entry.path)
        } else {
            is_analysis_file(&entry.path)
        };
        let lower = entry.path.to_ascii_lowercase();
        if !valid_path
            || !seen_lower.insert(lower)
            || entry.encoding != "gzip"
            || !is_valid_sha256_hex(&entry.sha256)
        {
            bail!("压缩包文件清单无效: {}", entry.path);
        }
        assert_member_sizes(
            &entry.path,
            entry.size,
            entry.raw_size,
            &entry.encoding,
            limits,
        )?;
        total_raw = total_raw.saturating_add(entry.raw_size);
        by_path.insert(
            entry.path.clone(),
            IndexedPackageEntry {
                entry: entry.clone(),
                offset: cursor,
            },
        );
        cursor = cursor.checked_add(entry.size).context("package offset overflow")?;
    }

    if total_raw > limits.expanded_package_bytes {
        bail!("压缩包解压总大小超出上限");
    }
    if !by_path.contains_key("battles/index.jsonl")
        || (is_parsed && !by_path.contains_key(PARSED_META_FILE))
        || cursor != file_size
    {
        bail!("压缩包不完整");
    }

    Ok(YylogsPackageIndex {
        file: file.to_path_buf(),
        file_size,
        mtime,
        mode: manifest.mode.clone().unwrap_or_else(|| "raw-v1".to_string()),
        manifest,
        payload_offset,
        by_path,
    })
}

struct BoundedMemberReader<R> {
    inner: R,
    max_bytes: u64,
    read_so_far: u64,
    rel: String,
}

impl<R: Read> Read for BoundedMemberReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining_plus_one = self
            .max_bytes
            .saturating_add(1)
            .saturating_sub(self.read_so_far);
        if remaining_plus_one == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("成员解压超出声明大小: {}", self.rel),
            ));
        }
        let to_read = (buf.len() as u64).min(remaining_plus_one) as usize;
        let n = self.inner.read(&mut buf[..to_read])?;
        self.read_so_far = self.read_so_far.saturating_add(n as u64);
        if self.read_so_far > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("成员解压超出声明大小: {}", self.rel),
            ));
        }
        Ok(n)
    }
}

impl YylogsPackageIndex {
    pub fn read_member_bytes(&self, rel: &str, verify_sha256: bool) -> Result<Option<Vec<u8>>> {
        let Some(indexed) = self.by_path.get(rel) else {
            return Ok(None);
        };
        let mut f = File::open(&self.file)?;
        f.seek(SeekFrom::Start(indexed.offset))?;
        let limited = f.take(indexed.entry.size);
        let mut decoder = GzDecoder::new(limited);
        let max_out = indexed.entry.raw_size;
        let mut out = Vec::with_capacity(indexed.entry.raw_size.min(4 * 1024 * 1024) as usize);
        let mut chunk = [0u8; 32 * 1024];
        loop {
            let n = decoder.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if (out.len() as u64).saturating_add(n as u64) > max_out {
                bail!("成员解压超出声明大小: {rel}");
            }
            out.extend_from_slice(&chunk[..n]);
        }
        if out.len() as u64 != indexed.entry.raw_size {
            bail!(
                "成员解压大小不匹配 {rel}: expected {}, got {}",
                indexed.entry.raw_size,
                out.len()
            );
        }
        if verify_sha256 {
            let actual = hex::encode(Sha256::digest(&out));
            if actual != indexed.entry.sha256 {
                bail!("成员 SHA-256 校验失败: {rel}");
            }
        }
        Ok(Some(out))
    }

    pub fn open_member_reader(&self, rel: &str) -> Result<Option<Box<dyn Read>>> {
        let Some(indexed) = self.by_path.get(rel) else {
            return Ok(None);
        };
        let mut f = File::open(&self.file)?;
        f.seek(SeekFrom::Start(indexed.offset))?;
        let limited = f.take(indexed.entry.size);
        let bounded = BoundedMemberReader {
            inner: GzDecoder::new(limited),
            max_bytes: indexed.entry.raw_size,
            read_so_far: 0,
            rel: rel.to_string(),
        };
        Ok(Some(Box::new(bounded)))
    }

    pub fn assert_unchanged(&self) -> Result<()> {
        let now = fs::metadata(&self.file)?;
        if now.len() != self.file_size || now.modified().ok() != self.mtime {
            bail!("压缩包发生变化，请重新选择");
        }
        Ok(())
    }
}

/// Strip UTF-8 BOM if present.
pub fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)
}

pub fn max_jsonl_line_bytes(file_label: &str, limits: &UploadFormatLimits) -> usize {
    let normalized = file_label.replace('\\', "/");
    let is_parsed_fight = normalized
        .strip_prefix("parsed/fights/")
        .or_else(|| normalized.rsplit_once("/parsed/fights/").map(|(_, r)| r))
        .is_some_and(|rest| {
            let base = rest.strip_suffix(".gz").unwrap_or(rest);
            is_parsed_fight_file(&format!("parsed/fights/{base}"))
        });
    if is_parsed_fight {
        limits
            .json_bytes
            .min(limits.jsonl_line_bytes.max(32 * 1024 * 1024)) as usize
    } else {
        limits.jsonl_line_bytes as usize
    }
}

fn drain_until_newline_or_eof<R: BufRead>(br: &mut R) -> Result<(bool, usize)> {
    let mut extra = 0usize;
    loop {
        let chunk = br.fill_buf()?;
        if chunk.is_empty() {
            return Ok((false, extra));
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let consume = pos + 1;
            br.consume(consume);
            return Ok((true, extra.saturating_add(consume)));
        }
        let len = chunk.len();
        br.consume(len);
        extra = extra.saturating_add(len);
    }
}

/// Streaming JSONL scanner matching `scanJsonlStream` in `battle-selection.cjs`.
pub fn scan_jsonl_reader<R, F>(
    reader: R,
    raw_includes: Option<&str>,
    recover_tail: bool,
    file_label: &str,
    limits: &UploadFormatLimits,
    warnings: &mut Vec<RecoveryWarning>,
    mut visit: F,
) -> Result<()>
where
    R: Read,
    F: FnMut(Value, &str) -> Result<bool>,
{
    let max_line = max_jsonl_line_bytes(file_label, limits);
    let cap = (max_line as u64).saturating_add(2);
    let needle = raw_includes.map(|s| s.as_bytes());
    let mut br = BufReader::with_capacity(64 * 1024, reader);
    let mut buf = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let n = (&mut br).take(cap).read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        let has_newline = buf.last() == Some(&b'\n');
        if !has_newline && (buf.len() as u64) == cap {
            if recover_tail {
                let (found_nl, extra) = drain_until_newline_or_eof(&mut br)?;
                if !found_nl {
                    warnings.push(RecoveryWarning {
                        file: file_label.to_string(),
                        discarded_incomplete_tail_bytes: buf.len().saturating_add(extra),
                    });
                    break;
                }
            }
            bail!("日志单行过大：{file_label}");
        }
        let is_tail = !has_newline;
        let raw_len = buf.len();

        let mut slice = buf.as_slice();
        if slice.ends_with(b"\n") {
            slice = &slice[..slice.len() - 1];
        }
        if slice.ends_with(b"\r") {
            slice = &slice[..slice.len() - 1];
        }
        let trimmed = trim_ascii_ctrl(slice);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > max_line {
            if is_tail && recover_tail {
                warnings.push(RecoveryWarning {
                    file: file_label.to_string(),
                    discarded_incomplete_tail_bytes: trimmed.len(),
                });
                break;
            }
            bail!("日志单行过大：{file_label}");
        }
        if let Some(n_bytes) = needle {
            if !contains_subslice(trimmed, n_bytes) && !contains_subslice(trimmed, b"\\u") {
                continue;
            }
        }
        let text = match std::str::from_utf8(trimmed) {
            Ok(s) => s,
            Err(err) => {
                if is_tail && recover_tail {
                    warnings.push(RecoveryWarning {
                        file: file_label.to_string(),
                        discarded_incomplete_tail_bytes: raw_len,
                    });
                    break;
                }
                bail!("记录中段 UTF-8 损坏：{file_label} {err}");
            }
        };
        let row: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(err) => {
                if is_tail && recover_tail {
                    warnings.push(RecoveryWarning {
                        file: file_label.to_string(),
                        discarded_incomplete_tail_bytes: raw_len,
                    });
                    break;
                }
                bail!("记录中段损坏：{file_label} {err}");
            }
        };
        if !visit(row, text)? {
            break;
        }
    }
    Ok(())
}

fn trim_ascii_ctrl(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first <= 32 {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last <= 32 {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn trim_json_whitespace(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if matches!(last, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Unified reader over either a `.yylogs` / `.parsed.yylogs` package or an uncompressed/gzipped capture directory.
pub enum SourceReader {
    Package {
        index: YylogsPackageIndex,
        limits: UploadFormatLimits,
    },
    CaptureDir {
        root: PathBuf,
        recover_tail: bool,
        limits: UploadFormatLimits,
        tracked_stats: std::cell::RefCell<BTreeMap<PathBuf, (u64, Option<SystemTime>)>>,
    },
}

impl SourceReader {
    pub fn open(source: &Path, recover_tail: bool, limits: UploadFormatLimits) -> Result<Self> {
        let is_pkg = source
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("yylogs"))
            && source.is_file();
        if is_pkg {
            let index = open_package_index(source, &limits)?;
            Ok(Self::Package { index, limits })
        } else {
            let root = source.to_path_buf();
            Ok(Self::CaptureDir {
                root,
                recover_tail,
                limits,
                tracked_stats: std::cell::RefCell::new(BTreeMap::new()),
            })
        }
    }

    pub fn is_package(&self) -> bool {
        matches!(self, Self::Package { .. })
    }

    pub fn mode(&self) -> &str {
        match self {
            Self::Package { index, .. } => &index.mode,
            Self::CaptureDir { .. } => "raw-v1",
        }
    }

    pub fn limits(&self) -> &UploadFormatLimits {
        match self {
            Self::Package { limits, .. } | Self::CaptureDir { limits, .. } => limits,
        }
    }

    fn resolve_capture_file(&self, rel: &str) -> Option<(PathBuf, bool)> {
        let Self::CaptureDir { root, .. } = self else {
            return None;
        };
        let p_plain = root.join(rel);
        if p_plain.is_file() {
            return Some((p_plain, false));
        }
        let p_gz = root.join(format!("{rel}.gz"));
        if p_gz.is_file() {
            return Some((p_gz, true));
        }
        None
    }

    fn pin_stat(&self, full: &Path) -> Result<()> {
        if let Self::CaptureDir { tracked_stats, .. } = self {
            let mut map = tracked_stats.borrow_mut();
            if !map.contains_key(full) {
                let meta = fs::metadata(full)?;
                map.insert(full.to_path_buf(), (meta.len(), meta.modified().ok()));
            }
        }
        Ok(())
    }

    pub fn has(&self, rel: &str) -> bool {
        match self {
            Self::Package { index, .. } => index.by_path.contains_key(rel),
            Self::CaptureDir { .. } => self.resolve_capture_file(rel).is_some(),
        }
    }

    pub fn list_paths(&self) -> Result<Vec<String>> {
        match self {
            Self::Package { index, .. } => Ok(index.by_path.keys().cloned().collect()),
            Self::CaptureDir { root, .. } => {
                let mut set = BTreeSet::new();
                if root.exists() {
                    walk_rel_paths(root, root, &mut set)?;
                }
                Ok(set.into_iter().collect())
            }
        }
    }

    pub fn read_raw_json_bytes(&self, rel: &str) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Package { index, .. } => index.read_member_bytes(rel, false),
            Self::CaptureDir { limits, .. } => {
                let Some((full, is_gz)) = self.resolve_capture_file(rel) else {
                    return Ok(None);
                };
                self.pin_stat(&full)?;
                let cap = limits.json_bytes.saturating_add(1);
                let raw = if is_gz {
                    let f = File::open(&full)?;
                    let mut dec = GzDecoder::new(f);
                    let mut out = Vec::new();
                    dec.take(cap).read_to_end(&mut out)?;
                    out
                } else {
                    let meta = fs::metadata(&full)?;
                    if meta.len() > limits.json_bytes {
                        bail!("JSON文件过大：{rel}");
                    }
                    let f = File::open(&full)?;
                    let mut out = Vec::new();
                    f.take(cap).read_to_end(&mut out)?;
                    out
                };
                if raw.len() as u64 > limits.json_bytes {
                    bail!("JSON文件过大：{rel}");
                }
                Ok(Some(raw))
            }
        }
    }

    pub fn read_json(&self, rel: &str) -> Result<Option<Value>> {
        let Some(raw) = self.read_raw_json_bytes(rel)? else {
            return Ok(None);
        };
        let ctx = if self.is_package() {
            format!("invalid json in package member {rel}")
        } else {
            format!("元数据不完整：{rel}")
        };
        let parsed: Value = serde_json::from_slice(strip_utf8_bom(&raw)).with_context(|| ctx)?;
        Ok(Some(parsed))
    }

    pub fn open_stream(&self, rel: &str) -> Result<Option<(Box<dyn Read>, bool)>> {
        match self {
            Self::Package { index, .. } => Ok(index.open_member_reader(rel)?.map(|r| (r, false))),
            Self::CaptureDir {
                recover_tail,
                limits,
                ..
            } => {
                let Some((full, is_gz)) = self.resolve_capture_file(rel) else {
                    return Ok(None);
                };
                self.pin_stat(&full)?;
                let f = File::open(&full)?;
                if is_gz {
                    let bounded = BoundedMemberReader {
                        inner: GzDecoder::new(f),
                        max_bytes: limits.expanded_file_bytes,
                        read_so_far: 0,
                        rel: rel.to_string(),
                    };
                    Ok(Some((Box::new(bounded), false)))
                } else {
                    Ok(Some((Box::new(f), *recover_tail)))
                }
            }
        }
    }

    pub fn each_jsonl<F>(
        &self,
        rel: &str,
        raw_includes: Option<&str>,
        warnings: &mut Vec<RecoveryWarning>,
        visit: F,
    ) -> Result<()>
    where
        F: FnMut(Value, &str) -> Result<bool>,
    {
        let Some((stream, can_recover_tail)) = self.open_stream(rel)? else {
            return Ok(());
        };
        scan_jsonl_reader(
            stream,
            raw_includes,
            can_recover_tail,
            rel,
            self.limits(),
            warnings,
            visit,
        )
    }

    pub fn assert_unchanged(&self) -> Result<()> {
        match self {
            Self::Package { index, .. } => index.assert_unchanged(),
            Self::CaptureDir { tracked_stats, .. } => {
                for (full, (size, mtime)) in tracked_stats.borrow().iter() {
                    let after = fs::metadata(full)?;
                    if after.len() != *size || after.modified().ok() != *mtime {
                        bail!("记录仍在变化，请停止采集后重试。");
                    }
                }
                Ok(())
            }
        }
    }
}

fn walk_rel_paths(root: &Path, dir: &Path, out: &mut BTreeSet<String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            walk_rel_paths(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            let normalized = rel.strip_suffix(".gz").unwrap_or(&rel).to_string();
            out.insert(normalized);
        }
    }
    Ok(())
}

/// Streaming writer helper for constructing `YYLOGS1\n` archives atomically.
pub struct YylogsPackageBuilder {
    destination: PathBuf,
    work_dir: PathBuf,
    payload_path: PathBuf,
    manifest: PackageManifest,
    seen_lower: BTreeSet<String>,
    limits: UploadFormatLimits,
    total_raw_bytes: u64,
}

pub struct MemberStreamWriter<'a> {
    encoder: GzEncoder<BufWriter<File>>,
    hasher: Sha256,
    raw_size: u64,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> MemberStreamWriter<'a> {
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.raw_size = self.raw_size.saturating_add(bytes.len() as u64);
        self.hasher.update(bytes);
        self.encoder.write_all(bytes)?;
        Ok(())
    }

    pub fn write_line(&mut self, line: &str) -> Result<()> {
        self.write_bytes(line.as_bytes())?;
        self.write_bytes(b"\n")
    }
}

impl YylogsPackageBuilder {
    pub fn create(
        destination: &Path,
        mode: Option<&str>,
        parser_version: Option<u32>,
        limits: UploadFormatLimits,
    ) -> Result<Self> {
        if destination.exists() {
            bail!("Destination already exists: {}", destination.display());
        }
        if let Some(parent) = destination.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut work_os = destination.as_os_str().to_os_string();
        work_os.push(format!(".work-{}-{nanos}", std::process::id()));
        let work_dir = PathBuf::from(work_os);
        fs::create_dir_all(&work_dir)?;
        let payload_path = work_dir.join("payload");
        File::create(&payload_path)?;

        Ok(Self {
            destination: destination.to_path_buf(),
            work_dir,
            payload_path,
            manifest: PackageManifest {
                format: "yysls-upload".to_string(),
                version: 1,
                mode: mode.map(|s| s.to_string()),
                parser_version,
                files: Vec::new(),
            },
            seen_lower: BTreeSet::new(),
            limits,
            total_raw_bytes: 0,
        })
    }

    pub fn write_member<F>(&mut self, rel_path: &str, producer: F) -> Result<PackageFileEntry>
    where
        F: FnOnce(&mut MemberStreamWriter<'_>) -> Result<()>,
    {
        let lower = rel_path.to_ascii_lowercase();
        if self.seen_lower.contains(&lower) {
            bail!("重复的上传包成员路径: {rel_path}");
        }
        if self.manifest.files.len() >= self.limits.file_count {
            bail!("分析文件数量超过上传包上限。");
        }
        let member_path = self.work_dir.join("member.gz");
        if member_path.exists() {
            let _ = fs::remove_file(&member_path);
        }
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&member_path)?;
        let mut writer = MemberStreamWriter {
            encoder: GzEncoder::new(BufWriter::with_capacity(64 * 1024, f), Compression::new(6)),
            hasher: Sha256::new(),
            raw_size: 0,
            _marker: std::marker::PhantomData,
        };
        producer(&mut writer)?;
        let mut bw = writer.encoder.finish()?;
        bw.flush()?;
        drop(bw);

        let compressed_size = fs::metadata(&member_path)?.len();
        let sha256 = hex::encode(writer.hasher.finalize());
        let entry = PackageFileEntry {
            path: rel_path.to_string(),
            size: compressed_size,
            raw_size: writer.raw_size,
            encoding: "gzip".to_string(),
            sha256,
        };
        assert_member_sizes(
            &entry.path,
            entry.size,
            entry.raw_size,
            &entry.encoding,
            &self.limits,
        )?;
        self.total_raw_bytes = self.total_raw_bytes.saturating_add(entry.raw_size);
        if self.total_raw_bytes > self.limits.expanded_package_bytes {
            bail!("分析数据超过上传包上限，请勾选更少的战斗场次。");
        }

        // Append compressed member into payload file
        {
            let mut src = File::open(&member_path)?;
            let mut dst = OpenOptions::new().append(true).open(&self.payload_path)?;
            std::io::copy(&mut src, &mut dst)?;
        }
        fs::remove_file(&member_path)?;
        self.seen_lower.insert(lower);
        self.manifest.files.push(entry.clone());
        Ok(entry)
    }

    pub fn finish(self, warnings: Vec<RecoveryWarning>) -> Result<PackageBuildResult> {
        let header = serde_json::to_vec(&self.manifest)?;
        if header.len() as u64 > self.limits.manifest_bytes {
            bail!("Manifest too large");
        }
        let assembled = self.work_dir.join("package");
        {
            let mut out = BufWriter::with_capacity(64 * 1024, File::create(&assembled)?);
            out.write_all(YYLOGS_MAGIC)?;
            out.write_all(&(header.len() as u32).to_le_bytes())?;
            out.write_all(&header)?;
            let mut payload = File::open(&self.payload_path)?;
            std::io::copy(&mut payload, &mut out)?;
            out.flush()?;
        }

        // Hard-link atomically (refuses overwrite just like upstream fs.promises.link)
        if let Err(_e) = fs::hard_link(&assembled, &self.destination) {
            if self.destination.exists() {
                bail!("Destination already exists: {}", self.destination.display());
            }
            fs::rename(&assembled, &self.destination)?;
        }

        let bytes = fs::metadata(&self.destination)?.len();
        let mode = self
            .manifest
            .mode
            .clone()
            .unwrap_or_else(|| "raw-v1".to_string());
        let result = PackageBuildResult {
            path: self.destination.clone(),
            mode,
            files: self.manifest.files.len(),
            raw_bytes: self.total_raw_bytes,
            bytes,
            manifest: self.manifest.clone(),
            warnings,
        };
        let _ = fs::remove_dir_all(&self.work_dir);
        Ok(result)
    }
}

impl Drop for YylogsPackageBuilder {
    fn drop(&mut self) {
        if self.work_dir.exists() {
            let _ = fs::remove_dir_all(&self.work_dir);
        }
    }
}

fn lexical_clean(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_path_via_existing_ancestor(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let cleaned = lexical_clean(&abs);
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = cleaned.as_path();
    loop {
        if cur.exists() {
            let mut resolved = crate::session_store::normalize_windows_path(
                &fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf()),
            );
            for part in tail.into_iter().rev() {
                resolved.push(part);
            }
            return crate::session_store::normalize_windows_path(&resolved);
        }
        let Some(name) = cur.file_name() else {
            return crate::session_store::normalize_windows_path(&cleaned);
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return crate::session_store::normalize_windows_path(&cleaned);
        };
        cur = parent;
    }
}

fn path_is_same_or_inside(candidate: &Path, base: &Path) -> bool {
    let to_comps = |p: &Path| -> Vec<String> {
        p.components()
            .map(|c| {
                let s = c.as_os_str().to_string_lossy().to_string();
                if cfg!(windows) {
                    s.to_ascii_lowercase()
                } else {
                    s
                }
            })
            .collect()
    };
    let cand_comps = to_comps(candidate);
    let base_comps = to_comps(base);
    !base_comps.is_empty()
        && cand_comps.len() >= base_comps.len()
        && cand_comps[..base_comps.len()] == base_comps[..]
}

/// Full-capture raw `.yylogs` packer (1:1 port of `upload-package.cjs`).
pub fn create_upload_package<F>(
    capture_dir: &Path,
    destination: &Path,
    recover_tail: bool,
    limits: UploadFormatLimits,
    mut on_progress: F,
) -> Result<PackageBuildResult>
where
    F: FnMut(usize, usize, &str),
{
    let norm_capture = crate::session_store::normalize_windows_path(capture_dir);
    let capture = crate::session_store::normalize_windows_path(
        &fs::canonicalize(&norm_capture).unwrap_or(norm_capture),
    );
    let resolved_dest = resolve_path_via_existing_ancestor(
        &crate::session_store::normalize_windows_path(destination),
    );
    if path_is_same_or_inside(&resolved_dest, &capture) {
        bail!("Package must be outside capture");
    }
    if destination.exists() {
        bail!("Destination already exists: {}", destination.display());
    }

    let manifest_path = capture.join("manifest.json");
    if manifest_path.is_file() {
        let raw = fs::read(&manifest_path)
            .with_context(|| format!("读取会话清单失败：{}", manifest_path.display()))?;
        let manifest: Value = serde_json::from_slice(strip_utf8_bom(&raw))
            .with_context(|| format!("会话清单 JSON 无效：{}", manifest_path.display()))?;
        assert_upload_eligible_manifest(Some(&manifest))?;
    }

    let mut files: Vec<(String, PathBuf, u64, Option<SystemTime>)> = Vec::new();
    collect_analysis_files(&capture, &capture, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    if files.len() > limits.file_count {
        bail!("分析文件数量超过上传包上限。");
    }
    let mut total_size = 0u64;
    for (rel, _, size, _) in &files {
        assert_member_sizes(rel, *size, *size, "raw", &limits)?;
        total_size = total_size.saturating_add(*size);
    }
    if total_size > limits.expanded_package_bytes {
        bail!(
            "分析数据超过 {} 字节，请按更小的日期范围生成。",
            limits.expanded_package_bytes
        );
    }
    if !files.iter().any(|(rel, _, _, _)| rel == "battles/index.jsonl") {
        bail!("Missing battle index");
    }

    let mut builder = YylogsPackageBuilder::create(destination, None, None, limits.clone())?;
    let mut warnings = Vec::new();
    let total = files.len();

    for (idx, (rel, full_path, orig_size, orig_mtime)) in files.iter().enumerate() {
        let mut input_bytes = 0u64;
        builder.write_member(rel, |mw| {
            if recover_tail && rel.ends_with(".json") {
                let mut raw = Vec::new();
                File::open(full_path)?
                    .take(limits.json_bytes.saturating_add(1))
                    .read_to_end(&mut raw)?;
                input_bytes = raw.len() as u64;
                if input_bytes > limits.json_bytes {
                    bail!("JSON文件过大：{rel}");
                }
                let _: Value = serde_json::from_slice(strip_utf8_bom(&raw))
                    .with_context(|| format!("元数据不完整：{rel}"))?;
                mw.write_bytes(&raw)?;
            } else if recover_tail && rel.ends_with(".jsonl") {
                let f = File::open(full_path)?;
                let mut br = BufReader::with_capacity(64 * 1024, f);
                let mut line = Vec::with_capacity(4096);
                let max_line = limits.jsonl_line_bytes as usize;
                let cap = (max_line as u64).saturating_add(2);
                loop {
                    line.clear();
                    let n = (&mut br).take(cap).read_until(b'\n', &mut line)?;
                    if n == 0 {
                        break;
                    }
                    input_bytes += n as u64;
                    let has_nl = line.last() == Some(&b'\n');
                    if !has_nl && (line.len() as u64) == cap {
                        let (found_nl, extra) = drain_until_newline_or_eof(&mut br)?;
                        input_bytes += extra as u64;
                        if !found_nl {
                            warnings.push(RecoveryWarning {
                                file: rel.clone(),
                                discarded_incomplete_tail_bytes: line.len().saturating_add(extra),
                            });
                            break;
                        }
                        bail!("日志单行过大：{rel}");
                    }
                    let body = if has_nl {
                        let mut b = &line[..line.len() - 1];
                        if b.ends_with(b"\r") {
                            b = &b[..b.len() - 1];
                        }
                        b
                    } else {
                        &line[..]
                    };
                    if body.len() > max_line {
                        if !has_nl {
                            warnings.push(RecoveryWarning {
                                file: rel.clone(),
                                discarded_incomplete_tail_bytes: line.len(),
                            });
                            break;
                        }
                        bail!("日志单行过大：{rel}");
                    }
                    let trimmed = trim_json_whitespace(body);
                    if !trimmed.is_empty() {
                        match std::str::from_utf8(trimmed)
                            .ok()
                            .and_then(|s| serde_json::from_str::<Value>(s).ok())
                        {
                            Some(_) => mw.write_bytes(&line)?,
                            None if !has_nl => {
                                warnings.push(RecoveryWarning {
                                    file: rel.clone(),
                                    discarded_incomplete_tail_bytes: line.len(),
                                });
                                break;
                            }
                            None => bail!("记录中段损坏，未生成压缩包：{rel}"),
                        }
                    } else {
                        mw.write_bytes(&line)?;
                    }
                }
            } else {
                let mut f = File::open(full_path)?;
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    input_bytes += n as u64;
                    mw.write_bytes(&buf[..n])?;
                }
            }
            Ok(())
        })?;

        let after = fs::metadata(full_path)?;
        if input_bytes != *orig_size
            || after.len() != *orig_size
            || after.modified().ok() != *orig_mtime
        {
            bail!("记录仍在变化，请停止采集后重试。");
        }
        on_progress(idx + 1, total, rel);
    }

    // Re-verify whole source set hasn't mutated during export
    for (_, full_path, orig_size, orig_mtime) in &files {
        let s = fs::metadata(full_path)?;
        if s.len() != *orig_size || s.modified().ok() != *orig_mtime {
            bail!("Capture changed during export");
        }
    }

    builder.finish(warnings)
}

fn collect_analysis_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf, u64, Option<SystemTime>)>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            collect_analysis_files(root, &p, out)?;
        } else if ft.is_file() {
            let rel = p.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
            if is_analysis_file(&rel) {
                let meta = fs::metadata(&p)?;
                out.push((rel, p, meta.len(), meta.modified().ok()));
            }
        }
    }
    Ok(())
}
