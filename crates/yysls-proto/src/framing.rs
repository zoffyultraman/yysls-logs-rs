//! Block framing, Zstandard decompression, and streaming startup/post-gap resync.
//!
//! Faithful Rust port of `resources/tools/normalize-rpc-blocks.cjs` and
//! `resources/modules/parsing/block-stream.cjs`.

use anyhow::{Result, bail};

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const STREAM_LIMIT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RpcFrame {
    pub input_offset: usize,
    pub input_bytes: usize,
    pub compressed: bool,
    pub method_index: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct NormalizedBlocks {
    pub records: Vec<RpcFrame>,
    pub consumed_bytes: usize,
    pub tail_bytes: usize,
}

/// Parse length-prefixed `block_compressor` frames (optional Zstd compression).
pub fn normalize_rpc_blocks(
    input: &[u8],
    max_body_bytes: usize,
    allow_incomplete_tail: bool,
) -> Result<NormalizedBlocks> {
    let mut pos = 0usize;
    let mut records = Vec::new();

    while pos < input.len() {
        let start = pos;
        if input.len() - pos < 4 {
            if allow_incomplete_tail {
                break;
            }
            bail!("incomplete block header at {pos}");
        }
        let flags = u32::from_le_bytes(input[pos..pos + 4].try_into()?);
        let compressed = (flags & 0x8000_0000) != 0;
        let n = (flags & 0x7fff_ffff) as usize;
        if n < 2 || n > max_body_bytes {
            bail!("invalid or excessive body length {n} at {pos}");
        }
        if input.len() - pos - 4 < n {
            if allow_incomplete_tail {
                break;
            }
            bail!("incomplete block body at {pos}");
        }

        let body = if compressed {
            if n < 5 {
                bail!("compressed block too short ({n}) at {pos}");
            }
            let expected_uncompressed =
                u32::from_le_bytes(input[pos + 4..pos + 8].try_into()?) as usize;
            if expected_uncompressed < 2 || expected_uncompressed > max_body_bytes {
                bail!("invalid uncompressed body length {expected_uncompressed}");
            }
            let decompressed =
                zstd::bulk::decompress(&input[pos + 8..pos + 4 + n], expected_uncompressed)?;
            if decompressed.len() != expected_uncompressed {
                bail!(
                    "decompressed size mismatch: expected {expected_uncompressed}, got {}",
                    decompressed.len()
                );
            }
            decompressed
        } else {
            input[pos + 4..pos + 4 + n].to_vec()
        };

        let method_index = u16::from_le_bytes([body[0], body[1]]);
        records.push(RpcFrame {
            input_offset: start,
            input_bytes: 4 + n,
            compressed,
            method_index,
            body,
        });
        pos += 4 + n;
    }

    Ok(NormalizedBlocks {
        records,
        consumed_bytes: pos,
        tail_bytes: input.len() - pos,
    })
}

#[derive(Debug, Clone)]
pub struct FragmentMeta {
    pub seq: u64,
    pub observed_at_ms: i64,
    pub frame: u64,
}

#[derive(Debug, Clone)]
pub struct EmittedBlock {
    pub body: Vec<u8>,
    pub method_index: u16,
    pub wire_sequence: u64,
    pub wire_bytes: usize,
    pub compressed: bool,
    pub record_ordinal: u64,
    pub observed_at_ms: i64,
    pub frame: u64,
}

#[derive(Debug, Clone)]
pub struct ResyncEvent {
    pub discarded_partial_bytes: usize,
    pub skipped_bytes: usize,
    pub wire_sequence: u64,
    pub record_ordinal: u64,
}

struct FragmentSpan {
    start: u64,
    end: u64,
    meta: FragmentMeta,
}

pub struct BlockStream {
    buf: Vec<u8>,
    aligned: bool,
    wire_seq: Option<u64>,
    pub skipped: usize,
    pub records: u64,
    fragments: Vec<FragmentSpan>,
    pub resyncs: u64,
    pub resync_skipped_bytes: usize,
    pub discarded_bytes: usize,
    pending_resync_discarded: Option<usize>,
}

impl Default for BlockStream {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockStream {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            aligned: false,
            wire_seq: None,
            skipped: 0,
            records: 0,
            fragments: Vec::new(),
            resyncs: 0,
            resync_skipped_bytes: 0,
            discarded_bytes: 0,
            pending_resync_discarded: None,
        }
    }

    /// Discard partial record bytes after a transport gap and re-align on the next valid boundary.
    pub fn resync(&mut self) -> usize {
        let discarded = self.buf.len();
        self.discarded_bytes += discarded;
        self.buf.clear();
        self.fragments.clear();
        self.wire_seq = None;
        self.aligned = false;
        self.resyncs += 1;
        self.pending_resync_discarded = Some(discarded);
        discarded
    }

    pub fn push(
        &mut self,
        bytes: &[u8],
        meta: FragmentMeta,
    ) -> Result<(Vec<EmittedBlock>, Option<ResyncEvent>)> {
        if self.wire_seq.is_none() {
            self.wire_seq = Some(meta.seq);
        }
        self.fragments.push(FragmentSpan {
            start: meta.seq,
            end: meta.seq + bytes.len() as u64,
            meta,
        });
        self.buf.extend_from_slice(bytes);
        if self.buf.len() > STREAM_LIMIT_BYTES {
            bail!("framing buffer exceeds 16 MiB");
        }

        let mut resync_event = None;
        if !self.aligned {
            let max_off = 65_536usize.min(self.buf.len().saturating_sub(3));
            for off in 0..max_off {
                if let Ok(r) = normalize_rpc_blocks(&self.buf[off..], STREAM_LIMIT_BYTES, true) {
                    if r.records.len() >= 3 && r.records.iter().all(|x| x.method_index < 128) {
                        if let Some(discarded) = self.pending_resync_discarded.take() {
                            self.resync_skipped_bytes += off;
                            let ws = self.wire_seq.unwrap_or(0) + off as u64;
                            resync_event = Some(ResyncEvent {
                                discarded_partial_bytes: discarded,
                                skipped_bytes: off,
                                wire_sequence: ws,
                                record_ordinal: self.records,
                            });
                        } else {
                            self.skipped = off;
                        }
                        self.buf.drain(..off);
                        if let Some(ws) = self.wire_seq.as_mut() {
                            *ws += off as u64;
                        }
                        self.aligned = true;
                        break;
                    }
                }
            }
            if !self.aligned {
                if self.buf.len() > 256 * 1024 {
                    bail!("no validated server block boundary within 64 KiB prefix");
                }
                return Ok((Vec::new(), None));
            }
        }

        let norm = normalize_rpc_blocks(&self.buf, STREAM_LIMIT_BYTES, true)?;
        let base_seq = self.wire_seq.unwrap_or(0);
        let mut emitted = Vec::with_capacity(norm.records.len());

        for rec in norm.records {
            let start = base_seq + rec.input_offset as u64;
            let end = start + rec.input_bytes as u64;
            let completion = self
                .fragments
                .iter()
                .filter(|f| f.end > start && f.start < end)
                .max_by_key(|f| f.meta.observed_at_ms)
                .map(|f| &f.meta);

            let (observed_at_ms, frame) = completion
                .map(|m| (m.observed_at_ms, m.frame))
                .unwrap_or((0, 0));

            let ord = self.records;
            self.records += 1;
            emitted.push(EmittedBlock {
                body: rec.body,
                method_index: rec.method_index,
                wire_sequence: start,
                wire_bytes: rec.input_bytes,
                compressed: rec.compressed,
                record_ordinal: ord,
                observed_at_ms,
                frame,
            });
        }

        self.buf.drain(..norm.consumed_bytes);
        let new_seq = base_seq + norm.consumed_bytes as u64;
        self.wire_seq = Some(new_seq);
        self.fragments.retain(|f| f.end > new_seq);

        Ok((emitted, resync_event))
    }
}
