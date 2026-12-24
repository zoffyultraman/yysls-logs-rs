//! Bijective RC4 state & parallel midstream late-attach alignment.
//!
//! Faithful Rust port of `resources/tools/rc4-state-offline.cjs` and
//! `resources/tools/align-rc4-late-state.cjs`.

use crate::descriptor::GateClientSchema;
use crate::framing::normalize_rpc_blocks;
use anyhow::{Result, bail};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

pub const NATIVE_RC4_OBJECT_BYTES: usize = 0x410;
pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rc4State {
    pub i: u8,
    pub j: u8,
    #[serde(rename = "S")]
    pub s: Vec<u8>,
}

impl Rc4State {
    pub fn validate(&self) -> Result<()> {
        if self.s.len() != 256 {
            bail!("RC4 S-box must have 256 entries, got {}", self.s.len());
        }
        let mut seen = [false; 256];
        for &v in &self.s {
            if seen[v as usize] {
                bail!("RC4 S-box is not a permutation of 0..255 (duplicate {v})");
            }
            seen[v as usize] = true;
        }
        Ok(())
    }

    /// Parse the exact 0x410-byte native inbound C++ RC4 object read from `yysls.exe`.
    /// Layout: +0x00 u64LE vtable, +0x08 u32LE i, +0x0c u32LE j, +0x10 [u32LE; 256] S.
    pub fn from_native_object(bytes: &[u8], expected_vtable: Option<u64>) -> Result<Self> {
        if bytes.len() != NATIVE_RC4_OBJECT_BYTES {
            bail!(
                "expected exact 0x410-byte native RC4 object, got {}",
                bytes.len()
            );
        }
        let vtable = u64::from_le_bytes(bytes[0..8].try_into()?);
        if let Some(exp) = expected_vtable {
            if vtable != exp {
                bail!("unexpected RC4 vtable: expected 0x{exp:x}, got 0x{vtable:x}");
            }
        }
        let i = u32::from_le_bytes(bytes[8..12].try_into()?);
        let j = u32::from_le_bytes(bytes[12..16].try_into()?);
        if i > 255 || j > 255 {
            bail!("invalid RC4 indices i={i}, j={j}");
        }
        let mut s = Vec::with_capacity(256);
        for idx in 0..256 {
            let off = 16 + idx * 4;
            let val = u32::from_le_bytes(bytes[off..off + 4].try_into()?);
            if val > 255 {
                bail!("invalid RC4 S[{idx}]={val}");
            }
            s.push(val as u8);
        }
        let state = Self {
            i: i as u8,
            j: j as u8,
            s,
        };
        state.validate()?;
        Ok(state)
    }

    pub fn init_from_key(key: &[u8]) -> Result<Self> {
        if key.is_empty() {
            bail!("RC4 key cannot be empty");
        }
        let mut s: Vec<u8> = (0u8..=255u8).collect();
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Ok(Self { i: 0, j: 0, s })
    }

    #[inline(always)]
    pub fn step(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        let si = self.s[self.i as usize];
        self.j = self.j.wrapping_add(si);
        self.s.swap(self.i as usize, self.j as usize);
        let idx = self.s[self.i as usize].wrapping_add(self.s[self.j as usize]);
        self.s[idx as usize]
    }

    #[inline(always)]
    pub fn backstep(&mut self) -> u8 {
        let idx = self.s[self.i as usize].wrapping_add(self.s[self.j as usize]);
        let k = self.s[idx as usize];
        self.s.swap(self.i as usize, self.j as usize);
        let si = self.s[self.i as usize];
        self.j = self.j.wrapping_sub(si);
        self.i = self.i.wrapping_sub(1);
        k
    }

    pub fn advance(&mut self, count: usize) {
        for _ in 0..count {
            self.step();
        }
    }

    pub fn rewind(&mut self, count: usize) {
        for _ in 0..count {
            self.backstep();
        }
    }

    pub fn crypt(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; input.len()];
        for (o, &b) in out.iter_mut().zip(input.iter()) {
            *o = b ^ self.step();
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct AlignConfig {
    pub min_cursor: usize,
    pub max_cursor: usize,
    pub max_prefix: usize,
    pub max_body_bytes: usize,
    pub min_records: usize,
    pub max_candidates: usize,
    pub max_probe_pairs: u64,
}

impl Default for AlignConfig {
    fn default() -> Self {
        Self {
            min_cursor: 0,
            max_cursor: 0,
            max_prefix: 256,
            max_body_bytes: 16 * 1024 * 1024,
            min_records: 6,
            max_candidates: 32,
            max_probe_pairs: 300_000_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FramingCandidate {
    pub cursor: usize,
    pub discarded_prefix_bytes: usize,
    pub record_count: usize,
    pub tail_bytes: usize,
    pub bodies: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct AlignmentResult {
    pub unique: bool,
    pub state_at_start: Option<Rc4State>,
    pub cursor: Option<usize>,
    pub discarded_prefix_bytes: Option<usize>,
    pub framing_candidates: usize,
    pub validated_candidates: usize,
    pub round_trip_verified: bool,
}

/// Find framing candidates by precomputing the bidirectional keystream once around `snapshot`
/// and scanning `(cursor, prefix_offset)` pairs in parallel using Rayon.
pub fn find_framing_candidates(
    snapshot: &Rc4State,
    cipher: &[u8],
    cfg: &AlignConfig,
) -> Result<Vec<FramingCandidate>> {
    snapshot.validate()?;
    if cfg.max_cursor < cfg.min_cursor
        || cfg.max_cursor > 64 * 1024 * 1024
        || cipher.len() > 32 * 1024 * 1024
        || cfg.min_records < 3
    {
        bail!("RC4 alignment search bounds exceed safety limits");
    }
    if cipher.len() < cfg.min_records.saturating_mul(6).max(4) {
        return Ok(Vec::new());
    }
    let prefix = cfg.max_prefix.min(cipher.len().saturating_sub(10));
    let total_pairs =
        ((cfg.max_cursor - cfg.min_cursor + 1) as u64).saturating_mul((prefix + 1) as u64);
    if total_pairs > cfg.max_probe_pairs {
        bail!("RC4 alignment probe budget exceeded ({total_pairs} > {})", cfg.max_probe_pairs);
    }

    // key[0..max_cursor] = backward keystream; key[max_cursor..] = forward keystream.
    let forward = cipher.len().saturating_sub(cfg.min_cursor);
    let mut key = vec![0u8; cfg.max_cursor + forward];
    let mut back = snapshot.clone();
    for n in (0..cfg.max_cursor).rev() {
        key[n] = back.backstep();
    }
    let mut fwd = snapshot.clone();
    for slot in &mut key[cfg.max_cursor..] {
        *slot = fwd.step();
    }

    let mut found: Vec<FramingCandidate> = (cfg.min_cursor..=cfg.max_cursor)
        .into_par_iter()
        .filter_map(|cursor| {
            let shift = cfg.max_cursor - cursor;
            for off in 0..=prefix {
                let at = shift + off;
                let w0 = cipher[off] ^ key[at];
                let w1 = cipher[off + 1] ^ key[at + 1];
                let w2 = cipher[off + 2] ^ key[at + 2];
                let w3 = cipher[off + 3] ^ key[at + 3];
                let word = u32::from_le_bytes([w0, w1, w2, w3]);
                let n = (word & 0x7fff_ffff) as usize;
                let compressed = (word & 0x8000_0000) != 0;
                if n < 2 || n > cfg.max_body_bytes || n > cipher.len() - off - 4 {
                    continue;
                }
                if compressed {
                    if n < 9
                        || (cipher[off + 8] ^ key[at + 8]) != ZSTD_MAGIC[0]
                        || (cipher[off + 9] ^ key[at + 9]) != ZSTD_MAGIC[1]
                        || (cipher[off + 10] ^ key[at + 10]) != ZSTD_MAGIC[2]
                        || (cipher[off + 11] ^ key[at + 11]) != ZSTD_MAGIC[3]
                    {
                        continue;
                    }
                } else {
                    let mi = u16::from_le_bytes([
                        cipher[off + 4] ^ key[at + 4],
                        cipher[off + 5] ^ key[at + 5],
                    ]);
                    if mi >= 128 {
                        continue;
                    }
                }

                let mut plain = vec![0u8; cipher.len() - off];
                for i in off..cipher.len() {
                    plain[i - off] = cipher[i] ^ key[shift + i];
                }
                if let Ok(norm) = normalize_rpc_blocks(&plain, cfg.max_body_bytes, true) {
                    if norm.records.len() >= cfg.min_records
                        && norm.records.iter().all(|r| r.method_index < 128)
                    {
                        let bodies = norm.records.into_iter().map(|r| r.body).collect::<Vec<_>>();
                        return Some(FramingCandidate {
                            cursor,
                            discarded_prefix_bytes: off,
                            record_count: bodies.len(),
                            tail_bytes: norm.tail_bytes,
                            bodies,
                        });
                    }
                }
            }
            None
        })
        .collect();

    if found.len() > cfg.max_candidates {
        bail!(
            "too many RC4 framing candidates ({} > {}); narrow search bounds",
            found.len(),
            cfg.max_candidates
        );
    }
    found.sort_by_key(|c| c.cursor);
    Ok(found)
}

/// Full offline late-attach RC4 alignment with strict `proto2` schema validation and
/// exact round-trip reversal proof.
pub fn align_late_state(
    snapshot: &Rc4State,
    cipher: &[u8],
    cfg: &AlignConfig,
    schema: &GateClientSchema,
) -> Result<AlignmentResult> {
    let candidates = find_framing_candidates(snapshot, cipher, cfg)?;
    let framing_candidates = candidates.len();

    let mut valid_answers = Vec::new();
    for cand in candidates {
        let refs: Vec<&[u8]> = cand.bodies.iter().map(|b| b.as_slice()).collect();
        let ver = schema.verify_rpc_bodies(&refs, cfg.min_records);
        if ver.valid {
            valid_answers.push(cand);
        }
    }

    let validated_candidates = valid_answers.len();
    if validated_candidates != 1 {
        return Ok(AlignmentResult {
            unique: false,
            state_at_start: None,
            cursor: None,
            discarded_prefix_bytes: None,
            framing_candidates,
            validated_candidates,
            round_trip_verified: false,
        });
    }

    let answer = valid_answers.pop().unwrap();
    let mut state_at_start = snapshot.clone();
    state_at_start.rewind(answer.cursor);
    let mut round = state_at_start.clone();
    round.advance(answer.cursor);
    if round != *snapshot {
        bail!("RC4 state reversal roundtrip verification failed");
    }

    Ok(AlignmentResult {
        unique: true,
        state_at_start: Some(state_at_start),
        cursor: Some(answer.cursor),
        discarded_prefix_bytes: Some(answer.discarded_prefix_bytes),
        framing_candidates,
        validated_candidates: 1,
        round_trip_verified: true,
    })
}
