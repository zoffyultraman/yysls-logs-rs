//! Ordered TCP stream reassembly, overlap verification, RC4 decryption, and exact gap recovery.
//!
//! Faithful Rust port of `resources/modules/acquisition/ordered-cipher.cjs`.

use crate::rc4::Rc4State;
use anyhow::{Result, bail};

#[derive(Debug, Clone)]
pub struct TcpPacket {
    pub seq: u64,
    pub data: Vec<u8>,
    pub observed_at_ms: i64,
    pub frame: u64,
}

#[derive(Debug, Clone)]
pub struct DecryptedChunk {
    pub plain: Vec<u8>,
    pub seq: u64,
    pub end_seq: u64,
    pub observed_at_ms: i64,
    pub frame: u64,
}

#[derive(Debug, Clone)]
pub struct TcpGapEvent {
    pub from_seq: u64,
    pub to_seq: u64,
    pub bytes: u64,
    pub waited_ms: i64,
    pub resume_frame: u64,
    pub resume_observed_at_ms: i64,
}

#[derive(Debug, Clone, Copy)]
struct SkippedRange {
    from: u64,
    to: u64,
}

pub struct OrderedCipher {
    rc4: Rc4State,
    origin: u64,
    next: Option<u64>,
    base: u64,
    pending: Vec<TcpPacket>,
    pending_bytes: usize,
    history: Vec<u8>,
    gap_recovery: bool,
    gap_ms: i64,
    gap_pending_bytes: usize,
    max_skip: u64,
    gap_since: Option<i64>,
    skipped_ranges: Vec<SkippedRange>,
    pub overlaps: u64,
    pub gap_count: u64,
    pub gap_bytes: u64,
    pub late_bytes: u64,
    pub unverified_duplicate_bytes: u64,
}

impl OrderedCipher {
    pub fn new(state: Rc4State, origin: u64, gap_recovery: bool) -> Result<Self> {
        state.validate()?;
        Ok(Self {
            rc4: state,
            origin,
            next: None,
            base: origin,
            pending: Vec::new(),
            pending_bytes: 0,
            history: Vec::new(),
            gap_recovery,
            gap_ms: 3000,
            gap_pending_bytes: 1024 * 1024,
            max_skip: 128 * 1024 * 1024,
            gap_since: None,
            skipped_ranges: Vec::new(),
            overlaps: 0,
            gap_count: 0,
            gap_bytes: 0,
            late_bytes: 0,
            unverified_duplicate_bytes: 0,
        })
    }

    pub fn push(
        &mut self,
        mut packet: TcpPacket,
        now_ms: i64,
    ) -> Result<(Vec<DecryptedChunk>, Vec<TcpGapEvent>)> {
        if let Some(next) = self.next {
            let mut seq = packet.seq as i128;
            let next_i = next as i128;
            while seq < next_i - 0x8000_0000i128 {
                seq += 0x1_0000_0000i128;
            }
            while seq > next_i + 0x8000_0000i128 {
                seq -= 0x1_0000_0000i128;
            }
            if seq < 0 {
                bail!("wrapped TCP sequence became negative");
            }
            packet.seq = seq as u64;
        }
        if packet.seq < self.origin {
            bail!(
                "TCP sequence {} precedes session cipher origin {}",
                packet.seq,
                self.origin
            );
        }

        self.pending_bytes += packet.data.len();
        self.pending.push(packet);

        let mut chunks = Vec::new();
        let mut gaps = Vec::new();
        if self.gap_recovery && self.next.is_some() && self.pending_bytes > self.gap_pending_bytes {
            self.drain_into(now_ms, &mut chunks)?;
            if self.pending_bytes > self.gap_pending_bytes {
                self.recover_into(now_ms, &mut chunks, &mut gaps)?;
            }
        }
        if self.pending_bytes > 4 * 1024 * 1024 {
            bail!("TCP pending buffer exceeds 4 MiB");
        }
        Ok((chunks, gaps))
    }

    pub fn start(&mut self, now_ms: i64) -> Result<Vec<DecryptedChunk>> {
        if self.next.is_some() || self.pending.is_empty() {
            return Ok(Vec::new());
        }
        self.pending.sort_by_key(|p| p.seq);
        let first = self.pending[0].seq;
        self.next = Some(first);
        self.base = first;
        let skip = first - self.origin;
        if skip > self.max_skip {
            bail!("session sequence distance {skip} exceeds configured RC4 seek budget");
        }
        self.rc4.advance(skip as usize);
        let mut chunks = Vec::new();
        self.drain_into(now_ms, &mut chunks)?;
        Ok(chunks)
    }

    pub fn drain(&mut self, now_ms: i64) -> Result<Vec<DecryptedChunk>> {
        let mut chunks = Vec::new();
        self.drain_into(now_ms, &mut chunks)?;
        Ok(chunks)
    }

    pub fn tick(&mut self, now_ms: i64) -> Result<(Vec<DecryptedChunk>, Vec<TcpGapEvent>)> {
        let mut chunks = Vec::new();
        let mut gaps = Vec::new();
        self.drain_into(now_ms, &mut chunks)?;
        if let Some(since) = self.gap_since {
            if now_ms - since >= self.gap_ms {
                self.recover_into(now_ms, &mut chunks, &mut gaps)?;
            }
        }
        Ok((chunks, gaps))
    }

    pub fn finish(&mut self, now_ms: i64) -> Result<(Vec<DecryptedChunk>, Vec<TcpGapEvent>)> {
        let mut chunks = Vec::new();
        let mut gaps = Vec::new();
        self.drain_into(now_ms, &mut chunks)?;
        while !self.pending.is_empty() {
            if !self.recover_into(now_ms, &mut chunks, &mut gaps)? {
                break;
            }
        }
        Ok((chunks, gaps))
    }

    fn drain_into(&mut self, now_ms: i64, out: &mut Vec<DecryptedChunk>) -> Result<()> {
        let Some(mut next) = self.next else {
            return Ok(());
        };
        self.pending.sort_by_key(|p| p.seq);

        while !self.pending.is_empty() {
            if self.pending[0].seq > next {
                self.gap_since.get_or_insert(now_ms);
                self.next = Some(next);
                return Ok(());
            }
            let mut p = self.pending.remove(0);
            self.pending_bytes -= p.data.len();

            if p.seq < self.base && self.gap_recovery {
                match self.drop_late(p) {
                    Some(rest) => p = rest,
                    None => continue,
                }
            }

            let overlap = (p.data.len() as u64).min(next.saturating_sub(p.seq)) as usize;
            if overlap > 0 {
                if p.seq < self.base {
                    bail!("late TCP packet before initialized capture start");
                }
                let start_off = (p.seq - self.base) as usize;
                let end_off = start_off + overlap;
                if end_off > self.history.len() || self.history[start_off..end_off] != p.data[..overlap] {
                    bail!("conflicting or unverifiable TCP retransmission at seq {}", p.seq);
                }
                self.overlaps += overlap as u64;
            }

            let add = &p.data[overlap..];
            if add.is_empty() {
                continue;
            }
            let start_seq = next;
            self.history.extend_from_slice(add);
            next += add.len() as u64;
            if self.history.len() > 1024 * 1024 {
                let trim = self.history.len() - 1024 * 1024;
                self.history.drain(..trim);
                self.base += trim as u64;
            }

            let plain = self.rc4.crypt(add);
            out.push(DecryptedChunk {
                plain,
                seq: start_seq,
                end_seq: next,
                observed_at_ms: p.observed_at_ms,
                frame: p.frame,
            });
            self.gap_since = None;
        }

        self.next = Some(next);
        Ok(())
    }

    fn drop_late(&mut self, mut p: TcpPacket) -> Option<TcpPacket> {
        loop {
            let skipped = self
                .skipped_ranges
                .iter()
                .find(|r| p.seq >= r.from && p.seq < r.to)
                .copied();
            let until = skipped.map(|r| r.to).unwrap_or(self.base);
            let late = (p.data.len() as u64).min(until.saturating_sub(p.seq)) as usize;
            if skipped.is_some() {
                self.late_bytes += late as u64;
            } else {
                self.unverified_duplicate_bytes += late as u64;
            }
            if late >= p.data.len() {
                return None;
            }
            p.seq = until;
            p.data.drain(..late);
            if p.seq >= self.base {
                return Some(p);
            }
        }
    }

    fn recover_into(
        &mut self,
        now_ms: i64,
        chunks: &mut Vec<DecryptedChunk>,
        gaps: &mut Vec<TcpGapEvent>,
    ) -> Result<bool> {
        if !self.gap_recovery {
            bail!("unresolved TCP gap; continuity invalid");
        }
        self.pending.sort_by_key(|p| p.seq);
        let Some(next) = self.next else {
            return Ok(false);
        };
        let Some(first) = self.pending.first() else {
            return Ok(false);
        };
        if first.seq <= next {
            return Ok(false);
        }
        let target_seq = first.seq;
        let resume_frame = first.frame;
        let resume_obs = first.observed_at_ms;
        let bytes = target_seq - next;
        if bytes > self.max_skip {
            bail!("TCP gap {bytes} bytes exceeds configured RC4 seek budget");
        }
        self.rc4.advance(bytes as usize);
        let waited_ms = self.gap_since.map(|s| now_ms - s).unwrap_or(0);
        self.skipped_ranges.push(SkippedRange {
            from: next,
            to: target_seq,
        });
        if self.skipped_ranges.len() > 64 {
            self.skipped_ranges.remove(0);
        }
        self.next = Some(target_seq);
        self.base = target_seq;
        self.history.clear();
        self.gap_since = None;
        self.gap_count += 1;
        self.gap_bytes += bytes;
        gaps.push(TcpGapEvent {
            from_seq: next,
            to_seq: target_seq,
            bytes,
            waited_ms,
            resume_frame,
            resume_observed_at_ms: resume_obs,
        });
        self.drain_into(now_ms, chunks)?;
        Ok(true)
    }
}
