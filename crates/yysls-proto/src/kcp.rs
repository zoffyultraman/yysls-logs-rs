//! Passive KCP segment projection & UU accelerator `uu-ipv4` relay unwrapper.
//!
//! Faithful Rust port of `resources/modules/acquisition/kcp-stream.cjs`.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;

pub const IKCP_CMD_PUSH: u8 = 81;
pub const IKCP_CMD_ACK: u8 = 82;
pub const IKCP_CMD_WASK: u8 = 83;
pub const IKCP_CMD_WINS: u8 = 84;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KcpEnvelope {
    Direct,
    UuIpv4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteEndpoint {
    pub address: Ipv4Addr,
    pub port: u16,
}

#[derive(Debug, Clone)]
pub struct UnwrappedDatagram<'a> {
    pub body: &'a [u8],
    pub endpoint: Option<RemoteEndpoint>,
    pub envelope: KcpEnvelope,
}

pub fn unwrap_datagram<'a>(
    bytes: &'a [u8],
    remote: Option<RemoteEndpoint>,
    envelope: Option<KcpEnvelope>,
) -> Result<UnwrappedDatagram<'a>> {
    let is_uu = match envelope {
        Some(KcpEnvelope::UuIpv4) => true,
        Some(KcpEnvelope::Direct) => false,
        None => {
            if bytes.len() >= 34
                && u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == 0
            {
                if matches!(
                    bytes[4],
                    IKCP_CMD_PUSH | IKCP_CMD_ACK | IKCP_CMD_WASK | IKCP_CMD_WINS
                ) {
                    parse_segments(bytes).is_err() && parse_segments(&bytes[10..]).is_ok()
                } else {
                    true
                }
            } else {
                false
            }
        }
    };

    if is_uu {
        if bytes.len() < 34 || u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) != 0 {
            bail!("invalid KCP uu-ipv4 relay header");
        }
        let endpoint = RemoteEndpoint {
            address: Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]),
            port: u16::from_be_bytes([bytes[8], bytes[9]]),
        };
        if let Some(exp) = remote {
            if endpoint != exp {
                bail!(
                    "KCP relay endpoint changed: expected {}:{}, got {}:{}",
                    exp.address,
                    exp.port,
                    endpoint.address,
                    endpoint.port
                );
            }
        }
        Ok(UnwrappedDatagram {
            body: &bytes[10..],
            endpoint: Some(endpoint),
            envelope: KcpEnvelope::UuIpv4,
        })
    } else {
        Ok(UnwrappedDatagram {
            body: bytes,
            endpoint: None,
            envelope: KcpEnvelope::Direct,
        })
    }
}

#[derive(Debug, Clone)]
pub struct KcpSegment {
    pub conversation: u32,
    pub command: u8,
    pub fragment: u8,
    pub sequence: u32,
    pub data: Vec<u8>,
}

pub fn parse_segments(bytes: &[u8]) -> Result<Vec<KcpSegment>> {
    let mut rows = Vec::new();
    let mut pos = 0usize;
    let mut conversation: Option<u32> = None;

    while pos < bytes.len() {
        if pos + 24 > bytes.len() {
            bail!("truncated KCP header at {pos}");
        }
        let conv = u32::from_le_bytes(bytes[pos..pos + 4].try_into()?);
        let cmd = bytes[pos + 4];
        let frag = bytes[pos + 5];
        let sn = u32::from_le_bytes(bytes[pos + 12..pos + 16].try_into()?);
        let len = u32::from_le_bytes(bytes[pos + 20..pos + 24].try_into()?) as usize;

        if !matches!(
            cmd,
            IKCP_CMD_PUSH | IKCP_CMD_ACK | IKCP_CMD_WASK | IKCP_CMD_WINS
        ) || pos + 24 + len > bytes.len()
            || (cmd != IKCP_CMD_PUSH && len != 0)
        {
            bail!("invalid KCP segment cmd={cmd} len={len} at {pos}");
        }
        if let Some(prev) = conversation {
            if prev != conv {
                bail!("mixed KCP conversations in datagram ({prev} vs {conv})");
            }
        }
        conversation = Some(conv);
        rows.push(KcpSegment {
            conversation: conv,
            command: cmd,
            fragment: frag,
            sequence: sn,
            data: bytes[pos + 24..pos + 24 + len].to_vec(),
        });
        pos += 24 + len;
    }

    if rows.is_empty() {
        bail!("empty KCP datagram");
    }
    Ok(rows)
}

#[inline]
pub fn unwrap_sn(sn: u32, reference: i64) -> i64 {
    let ref_u32 = (reference as u64 & 0xffff_ffff) as u32;
    reference + (sn.wrapping_sub(ref_u32) as i32) as i64
}

#[derive(Debug, Clone)]
pub struct KcpChunk {
    pub data: Vec<u8>,
    pub offset: u64,
    pub observed_at_ms: i64,
    pub frame: u64,
}

struct PendingEntry {
    data: Vec<u8>,
    observed_at_ms: i64,
    frame: u64,
}

pub struct KcpStream {
    conversation: u32,
    next: i64,
    gap_ms: i64,
    pending: BTreeMap<i64, PendingEntry>,
    pending_bytes: usize,
    history: BTreeMap<i64, Vec<u8>>,
    history_order: VecDeque<i64>,
    history_bytes: usize,
    pub offset: u64,
    gap_since: Option<i64>,
}

impl KcpStream {
    pub fn new(conversation: u32, first_sequence: u32, gap_ms: i64) -> Self {
        Self {
            conversation,
            next: first_sequence as i64,
            gap_ms,
            pending: BTreeMap::new(),
            pending_bytes: 0,
            history: BTreeMap::new(),
            history_order: VecDeque::new(),
            history_bytes: 0,
            offset: 0,
            gap_since: None,
        }
    }

    pub fn push(
        &mut self,
        seg: KcpSegment,
        observed_at_ms: i64,
        frame: u64,
        now_ms: i64,
    ) -> Result<Vec<KcpChunk>> {
        if seg.conversation != self.conversation {
            bail!(
                "KCP conversation changed ({} -> {})",
                self.conversation,
                seg.conversation
            );
        }
        if seg.command != IKCP_CMD_PUSH {
            return Ok(Vec::new());
        }

        let seq = unwrap_sn(seg.sequence, self.next);
        if seq < self.next {
            match self.history.get(&seq) {
                Some(old) if old == &seg.data => return Ok(Vec::new()),
                _ => bail!("conflicting or unverifiable KCP retransmission at sn={seq}"),
            }
        }
        if let Some(old) = self.pending.get(&seq) {
            if old.data != seg.data {
                bail!("conflicting KCP overlap at sn={seq}");
            }
            return Ok(Vec::new());
        }

        self.pending_bytes += seg.data.len();
        self.pending.insert(
            seq,
            PendingEntry {
                data: seg.data,
                observed_at_ms,
                frame,
            },
        );
        if self.pending_bytes > 4 * 1024 * 1024 || self.pending.len() > 65_536 {
            bail!("KCP pending buffer exceeds 4 MiB / 65536 segments limit");
        }

        let mut emitted = Vec::new();
        while let Some(item) = self.pending.remove(&self.next) {
            self.pending_bytes -= item.data.len();
            self.history_bytes += item.data.len();
            self.history.insert(self.next, item.data.clone());
            self.history_order.push_back(self.next);
            self.next += 1;

            while self.history_bytes > 4 * 1024 * 1024 || self.history.len() > 65_536 {
                if let Some(oldest) = self.history_order.pop_front() {
                    if let Some(removed) = self.history.remove(&oldest) {
                        self.history_bytes -= removed.len();
                    }
                }
            }

            let off = self.offset;
            self.offset += item.data.len() as u64;
            emitted.push(KcpChunk {
                data: item.data,
                offset: off,
                observed_at_ms: item.observed_at_ms,
                frame: item.frame,
            });
        }

        self.gap_since = if self.pending.is_empty() {
            None
        } else if !emitted.is_empty() {
            Some(now_ms)
        } else {
            Some(self.gap_since.unwrap_or(now_ms))
        };

        Ok(emitted)
    }

    pub fn tick(&self, now_ms: i64) -> Result<()> {
        if let Some(since) = self.gap_since {
            if now_ms - since >= self.gap_ms {
                bail!("unresolved KCP gap ({} ms); continuity invalid", now_ms - since);
            }
        }
        Ok(())
    }
}
