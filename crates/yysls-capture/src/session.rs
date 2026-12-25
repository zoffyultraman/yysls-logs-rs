//! Unified in-memory capture session orchestrator:
//! 1. Discovers `yysls.exe` + TCP/UDP sockets + Npcap adapter routes (`yysls-memory`)
//! 2. Resolves built-in or Ed25519-signed remote `ClientBuildProfile`
//! 3. Runs continuous single-interface `LiveCaptureHandle` from initialization through live decode
//!    with zero disk-journal handoff overhead and zero dropped early AOI/roster packets
//! 4. Aligns midstream RC4 state via Rayon parallel search + `proto2` schema proof
//! 5. Streams live `DecodedRpcOutput` events straight to subscribers (GPUI overlays & ledgers).

use crate::l2_l4::{CapturedTcpPacket, CapturedUdpPacket, ParsedL4Packet};
use crate::npcap_live::{CaptureEvent, LiveCaptureHandle};
use crate::probe::probe_npcap;
use anyhow::{Result, bail};
use chrono::Utc;
use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use yysls_memory::auto_adapt::{
    AutoAdaptOutcome, auto_adapt_process_win32, load_cached_adapted_profile,
    remove_cached_adapted_profile, save_cached_adapted_profile,
};
use yysls_memory::candidates::{
    CandidateSelector, ConnectionCandidate, RoutingHint, build_candidates, still_bound,
};
use yysls_memory::decoder_profiles::{
    ClientBuildCatalog, ClientBuildProfile, ProfileResolver, RemoteResolveOutcome,
};
use yysls_memory::discover::{DiscoveredGame, DiscoveryStatus, discover_game};
use yysls_memory::fingerprint::{
    GameDataProfile, assert_same_game_data, read_game_data_profile, sha256_file,
};
use yysls_memory::runtime_schema::{RuntimeSchemaOutcome, try_extract_runtime_schema_win32};
use yysls_memory::state_reader::{Rc4SnapshotResult, StateReadFailure, TransportProtocol};
use yysls_proto::descriptor::GateClientSchema;
use yysls_proto::framing::{BlockStream, EmittedBlock, FragmentMeta};
use yysls_proto::kcp::{
    IKCP_CMD_PUSH, KcpChunk, KcpEnvelope, KcpSegment, KcpStream, RemoteEndpoint, parse_segments,
    unwrap_datagram, unwrap_sn,
};
use yysls_proto::rc4::{AlignConfig, AlignmentResult, Rc4State, align_late_state};
use yysls_proto::schema_dict::{DecoderProof, SchemaDictionary, SchemaSource};
use yysls_proto::streams::{DecodedRpcOutput, ProtoDecoderWorker};
use yysls_proto::tcp::{DecryptedChunk, OrderedCipher, TcpGapEvent, TcpPacket};

const MAX_INIT_BUFFER_BYTES: usize = 32 * 1024 * 1024;
const PRE_SNAPSHOT_WAIT: Duration = Duration::from_secs(6);
const POST_SNAPSHOT_WAIT_TCP: Duration = Duration::from_secs(12);
const POST_SNAPSHOT_WAIT_KCP: Duration = Duration::from_secs(6);
const GAP_TIMEOUT_MS: i64 = 3_000;
pub(crate) const MAX_KCP_PREBUFFER_BYTES: usize = (4 * 1024 * 1024) - (64 * 1024);
pub(crate) const MAX_KCP_PREBUFFER_SEGS: usize = 65_536 - 64;
pub(crate) const UNAVAILABLE_DIAG_COOLDOWN: Duration = Duration::from_secs(5 * 60);
pub(crate) const RUNTIME_SCHEMA_RETRY_BACKOFF: Duration = Duration::from_secs(5 * 60);

/// Single monotonic millisecond clock shared across TCP/KCP gap timers (`push`/`drain`/`tick`
/// and KCP `future_runs`) so QPC-derived Npcap `observed_at_ms` drift or wall-clock steps
/// cannot trigger premature gap timeouts or stall recovery.
pub(crate) fn gap_clock_now_ms() -> i64 {
    static EPOCH: OnceLock<(Instant, i64)> = OnceLock::new();
    let (start, base_utc_ms) =
        *EPOCH.get_or_init(|| (Instant::now(), Utc::now().timestamp_millis()));
    let elapsed_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
    base_utc_ms.saturating_add(elapsed_ms)
}

#[derive(Debug, Clone)]
pub enum CaptureStatusKind {
    WaitingGame,
    WaitingCharacter,
    WaitingProfileAdaptation,
    Initializing,
    LiveReady,
    Recovering,
    Stopped,
    Error,
}

#[derive(Debug, Clone)]
pub struct CaptureStatusUpdate {
    pub kind: CaptureStatusKind,
    pub message: String,
    pub detail: String,
    pub at_utc: String,
    pub pid: Option<u32>,
    pub transport: Option<TransportProtocol>,
    pub interface: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LiveSessionMetadata {
    pub session_id: String,
    pub pid: u32,
    pub client_build_sha256: String,
    pub game_data: GameDataProfile,
    pub transport: TransportProtocol,
    pub capture_interface: String,
    pub schema_preset: usize,
    pub schema_profile_id: String,
    pub schema_sha256: String,
    pub schema_source: SchemaSource,
    pub decoder_proof: Option<DecoderProof>,
}

#[derive(Debug, Clone)]
pub enum CaptureServiceEvent {
    Status(CaptureStatusUpdate),
    SessionStarted(LiveSessionMetadata),
    Decoded {
        ordinal: u64,
        observed_at_ms: i64,
        observed_at_utc: String,
        output: DecodedRpcOutput,
    },
    TransportGap {
        bytes: u64,
        observed_at_ms: i64,
    },
    SessionEnded {
        reason: String,
    },
    Diagnostic {
        level: &'static str,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SchemaCacheKey {
    pub pid: u32,
    pub process_start_filetime: u64,
    pub image_sha256: String,
    pub manifest_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedResolvedSchema {
    pub key: SchemaCacheKey,
    pub dict: SchemaDictionary,
    pub decoder_proof: Option<DecoderProof>,
    pub remote_profile: Option<ClientBuildProfile>,
}

impl CachedResolvedSchema {
    pub(crate) fn matches_key(&self, key: &SchemaCacheKey) -> bool {
        self.key == *key
    }

    pub(crate) fn reusable_for_source(
        &self,
        key: &SchemaCacheKey,
        source: SchemaSource,
    ) -> Option<(SchemaDictionary, Option<DecoderProof>)> {
        if self.matches_key(key) && self.dict.source == source {
            Some((
                self.dict.clone(),
                sanitize_decoder_proof(self.dict.source, self.decoder_proof.clone()),
            ))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RuntimeSchemaBackoff {
    key: Option<SchemaCacheKey>,
    consecutive_unavailable: u32,
    next_scan_at: Option<Instant>,
    last_diag_at: Option<Instant>,
}

impl RuntimeSchemaBackoff {
    pub(crate) fn reset(&mut self) {
        self.key = None;
        self.consecutive_unavailable = 0;
        self.next_scan_at = None;
        self.last_diag_at = None;
    }

    pub(crate) fn sync_key(&mut self, key: &SchemaCacheKey) {
        if self.key.as_ref() != Some(key) {
            self.reset();
        }
    }

    pub(crate) fn is_scan_backed_off(&self, key: &SchemaCacheKey, now: Instant) -> bool {
        self.key.as_ref() == Some(key) && self.next_scan_at.is_some_and(|until| now < until)
    }

    /// Record a Tier 5 `Unavailable` outcome at `now`:
    /// - Allows 1 quick retry on the next 20s tick (catches brief post-login race), then backs
    ///   off further live-memory scans for `RUNTIME_SCHEMA_RETRY_BACKOFF` (5 minutes).
    /// - Returns `true` iff a `Diagnostic` log should be emitted, strictly rate-limited by
    ///   `(SchemaCacheKey, Instant)` over `UNAVAILABLE_DIAG_COOLDOWN` (never comparing volatile
    ///   reason text such as `{elapsed_ms}`).
    pub(crate) fn record_unavailable(&mut self, key: &SchemaCacheKey, now: Instant) -> bool {
        if self.key.as_ref() != Some(key) {
            self.reset();
            self.key = Some(key.clone());
        }
        self.consecutive_unavailable = self.consecutive_unavailable.saturating_add(1);
        if self.consecutive_unavailable >= 2 {
            self.next_scan_at = Some(now + RUNTIME_SCHEMA_RETRY_BACKOFF);
        } else {
            self.next_scan_at = None;
        }
        let should_log = match self.last_diag_at {
            Some(prev_at) => now.saturating_duration_since(prev_at) >= UNAVAILABLE_DIAG_COOLDOWN,
            None => true,
        };
        if should_log {
            self.last_diag_at = Some(now);
        }
        should_log
    }
}

/// Pure-logic TCP initialization stream assembler + RC4 late-state aligner (unit-testable offline!).
pub struct AlignedTcpHandoff {
    pub alignment: AlignmentResult,
    pub origin_seq: u64,
    pub cipher: OrderedCipher,
    pub block_stream: BlockStream,
    pub init_blocks: Vec<EmittedBlock>,
    pub remaining_packets: Vec<CapturedTcpPacket>,
}

fn replay_tcp_init_stream(
    origin_state: Rc4State,
    origin: u64,
    ordered_group: &[(u64, &CapturedTcpPacket)],
    initial_skip: usize,
    now_ms: i64,
) -> Result<(OrderedCipher, BlockStream, Vec<EmittedBlock>)> {
    let mut cipher = OrderedCipher::new(origin_state, origin, true)?;
    let mut bs = BlockStream::new();
    let mut init_blocks = Vec::new();
    let mut remaining_skip = initial_skip;
    let mut started = false;
    // Feed every packet already captured incrementally so >4 MiB init buffers never trip
    // OrderedCipher's 4 MiB pending cap or BlockStream's 16 MiB cap, while collecting all
    // early RPC blocks and bringing OrderedCipher & BlockStream to the live frontier.
    for &(seq, p) in ordered_group {
        let (mut chunks, _gaps) = cipher.push(
            TcpPacket {
                seq,
                data: p.payload.clone(),
                observed_at_ms: p.observed_at_ms,
                frame: p.frame,
            },
            now_ms,
        )?;
        if !started {
            started = true;
            chunks.extend(cipher.start(now_ms)?);
        } else {
            chunks.extend(cipher.drain(now_ms)?);
        }
        for ch in chunks {
            let skip = remaining_skip.min(ch.plain.len());
            remaining_skip -= skip;
            let slice = &ch.plain[skip..];
            if !slice.is_empty() {
                let (blocks, _) = bs.push(
                    slice,
                    FragmentMeta {
                        seq: ch.seq + skip as u64,
                        observed_at_ms: ch.observed_at_ms,
                        frame: ch.frame,
                    },
                )?;
                init_blocks.extend(blocks);
            }
        }
    }
    Ok((cipher, bs, init_blocks))
}

pub fn align_tcp_init_buffer(
    packets: &[CapturedTcpPacket],
    snapshot: &Rc4SnapshotResult,
    schema: &GateClientSchema,
) -> Result<AlignedTcpHandoff> {
    let mut payload_pkts: Vec<&CapturedTcpPacket> =
        packets.iter().filter(|p| !p.payload.is_empty()).collect();
    if payload_pkts.is_empty() {
        bail!("candidate-no-data: 候选 TCP 连接没有收到有效载荷");
    }

    // Group by 4-tuple and attempt alignment on each contiguous group
    let mut groups: BTreeMap<_, Vec<&CapturedTcpPacket>> = BTreeMap::new();
    for p in payload_pkts.drain(..) {
        groups
            .entry((p.src_ip, p.src_port, p.dst_ip, p.dst_port))
            .or_default()
            .push(p);
    }

    for (_, group) in groups {
        let ref_raw = group
            .iter()
            .min_by_key(|p| (p.observed_at_ms, p.frame))
            .unwrap()
            .seq_raw;
        let mut rel_group: Vec<(i64, &CapturedTcpPacket)> = group
            .into_iter()
            .map(|p| ((p.seq_raw.wrapping_sub(ref_raw) as i32) as i64, p))
            .collect();
        rel_group.sort_by_key(|(rel, p)| (*rel, p.observed_at_ms, p.frame));
        let min_rel = rel_group[0].0;
        let origin = rel_group[0].1.seq_raw as u64;
        let ordered_group: Vec<(u64, &CapturedTcpPacket)> = rel_group
            .into_iter()
            .map(|(rel, p)| (origin + (rel - min_rel) as u64, p))
            .collect();

        struct TcpContiguousRun<'a> {
            origin: u64,
            end: u64,
            packets: Vec<(u64, &'a CapturedTcpPacket)>,
            cipher_bytes: Vec<u8>,
            row_ends: Vec<(i64, usize)>,
        }

        // Partition into contiguous byte-sequence runs (mirroring `align_kcp_init_buffer`)
        // so an isolated out-of-order segment across the init cutoff or a late post-snapshot
        // gap does not abort alignment and rotate off the live game flow.
        let mut runs: Vec<TcpContiguousRun<'_>> = Vec::new();
        let mut conflict = false;
        for &(seq, p) in &ordered_group {
            if let Some(last) = runs.last_mut() {
                if seq <= last.end {
                    let overlap = (last.end - seq).min(p.payload.len() as u64) as usize;
                    let start_off = (seq - last.origin) as usize;
                    if overlap > 0
                        && last.cipher_bytes.get(start_off..start_off + overlap)
                            != Some(&p.payload[..overlap])
                    {
                        conflict = true;
                        break;
                    }
                    let added = p.payload.len() - overlap;
                    if added > 0 {
                        last.cipher_bytes.extend_from_slice(&p.payload[overlap..]);
                        last.end += added as u64;
                        last.row_ends.push((p.observed_at_ms, last.cipher_bytes.len()));
                        last.packets.push((seq, p));
                    }
                    continue;
                }
            }
            runs.push(TcpContiguousRun {
                origin: seq,
                end: seq + p.payload.len() as u64,
                packets: vec![(seq, p)],
                cipher_bytes: p.payload.clone(),
                row_ends: vec![(p.observed_at_ms, p.payload.len())],
            });
        }
        if conflict || runs.is_empty() {
            continue;
        }

        let snap_ms = snapshot.snapshot_at_ms;
        // Try contiguous runs covering `snapshot_at_ms` first, preferring most bytes / packets.
        let mut run_order: Vec<usize> = (0..runs.len())
            .filter(|&i| runs[i].cipher_bytes.len() >= 64)
            .collect();
        run_order.sort_by_key(|&i| {
            let run = &runs[i];
            let t_min = run
                .packets
                .iter()
                .map(|(_, p)| p.observed_at_ms)
                .min()
                .unwrap_or(0);
            let t_max = run
                .packets
                .iter()
                .map(|(_, p)| p.observed_at_ms)
                .max()
                .unwrap_or(0);
            let covers_snap = t_min <= snap_ms + 3_500 && t_max >= snap_ms - 3_500;
            std::cmp::Reverse((covers_snap, run.cipher_bytes.len(), run.packets.len()))
        });

        for run_idx in run_order {
            let run = &runs[run_idx];
            let (found, _f_cands, _v_cands, _err_opt) = try_align_windowed(
                &snapshot.rc4_state,
                &run.cipher_bytes,
                &run.row_ends,
                snap_ms,
                schema,
            );
            let Some((mut aligned, win_start)) = found else {
                continue;
            };
            let Some(mut origin_state) = aligned.state_at_start.clone() else {
                continue;
            };
            if win_start > 0 {
                origin_state.rewind(win_start);
                aligned.state_at_start = Some(origin_state.clone());
            }
            let run_origin = run.packets[0].1.seq_raw as u64;
            let known_boundary = win_start + aligned.discarded_prefix_bytes.unwrap_or(0);
            let gap_now_ms = gap_clock_now_ms();
            let (mut cipher, bs, init_blocks) = if win_start > 0 {
                let expected_boundary_seq = run_origin + known_boundary as u64;
                match replay_tcp_init_stream(
                    origin_state.clone(),
                    run_origin,
                    &run.packets,
                    0,
                    gap_now_ms,
                ) {
                    Ok((cipher, bs, blks))
                        if blks
                            .iter()
                            .any(|b| b.wire_sequence == expected_boundary_seq) =>
                    {
                        aligned.discarded_prefix_bytes = Some(bs.skipped);
                        (cipher, bs, blks)
                    }
                    _ => {
                        aligned.discarded_prefix_bytes = Some(known_boundary);
                        replay_tcp_init_stream(
                            origin_state,
                            run_origin,
                            &run.packets,
                            known_boundary,
                            gap_now_ms,
                        )?
                    }
                }
            } else {
                replay_tcp_init_stream(
                    origin_state,
                    run_origin,
                    &run.packets,
                    known_boundary,
                    gap_now_ms,
                )?
            };

            // Pre-buffer trailing out-of-order `future_runs` segments into `cipher` using the
            // unified gap clock right at handoff (capped at OrderedCipher's 1 MiB pending
            // threshold so no gap recovery fires silently here; any overflow is queued via
            // `remaining_packets` and processed through the live TCP gap/decode pipeline).
            let mut remaining_packets: Vec<CapturedTcpPacket> = Vec::new();
            if run_idx + 1 < runs.len() {
                const MAX_PREBUFFER_BYTES: usize = 1024 * 1024;
                let handoff_now_ms = gap_clock_now_ms();
                let mut prebuffered_bytes = 0usize;
                let mut overflow = false;
                for f_run in &runs[run_idx + 1..] {
                    for &(_seq, p) in &f_run.packets {
                        if !overflow
                            && prebuffered_bytes.saturating_add(p.payload.len())
                                <= MAX_PREBUFFER_BYTES
                            && cipher
                                .push(
                                    TcpPacket {
                                        seq: p.seq_raw as u64,
                                        data: p.payload.clone(),
                                        observed_at_ms: p.observed_at_ms,
                                        frame: p.frame,
                                    },
                                    handoff_now_ms,
                                )
                                .is_ok()
                        {
                            prebuffered_bytes += p.payload.len();
                            continue;
                        }
                        overflow = true;
                        remaining_packets.push((*p).clone());
                    }
                }
                if prebuffered_bytes > 0 {
                    let _ = cipher.drain(handoff_now_ms);
                }
            }

            return Ok(AlignedTcpHandoff {
                alignment: aligned,
                origin_seq: run_origin,
                cipher,
                block_stream: bs,
                init_blocks,
                remaining_packets,
            });
        }
    }

    bail!("candidate-protocol-mismatch: 当前候选 TCP 连接未通过唯一游戏协议校验")
}

/// Pure-logic KCP initialization stream assembler + RC4 late-state aligner (unit-testable offline!).
pub struct AlignedKcpHandoff {
    pub alignment: AlignmentResult,
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub conversation: u32,
    pub kcp_stream: KcpStream,
    pub rc4_state: Rc4State,
    pub block_stream: BlockStream,
    pub init_blocks: Vec<EmittedBlock>,
    pub remaining_segments: VecDeque<(i64, u64, KcpSegment)>,
}

impl AlignedKcpHandoff {
    /// Push a live KCP segment and, whenever `kcp_stream` drains in-order chunks, feed any
    /// deferred `remaining_segments` that exceeded the 4 MiB pending pre-buffer cap at handoff.
    pub fn push_live_segment(
        &mut self,
        seg: KcpSegment,
        observed_at_ms: i64,
        frame: u64,
        now_ms: i64,
    ) -> Result<Vec<KcpChunk>> {
        let mut chunks = self.kcp_stream.push(seg, observed_at_ms, frame, now_ms)?;
        if !chunks.is_empty() && !self.remaining_segments.is_empty() {
            let mut buffered_after_gap_bytes = 0usize;
            let mut buffered_after_gap_segs = 0usize;
            while let Some((_, _, rem_seg)) = self.remaining_segments.front() {
                let seg_len = rem_seg.data.len();
                if buffered_after_gap_bytes > 0
                    && (buffered_after_gap_bytes.saturating_add(seg_len)
                        > MAX_KCP_PREBUFFER_BYTES
                        || buffered_after_gap_segs + 1 > MAX_KCP_PREBUFFER_SEGS)
                {
                    break;
                }
                let (rem_ts, rem_frame, rem_seg) = self.remaining_segments.pop_front().unwrap();
                let more = self.kcp_stream.push(rem_seg, rem_ts, rem_frame, now_ms)?;
                if more.is_empty() {
                    buffered_after_gap_bytes = buffered_after_gap_bytes.saturating_add(seg_len);
                    buffered_after_gap_segs += 1;
                } else {
                    buffered_after_gap_bytes = 0;
                    buffered_after_gap_segs = 0;
                    chunks.extend(more);
                }
            }
        }
        Ok(chunks)
    }
}

fn replay_kcp_init_stream(
    origin_state: Rc4State,
    ordered: &[KcpChunk],
    initial_skip: usize,
) -> Result<(Rc4State, BlockStream, Vec<EmittedBlock>)> {
    let mut rc4 = origin_state;
    let mut bs = BlockStream::new();
    let mut init_blocks = Vec::new();
    let mut remaining_skip = initial_skip;
    // Decrypt and feed each ordered KCP chunk incrementally so >16 MiB init buffers never trip
    // BlockStream's STREAM_LIMIT_BYTES cap and every emitted block keeps its real packet timestamp.
    for ch in ordered {
        let plain = rc4.crypt(&ch.data);
        let skip = remaining_skip.min(plain.len());
        remaining_skip -= skip;
        let slice = &plain[skip..];
        if !slice.is_empty() {
            let (blocks, _) = bs.push(
                slice,
                FragmentMeta {
                    seq: ch.offset + skip as u64,
                    observed_at_ms: ch.observed_at_ms,
                    frame: ch.frame,
                },
            )?;
            init_blocks.extend(blocks);
        }
    }
    Ok((rc4, bs, init_blocks))
}

pub fn align_kcp_init_buffer(
    packets: &[CapturedUdpPacket],
    envelope: KcpEnvelope,
    remote: RemoteEndpoint,
    snapshot: &Rc4SnapshotResult,
    schema: &GateClientSchema,
) -> Result<AlignedKcpHandoff> {
    if packets.is_empty() {
        bail!("candidate-no-data: 候选 KCP 端口未收到任何 UDP 数据包");
    }

    type KcpRouteKey = (Ipv4Addr, u16, Ipv4Addr, u16, u32);
    let mut by_route: BTreeMap<KcpRouteKey, Vec<(i64, u64, KcpSegment)>> = BTreeMap::new();
    let mut unwrapped_pkts = 0usize;
    let mut push_segs_total = 0usize;

    for p in packets {
        let Ok(unwrapped) = unwrap_datagram(&p.payload, Some(remote), Some(envelope)) else {
            continue;
        };
        let Ok(segs) = parse_segments(unwrapped.body) else {
            continue;
        };
        unwrapped_pkts += 1;
        for seg in segs {
            // Only PUSH (81) segments carry server-to-client stream bytes and server sequence numbers.
            // ACK (82) carries client sequence numbers and WASK/WINS (83/84) carry sn=0 — including
            // them in `first_sn` breaks KcpStream assembly completely!
            if seg.command != IKCP_CMD_PUSH {
                continue;
            }
            push_segs_total += 1;
            by_route
                .entry((p.src_ip, p.src_port, p.dst_ip, p.dst_port, seg.conversation))
                .or_default()
                .push((p.observed_at_ms, p.frame, seg));
        }
    }

    let snap_ms = snapshot.snapshot_at_ms;
    let mut matches: Vec<AlignedKcpHandoff> = Vec::new();
    let mut best_ordered = 0usize;
    let mut best_cipher_bytes = 0usize;
    let mut best_framing_cands = 0usize;
    let mut best_valid_cands = 0usize;
    let mut last_align_err: Option<String> = None;

    for ((src_ip, src_port, dst_ip, dst_port, conv), pushes) in by_route {
        if pushes.is_empty() {
            continue;
        }
        // Unwrap 32-bit KCP sequence numbers relative to the first observed PUSH segment,
        // sort ascending, and deduplicate identical retransmissions (1:1 with `kcp-stream.cjs`).
        let ref_sn = pushes[0].2.sequence as i64;
        let mut unique_by_sn: BTreeMap<i64, (i64, u64, KcpSegment)> = BTreeMap::new();
        let mut conflict = false;
        for (ts, frame, seg) in pushes {
            let sn = unwrap_sn(seg.sequence, ref_sn);
            if let Some((_, _, old)) = unique_by_sn.get(&sn) {
                if old.data != seg.data {
                    conflict = true;
                    break;
                }
            } else {
                unique_by_sn.insert(sn, (ts, frame, seg));
            }
        }
        if conflict || unique_by_sn.is_empty() {
            continue;
        }

        // Partition into contiguous sequence runs (`sn == prev + 1`) so an isolated stale
        // retransmission or trailing out-of-order packet cannot break stream alignment.
        let mut runs: Vec<Vec<(i64, i64, u64, KcpSegment)>> = Vec::new();
        for (sn, (ts, frame, seg)) in unique_by_sn {
            let contiguous = runs
                .last()
                .and_then(|r| r.last())
                .is_some_and(|(prev_sn, _, _, _)| sn == *prev_sn + 1);
            if contiguous {
                runs.last_mut().unwrap().push((sn, ts, frame, seg));
            } else {
                runs.push(vec![(sn, ts, frame, seg)]);
            }
        }

        for run in &runs {
            let run_bytes: usize = run.iter().map(|(_, _, _, s)| s.data.len()).sum();
            best_ordered = best_ordered.max(run.len());
            best_cipher_bytes = best_cipher_bytes.max(run_bytes);
        }

        // Try contiguous runs covering `snapshot_at_ms` first, preferring most bytes / segments
        // (1:1 with `align_tcp_init_buffer` so a single missing UDP packet splitting `unique_by_sn`
        // into two `covers_snap` runs still finds and aligns the run spanning the RC4 cursor).
        let mut run_order: Vec<usize> = (0..runs.len())
            .filter(|&i| runs[i].iter().map(|(_, _, _, s)| s.data.len()).sum::<usize>() >= 64)
            .collect();
        run_order.sort_by_key(|&i| {
            let run = &runs[i];
            let t_min = run.iter().map(|(_, ts, _, _)| *ts).min().unwrap_or(0);
            let t_max = run.iter().map(|(_, ts, _, _)| *ts).max().unwrap_or(0);
            let covers_snap = t_min <= snap_ms + 3_500 && t_max >= snap_ms - 3_500;
            let total_bytes: usize = run.iter().map(|(_, _, _, s)| s.data.len()).sum();
            std::cmp::Reverse((covers_snap, total_bytes, run.len()))
        });

        for run_idx in run_order {
            let run = &runs[run_idx];
            let first_raw_sn = run[0].3.sequence;

            let mut ks = KcpStream::new(conv, first_raw_sn, GAP_TIMEOUT_MS);
            let init_now_ms = gap_clock_now_ms();
            let mut ordered = Vec::with_capacity(run.len());
            let mut failed = false;
            for (_, ts, frame, seg) in run {
                match ks.push(seg.clone(), *ts, *frame, init_now_ms) {
                    Ok(chunks) => ordered.extend(chunks),
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            if failed || ordered.is_empty() {
                continue;
            }

            let mut cipher_bytes = Vec::new();
            let mut row_ends: Vec<(i64, usize)> = Vec::new();
            for ch in &ordered {
                cipher_bytes.extend_from_slice(&ch.data);
                row_ends.push((ch.observed_at_ms, cipher_bytes.len()));
            }
            if cipher_bytes.len() < 64 {
                continue;
            }

            let (found, f_cands, v_cands, err_opt) =
                try_align_windowed(&snapshot.rc4_state, &cipher_bytes, &row_ends, snap_ms, schema);
            best_framing_cands = best_framing_cands.max(f_cands);
            best_valid_cands = best_valid_cands.max(v_cands);
            if let Some(err) = err_opt {
                last_align_err = Some(err);
            }
            let Some((mut aligned, win_start)) = found else {
                continue;
            };
            let Some(mut origin_state) = aligned.state_at_start.clone() else {
                continue;
            };
            if win_start > 0 {
                origin_state.rewind(win_start);
                aligned.state_at_start = Some(origin_state.clone());
            }
            let known_boundary = win_start + aligned.discarded_prefix_bytes.unwrap_or(0);
            let replay_res = if win_start > 0 {
                match replay_kcp_init_stream(origin_state.clone(), &ordered, 0) {
                    Ok((rc4, bs, blks))
                        if blks
                            .iter()
                            .any(|b| b.wire_sequence == known_boundary as u64) =>
                    {
                        aligned.discarded_prefix_bytes = Some(bs.skipped);
                        Ok((rc4, bs, blks))
                    }
                    _ => {
                        aligned.discarded_prefix_bytes = Some(known_boundary);
                        replay_kcp_init_stream(origin_state, &ordered, known_boundary)
                    }
                }
            } else {
                replay_kcp_init_stream(origin_state, &ordered, known_boundary)
            };
            let Ok((live_rc4, bs, init_blocks)) = replay_res else {
                continue;
            };

            // Pre-buffer trailing out-of-order future segments into `ks.pending` using the
            // unified gap clock right at handoff while staying strictly below KcpStream's
            // 4 MiB / 65536 segments cap (queueing any overflow into `remaining_segments`).
            let mut remaining_segments: VecDeque<(i64, u64, KcpSegment)> = VecDeque::new();
            if run_idx + 1 < runs.len() {
                let handoff_now_ms = gap_clock_now_ms();
                let mut prebuffered_bytes = 0usize;
                let mut prebuffered_segs = 0usize;
                let mut overflow = false;
                for f_run in &runs[run_idx + 1..] {
                    for &(_, ts, frame, ref seg) in f_run {
                        if !overflow
                            && prebuffered_bytes.saturating_add(seg.data.len())
                                <= MAX_KCP_PREBUFFER_BYTES
                            && prebuffered_segs + 1 <= MAX_KCP_PREBUFFER_SEGS
                            && ks.push(seg.clone(), ts, frame, handoff_now_ms).is_ok()
                        {
                            prebuffered_bytes += seg.data.len();
                            prebuffered_segs += 1;
                            continue;
                        }
                        overflow = true;
                        remaining_segments.push_back((ts, frame, seg.clone()));
                    }
                }
            }

            matches.push(AlignedKcpHandoff {
                alignment: aligned,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                conversation: conv,
                kcp_stream: ks,
                rc4_state: live_rc4,
                block_stream: bs,
                init_blocks,
                remaining_segments,
            });
            break;
        }
    }

    if matches.len() != 1 {
        bail!(
            "{}",
            if matches.is_empty() {
                let err_suffix = last_align_err
                    .as_deref()
                    .map(|e| format!(", err={e}"))
                    .unwrap_or_default();
                format!(
                    "candidate-protocol-mismatch: KCP 尚未得到唯一通过协议校验的状态 (udp={}, kcp_ok={}, push={}, ordered={}, bytes={}, framing={}, valid={}{})",
                    packets.len(),
                    unwrapped_pkts,
                    push_segs_total,
                    best_ordered,
                    best_cipher_bytes,
                    best_framing_cands,
                    best_valid_cands,
                    err_suffix,
                )
            } else {
                "candidate-protocol-mismatch: KCP 有多个协议校验结果，未选择连接".to_string()
            }
        );
    }

    Ok(matches.pop().unwrap())
}

/// Run staged RC4 late-state alignment on bounded slices around the snapshot cursor so
/// heavy 10-man combat bursts (250 KB - 1 MB in 12s) NEVER trip `max_probe_pairs`.
fn try_align_windowed(
    snapshot: &Rc4State,
    cipher_bytes: &[u8],
    row_ends: &[(i64, usize)],
    snap_ms: i64,
    schema: &GateClientSchema,
) -> (Option<(AlignmentResult, usize)>, usize, usize, Option<String>) {
    // `(max_prefix, chunk_span)` pairs strictly below `max_probe_pairs = 300_000_000`:
    //   - 512  × 262_145 = 134.5M pairs (~5 ms on Rayon, hits >99% of streams immediately)
    //   - 4096 ×  61_441 = 251.7M pairs (covers large RPC blocks without ever tripping budget)
    const STAGES: &[(usize, usize)] = &[(512, 256 * 1024), (4096, 60 * 1024)];

    let mut best_framing = 0usize;
    let mut best_valid = 0usize;
    let mut last_err: Option<String> = None;

    let mut attempt_range = |abs_min: usize,
                             abs_max: usize,
                             max_prefix: usize,
                             chunk_span: usize|
     -> Option<(AlignmentResult, usize)> {
        if abs_max < abs_min || cipher_bytes.len() < 64 {
            return None;
        }
        let mut c_min = abs_min;
        loop {
            let c_max = c_min.saturating_add(chunk_span).min(abs_max);
            let win_start = c_min.saturating_sub(8 * 1024);
            let win_end = c_max.saturating_add(48 * 1024).min(cipher_bytes.len());
            let slice = &cipher_bytes[win_start..win_end];
            if slice.len() >= 64 {
                let rel_min = c_min - win_start;
                let rel_max = (c_max - win_start).min(slice.len());
                let cfg = AlignConfig {
                    min_cursor: rel_min,
                    max_cursor: rel_max,
                    max_prefix,
                    ..Default::default()
                };
                match align_late_state(snapshot, slice, &cfg, schema) {
                    Ok(mut res) => {
                        best_framing = best_framing.max(res.framing_candidates);
                        best_valid = best_valid.max(res.validated_candidates);
                        if res.unique && res.round_trip_verified {
                            res.cursor = res.cursor.map(|c| win_start + c);
                            return Some((res, win_start));
                        }
                        if res.validated_candidates > 1 {
                            return None;
                        }
                    }
                    Err(e) => {
                        last_err = Some(e.to_string());
                    }
                }
            }
            if c_max >= abs_max {
                break;
            }
            c_min = c_max + 1;
        }
        None
    };

    // Time-windowed search around snapshot timestamp first (fast path first across stages)
    let mut time_ranges: Vec<(usize, usize)> = Vec::with_capacity(2);
    for half_win_ms in [1_500i64, 3_500i64] {
        let min_c = row_ends
            .iter()
            .filter(|(t, _)| *t < snap_ms - half_win_ms)
            .map(|(_, e)| *e)
            .last()
            .unwrap_or(0);
        let max_c = row_ends
            .iter()
            .filter(|(t, _)| *t <= snap_ms + half_win_ms)
            .map(|(_, e)| *e)
            .last()
            .unwrap_or(cipher_bytes.len())
            .min(cipher_bytes.len());
        if time_ranges.last() != Some(&(min_c, max_c)) {
            time_ranges.push((min_c, max_c));
        }
    }

    for &(max_prefix, chunk_span) in STAGES {
        for &(min_c, max_c) in &time_ranges {
            if let Some(found) = attempt_range(min_c, max_c, max_prefix, chunk_span) {
                return (Some(found), best_framing, best_valid, last_err);
            }
        }
    }

    // Full-buffer fallback when snapshot clock skew exceeds ±3.5s (bounded to 1 MiB)
    if cipher_bytes.len() <= 1024 * 1024 {
        for &(max_prefix, chunk_span) in STAGES {
            if let Some(found) = attempt_range(0, cipher_bytes.len(), max_prefix, chunk_span) {
                return (Some(found), best_framing, best_valid, last_err);
            }
        }
    }

    (None, best_framing, best_valid, last_err)
}

/// Handle to the background automatic capture watcher & live decoder service.
pub struct CaptureServiceHandle {
    stop_flag: Arc<AtomicBool>,
    rx: async_channel::Receiver<CaptureServiceEvent>,
    join: Option<JoinHandle<()>>,
}

impl CaptureServiceHandle {
    pub fn start(resources_dir: PathBuf, data_dir: PathBuf) -> Result<Self> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let (tx, rx) = async_channel::bounded::<CaptureServiceEvent>(4096);

        let join = std::thread::Builder::new()
            .name("yysls-capture-service".to_string())
            .spawn(move || {
                run_capture_service_loop(&resources_dir, &data_dir, &stop_clone, &tx);
            })?;

        Ok(Self {
            stop_flag,
            rx,
            join: Some(join),
        })
    }

    pub fn receiver(&self) -> &async_channel::Receiver<CaptureServiceEvent> {
        &self.rx
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // Close the bounded channel BEFORE joining so a full channel can never deadlock `send_blocking`.
        self.rx.close();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for CaptureServiceHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn short_hex(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

pub(crate) fn emit_diagnostic(
    tx: &async_channel::Sender<CaptureServiceEvent>,
    level: &'static str,
    message: impl Into<String>,
) {
    let _ = tx.send_blocking(CaptureServiceEvent::Diagnostic {
        level,
        message: message.into(),
    });
}

pub(crate) fn sanitize_decoder_proof(
    source: SchemaSource,
    proof: Option<DecoderProof>,
) -> Option<DecoderProof> {
    if source == SchemaSource::RemoteSigned {
        proof
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_live_session_metadata(
    session_id: String,
    pid: u32,
    client_build_sha256: String,
    game_data: GameDataProfile,
    transport: TransportProtocol,
    capture_interface: String,
    schema_preset: usize,
    schema_profile_id: String,
    schema_sha256: String,
    schema_source: SchemaSource,
    decoder_proof: Option<DecoderProof>,
) -> LiveSessionMetadata {
    LiveSessionMetadata {
        session_id,
        pid,
        client_build_sha256,
        game_data,
        transport,
        capture_interface,
        schema_preset,
        schema_profile_id,
        schema_sha256,
        schema_source,
        decoder_proof: sanitize_decoder_proof(schema_source, decoder_proof),
    }
}

pub(crate) fn format_live_ready_status(
    transport: TransportProtocol,
    interface: &str,
    schema_profile_id: &str,
    schema_preset: usize,
    schema_source: SchemaSource,
) -> (&'static str, String) {
    if schema_source == SchemaSource::LocalRuntime {
        (
            "采集已就绪（仅本地）",
            format!(
                "{transport:?} · {interface} · {schema_profile_id} ({schema_preset}) · local-runtime-schema · 仅本地浮窗"
            ),
        )
    } else {
        (
            "采集已就绪",
            format!("{transport:?} · {interface} · {schema_profile_id} ({schema_preset})"),
        )
    }
}

pub(crate) fn format_waiting_schema_detail(
    image_sha256: &str,
    manifest_sha256: Option<&str>,
    remote_last_error: Option<&str>,
) -> String {
    let short_sha = short_hex(image_sha256, 12);
    let manifest_suffix = manifest_sha256
        .filter(|s| !s.is_empty())
        .map(|gd| format!("（MANIFEST {}）", short_hex(gd, 8)))
        .unwrap_or_default();
    match remote_last_error.filter(|s| !s.trim().is_empty()) {
        None => format!(
            "等待新版协议字典适配：官网尚未发布 {short_sha} 协议字典{manifest_suffix}，每 5 分钟自动检查"
        ),
        Some(err) => format!(
            "等待新版协议字典适配：获取 {short_sha}{manifest_suffix} 官网协议字典失败（{err}），每 5 分钟自动检查"
        ),
    }
}

struct RemoteResolveResult {
    profile: ClientBuildProfile,
    dict: Option<SchemaDictionary>,
    decoder_proof: Option<DecoderProof>,
}

fn resolve_remote_profile_and_dict(
    resolver: &mut Option<ProfileResolver>,
    resolver_init_error: Option<&str>,
    image_sha256: &str,
    tx: &async_channel::Sender<CaptureServiceEvent>,
    remote_attempted: &mut bool,
    remote_last_error: &mut Option<String>,
) -> Option<RemoteResolveResult> {
    *remote_attempted = true;
    let short_sha = short_hex(image_sha256, 12);
    let Some(res) = resolver.as_mut() else {
        *remote_last_error = resolver_init_error
            .map(ToString::to_string)
            .or_else(|| Some("远端解码配置解析器不可用".to_string()));
        return None;
    };

    match res.resolve_detailed(image_sha256) {
        Ok(RemoteResolveOutcome::Verified {
            profile: verified,
            from_cache,
        }) => {
            *remote_last_error = None;
            if !from_cache {
                emit_diagnostic(
                    tx,
                    "info",
                    format!(
                        "已获取并验签官网解码配置 {short_sha} (profile={}, schema={} count={})",
                        verified.profile.id, verified.schema.id, verified.schema.count
                    ),
                );
            }
            match SchemaDictionary::from_bytes_with_source(
                verified.schema.id.clone(),
                verified.schema.count,
                &verified.schema.sha256,
                &verified.dictionary_bytes,
                SchemaSource::RemoteSigned,
            ) {
                Ok(dict) => {
                    let proof = DecoderProof {
                        payload: verified.envelope.payload,
                        signature: verified.envelope.signature,
                    };
                    Some(RemoteResolveResult {
                        profile: verified.profile,
                        dict: Some(dict),
                        decoder_proof: Some(proof),
                    })
                }
                Err(e) => {
                    let err_msg = format!("远端协议字典解析失败: {e}");
                    emit_diagnostic(
                        tx,
                        "warn",
                        format!("官网解码配置 {short_sha} 的协议字典解析失败：{e}"),
                    );
                    *remote_last_error = Some(err_msg);
                    Some(RemoteResolveResult {
                        profile: verified.profile,
                        dict: None,
                        decoder_proof: None,
                    })
                }
            }
        }
        Ok(RemoteResolveOutcome::NotPublished) => {
            *remote_last_error = None;
            emit_diagnostic(
                tx,
                "info",
                format!("官网尚未发布 {short_sha} 解码配置（404），5 分钟后自动重试"),
            );
            None
        }
        Ok(RemoteResolveOutcome::BackedOff {
            remaining: _,
            last_error,
        }) => {
            *remote_last_error = last_error;
            None
        }
        Err(e) => {
            let err_str = e.to_string();
            emit_diagnostic(
                tx,
                "warn",
                format!("拉取/验签官网解码配置 {short_sha} 失败：{err_str}（5 分钟后自动重试）"),
            );
            *remote_last_error = Some(err_str);
            None
        }
    }
}

fn emit_status(
    tx: &async_channel::Sender<CaptureServiceEvent>,
    kind: CaptureStatusKind,
    message: impl Into<String>,
    detail: impl Into<String>,
    pid: Option<u32>,
    transport: Option<TransportProtocol>,
    interface: Option<String>,
) {
    let _ = tx.send_blocking(CaptureServiceEvent::Status(CaptureStatusUpdate {
        kind,
        message: message.into(),
        detail: detail.into(),
        at_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        pid,
        transport,
        interface,
    }));
}

fn sleep_interruptible(stop: &AtomicBool, total: Duration) -> bool {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(rem.min(Duration::from_millis(150)));
    }
    stop.load(Ordering::Relaxed)
}

fn run_capture_service_loop(
    resources_dir: &Path,
    data_dir: &Path,
    stop: &AtomicBool,
    tx: &async_channel::Sender<CaptureServiceEvent>,
) {
    let Ok(catalog) = ClientBuildCatalog::load(resources_dir) else {
        emit_status(
            tx,
            CaptureStatusKind::Error,
            "加载客户端配置失败",
            "无法读取 config/client-build.json",
            None,
            None,
            None,
        );
        return;
    };
    let Ok(schema) = GateClientSchema::load_from_resources(resources_dir) else {
        emit_status(
            tx,
            CaptureStatusKind::Error,
            "加载协议描述失败",
            "无法读取 proto.descriptor.bin",
            None,
            None,
            None,
        );
        return;
    };
    let (mut resolver, resolver_init_error) = match ProfileResolver::new(data_dir, resources_dir) {
        Ok(r) => (Some(r), None),
        Err(e) => {
            let msg = format!("远端解码配置解析器初始化失败（将仅使用内置/本地配置）：{e}");
            emit_diagnostic(tx, "warn", &msg);
            (None, Some(msg))
        }
    };
    let resource_rules: Vec<(u32, i64)> =
        match yysls_domain::policy::DomainContext::load(resources_dir) {
            Ok(d) => d.resource_change_rules().into_iter().collect(),
            Err(e) => {
                emit_diagnostic(
                    tx,
                    "warn",
                    format!("加载 DomainContext 失败（resource_rules 退化为空）：{e}"),
                );
                Vec::new()
            }
        };
    let mut selector = CandidateSelector::new();
    let hint_file = data_dir.join("validated-connection.json");
    let mut last_hint: Option<RoutingHint> = std::fs::read(&hint_file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let mut cached_exe_hash: Option<(String, String)> = None;
    let mut cached_schema: Option<CachedResolvedSchema> = None;
    let mut runtime_backoff = RuntimeSchemaBackoff::default();

    emit_status(
        tx,
        CaptureStatusKind::WaitingGame,
        "等待游戏启动",
        "启动《燕云十六声》并进入角色后自动初始化采集。",
        None,
        None,
        None,
    );

    while !stop.load(Ordering::Relaxed) {
        let mut game = match discover_game(None, None, None) {
            DiscoveryStatus::WaitingGame => {
                cached_schema = None;
                runtime_backoff.reset();
                emit_status(
                    tx,
                    CaptureStatusKind::WaitingGame,
                    "等待游戏启动",
                    "未检测到 yysls.exe",
                    None,
                    None,
                    None,
                );
                if sleep_interruptible(stop, Duration::from_secs(3)) {
                    break;
                }
                continue;
            }
            DiscoveryStatus::AccessError(err) => {
                emit_status(
                    tx,
                    CaptureStatusKind::Error,
                    "游戏访问权限不足",
                    err,
                    None,
                    None,
                    None,
                );
                if sleep_interruptible(stop, Duration::from_secs(5)) {
                    break;
                }
                continue;
            }
            DiscoveryStatus::Running(g) => g,
        };

        if game.flows.is_empty() && game.udp_endpoints.is_empty() {
            emit_status(
                tx,
                CaptureStatusKind::WaitingCharacter,
                "等待进入角色",
                "尚无角色连接，进入角色后自动初始化。",
                Some(game.pid),
                None,
                None,
            );
            if sleep_interruptible(stop, Duration::from_secs(4)) {
                break;
            }
            continue;
        }

        // Compute & cache yysls.exe SHA-256
        let exe_stamp = format!(
            "{}|{}|{}",
            game.pid,
            game.process_start_filetime,
            game.module_path.display()
        );
        let image_sha256 = match &cached_exe_hash {
            Some((s, h)) if s == &exe_stamp => h.clone(),
            _ => match sha256_file(&game.module_path) {
                Ok(h) => {
                    cached_exe_hash = Some((exe_stamp, h.clone()));
                    h
                }
                Err(e) => {
                    emit_status(
                        tx,
                        CaptureStatusKind::Recovering,
                        "读取客户端指纹失败",
                        e.to_string(),
                        Some(game.pid),
                        None,
                        None,
                    );
                    if sleep_interruptible(stop, Duration::from_secs(5)) {
                        break;
                    }
                    continue;
                }
            },
        };

        // Read HD MANIFEST fingerprint upfront BEFORE profile/schema resolution, connection
        // checks, candidate selection, Npcap open, Initializing status, or Phase A/B/C buffering.
        let game_data = read_game_data_profile(&game.module_path);
        let schema_key = SchemaCacheKey {
            pid: game.pid,
            process_start_filetime: game.process_start_filetime,
            image_sha256: image_sha256.clone(),
            manifest_sha256: game_data.manifest_sha256.clone(),
        };
        if cached_schema
            .as_ref()
            .is_some_and(|c| !c.matches_key(&schema_key))
        {
            cached_schema = None;
        }
        runtime_backoff.sync_key(&schema_key);

        // Unified fail-fast Profile + Schema resolution:
        // Fast-path only verified RemoteSigned cache entries; NEVER short-circuit LocalRuntime
        // before Tier 2 so ProfileResolver always upgrades LocalRuntime -> RemoteSigned once
        // backoff expires.
        let mut used_local_adapted = false;
        let mut profile: ClientBuildProfile;
        let dict: SchemaDictionary;
        let decoder_proof: Option<DecoderProof>;
        let mut verified_readiness: Option<yysls_memory::state_reader::ConnectionReadiness> = None;

        let cached_remote = cached_schema
            .as_ref()
            .filter(|c| c.matches_key(&schema_key) && c.dict.source == SchemaSource::RemoteSigned)
            .and_then(|c| {
                c.remote_profile.as_ref().map(|p| {
                    (
                        p.clone(),
                        c.dict.clone(),
                        sanitize_decoder_proof(c.dict.source, c.decoder_proof.clone()),
                    )
                })
            });

        if let Some((cached_prof, cached_dict, cached_proof)) = cached_remote {
            profile = cached_prof;
            dict = cached_dict;
            decoder_proof = cached_proof;
        } else {
            let mut remote_attempted = false;
            let mut remote_last_error: Option<String> = None;
            let mut remote_dict: Option<SchemaDictionary> = None;
            let mut remote_proof: Option<DecoderProof> = None;
            let mut remote_verified_profile: Option<ClientBuildProfile> = None;

            // Step 1: Resolve ClientBuildProfile:
            //   Tier 1: Built-in `config/client-build.json`
            //   Tier 2: Ed25519-signed remote `decoder-profiles`
            //   Tier 3: Cached local auto-adapted profile (`local-adapted-profiles/<sha>.json`)
            //   Tier 4: Live read-only auto-adaptation (`.data` Lua proof + RC4 S-box validation)
            profile = if let Some(p) = catalog.get(&image_sha256) {
                p.clone()
            } else if let Some(remote) = resolve_remote_profile_and_dict(
                &mut resolver,
                resolver_init_error.as_deref(),
                &image_sha256,
                tx,
                &mut remote_attempted,
                &mut remote_last_error,
            ) {
                remote_dict = remote.dict;
                remote_proof = remote.decoder_proof;
                remote_verified_profile = Some(remote.profile.clone());
                remote.profile
            } else if let Some(cached) = load_cached_adapted_profile(data_dir, &image_sha256) {
                used_local_adapted = true;
                cached
            } else {
                emit_status(
                    tx,
                    CaptureStatusKind::Initializing,
                    "正在自动适配新版客户端",
                    format!(
                        "官网尚未发布 {} 签名配置，正在只读探测 Lua 根节点与 RC4 结构…",
                        short_hex(&image_sha256, 12)
                    ),
                    Some(game.pid),
                    None,
                    None,
                );
                match auto_adapt_process_win32(
                    game.pid,
                    game.image_base,
                    &game.module_path,
                    &image_sha256,
                ) {
                    Ok(AutoAdaptOutcome::Adapted(prof)) => {
                        let _ = save_cached_adapted_profile(data_dir, &prof);
                        used_local_adapted = true;
                        let rht_desc = prof
                            .rpc_handler_type
                            .as_ref()
                            .map(|r| format!("{}={}", r.registered_rva, r.expected))
                            .unwrap_or_else(|| "default(19)".to_string());
                        emit_status(
                            tx,
                            CaptureStatusKind::Initializing,
                            "自动适配完成",
                            format!(
                                "已适配 {} (lua={}, wrap={}, rc4={}, rpc={})",
                                short_hex(&image_sha256, 8),
                                prof.state_offsets.lua_root_rva,
                                prof.state_offsets.wrapper_vtable_rva,
                                prof.state_offsets.rc4_vtable_rva,
                                rht_desc,
                            ),
                            Some(game.pid),
                            None,
                            None,
                        );
                        prof
                    }
                    Ok(AutoAdaptOutcome::WaitingCharacter { lua_root_rva }) => {
                        emit_status(
                            tx,
                            CaptureStatusKind::WaitingCharacter,
                            "等待进入角色",
                            format!(
                                "已自动定位新版客户端 Lua 根节点 (0x{lua_root_rva:x})，进入角色后将自动完成版本适配。"
                            ),
                            Some(game.pid),
                            None,
                            None,
                        );
                        if sleep_interruptible(stop, Duration::from_secs(4)) {
                            break;
                        }
                        continue;
                    }
                    Ok(AutoAdaptOutcome::NotReady(msg)) => {
                        emit_status(
                            tx,
                            CaptureStatusKind::WaitingCharacter,
                            "等待游戏加载完成",
                            msg,
                            Some(game.pid),
                            None,
                            None,
                        );
                        if sleep_interruptible(stop, Duration::from_secs(5)) {
                            break;
                        }
                        continue;
                    }
                    Err(e) => {
                        let label = catalog.label(&image_sha256).unwrap_or("");
                        emit_status(
                            tx,
                            CaptureStatusKind::WaitingProfileAdaptation,
                            "等待版本适配",
                            format!(
                                "{label} 客户端 {} 自动适配未通过：{e}",
                                short_hex(&image_sha256, 12)
                            ),
                            Some(game.pid),
                            None,
                            None,
                        );
                        if sleep_interruptible(stop, Duration::from_secs(15)) {
                            break;
                        }
                        continue;
                    }
                }
            };

            // Step 2: Resolve SchemaDictionary immediately:
            //   (a) Tier 2 already yielded `remote_dict` -> SchemaSource::RemoteSigned + decoder_proof
            //   (b) Built-in `SchemaDictionary::load_for_build` -> SchemaSource::Builtin
            //   (c) Data-only `MANIFEST` bump fallthrough: if `!remote_attempted`, query Tier 2 now
            //   (d) Tier 5 local runtime schema fallback (ONLY when Tier 1 & Tier 2 failed/404)
            if let Some(d) = remote_dict {
                let proof = sanitize_decoder_proof(d.source, remote_proof);
                cached_schema = Some(CachedResolvedSchema {
                    key: schema_key.clone(),
                    dict: d.clone(),
                    decoder_proof: proof.clone(),
                    remote_profile: remote_verified_profile.or_else(|| Some(profile.clone())),
                });
                runtime_backoff.reset();
                dict = d;
                decoder_proof = proof;
            } else if let Some((cached_builtin, _)) = cached_schema
                .as_ref()
                .and_then(|c| c.reusable_for_source(&schema_key, SchemaSource::Builtin))
            {
                runtime_backoff.reset();
                dict = cached_builtin;
                decoder_proof = None;
            } else {
                match SchemaDictionary::load_for_build(
                    resources_dir,
                    Some(&image_sha256),
                    game_data.manifest_sha256.as_deref(),
                ) {
                    Ok(builtin_dict) => {
                        cached_schema = Some(CachedResolvedSchema {
                            key: schema_key.clone(),
                            dict: builtin_dict.clone(),
                            decoder_proof: None,
                            remote_profile: None,
                        });
                        runtime_backoff.reset();
                        dict = builtin_dict;
                        decoder_proof = None;
                    }
                    Err(builtin_err) => {
                        // (c) Data-only MANIFEST bump fallthrough: call Tier 2 if not yet tried.
                        let fallthrough_remote = if !remote_attempted {
                            resolve_remote_profile_and_dict(
                                &mut resolver,
                                resolver_init_error.as_deref(),
                                &image_sha256,
                                tx,
                                &mut remote_attempted,
                                &mut remote_last_error,
                            )
                        } else {
                            None
                        };

                        if let Some(RemoteResolveResult {
                            profile: verified_prof,
                            dict: Some(d),
                            decoder_proof: proof_opt,
                        }) = fallthrough_remote
                        {
                            let proof = sanitize_decoder_proof(d.source, proof_opt);
                            profile = verified_prof.clone();
                            used_local_adapted = false;
                            cached_schema = Some(CachedResolvedSchema {
                                key: schema_key.clone(),
                                dict: d.clone(),
                                decoder_proof: proof.clone(),
                                remote_profile: Some(verified_prof),
                            });
                            runtime_backoff.reset();
                            dict = d;
                            decoder_proof = proof;
                        } else {
                            // Verify read-only Lua/gate connection readiness BEFORE entering Tier 5
                            // (`cached_local` / `runtime_backoff` / `try_extract_runtime_schema_win32`)
                            // so stale `local-adapted-profiles/<sha>.json` files self-heal immediately
                            // on `StructureMismatch` and >20s splash/shader loading never trips the
                            // 5-minute `RuntimeSchemaBackoff`.
                            let readiness = match evaluate_connection_readiness_result(
                                check_game_connection_win32(&game, &profile),
                                used_local_adapted,
                                data_dir,
                                &image_sha256,
                                &mut cached_schema,
                                &mut runtime_backoff,
                            ) {
                                ConnectionCheckOutcome::Ready(r) => r,
                                ConnectionCheckOutcome::Wait {
                                    status_kind,
                                    message,
                                    detail,
                                    sleep,
                                } => {
                                    emit_status(
                                        tx,
                                        status_kind,
                                        message,
                                        detail,
                                        Some(game.pid),
                                        None,
                                        None,
                                    );
                                    if sleep_interruptible(stop, sleep) {
                                        break;
                                    }
                                    continue;
                                }
                            };
                            verified_readiness = Some(readiness);

                            if let Some((cached_local, _)) =
                                cached_schema.as_ref().and_then(|c| {
                                    c.reusable_for_source(&schema_key, SchemaSource::LocalRuntime)
                                })
                            {
                                // Reuse already-extracted LocalRuntime schema across candidate retries
                                // while Tier 2 is backed off or not yet published.
                                dict = cached_local;
                                decoder_proof = None;
                            } else if runtime_backoff
                                .is_scan_backed_off(&schema_key, Instant::now())
                            {
                                // Tier 5 live-memory scan is backed off (5m after 2 consecutive
                                // Unavailable results); keep 20s loop responsive to Tier 2 backoff
                                // expiry, MANIFEST changes, game exit, and stop requests.
                                emit_status(
                                    tx,
                                    CaptureStatusKind::WaitingProfileAdaptation,
                                    "等待新版协议字典适配",
                                    format_waiting_schema_detail(
                                        &image_sha256,
                                        game_data.manifest_sha256.as_deref(),
                                        remote_last_error.as_deref(),
                                    ),
                                    Some(game.pid),
                                    None,
                                    None,
                                );
                                if sleep_interruptible(stop, Duration::from_secs(20)) {
                                    break;
                                }
                                continue;
                            } else {
                                // (d) Tier 5 read-only local runtime schema fallback
                                match try_extract_runtime_schema_win32(
                                    game.pid,
                                    game.image_base,
                                    &game.module_path,
                                    &image_sha256,
                                    game_data.manifest_sha256.as_deref(),
                                    &profile,
                                    data_dir,
                                ) {
                                    RuntimeSchemaOutcome::Extracted(local_dict) => {
                                        if local_dict.source != SchemaSource::LocalRuntime {
                                            if runtime_backoff
                                                .record_unavailable(&schema_key, Instant::now())
                                            {
                                                emit_diagnostic(
                                                    tx,
                                                    "warn",
                                                    format!(
                                                        "本地运行期协议字典来源异常（期望 local-runtime-schema，实际 {}），已拒绝",
                                                        local_dict.source.as_str()
                                                    ),
                                                );
                                            }
                                            emit_status(
                                                tx,
                                                CaptureStatusKind::WaitingProfileAdaptation,
                                                "等待新版协议字典适配",
                                                format_waiting_schema_detail(
                                                    &image_sha256,
                                                    game_data.manifest_sha256.as_deref(),
                                                    remote_last_error.as_deref(),
                                                ),
                                                Some(game.pid),
                                                None,
                                                None,
                                            );
                                            if sleep_interruptible(stop, Duration::from_secs(20)) {
                                                break;
                                            }
                                            continue;
                                        }
                                        emit_diagnostic(
                                            tx,
                                            "info",
                                            format!(
                                                "已启用本地运行期协议字典（仅本地浮窗，不可上传）：profile={} count={} sha256={}",
                                                local_dict.profile_id,
                                                local_dict.preset_count,
                                                short_hex(&local_dict.sha256, 12),
                                            ),
                                        );
                                        cached_schema = Some(CachedResolvedSchema {
                                            key: schema_key.clone(),
                                            dict: local_dict.clone(),
                                            decoder_proof: None,
                                            remote_profile: None,
                                        });
                                        runtime_backoff.reset();
                                        dict = local_dict;
                                        decoder_proof = None;
                                    }
                                    RuntimeSchemaOutcome::NotReady(msg) => {
                                        runtime_backoff.reset();
                                        emit_status(
                                            tx,
                                            CaptureStatusKind::WaitingCharacter,
                                            "等待进入角色",
                                            msg,
                                            Some(game.pid),
                                            None,
                                            None,
                                        );
                                        if sleep_interruptible(stop, Duration::from_secs(4)) {
                                            break;
                                        }
                                        continue;
                                    }
                                    RuntimeSchemaOutcome::Unavailable(reason) => {
                                        if runtime_backoff
                                            .record_unavailable(&schema_key, Instant::now())
                                        {
                                            emit_diagnostic(
                                                tx,
                                                "info",
                                                format!(
                                                    "协议字典尚未适配 (client={}, MANIFEST={}): builtin={builtin_err}; runtime={reason}",
                                                    short_hex(&image_sha256, 12),
                                                    game_data
                                                        .manifest_sha256
                                                        .as_deref()
                                                        .map(|gd| short_hex(gd, 8))
                                                        .unwrap_or_else(|| "none".to_string()),
                                                ),
                                            );
                                        }
                                        emit_status(
                                            tx,
                                            CaptureStatusKind::WaitingProfileAdaptation,
                                            "等待新版协议字典适配",
                                            format_waiting_schema_detail(
                                                &image_sha256,
                                                game_data.manifest_sha256.as_deref(),
                                                remote_last_error.as_deref(),
                                            ),
                                            Some(game.pid),
                                            None,
                                            None,
                                        );
                                        if sleep_interruptible(stop, Duration::from_secs(20)) {
                                            break;
                                        }
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Pre-flight read-only connection readiness check (reusing verified pre-Tier-5 check)
        let readiness = match verified_readiness {
            Some(r) => r,
            None => match evaluate_connection_readiness_result(
                check_game_connection_win32(&game, &profile),
                used_local_adapted,
                data_dir,
                &image_sha256,
                &mut cached_schema,
                &mut runtime_backoff,
            ) {
                ConnectionCheckOutcome::Ready(r) => r,
                ConnectionCheckOutcome::Wait {
                    status_kind,
                    message,
                    detail,
                    sleep,
                } => {
                    emit_status(tx, status_kind, message, detail, Some(game.pid), None, None);
                    if sleep_interruptible(stop, sleep) {
                        break;
                    }
                    continue;
                }
            },
        };

        if readiness.transport_protocol == TransportProtocol::Kcp {
            if let DiscoveryStatus::Running(updated) = discover_game(
                Some(game.pid),
                Some(game.process_start_filetime),
                readiness.remote_endpoint,
            ) {
                game = updated;
            }
        }

        let candidates = build_candidates(
            &game,
            readiness.transport_protocol,
            readiness.remote_endpoint,
        );
        if candidates.is_empty() {
            emit_status(
                tx,
                CaptureStatusKind::Recovering,
                "未匹配到唯一抓包网卡",
                "已发现游戏连接，但无法唯一选定对应网卡或 UDP 端点。",
                Some(game.pid),
                Some(readiness.transport_protocol),
                None,
            );
            if sleep_interruptible(stop, Duration::from_secs(5)) {
                break;
            }
            continue;
        }

        let preferred_key = last_hint
            .as_ref()
            .and_then(|h| candidates.iter().find(|c| h.matches(c, &game, &image_sha256)))
            .map(|c| c.key());
        let ctx_key = format!(
            "{}|{}|{}|{:?}|{:?}",
            game.pid,
            game.process_start_filetime,
            image_sha256,
            readiness.transport_protocol,
            readiness.remote_endpoint
        );
        let Some(selected) = selector.next(&candidates, &ctx_key, preferred_key.as_deref()) else {
            continue;
        };

        // Verify Npcap exposes the chosen interface
        let probe = probe_npcap();
        let available = probe.adapters.iter().any(|a| {
            a.name
                .eq_ignore_ascii_case(selected.candidate.interface())
        });
        if !available {
            emit_status(
                tx,
                CaptureStatusKind::Error,
                "Npcap 抓包网卡不可用",
                probe.summary_line(),
                Some(game.pid),
                Some(selected.candidate.transport()),
                Some(selected.candidate.interface().to_string()),
            );
            if sleep_interruptible(stop, Duration::from_secs(10)) {
                break;
            }
            continue;
        }

        emit_status(
            tx,
            CaptureStatusKind::Initializing,
            "正在初始化当前登录会话",
            format!(
                "发现 {} 条候选连接（优先级 tier={}），正在校验协议对齐…",
                candidates.len(),
                selected.tier
            ),
            Some(game.pid),
            Some(selected.candidate.transport()),
            Some(selected.candidate.interface().to_string()),
        );

        let mut reached_live = false;
        let session_res = run_single_candidate_session(
            &game,
            &image_sha256,
            &game_data,
            &profile,
            dict,
            decoder_proof,
            &resource_rules,
            &selected.candidate,
            resources_dir,
            &schema,
            &hint_file,
            &mut last_hint,
            &mut reached_live,
            stop,
            tx,
        );
        if reached_live {
            selector.reset();
        }
        match session_res {
            Ok(()) => {}
            Err(e) => {
                let msg = e.to_string();
                let is_cand_retry = msg.starts_with("candidate-");
                emit_status(
                    tx,
                    CaptureStatusKind::Recovering,
                    if is_cand_retry {
                        "正在寻找游戏数据连接"
                    } else {
                        "等待采集恢复"
                    },
                    msg,
                    Some(game.pid),
                    Some(selected.candidate.transport()),
                    Some(selected.candidate.interface().to_string()),
                );
                let pause = if is_cand_retry {
                    Duration::from_millis(300)
                } else {
                    Duration::from_secs(8)
                };
                if sleep_interruptible(stop, pause) {
                    break;
                }
            }
        }
    }

    emit_status(
        tx,
        CaptureStatusKind::Stopped,
        "采集已停止",
        "本地记录已保留。",
        None,
        None,
        None,
    );
}

#[derive(Debug)]
pub(crate) enum ConnectionCheckOutcome {
    Ready(yysls_memory::state_reader::ConnectionReadiness),
    Wait {
        status_kind: CaptureStatusKind,
        message: &'static str,
        detail: String,
        sleep: Duration,
    },
}

pub(crate) fn evaluate_connection_readiness_result(
    res: std::result::Result<yysls_memory::state_reader::ConnectionReadiness, StateReadFailure>,
    used_local_adapted: bool,
    data_dir: &Path,
    image_sha256: &str,
    cached_schema: &mut Option<CachedResolvedSchema>,
    runtime_backoff: &mut RuntimeSchemaBackoff,
) -> ConnectionCheckOutcome {
    match res {
        Ok(r) => ConnectionCheckOutcome::Ready(r),
        Err(StateReadFailure::ConnectionNotReady(msg)) => ConnectionCheckOutcome::Wait {
            status_kind: CaptureStatusKind::WaitingCharacter,
            message: "等待进入角色",
            detail: msg,
            sleep: Duration::from_secs(4),
        },
        Err(e) => {
            if used_local_adapted && matches!(e, StateReadFailure::StructureMismatch(_)) {
                remove_cached_adapted_profile(data_dir, image_sha256);
                if cached_schema
                    .as_ref()
                    .is_some_and(|c| c.dict.source == SchemaSource::LocalRuntime)
                {
                    *cached_schema = None;
                }
                runtime_backoff.reset();
            }
            ConnectionCheckOutcome::Wait {
                status_kind: CaptureStatusKind::Recovering,
                message: "连接状态校验失败",
                detail: e.to_string(),
                sleep: Duration::from_secs(8),
            }
        }
    }
}

#[cfg(windows)]
fn check_game_connection_win32(
    game: &DiscoveredGame,
    profile: &ClientBuildProfile,
) -> Result<yysls_memory::state_reader::ConnectionReadiness, StateReadFailure> {
    use yysls_memory::state_reader::{LuaStateReader, Win32ProcessReader};
    let proc = Win32ProcessReader::open_readonly(game.pid)?;
    let mut reader = LuaStateReader::new(proc, game.image_base, profile);
    reader.check_connection()
}

#[cfg(not(windows))]
fn check_game_connection_win32(
    _game: &DiscoveredGame,
    _profile: &ClientBuildProfile,
) -> Result<yysls_memory::state_reader::ConnectionReadiness, StateReadFailure> {
    Err(StateReadFailure::Other("Windows-only".to_string()))
}

#[cfg(windows)]
fn snapshot_game_rc4_win32(
    game: &DiscoveredGame,
    profile: &ClientBuildProfile,
) -> Result<Rc4SnapshotResult, StateReadFailure> {
    use yysls_memory::state_reader::{LuaStateReader, Win32ProcessReader};
    let proc = Win32ProcessReader::open_readonly(game.pid)?;
    let mut reader = LuaStateReader::new(proc, game.image_base, profile);
    reader.snapshot_rc4()
}

#[cfg(not(windows))]
fn snapshot_game_rc4_win32(
    _game: &DiscoveredGame,
    _profile: &ClientBuildProfile,
) -> Result<Rc4SnapshotResult, StateReadFailure> {
    Err(StateReadFailure::Other("Windows-only".to_string()))
}

#[allow(clippy::too_many_arguments)]
fn run_single_candidate_session(
    game: &DiscoveredGame,
    image_sha256: &str,
    game_data: &GameDataProfile,
    profile: &ClientBuildProfile,
    dict: SchemaDictionary,
    decoder_proof: Option<DecoderProof>,
    resource_rules: &[(u32, i64)],
    candidate: &ConnectionCandidate,
    resources_dir: &Path,
    schema: &GateClientSchema,
    hint_file: &Path,
    last_hint: &mut Option<RoutingHint>,
    reached_live: &mut bool,
    stop: &AtomicBool,
    tx: &async_channel::Sender<CaptureServiceEvent>,
) -> Result<()> {
    *reached_live = false;
    let bpf = candidate.bpf_filter()?;
    let mut live_cap = LiveCaptureHandle::open(candidate.interface(), &bpf)?;
    let rx = live_cap.receiver().clone();

    // Phase A: Pre-snapshot buffering (6s)
    let mut init_tcp: Vec<CapturedTcpPacket> = Vec::new();
    let mut init_udp: Vec<CapturedUdpPacket> = Vec::new();
    let mut buf_bytes = 0usize;

    let drain_until = |deadline: Instant,
                       init_tcp: &mut Vec<CapturedTcpPacket>,
                       init_udp: &mut Vec<CapturedUdpPacket>,
                       buf_bytes: &mut usize|
     -> Result<()> {
        while Instant::now() < deadline {
            if stop.load(Ordering::Relaxed) {
                bail!("采集已停止");
            }
            match rx.try_recv() {
                Ok(CaptureEvent::Packet(pkt)) => {
                    match pkt {
                        ParsedL4Packet::Tcp(t) => {
                            *buf_bytes += t.payload.len();
                            init_tcp.push(t);
                        }
                        ParsedL4Packet::Udp(u) => {
                            *buf_bytes += u.payload.len();
                            init_udp.push(u);
                        }
                    }
                    if *buf_bytes > MAX_INIT_BUFFER_BYTES {
                        bail!("initialization buffer exceeded 32 MiB limit");
                    }
                }
                Ok(CaptureEvent::Error(e)) => bail!("capture error: {e}"),
                Ok(CaptureEvent::Closed) => bail!("capture closed unexpectedly"),
                Err(async_channel::TryRecvError::Empty) => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(async_channel::TryRecvError::Closed) => bail!("capture channel closed"),
            }
        }
        Ok(())
    };

    drain_until(
        Instant::now() + PRE_SNAPSHOT_WAIT,
        &mut init_tcp,
        &mut init_udp,
        &mut buf_bytes,
    )?;

    // Fast-fail silent ports before spending another 6-12s on post-snapshot buffering
    match candidate {
        ConnectionCandidate::Tcp { .. } if init_tcp.is_empty() => {
            bail!("candidate-no-data: 候选 TCP 连接 6 秒内未收到数据包");
        }
        ConnectionCandidate::Kcp { .. } if init_udp.is_empty() => {
            bail!("candidate-no-data: 候选 KCP 端口 6 秒内未收到 UDP 数据包");
        }
        _ => {}
    }

    // Phase B: Take bounded read-only RC4 snapshot while capture stays open
    let snapshot = snapshot_game_rc4_win32(game, profile).map_err(|e| anyhow::anyhow!("{e}"))?;
    if snapshot.transport_protocol != candidate.transport() {
        bail!("初始化期间游戏传输协议发生切换，等待重新选择连接");
    }

    // Phase C: Post-snapshot buffering so alignment sees packets spanning snapshot time
    let post_wait = match candidate {
        ConnectionCandidate::Tcp { .. } => POST_SNAPSHOT_WAIT_TCP,
        ConnectionCandidate::Kcp { .. } => POST_SNAPSHOT_WAIT_KCP,
    };
    drain_until(
        Instant::now() + post_wait,
        &mut init_tcp,
        &mut init_udp,
        &mut buf_bytes,
    )?;

    // Verify game data patch & bound socket didn't change during initialization
    assert_same_game_data(game_data, &read_game_data_profile(&game.module_path))?;
    if let DiscoveryStatus::Running(now) =
        discover_game(Some(game.pid), Some(game.process_start_filetime), None)
    {
        if !still_bound(&now, candidate) {
            bail!("初始化期间游戏连接改变");
        }
    } else {
        bail!("初始化期间游戏已退出");
    }

    // Phase D: Construct ProtoDecoderWorker from already-resolved SchemaDictionary,
    // sanitized DecoderProof, and hoisted resource rules.
    let schema_preset = dict.preset_count;
    let schema_profile_id = dict.profile_id.clone();
    let schema_sha256 = dict.sha256.clone();
    let schema_source = dict.source;
    let decoder_proof = sanitize_decoder_proof(schema_source, decoder_proof);
    let live_schema = GateClientSchema::load_from_resources(resources_dir)?;
    let mut decoder = ProtoDecoderWorker::new(
        live_schema,
        dict,
        resource_rules.iter().copied().collect(),
    )
    .with_decoder_proof(decoder_proof.clone());

    let mut announced_live = false;
    let announce_live = |announced: &mut bool, hint_slot: &mut Option<RoutingHint>| {
        *announced = true;
        // Persist the proven game port/interface IMMEDIATELY so recovery after a transient
        // KCP gap retries the known active port FIRST instead of scanning dead UDP ports!
        let hint = RoutingHint {
            pid: game.pid,
            process_start_filetime: game.process_start_filetime,
            client_build_sha256: image_sha256.to_string(),
            process_path: game.module_path.to_string_lossy().to_string(),
            candidate_key: candidate.key(),
        };
        let _ = yysls_storage::session_store::atomic_write_json(hint_file, &hint);
        *hint_slot = Some(hint);

        let session_id = format!(
            "{:016x}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64
        );
        let meta = build_live_session_metadata(
            session_id,
            game.pid,
            image_sha256.to_string(),
            game_data.clone(),
            candidate.transport(),
            candidate.interface().to_string(),
            schema_preset,
            schema_profile_id.clone(),
            schema_sha256.clone(),
            schema_source,
            decoder_proof.clone(),
        );
        let _ = tx.send_blocking(CaptureServiceEvent::SessionStarted(meta));
        let (live_msg, live_detail) = format_live_ready_status(
            candidate.transport(),
            candidate.interface(),
            &schema_profile_id,
            schema_preset,
            schema_source,
        );
        emit_status(
            tx,
            CaptureStatusKind::LiveReady,
            live_msg,
            live_detail,
            Some(game.pid),
            Some(candidate.transport()),
            Some(candidate.interface().to_string()),
        );
    };

    let mut ordinal: u64 = 0;
    let mut last_health_check = Instant::now();

    // Phase E: Align RC4 + proto2 FIRST, then announce SessionStarted / LiveReady!
    let live_res: Result<()> = (|| match candidate {
        ConnectionCandidate::Tcp { .. } => {
            let mut handoff = align_tcp_init_buffer(&init_tcp, &snapshot, schema)?;
            announce_live(&mut announced_live, last_hint);
            replay_init_blocks(
                &mut decoder,
                std::mem::take(&mut handoff.init_blocks),
                stop,
                tx,
                &mut ordinal,
            );
            let mut queue: VecDeque<CaptureEvent> = VecDeque::new();
            for pkt in std::mem::take(&mut handoff.remaining_packets) {
                queue.push_back(CaptureEvent::Packet(ParsedL4Packet::Tcp(pkt)));
            }
            while let Ok(ev) = rx.try_recv() {
                queue.push_back(ev);
            }

            while !stop.load(Ordering::Relaxed) {
                let ev = if let Some(q) = queue.pop_front() {
                    q
                } else {
                    match rx.try_recv() {
                        Ok(v) => v,
                        Err(async_channel::TryRecvError::Empty) => {
                            let gap_now_ms = gap_clock_now_ms();
                            let (chunks, gaps) = handoff.cipher.tick(gap_now_ms)?;
                            process_cipher_output(
                                &mut handoff.block_stream,
                                &mut decoder,
                                chunks,
                                gaps,
                                Utc::now().timestamp_millis(),
                                tx,
                                &mut ordinal,
                            )?;
                            if last_health_check.elapsed() >= Duration::from_secs(2) {
                                last_health_check = Instant::now();
                                if let DiscoveryStatus::Running(now) = discover_game(
                                    Some(game.pid),
                                    Some(game.process_start_filetime),
                                    None,
                                ) {
                                    if !still_bound(&now, candidate) {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        Err(async_channel::TryRecvError::Closed) => break,
                    }
                };

                match ev {
                    CaptureEvent::Packet(ParsedL4Packet::Tcp(t)) => {
                        if !process_live_tcp_packet(
                            t,
                            &mut handoff.cipher,
                            &mut handoff.block_stream,
                            &mut decoder,
                            tx,
                            &mut ordinal,
                        )? {
                            break;
                        }
                    }
                    CaptureEvent::Error(e) => bail!("live TCP capture error: {e}"),
                    CaptureEvent::Closed => break,
                    _ => {}
                }
            }
            Ok(())
        }
        ConnectionCandidate::Kcp {
            envelope, remote, ..
        } => {
            let mut handoff =
                align_kcp_init_buffer(&init_udp, *envelope, *remote, &snapshot, schema)?;
            announce_live(&mut announced_live, last_hint);
            replay_init_blocks(
                &mut decoder,
                std::mem::take(&mut handoff.init_blocks),
                stop,
                tx,
                &mut ordinal,
            );
            while !stop.load(Ordering::Relaxed) {
                match rx.try_recv() {
                    Ok(CaptureEvent::Packet(ParsedL4Packet::Udp(u))) => {
                        if u.src_ip != handoff.src_ip
                            || u.src_port != handoff.src_port
                            || u.dst_ip != handoff.dst_ip
                            || u.dst_port != handoff.dst_port
                        {
                            continue;
                        }
                        let Ok(unwrapped) =
                            unwrap_datagram(&u.payload, Some(*remote), Some(*envelope))
                        else {
                            continue;
                        };
                        let Ok(segs) = parse_segments(unwrapped.body) else {
                            continue;
                        };
                        let gap_now_ms = gap_clock_now_ms();
                        for seg in segs {
                            if seg.conversation != handoff.conversation {
                                continue;
                            }
                            let chunks = handoff.push_live_segment(
                                seg,
                                u.observed_at_ms,
                                u.frame,
                                gap_now_ms,
                            )?;
                            for ch in chunks {
                                let plain = handoff.rc4_state.crypt(&ch.data);
                                process_plain_chunk(
                                    &mut handoff.block_stream,
                                    &mut decoder,
                                    &plain,
                                    FragmentMeta {
                                        seq: ch.offset,
                                        observed_at_ms: ch.observed_at_ms,
                                        frame: ch.frame,
                                    },
                                    tx,
                                    &mut ordinal,
                                )?;
                            }
                        }
                    }
                    Ok(CaptureEvent::Error(e)) => bail!("live KCP capture error: {e}"),
                    Ok(CaptureEvent::Closed) => break,
                    Err(async_channel::TryRecvError::Empty) => {
                        let gap_now_ms = gap_clock_now_ms();
                        handoff.kcp_stream.tick(gap_now_ms)?;
                        if last_health_check.elapsed() >= Duration::from_secs(2) {
                            last_health_check = Instant::now();
                            if let DiscoveryStatus::Running(now) = discover_game(
                                Some(game.pid),
                                Some(game.process_start_filetime),
                                Some(*remote),
                            ) {
                                if !still_bound(&now, candidate) {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(async_channel::TryRecvError::Closed) => break,
                    _ => {}
                }
            }
            Ok(())
        }
    })();

    live_cap.stop();
    *reached_live = announced_live;
    if announced_live {
        let reason = match &live_res {
            Ok(()) => "capture-ended".to_string(),
            Err(e) => e.to_string(),
        };
        let _ = tx.send_blocking(CaptureServiceEvent::SessionEnded { reason });
    }
    live_res
}

/// Process a single live TCP packet, returning `Ok(true)` to continue the live loop or
/// `Ok(false)` to terminate (`RST` immediately, or after processing any payload piggybacked
/// on `FIN+PSH+ACK`).
pub(crate) fn process_live_tcp_packet(
    t: CapturedTcpPacket,
    cipher: &mut OrderedCipher,
    bs: &mut BlockStream,
    decoder: &mut ProtoDecoderWorker,
    tx: &async_channel::Sender<CaptureServiceEvent>,
    ordinal: &mut u64,
) -> Result<bool> {
    if t.rst() {
        return Ok(false);
    }
    let is_fin = t.fin();
    if !t.payload.is_empty() {
        let obs_ms = t.observed_at_ms;
        let gap_now_ms = gap_clock_now_ms();
        let (push_chunks, push_gaps) = cipher.push(
            TcpPacket {
                seq: t.seq_raw as u64,
                data: t.payload,
                observed_at_ms: obs_ms,
                frame: t.frame,
            },
            gap_now_ms,
        )?;
        process_cipher_output(bs, decoder, push_chunks, push_gaps, obs_ms, tx, ordinal)?;
        let chunks = cipher.drain(gap_now_ms)?;
        for ch in chunks {
            process_plain_chunk(
                bs,
                decoder,
                &ch.plain,
                FragmentMeta {
                    seq: ch.seq,
                    observed_at_ms: ch.observed_at_ms,
                    frame: ch.frame,
                },
                tx,
                ordinal,
            )?;
        }
    }
    if is_fin {
        return Ok(false);
    }
    Ok(true)
}

fn process_cipher_output(
    bs: &mut BlockStream,
    decoder: &mut ProtoDecoderWorker,
    chunks: Vec<DecryptedChunk>,
    gaps: Vec<TcpGapEvent>,
    gap_observed_at_ms: i64,
    tx: &async_channel::Sender<CaptureServiceEvent>,
    ordinal: &mut u64,
) -> Result<()> {
    let mut chunk_iter = chunks.into_iter().peekable();
    for g in gaps {
        while chunk_iter.peek().is_some_and(|ch| ch.end_seq <= g.from_seq) {
            let ch = chunk_iter.next().unwrap();
            process_plain_chunk(
                bs,
                decoder,
                &ch.plain,
                FragmentMeta {
                    seq: ch.seq,
                    observed_at_ms: ch.observed_at_ms,
                    frame: ch.frame,
                },
                tx,
                ordinal,
            )?;
        }
        bs.resync();
        let gap_out = decoder.handle_transport_gap();
        let _ = tx.send_blocking(CaptureServiceEvent::TransportGap {
            bytes: g.bytes,
            observed_at_ms: gap_observed_at_ms,
        });
        emit_decoded(tx, ordinal, gap_observed_at_ms, gap_out);
    }
    for ch in chunk_iter {
        process_plain_chunk(
            bs,
            decoder,
            &ch.plain,
            FragmentMeta {
                seq: ch.seq,
                observed_at_ms: ch.observed_at_ms,
                frame: ch.frame,
            },
            tx,
            ordinal,
        )?;
    }
    Ok(())
}

pub(crate) fn replay_init_blocks(
    decoder: &mut ProtoDecoderWorker,
    init_blocks: Vec<EmittedBlock>,
    stop: &AtomicBool,
    tx: &async_channel::Sender<CaptureServiceEvent>,
    ordinal: &mut u64,
) {
    for blk in init_blocks {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Ok(out) = decoder.decode_body(&blk.body) {
            emit_decoded(tx, ordinal, blk.observed_at_ms, out);
        }
    }
}

fn process_plain_chunk(
    bs: &mut BlockStream,
    decoder: &mut ProtoDecoderWorker,
    plain: &[u8],
    meta: FragmentMeta,
    tx: &async_channel::Sender<CaptureServiceEvent>,
    ordinal: &mut u64,
) -> Result<()> {
    let (blocks, _) = bs.push(plain, meta)?;
    for blk in blocks {
        if let Ok(out) = decoder.decode_body(&blk.body) {
            emit_decoded(tx, ordinal, blk.observed_at_ms, out);
        }
    }
    Ok(())
}

fn emit_decoded(
    tx: &async_channel::Sender<CaptureServiceEvent>,
    ordinal: &mut u64,
    observed_at_ms: i64,
    output: DecodedRpcOutput,
) {
    *ordinal += 1;
    let observed_at_utc = chrono::DateTime::from_timestamp_millis(observed_at_ms)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_default();
    let _ = tx.send_blocking(CaptureServiceEvent::Decoded {
        ordinal: *ordinal,
        observed_at_ms,
        observed_at_utc,
        output,
    });
}
