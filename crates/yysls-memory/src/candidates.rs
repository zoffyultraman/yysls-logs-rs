//! Capture candidate generation, BPF filter builder, tier prioritization, and round-robin selector.
//!
//! 1:1 Rust port of `resources/modules/acquisition/connection-candidates.cjs`.

use crate::discover::{DiscoveredGame, TcpFlow, UdpEndpoint};
use crate::state_reader::TransportProtocol;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use yysls_proto::kcp::{KcpEnvelope, RemoteEndpoint};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopbackRelay {
    pub address: Ipv4Addr,
    pub port: u16,
    #[serde(rename = "clientAddress")]
    pub client_address: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport")]
pub enum ConnectionCandidate {
    #[serde(rename = "tcp")]
    Tcp {
        flow: TcpFlow,
        interface: String,
        #[serde(default)]
        pppoe: bool,
    },
    #[serde(rename = "kcp")]
    Kcp {
        interface: String,
        endpoint: UdpEndpoint,
        remote: RemoteEndpoint,
        envelope: KcpEnvelope,
        relay: Option<LoopbackRelay>,
        #[serde(default)]
        pppoe: bool,
    },
}

impl ConnectionCandidate {
    pub fn interface(&self) -> &str {
        match self {
            Self::Tcp { interface, .. } | Self::Kcp { interface, .. } => interface,
        }
    }

    pub fn transport(&self) -> TransportProtocol {
        match self {
            Self::Tcp { .. } => TransportProtocol::Tcp,
            Self::Kcp { .. } => TransportProtocol::Kcp,
        }
    }

    /// Direct routes (tier 0) before HTTP/HTTPS ports 80/443 (tier 1) before loopback/accelerator relays (tier 2).
    pub fn tier(&self) -> u8 {
        match self {
            Self::Kcp { envelope, .. } => match envelope {
                KcpEnvelope::Direct => 0,
                KcpEnvelope::UuIpv4 => 2,
            },
            Self::Tcp { flow, .. } => {
                if flow.server_address.is_loopback() {
                    2
                } else if matches!(flow.server_port, 80 | 443) {
                    1
                } else {
                    0
                }
            }
        }
    }

    /// Canonical deduplication and ordering key.
    pub fn key(&self) -> String {
        match self {
            Self::Tcp {
                flow, interface, ..
            } => format!(
                "tcp|{}|{}:{}->{}:{}",
                interface.to_ascii_lowercase(),
                flow.client_address,
                flow.client_port,
                flow.server_address,
                flow.server_port
            ),
            Self::Kcp {
                interface,
                endpoint,
                remote,
                envelope,
                relay,
                ..
            } => format!(
                "kcp|{}|{:?}|{}:{}|{}:{}|{:?}",
                interface.to_ascii_lowercase(),
                envelope,
                endpoint.client_address,
                endpoint.client_port,
                remote.address,
                remote.port,
                relay
            ),
        }
    }

    /// Exact BPF filter expression matching `captureFilter(c)` in `connection-candidates.cjs`.
    pub fn bpf_filter(&self) -> Result<String> {
        let (ip_filter, pppoe) = match self {
            Self::Tcp { flow, pppoe, .. } => {
                if flow.server_port == 0 || flow.client_port == 0 {
                    bail!("Invalid TCP flow ports");
                }
                (
                    format!(
                        "tcp and src host {} and src port {} and dst host {} and dst port {}",
                        flow.server_address, flow.server_port, flow.client_address, flow.client_port
                    ),
                    *pppoe,
                )
            }
            Self::Kcp {
                endpoint,
                remote,
                envelope,
                relay,
                pppoe,
                ..
            } => {
                if remote.port == 0 || endpoint.client_port == 0 {
                    bail!("Invalid KCP ports");
                }
                match envelope {
                    KcpEnvelope::UuIpv4 => {
                        let Some(r) = relay else {
                            bail!("Missing loopback relay for uu-ipv4");
                        };
                        if !r.address.is_loopback() || !r.client_address.is_loopback() {
                            bail!("Relay must be a game-owned loopback peer");
                        }
                        let ip_u32 = u32::from_be_bytes(remote.address.octets());
                        (
                            format!(
                                "udp and src host {} and src port {} and dst host {} and dst port {} and udp[8:4] = 0 and udp[12:4] = 0x{ip_u32:x} and udp[16:2] = {}",
                                r.address, r.port, r.client_address, endpoint.client_port, remote.port
                            ),
                            *pppoe,
                        )
                    }
                    KcpEnvelope::Direct => {
                        let dst_clause = if endpoint.client_address.is_unspecified() {
                            String::new()
                        } else {
                            format!(" and dst host {}", endpoint.client_address)
                        };
                        (
                            format!(
                                "udp and src host {} and src port {} and dst port {}{}",
                                remote.address, remote.port, endpoint.client_port, dst_clause
                            ),
                            *pppoe,
                        )
                    }
                }
            }
        };

        if pppoe {
            Ok(format!("pppoes and ({ip_filter})"))
        } else {
            Ok(ip_filter)
        }
    }
}

/// Build deduplicated capture candidates from a discovered game snapshot and connection readiness.
pub fn build_candidates(
    game: &DiscoveredGame,
    protocol: TransportProtocol,
    kcp_remote: Option<RemoteEndpoint>,
) -> Vec<ConnectionCandidate> {
    let mut unique: BTreeMap<String, ConnectionCandidate> = BTreeMap::new();

    match protocol {
        TransportProtocol::Kcp => {
            let Some(remote) = kcp_remote else {
                return Vec::new();
            };
            for ep in &game.udp_endpoints {
                if ep.client_port == 0 {
                    continue;
                }
                for f in &game.flows {
                    if f.server_address.is_loopback()
                        && f.client_address.is_loopback()
                        && (ep.client_address.is_unspecified()
                            || ep.client_address == f.client_address)
                    {
                        let cand = ConnectionCandidate::Kcp {
                            interface: "\\Device\\NPF_Loopback".to_string(),
                            endpoint: ep.clone(),
                            remote,
                            envelope: KcpEnvelope::UuIpv4,
                            relay: Some(LoopbackRelay {
                                address: f.server_address,
                                port: f.server_port,
                                client_address: f.client_address,
                            }),
                            pppoe: false,
                        };
                        unique.entry(cand.key()).or_insert(cand);
                    }
                }
                for r in &game.udp_routes {
                    if r.endpoint == *ep {
                        let cand = ConnectionCandidate::Kcp {
                            interface: r.interface.clone(),
                            endpoint: ep.clone(),
                            remote,
                            envelope: KcpEnvelope::Direct,
                            relay: None,
                            pppoe: r.method == "pppoe-ethernet",
                        };
                        unique.entry(cand.key()).or_insert(cand);
                    }
                }
            }
        }
        TransportProtocol::Tcp => {
            for flow in &game.flows {
                let matching: Vec<_> = game
                    .interface_selection
                    .iter()
                    .filter(|s| s.flow == *flow)
                    .collect();
                let devices: HashSet<&str> = matching.iter().map(|s| s.interface.as_str()).collect();
                if devices.len() == 1 {
                    let sel = matching[0];
                    let cand = ConnectionCandidate::Tcp {
                        flow: flow.clone(),
                        interface: sel.interface.clone(),
                        pppoe: sel.method == "pppoe-ethernet",
                    };
                    unique.entry(cand.key()).or_insert(cand);
                }
            }
        }
    }

    unique.into_values().collect()
}

pub fn still_bound(game: &DiscoveredGame, cand: &ConnectionCandidate) -> bool {
    match cand {
        ConnectionCandidate::Tcp { flow, .. } => game.flows.contains(flow),
        ConnectionCandidate::Kcp { endpoint, .. } => game.udp_endpoints.contains(endpoint),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingHint {
    pub pid: u32,
    #[serde(rename = "processStartFiletime")]
    pub process_start_filetime: u64,
    #[serde(rename = "clientBuildSha256")]
    pub client_build_sha256: String,
    #[serde(rename = "processPath")]
    pub process_path: String,
    #[serde(rename = "candidateKey")]
    pub candidate_key: String,
}

impl RoutingHint {
    pub fn matches(&self, cand: &ConnectionCandidate, game: &DiscoveredGame, build_sha: &str) -> bool {
        self.pid == game.pid
            && self.process_start_filetime == game.process_start_filetime
            && self.client_build_sha256 == build_sha
            && self
                .process_path
                .eq_ignore_ascii_case(&game.module_path.to_string_lossy())
            && self.candidate_key == cand.key()
    }
}

#[derive(Debug, Clone)]
pub struct SelectedCandidate {
    pub candidate: ConnectionCandidate,
    pub attempts: usize,
    pub preferred: bool,
    pub tier: u8,
}

/// Stable tier-prioritized round-robin selector matching `CandidateSelector` in `connection-candidates.cjs`.
#[derive(Default)]
pub struct CandidateSelector {
    context: Option<String>,
    pending: Vec<String>,
    seen: HashSet<String>,
    attempts: HashMap<String, usize>,
}

impl CandidateSelector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.pending.clear();
        self.seen.clear();
    }

    pub fn next(
        &mut self,
        list: &[ConnectionCandidate],
        context: &str,
        preferred_key: Option<&str>,
    ) -> Option<SelectedCandidate> {
        if self.context.as_deref() != Some(context) {
            self.context = Some(context.to_string());
            self.pending.clear();
            self.seen.clear();
            self.attempts.clear();
        }

        let current: HashMap<String, &ConnectionCandidate> =
            list.iter().map(|c| (c.key(), c)).collect();
        self.pending.retain(|k| current.contains_key(k));
        self.attempts.retain(|k, _| current.contains_key(k));
        self.seen.retain(|k| current.contains_key(k));

        let queued: HashSet<String> = self.pending.iter().cloned().collect();
        let mut additions: Vec<String> = current
            .keys()
            .filter(|k| !queued.contains(*k) && !self.seen.contains(*k))
            .cloned()
            .collect();
        additions.sort();
        self.pending.extend(additions);

        if self.pending.is_empty() {
            self.seen.clear();
            let mut all: Vec<String> = current.keys().cloned().collect();
            all.sort();
            self.pending = all;
        }

        self.pending.sort_by(|a, b| {
            let pa = preferred_key == Some(a.as_str());
            let pb = preferred_key == Some(b.as_str());
            let ta = current[a].tier();
            let tb = current[b].tier();
            pb.cmp(&pa).then_with(|| ta.cmp(&tb))
        });

        let key = self.pending.first()?.clone();
        self.pending.remove(0);
        self.seen.insert(key.clone());
        let att = self.attempts.entry(key.clone()).or_insert(0);
        *att += 1;
        let cand = (*current[&key]).clone();
        let tier = cand.tier();
        Some(SelectedCandidate {
            candidate: cand,
            attempts: *att,
            preferred: preferred_key == Some(key.as_str()),
            tier,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferred_key_beats_lower_tier_and_reset_retries_immediately() {
        let remote = RemoteEndpoint {
            address: Ipv4Addr::new(42, 186, 150, 22),
            port: 21308,
        };
        let direct_tier0 = ConnectionCandidate::Kcp {
            interface: "\\Device\\NPF_{DIRECT}".to_string(),
            endpoint: UdpEndpoint {
                client_address: Ipv4Addr::new(192, 168, 1, 10),
                client_port: 50001,
            },
            remote,
            envelope: KcpEnvelope::Direct,
            relay: None,
            pppoe: false,
        };
        let uu_tier2 = ConnectionCandidate::Kcp {
            interface: "\\Device\\NPF_Loopback".to_string(),
            endpoint: UdpEndpoint {
                client_address: Ipv4Addr::new(0, 0, 0, 0),
                client_port: 50002,
            },
            remote,
            envelope: KcpEnvelope::UuIpv4,
            relay: Some(LoopbackRelay {
                address: Ipv4Addr::new(127, 0, 0, 1),
                port: 16666,
                client_address: Ipv4Addr::new(127, 0, 0, 1),
            }),
            pppoe: false,
        };
        let cands = vec![direct_tier0.clone(), uu_tier2.clone()];
        let pref = uu_tier2.key();

        let mut selector = CandidateSelector::new();

        // Preferred tier-2 candidate must be chosen BEFORE tier-0 direct candidate.
        let first = selector.next(&cands, "ctx-kcp", Some(pref.as_str())).unwrap();
        assert_eq!(first.candidate.key(), pref);
        assert!(first.preferred);
        assert_eq!(first.tier, 2);

        // Without reset(), selector moves on to the remaining unseen tier-0 candidate.
        let second = selector.next(&cands, "ctx-kcp", Some(pref.as_str())).unwrap();
        assert_eq!(second.candidate.key(), direct_tier0.key());
        assert!(!second.preferred);

        // After a live session ends on the proven candidate, reset() immediately retries preferred_key first.
        selector.reset();
        let recovered = selector.next(&cands, "ctx-kcp", Some(pref.as_str())).unwrap();
        assert_eq!(recovered.candidate.key(), pref);
        assert!(recovered.preferred);
        assert_eq!(recovered.tier, 2);
    }
}
