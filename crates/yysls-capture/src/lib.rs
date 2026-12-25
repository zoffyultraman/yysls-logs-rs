pub mod l2_l4;
pub mod npcap_live;
pub mod probe;
pub mod session;

pub use probe::{NpcapAdapter, NpcapProbeReport, is_process_elevated, locate_wpcap_dll, probe_npcap};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l2_l4::{
        CapturedTcpPacket, CapturedUdpPacket, DLT_EN10MB, DLT_NULL, ParsedL4Packet,
        parse_link_layer_packet,
    };
    use crate::session::{
        CachedResolvedSchema, CaptureServiceEvent, CaptureStatusKind, ConnectionCheckOutcome,
        MAX_KCP_PREBUFFER_BYTES, RUNTIME_SCHEMA_RETRY_BACKOFF, RuntimeSchemaBackoff,
        SchemaCacheKey, UNAVAILABLE_DIAG_COOLDOWN, align_kcp_init_buffer, align_tcp_init_buffer,
        build_live_session_metadata, emit_diagnostic, evaluate_connection_readiness_result,
        format_live_ready_status, format_waiting_schema_detail, gap_clock_now_ms,
        process_live_tcp_packet, replay_init_blocks, sanitize_decoder_proof,
    };
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use yysls_memory::auto_adapt::{load_cached_adapted_profile, save_cached_adapted_profile};
    use yysls_memory::decoder_profiles::ClientBuildCatalog;
    use yysls_memory::fingerprint::GameDataProfile;
    use yysls_memory::state_reader::{
        ConnectionReadiness, Rc4SnapshotResult, StateReadFailure, TransportProtocol,
    };
    use yysls_proto::descriptor::GateClientSchema;
    use yysls_proto::framing::FragmentMeta;
    use yysls_proto::kcp::{
        IKCP_CMD_ACK, IKCP_CMD_PUSH, IKCP_CMD_WASK, IKCP_CMD_WINS, KcpEnvelope, RemoteEndpoint,
        parse_segments,
    };
    use yysls_proto::rc4::Rc4State;
    use yysls_proto::schema_dict::{DecoderProof, SchemaDictionary, SchemaSource};
    use yysls_proto::streams::ProtoDecoderWorker;
    use yysls_proto::tcp::TcpPacket;

    fn build_sample_rpc_bodies(schema: &GateClientSchema) -> Vec<Vec<u8>> {
        use prost_reflect::prost::Message as _;
        use prost_reflect::{DynamicMessage, Kind, Value};

        let mut sample_bodies: Vec<Vec<u8>> = Vec::new();
        for mi in 0..schema.method_count() as u16 {
            let Some(desc) = schema.method_descriptor(mi) else {
                continue;
            };
            let mut msg = DynamicMessage::new(desc.clone());
            let mut set_any = false;
            let mut all_req_ok = true;
            for f in desc.fields() {
                if f.is_list() || f.is_map() {
                    if f.cardinality() == prost_reflect::Cardinality::Required {
                        all_req_ok = false;
                    }
                    continue;
                }
                let val = match f.kind() {
                    Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Some(Value::I32(1)),
                    Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Some(Value::I64(1)),
                    Kind::Uint32 | Kind::Fixed32 => Some(Value::U32(1)),
                    Kind::Uint64 | Kind::Fixed64 => Some(Value::U64(1)),
                    Kind::Bool => Some(Value::Bool(true)),
                    Kind::String => Some(Value::String("ok".to_string())),
                    Kind::Bytes => Some(Value::Bytes(vec![1, 2, 3, 4].into())),
                    _ => None,
                };
                if let Some(v) = val {
                    msg.set_field(&f, v);
                    set_any = true;
                } else if f.cardinality() == prost_reflect::Cardinality::Required {
                    all_req_ok = false;
                }
            }
            if set_any && all_req_ok {
                let mut body = mi.to_le_bytes().to_vec();
                body.extend_from_slice(&msg.encode_to_vec());
                if schema.decode_rpc_body(&body).is_ok() {
                    sample_bodies.push(body);
                    if sample_bodies.len() >= 2 {
                        break;
                    }
                }
            }
        }
        assert_eq!(sample_bodies.len(), 2, "expected 2 populated IGateClient methods");
        sample_bodies
    }

    fn encode_kcp_seg(conv: u32, cmd: u8, sn: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 24 + payload.len()];
        out[0..4].copy_from_slice(&conv.to_le_bytes());
        out[4] = cmd;
        out[12..16].copy_from_slice(&sn.to_le_bytes());
        out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        out[24..].copy_from_slice(payload);
        out
    }

    fn build_ipv4_tcp(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45; // IPv4, IHL=5
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip[9] = 6; // TCP
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);

        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[12] = 0x50; // data offset = 5 (20B)
        tcp[13] = 0x18; // PSH+ACK

        ip.extend_from_slice(&tcp);
        ip.extend_from_slice(payload);
        ip
    }

    fn build_ipv4_udp(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = (20 + udp_len) as u16;
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip[9] = 17; // UDP
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);

        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&sport.to_be_bytes());
        udp[2..4].copy_from_slice(&dport.to_be_bytes());
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());

        ip.extend_from_slice(&udp);
        ip.extend_from_slice(payload);
        ip
    }

    #[test]
    fn parses_ethernet_vlan_pppoe_and_loopback_packets() {
        let ipv4_tcp = build_ipv4_tcp([42, 186, 1, 2], 12345, [192, 168, 1, 10], 54321, 999, b"HELLO");

        // 1. Plain Ethernet (DLT_EN10MB)
        let mut eth = vec![0u8; 14];
        eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        eth.extend_from_slice(&ipv4_tcp);
        match parse_link_layer_packet(DLT_EN10MB, &eth, 1000, 1).unwrap() {
            ParsedL4Packet::Tcp(t) => {
                assert_eq!(t.src_ip, Ipv4Addr::new(42, 186, 1, 2));
                assert_eq!(t.src_port, 12345);
                assert_eq!(t.dst_port, 54321);
                assert_eq!(t.seq_raw, 999);
                assert_eq!(t.payload, b"HELLO");
            }
            _ => panic!("expected TCP"),
        }

        // 2. Ethernet + 802.1Q VLAN + PPPoE Session (0x8864) + PPP IPv4 (0x0021)
        let mut pppoe = vec![0u8; 14];
        pppoe[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        pppoe.extend_from_slice(&[0x00, 0x0a, 0x88, 0x64]); // VLAN 10 -> PPPoE Session
        let ppp_payload_len = (2 + ipv4_tcp.len()) as u16;
        pppoe.extend_from_slice(&[0x11, 0x00, 0x00, 0x01]); // ver/type, code=0, sid=1
        pppoe.extend_from_slice(&ppp_payload_len.to_be_bytes());
        pppoe.extend_from_slice(&0x0021u16.to_be_bytes()); // PPP IPv4
        pppoe.extend_from_slice(&ipv4_tcp);
        match parse_link_layer_packet(DLT_EN10MB, &pppoe, 2000, 2).unwrap() {
            ParsedL4Packet::Tcp(t) => {
                assert_eq!(t.payload, b"HELLO");
                assert_eq!(t.seq_raw, 999);
            }
            _ => panic!("expected TCP over PPPoE"),
        }

        // 3. Npcap Loopback (DLT_NULL, 4-byte host-endian AF_INET=2) + UDP
        let ipv4_udp = build_ipv4_udp([127, 0, 0, 1], 16666, [127, 0, 0, 1], 55000, b"KCPDATA");
        let mut loop_pkt = Vec::new();
        loop_pkt.extend_from_slice(&2u32.to_ne_bytes());
        loop_pkt.extend_from_slice(&ipv4_udp);
        match parse_link_layer_packet(DLT_NULL, &loop_pkt, 3000, 3).unwrap() {
            ParsedL4Packet::Udp(u) => {
                assert_eq!(u.src_ip, Ipv4Addr::new(127, 0, 0, 1));
                assert_eq!(u.src_port, 16666);
                assert_eq!(u.dst_port, 55000);
                assert_eq!(u.payload, b"KCPDATA");
            }
            _ => panic!("expected UDP over DLT_NULL"),
        }
    }

    #[test]
    fn tcp_init_handoff_aligns_midstream_rc4_and_decodes_proto_frames() {
        use prost_reflect::prost::Message as _;
        use prost_reflect::{DynamicMessage, Kind, Value};

        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();

        // Dynamically build two valid populated proto2 RPC bodies across distinct methods
        let mut sample_bodies: Vec<Vec<u8>> = Vec::new();
        for mi in 0..schema.method_count() as u16 {
            let Some(desc) = schema.method_descriptor(mi) else {
                continue;
            };
            let mut msg = DynamicMessage::new(desc.clone());
            let mut set_any = false;
            let mut all_req_ok = true;
            for f in desc.fields() {
                if f.is_list() || f.is_map() {
                    if f.cardinality() == prost_reflect::Cardinality::Required {
                        all_req_ok = false;
                    }
                    continue;
                }
                let val = match f.kind() {
                    Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Some(Value::I32(1)),
                    Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Some(Value::I64(1)),
                    Kind::Uint32 | Kind::Fixed32 => Some(Value::U32(1)),
                    Kind::Uint64 | Kind::Fixed64 => Some(Value::U64(1)),
                    Kind::Bool => Some(Value::Bool(true)),
                    Kind::String => Some(Value::String("ok".to_string())),
                    Kind::Bytes => Some(Value::Bytes(vec![1, 2, 3, 4].into())),
                    _ => None,
                };
                if let Some(v) = val {
                    msg.set_field(&f, v);
                    set_any = true;
                } else if f.cardinality() == prost_reflect::Cardinality::Required {
                    all_req_ok = false;
                }
            }
            if set_any && all_req_ok {
                let mut body = mi.to_le_bytes().to_vec();
                body.extend_from_slice(&msg.encode_to_vec());
                if schema.decode_rpc_body(&body).is_ok() {
                    sample_bodies.push(body);
                    if sample_bodies.len() >= 2 {
                        break;
                    }
                }
            }
        }
        assert_eq!(sample_bodies.len(), 2, "expected 2 populated IGateClient methods");

        // Build 12 valid framed RPC records alternating across the 2 methods
        let mut plain = Vec::new();
        for idx in 0..12usize {
            let body = &sample_bodies[idx % 2];
            plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain.extend_from_slice(body);
        }

        let snap_cursor = plain.len() / 2;
        let mut enc = Rc4State::init_from_key(b"tcp-handoff-alignment-test").unwrap();
        let mut cipher = Vec::with_capacity(plain.len());
        let mut snap_state = None;
        for (idx, &b) in plain.iter().enumerate() {
            if idx == snap_cursor {
                snap_state = Some(enc.clone());
            }
            cipher.push(b ^ enc.step());
        }

        // Split into 3 TCP segments spanning the snapshot time
        let s1 = cipher.len() / 3;
        let s2 = (cipher.len() * 2) / 3;
        let pkts = vec![
            CapturedTcpPacket {
                frame: 1,
                observed_at_ms: 1000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 10_000,
                flags: 0x18,
                payload: cipher[0..s1].to_vec(),
            },
            CapturedTcpPacket {
                frame: 2,
                observed_at_ms: 5000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 10_000 + s1 as u32,
                flags: 0x18,
                payload: cipher[s1..s2].to_vec(),
            },
            CapturedTcpPacket {
                frame: 3,
                observed_at_ms: 8000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 10_000 + s2 as u32,
                flags: 0x18,
                payload: cipher[s2..].to_vec(),
            },
        ];

        let snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Tcp,
            remote_endpoint: None,
            rc4_state: snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145b7ff98,
            snapshot_at_ms: 5_500,
            snapshot_at_utc: "2026-12-23T08:00:05.500Z".to_string(),
            total_bytes_read: 1040,
        };

        let handoff = align_tcp_init_buffer(&pkts, &snapshot, &schema).unwrap();
        assert_eq!(handoff.alignment.cursor, Some(snap_cursor));
        assert_eq!(handoff.origin_seq, 10_000);
        assert_eq!(handoff.init_blocks.len(), 12);
        assert_eq!(handoff.init_blocks[0].observed_at_ms, 1000);
        assert_eq!(handoff.init_blocks[11].observed_at_ms, 8000);
    }

    #[test]
    fn kcp_init_handoff_ignores_ack_wask_zero_sn_and_aligns_rc4() {
        use prost_reflect::prost::Message as _;
        use prost_reflect::{DynamicMessage, Kind, Value};

        fn encode_kcp_seg(conv: u32, cmd: u8, sn: u32, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![0u8; 24 + payload.len()];
            out[0..4].copy_from_slice(&conv.to_le_bytes());
            out[4] = cmd;
            out[12..16].copy_from_slice(&sn.to_le_bytes());
            out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            out[24..].copy_from_slice(payload);
            out
        }

        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();

        let mut sample_bodies: Vec<Vec<u8>> = Vec::new();
        for mi in 0..schema.method_count() as u16 {
            let Some(desc) = schema.method_descriptor(mi) else {
                continue;
            };
            let mut msg = DynamicMessage::new(desc.clone());
            let mut set_any = false;
            let mut all_req_ok = true;
            for f in desc.fields() {
                if f.is_list() || f.is_map() {
                    if f.cardinality() == prost_reflect::Cardinality::Required {
                        all_req_ok = false;
                    }
                    continue;
                }
                let val = match f.kind() {
                    Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Some(Value::I32(1)),
                    Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Some(Value::I64(1)),
                    Kind::Uint32 | Kind::Fixed32 => Some(Value::U32(1)),
                    Kind::Uint64 | Kind::Fixed64 => Some(Value::U64(1)),
                    Kind::Bool => Some(Value::Bool(true)),
                    Kind::String => Some(Value::String("ok".to_string())),
                    Kind::Bytes => Some(Value::Bytes(vec![1, 2, 3, 4].into())),
                    _ => None,
                };
                if let Some(v) = val {
                    msg.set_field(&f, v);
                    set_any = true;
                } else if f.cardinality() == prost_reflect::Cardinality::Required {
                    all_req_ok = false;
                }
            }
            if set_any && all_req_ok {
                let mut body = mi.to_le_bytes().to_vec();
                body.extend_from_slice(&msg.encode_to_vec());
                if schema.decode_rpc_body(&body).is_ok() {
                    sample_bodies.push(body);
                    if sample_bodies.len() >= 2 {
                        break;
                    }
                }
            }
        }
        assert_eq!(sample_bodies.len(), 2);

        let mut plain = Vec::new();
        for idx in 0..14usize {
            let body = &sample_bodies[idx % 2];
            plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain.extend_from_slice(body);
        }

        let snap_cursor = plain.len() / 2;
        let mut enc = Rc4State::init_from_key(b"kcp-handoff-alignment-test").unwrap();
        let mut cipher = Vec::with_capacity(plain.len());
        let mut snap_state = None;
        for (idx, &b) in plain.iter().enumerate() {
            if idx == snap_cursor {
                snap_state = Some(enc.clone());
            }
            cipher.push(b ^ enc.step());
        }

        // Split into 5 KCP PUSH segments: 0..3 continuous init run, 4 arrives live, 5 arrived early!
        let part = cipher.len() / 5;
        let c0 = &cipher[0..part];
        let c1 = &cipher[part..part * 2];
        let c2 = &cipher[part * 2..part * 3];
        let c3 = &cipher[part * 3..part * 4];
        let c4 = &cipher[part * 4..];

        let conv = 0x1234_5678u32;
        let src_ip = Ipv4Addr::new(42, 186, 150, 22);
        let dst_ip = Ipv4Addr::new(192, 168, 31, 222);
        let remote = RemoteEndpoint {
            address: src_ip,
            port: 21308,
        };
        let mk_udp = |frame: u64, ts: i64, payload: Vec<u8>| CapturedUdpPacket {
            frame,
            observed_at_ms: ts,
            src_ip,
            src_port: 21308,
            dst_ip,
            dst_port: 63514,
            payload,
        };

        // Mix control packets (ACK sn=12, WASK sn=0, WINS sn=0) + out-of-order PUSH + duplicate + future sn=50004
        let mut pkt1 = encode_kcp_seg(conv, IKCP_CMD_WASK, 0, &[]);
        pkt1.extend_from_slice(&encode_kcp_seg(conv, IKCP_CMD_ACK, 12, &[]));
        pkt1.extend_from_slice(&encode_kcp_seg(conv, IKCP_CMD_PUSH, 50_001, c1));

        let mut pkt2 = encode_kcp_seg(conv, IKCP_CMD_WINS, 0, &[]);
        pkt2.extend_from_slice(&encode_kcp_seg(conv, IKCP_CMD_PUSH, 50_000, c0));

        let pkts = vec![
            mk_udp(1, 1000, pkt1),
            mk_udp(2, 1500, pkt2),
            mk_udp(3, 2000, encode_kcp_seg(conv, IKCP_CMD_PUSH, 50_001, c1)), // duplicate retransmit
            mk_udp(4, 5000, encode_kcp_seg(conv, IKCP_CMD_PUSH, 50_002, c2)),
            mk_udp(5, 8000, encode_kcp_seg(conv, IKCP_CMD_PUSH, 50_004, c4)), // early future segment (50_003 missing)
        ];

        let snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Kcp,
            remote_endpoint: Some(remote),
            rc4_state: snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145ea9438,
            snapshot_at_ms: 4_500,
            snapshot_at_utc: "2026-12-24T08:15:00.000Z".to_string(),
            total_bytes_read: 1040,
        };

        let mut handoff =
            align_kcp_init_buffer(&pkts, KcpEnvelope::Direct, remote, &snapshot, &schema).unwrap();
        assert_eq!(handoff.conversation, conv);
        assert_eq!(handoff.alignment.cursor, Some(snap_cursor));
        // Pre-buffered future_runs must use the unified gap clock rather than stale packet
        // observed_at_ms (8000 ms), so an immediate live tick must not fail with a gap timeout.
        handoff.kcp_stream.tick(gap_clock_now_ms()).unwrap();
        assert!(!handoff.init_blocks.is_empty());

        // Now deliver missing live sn=50_003: KcpStream must emit BOTH 50_003 and pre-buffered 50_004!
        let seg3 = parse_segments(&encode_kcp_seg(conv, IKCP_CMD_PUSH, 50_003, c3))
            .unwrap()
            .pop()
            .unwrap();
        let chunks = handoff
            .kcp_stream
            .push(seg3, 8500, 6, gap_clock_now_ms())
            .unwrap();
        assert_eq!(chunks.len(), 2);
        let mut recovered = Vec::new();
        for ch in chunks {
            recovered.extend_from_slice(&handoff.rc4_state.crypt(&ch.data));
        }
        assert_eq!(recovered, plain[part * 3..]);
    }

    #[test]
    fn kcp_init_handoff_aligns_heavy_300kb_combat_burst_without_budget_error() {
        use prost_reflect::prost::Message as _;
        use prost_reflect::{DynamicMessage, Kind, Value};

        fn encode_kcp_seg(conv: u32, cmd: u8, sn: u32, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![0u8; 24 + payload.len()];
            out[0..4].copy_from_slice(&conv.to_le_bytes());
            out[4] = cmd;
            out[12..16].copy_from_slice(&sn.to_le_bytes());
            out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            out[24..].copy_from_slice(payload);
            out
        }

        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();

        let mut sample_bodies: Vec<Vec<u8>> = Vec::new();
        for mi in 0..schema.method_count() as u16 {
            let Some(desc) = schema.method_descriptor(mi) else {
                continue;
            };
            let mut msg = DynamicMessage::new(desc.clone());
            let mut set_any = false;
            let mut all_req_ok = true;
            for f in desc.fields() {
                if f.is_list() || f.is_map() {
                    if f.cardinality() == prost_reflect::Cardinality::Required {
                        all_req_ok = false;
                    }
                    continue;
                }
                let val = match f.kind() {
                    Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Some(Value::I32(1)),
                    Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Some(Value::I64(1)),
                    Kind::Uint32 | Kind::Fixed32 => Some(Value::U32(1)),
                    Kind::Uint64 | Kind::Fixed64 => Some(Value::U64(1)),
                    Kind::Bool => Some(Value::Bool(true)),
                    Kind::String => Some(Value::String("ok".to_string())),
                    Kind::Bytes => Some(Value::Bytes(vec![1, 2, 3, 4].into())),
                    _ => None,
                };
                if let Some(v) = val {
                    msg.set_field(&f, v);
                    set_any = true;
                } else if f.cardinality() == prost_reflect::Cardinality::Required {
                    all_req_ok = false;
                }
            }
            if set_any && all_req_ok {
                let mut body = mi.to_le_bytes().to_vec();
                body.extend_from_slice(&msg.encode_to_vec());
                if schema.decode_rpc_body(&body).is_ok() {
                    sample_bodies.push(body);
                    if sample_bodies.len() >= 2 {
                        break;
                    }
                }
            }
        }
        assert_eq!(sample_bodies.len(), 2);

        // Build ~300 KB of continuous valid framed RPCs (reproducing real 275 KB 10-man combat burst!)
        let mut plain = Vec::with_capacity(320 * 1024);
        let mut idx = 0usize;
        while plain.len() < 300 * 1024 {
            let body = &sample_bodies[idx % 2];
            plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain.extend_from_slice(body);
            idx += 1;
        }

        let snap_cursor = plain.len() / 2;
        let mut enc = Rc4State::init_from_key(b"kcp-heavy-300kb-burst-test").unwrap();
        let mut cipher = Vec::with_capacity(plain.len());
        let mut snap_state = None;
        for (i, &b) in plain.iter().enumerate() {
            if i == snap_cursor {
                snap_state = Some(enc.clone());
            }
            cipher.push(b ^ enc.step());
        }

        // Split into 1,000 ~300B KCP segments spanning 12,000 ms (matching 22:31:12 real log!)
        let conv = 0xCAFE_BABEu32;
        let src_ip = Ipv4Addr::new(42, 186, 150, 22);
        let dst_ip = Ipv4Addr::new(192, 168, 31, 222);
        let remote = RemoteEndpoint {
            address: src_ip,
            port: 21308,
        };
        let chunk_sz = 300usize;
        let total_chunks = (cipher.len() + chunk_sz - 1) / chunk_sz;
        let mut pkts = Vec::with_capacity(total_chunks);
        for (i, ch) in cipher.chunks(chunk_sz).enumerate() {
            let ts = 1_000 + ((i as i64) * 12_000) / (total_chunks as i64);
            pkts.push(CapturedUdpPacket {
                frame: (i + 1) as u64,
                observed_at_ms: ts,
                src_ip,
                src_port: 21308,
                dst_ip,
                dst_port: 63514,
                payload: encode_kcp_seg(conv, IKCP_CMD_PUSH, 80_000 + i as u32, ch),
            });
        }

        let snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Kcp,
            remote_endpoint: Some(remote),
            rc4_state: snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145ea9438,
            snapshot_at_ms: 7_000,
            snapshot_at_utc: "2026-12-24T22:31:06.000Z".to_string(),
            total_bytes_read: 1040,
        };

        let handoff =
            align_kcp_init_buffer(&pkts, KcpEnvelope::Direct, remote, &snapshot, &schema).unwrap();
        assert_eq!(handoff.conversation, conv);
        assert_eq!(handoff.alignment.cursor, Some(snap_cursor));
        assert_eq!(handoff.init_blocks.len(), idx);
        assert!(handoff.init_blocks.first().unwrap().observed_at_ms < 2_000);
        assert!(handoff.init_blocks.last().unwrap().observed_at_ms >= 10_000);
    }

    #[test]
    fn kcp_init_handoff_preserves_live_block_timestamps_after_nonzero_win_start_and_skip() {
        use prost_reflect::prost::Message as _;
        use prost_reflect::{DynamicMessage, Kind, Value};

        fn encode_kcp_seg(conv: u32, cmd: u8, sn: u32, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![0u8; 24 + payload.len()];
            out[0..4].copy_from_slice(&conv.to_le_bytes());
            out[4] = cmd;
            out[12..16].copy_from_slice(&sn.to_le_bytes());
            out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            out[24..].copy_from_slice(payload);
            out
        }

        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();

        let mut sample_bodies: Vec<Vec<u8>> = Vec::new();
        for mi in 0..schema.method_count() as u16 {
            let Some(desc) = schema.method_descriptor(mi) else {
                continue;
            };
            let mut msg = DynamicMessage::new(desc.clone());
            let mut set_any = false;
            let mut all_req_ok = true;
            for f in desc.fields() {
                if f.is_list() || f.is_map() {
                    if f.cardinality() == prost_reflect::Cardinality::Required {
                        all_req_ok = false;
                    }
                    continue;
                }
                let val = match f.kind() {
                    Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Some(Value::I32(1)),
                    Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Some(Value::I64(1)),
                    Kind::Uint32 | Kind::Fixed32 => Some(Value::U32(1)),
                    Kind::Uint64 | Kind::Fixed64 => Some(Value::U64(1)),
                    Kind::Bool => Some(Value::Bool(true)),
                    Kind::String => Some(Value::String("ok".to_string())),
                    Kind::Bytes => Some(Value::Bytes(vec![1, 2, 3, 4].into())),
                    _ => None,
                };
                if let Some(v) = val {
                    msg.set_field(&f, v);
                    set_any = true;
                } else if f.cardinality() == prost_reflect::Cardinality::Required {
                    all_req_ok = false;
                }
            }
            if set_any && all_req_ok {
                let mut body = mi.to_le_bytes().to_vec();
                body.extend_from_slice(&msg.encode_to_vec());
                if schema.decode_rpc_body(&body).is_ok() {
                    sample_bodies.push(body);
                    if sample_bodies.len() >= 2 {
                        break;
                    }
                }
            }
        }
        assert_eq!(sample_bodies.len(), 2);

        // Build >=32 KiB of complete framed RPCs for init so windowed alignment uses win_start > 0.
        let mut plain_init = Vec::with_capacity(36 * 1024);
        let mut idx = 0usize;
        while plain_init.len() < 32 * 1024 {
            let body = &sample_bodies[idx % 2];
            plain_init.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_init.extend_from_slice(body);
            idx += 1;
        }
        let init_len = plain_init.len();

        let mut plain_live = Vec::new();
        for live_idx in 0..4usize {
            let body = &sample_bodies[live_idx % 2];
            plain_live.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_live.extend_from_slice(body);
        }

        let mut plain_all = Vec::with_capacity(init_len + plain_live.len());
        plain_all.extend_from_slice(&plain_init);
        plain_all.extend_from_slice(&plain_live);

        let snap_cursor = (init_len * 3) / 4;
        let mut enc = Rc4State::init_from_key(b"kcp-handoff-seq-offset-test").unwrap();
        let mut cipher = Vec::with_capacity(plain_all.len());
        let mut snap_state = None;
        for (i, &b) in plain_all.iter().enumerate() {
            if i == snap_cursor {
                snap_state = Some(enc.clone());
            }
            cipher.push(b ^ enc.step());
        }

        let conv = 0x1357_2468u32;
        let src_ip = Ipv4Addr::new(42, 186, 150, 22);
        let dst_ip = Ipv4Addr::new(192, 168, 31, 222);
        let remote = RemoteEndpoint {
            address: src_ip,
            port: 21308,
        };
        let chunk_sz = 300usize;
        let cipher_init = &cipher[..init_len];
        let total_chunks = (cipher_init.len() + chunk_sz - 1) / chunk_sz;
        let mut pkts = Vec::with_capacity(total_chunks);
        for (i, ch) in cipher_init.chunks(chunk_sz).enumerate() {
            let ts = 1_000 + ((i as i64) * 10_000) / (total_chunks as i64);
            pkts.push(CapturedUdpPacket {
                frame: (i + 1) as u64,
                observed_at_ms: ts,
                src_ip,
                src_port: 21308,
                dst_ip,
                dst_port: 63514,
                payload: encode_kcp_seg(conv, IKCP_CMD_PUSH, 90_000 + i as u32, ch),
            });
        }

        let snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Kcp,
            remote_endpoint: Some(remote),
            rc4_state: snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145ea9438,
            snapshot_at_ms: 8_500,
            snapshot_at_utc: "2026-12-24T22:40:00.000Z".to_string(),
            total_bytes_read: 1040,
        };

        let mut handoff =
            align_kcp_init_buffer(&pkts, KcpEnvelope::Direct, remote, &snapshot, &schema).unwrap();
        assert_eq!(handoff.conversation, conv);
        assert_eq!(handoff.alignment.cursor, Some(snap_cursor));
        assert_eq!(handoff.kcp_stream.offset, init_len as u64);
        assert_eq!(handoff.init_blocks.len(), idx);
        assert!(handoff.init_blocks.first().unwrap().observed_at_ms < 2_000);
        assert!(handoff.init_blocks.last().unwrap().observed_at_ms >= 9_000);

        // Deliver the next live KCP segment after init and confirm BlockStream preserves real timestamps!
        let live_seg = parse_segments(&encode_kcp_seg(
            conv,
            IKCP_CMD_PUSH,
            90_000 + total_chunks as u32,
            &cipher[init_len..],
        ))
        .unwrap()
        .pop()
        .unwrap();
        let live_chunks = handoff
            .kcp_stream
            .push(live_seg, 15_432, 7777, 15_432)
            .unwrap();
        assert_eq!(live_chunks.len(), 1);
        let ch = &live_chunks[0];
        assert_eq!(ch.offset, init_len as u64);
        let live_plain = handoff.rc4_state.crypt(&ch.data);
        assert_eq!(live_plain, plain_live);

        let (blocks, _) = handoff
            .block_stream
            .push(
                &live_plain,
                FragmentMeta {
                    seq: ch.offset,
                    observed_at_ms: ch.observed_at_ms,
                    frame: ch.frame,
                },
            )
            .unwrap();
        assert_eq!(blocks.len(), 4);
        for blk in &blocks {
            assert_eq!(blk.observed_at_ms, 15_432);
            assert_eq!(blk.frame, 7777);
            assert!(blk.wire_sequence >= init_len as u64);
        }
    }

    #[test]
    fn tcp_init_handoff_handles_seq32_wraparound_and_preserves_live_block_timestamps() {
        use prost_reflect::prost::Message as _;
        use prost_reflect::{DynamicMessage, Kind, Value};

        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();

        let mut sample_bodies: Vec<Vec<u8>> = Vec::new();
        for mi in 0..schema.method_count() as u16 {
            let Some(desc) = schema.method_descriptor(mi) else {
                continue;
            };
            let mut msg = DynamicMessage::new(desc.clone());
            let mut set_any = false;
            let mut all_req_ok = true;
            for f in desc.fields() {
                if f.is_list() || f.is_map() {
                    if f.cardinality() == prost_reflect::Cardinality::Required {
                        all_req_ok = false;
                    }
                    continue;
                }
                let val = match f.kind() {
                    Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Some(Value::I32(1)),
                    Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Some(Value::I64(1)),
                    Kind::Uint32 | Kind::Fixed32 => Some(Value::U32(1)),
                    Kind::Uint64 | Kind::Fixed64 => Some(Value::U64(1)),
                    Kind::Bool => Some(Value::Bool(true)),
                    Kind::String => Some(Value::String("ok".to_string())),
                    Kind::Bytes => Some(Value::Bytes(vec![1, 2, 3, 4].into())),
                    _ => None,
                };
                if let Some(v) = val {
                    msg.set_field(&f, v);
                    set_any = true;
                } else if f.cardinality() == prost_reflect::Cardinality::Required {
                    all_req_ok = false;
                }
            }
            if set_any && all_req_ok {
                let mut body = mi.to_le_bytes().to_vec();
                body.extend_from_slice(&msg.encode_to_vec());
                if schema.decode_rpc_body(&body).is_ok() {
                    sample_bodies.push(body);
                    if sample_bodies.len() >= 2 {
                        break;
                    }
                }
            }
        }
        assert_eq!(sample_bodies.len(), 2);

        // Prepend 5 non-frame bytes so discarded_prefix_bytes == 5 > 0, testing TCP skip offset too.
        let mut plain_init = vec![0xFFu8; 5];
        for idx in 0..12usize {
            let body = &sample_bodies[idx % 2];
            plain_init.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_init.extend_from_slice(body);
        }
        let init_len = plain_init.len();

        let mut plain_live = Vec::new();
        for live_idx in 0..2usize {
            let body = &sample_bodies[live_idx % 2];
            plain_live.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_live.extend_from_slice(body);
        }

        let mut plain_all = Vec::with_capacity(init_len + plain_live.len());
        plain_all.extend_from_slice(&plain_init);
        plain_all.extend_from_slice(&plain_live);

        let snap_cursor = init_len / 2;
        let mut enc = Rc4State::init_from_key(b"tcp-wraparound-handoff-test").unwrap();
        let mut cipher = Vec::with_capacity(plain_all.len());
        let mut snap_state = None;
        for (i, &b) in plain_all.iter().enumerate() {
            if i == snap_cursor {
                snap_state = Some(enc.clone());
            }
            cipher.push(b ^ enc.step());
        }

        let cipher_init = &cipher[..init_len];
        let s1 = cipher_init.len() / 3;
        let s2 = (cipher_init.len() * 2) / 3;
        // Anchor first packet just below u32::MAX so stream wraps across u32::MAX -> 0.
        let start_seq_raw = 0u32.wrapping_sub((s1 / 2) as u32);

        let pkt1 = CapturedTcpPacket {
            frame: 1,
            observed_at_ms: 1000,
            src_ip: Ipv4Addr::new(42, 186, 1, 2),
            src_port: 12345,
            dst_ip: Ipv4Addr::new(192, 168, 1, 10),
            dst_port: 50000,
            seq_raw: start_seq_raw,
            flags: 0x18,
            payload: cipher_init[0..s1].to_vec(),
        };
        let pkt2 = CapturedTcpPacket {
            frame: 2,
            observed_at_ms: 5000,
            src_ip: Ipv4Addr::new(42, 186, 1, 2),
            src_port: 12345,
            dst_ip: Ipv4Addr::new(192, 168, 1, 10),
            dst_port: 50000,
            seq_raw: start_seq_raw.wrapping_add(s1 as u32),
            flags: 0x18,
            payload: cipher_init[s1..s2].to_vec(),
        };
        let pkt3 = CapturedTcpPacket {
            frame: 3,
            observed_at_ms: 8000,
            src_ip: Ipv4Addr::new(42, 186, 1, 2),
            src_port: 12345,
            dst_ip: Ipv4Addr::new(192, 168, 1, 10),
            dst_port: 50000,
            seq_raw: start_seq_raw.wrapping_add(s2 as u32),
            flags: 0x18,
            payload: cipher_init[s2..].to_vec(),
        };
        // Supply packets out of raw-slice order to verify chronological reference & modular unwrap.
        let pkts = vec![pkt2, pkt1, pkt3];

        let snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Tcp,
            remote_endpoint: None,
            rc4_state: snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145b7ff98,
            snapshot_at_ms: 5_500,
            snapshot_at_utc: "2026-12-23T08:00:05.500Z".to_string(),
            total_bytes_read: 1040,
        };

        let mut handoff = align_tcp_init_buffer(&pkts, &snapshot, &schema).unwrap();
        assert_eq!(handoff.alignment.cursor, Some(snap_cursor));
        assert_eq!(handoff.alignment.discarded_prefix_bytes, Some(5));
        assert_eq!(handoff.origin_seq, start_seq_raw as u64);
        assert_eq!(handoff.init_blocks.len(), 12);
        assert_eq!(handoff.init_blocks[0].observed_at_ms, 1000);
        assert_eq!(handoff.init_blocks[11].observed_at_ms, 8000);

        // Push a live post-wraparound TCP packet and verify OrderedCipher + BlockStream timestamps.
        let live_seq_raw = start_seq_raw.wrapping_add(init_len as u32);
        let (mut chunks, gaps) = handoff
            .cipher
            .push(
                TcpPacket {
                    seq: live_seq_raw as u64,
                    data: cipher[init_len..].to_vec(),
                    observed_at_ms: 12_345,
                    frame: 4,
                },
                12_345,
            )
            .unwrap();
        assert!(gaps.is_empty());
        chunks.extend(handoff.cipher.drain(12_345).unwrap());

        let mut live_blocks = Vec::new();
        for ch in chunks {
            let (blks, _) = handoff
                .block_stream
                .push(
                    &ch.plain,
                    FragmentMeta {
                        seq: ch.seq,
                        observed_at_ms: ch.observed_at_ms,
                        frame: ch.frame,
                    },
                )
                .unwrap();
            live_blocks.extend(blks);
        }
        assert_eq!(live_blocks.len(), 2);
        for blk in &live_blocks {
            assert_eq!(blk.observed_at_ms, 12_345);
            assert_eq!(blk.frame, 4);
        }
    }

    #[test]
    fn unified_gap_clock_prevents_premature_tcp_and_kcp_gap_timeouts_under_pcap_drift() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();
        let sample_bodies = build_sample_rpc_bodies(&schema);

        // --- Part 1: KCP future_runs + live out-of-order push/tick under skewed observed_at_ms ---
        let mut plain_kcp = Vec::new();
        for idx in 0..18usize {
            let body = &sample_bodies[idx % 2];
            plain_kcp.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_kcp.extend_from_slice(body);
        }
        let kcp_snap_cursor = plain_kcp.len() / 3;
        let mut enc = Rc4State::init_from_key(b"kcp-unified-gap-clock-test").unwrap();
        let mut cipher_kcp = Vec::with_capacity(plain_kcp.len());
        let mut kcp_snap_state = None;
        for (i, &b) in plain_kcp.iter().enumerate() {
            if i == kcp_snap_cursor {
                kcp_snap_state = Some(enc.clone());
            }
            cipher_kcp.push(b ^ enc.step());
        }

        let part = cipher_kcp.len() / 6;
        let conv = 0x2468_1357u32;
        let src_ip = Ipv4Addr::new(42, 186, 150, 22);
        let dst_ip = Ipv4Addr::new(192, 168, 31, 222);
        let remote = RemoteEndpoint {
            address: src_ip,
            port: 21308,
        };
        let mk_udp = |frame: u64, ts: i64, sn: u32, payload: &[u8]| CapturedUdpPacket {
            frame,
            observed_at_ms: ts,
            src_ip,
            src_port: 21308,
            dst_ip,
            dst_port: 63514,
            payload: encode_kcp_seg(conv, IKCP_CMD_PUSH, sn, payload),
        };

        // Init segments 50_000..=50_002 plus out-of-order future_runs segment 50_004 (50_003 missing).
        // All observed_at_ms values are decades behind Utc::now(), simulating severe pcap clock skew.
        let kcp_pkts = vec![
            mk_udp(1, 1_000, 50_000, &cipher_kcp[0..part]),
            mk_udp(2, 3_000, 50_001, &cipher_kcp[part..part * 2]),
            mk_udp(3, 5_000, 50_002, &cipher_kcp[part * 2..part * 3]),
            mk_udp(4, 8_000, 50_004, &cipher_kcp[part * 4..part * 5]),
        ];
        let kcp_snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Kcp,
            remote_endpoint: Some(remote),
            rc4_state: kcp_snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145ea9438,
            snapshot_at_ms: 4_000,
            snapshot_at_utc: "2026-12-25T00:00:04.000Z".to_string(),
            total_bytes_read: 1040,
        };

        let mut kcp_handoff =
            align_kcp_init_buffer(&kcp_pkts, KcpEnvelope::Direct, remote, &kcp_snapshot, &schema)
                .unwrap();
        let now = gap_clock_now_ms();
        // Immediate tick and tick within GAP_TIMEOUT_MS (3000 ms) must succeed.
        assert!(kcp_handoff.kcp_stream.tick(now).is_ok());
        assert!(kcp_handoff.kcp_stream.tick(now + 2_500).is_ok());
        // Real timeout past 3000 ms on the unified clock must still fail.
        assert!(kcp_handoff.kcp_stream.tick(now + 3_500).is_err());

        // Live out-of-order push (50_005) with skewed observed_at_ms=9_500 stays on unified clock.
        let seg5 = parse_segments(&encode_kcp_seg(
            conv,
            IKCP_CMD_PUSH,
            50_005,
            &cipher_kcp[part * 5..],
        ))
        .unwrap()
        .pop()
        .unwrap();
        assert!(kcp_handoff.kcp_stream.push(seg5, 9_500, 5, now).unwrap().is_empty());
        assert!(kcp_handoff.kcp_stream.tick(now + 2_000).is_ok());

        // Bridging segment 50_003 drains 50_003, 50_004, 50_005 with original observed_at_ms metadata.
        let seg3 = parse_segments(&encode_kcp_seg(
            conv,
            IKCP_CMD_PUSH,
            50_003,
            &cipher_kcp[part * 3..part * 4],
        ))
        .unwrap()
        .pop()
        .unwrap();
        let drained = kcp_handoff.kcp_stream.push(seg3, 8_500, 6, now).unwrap();
        assert_eq!(drained.len(), 3);
        assert_eq!(drained[0].observed_at_ms, 8_500);
        assert_eq!(drained[1].observed_at_ms, 8_000);
        assert_eq!(drained[2].observed_at_ms, 9_500);
        assert!(kcp_handoff.kcp_stream.tick(now + 10_000).is_ok());

        // --- Part 2: TCP out-of-order push/drain/tick under skewed observed_at_ms ---
        let mut plain_tcp_init = Vec::new();
        for idx in 0..12usize {
            let body = &sample_bodies[idx % 2];
            plain_tcp_init.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_tcp_init.extend_from_slice(body);
        }
        let init_len = plain_tcp_init.len();
        let plain_tcp_live = vec![0xABu8; 32];
        let mut plain_tcp_all = Vec::with_capacity(init_len + plain_tcp_live.len());
        plain_tcp_all.extend_from_slice(&plain_tcp_init);
        plain_tcp_all.extend_from_slice(&plain_tcp_live);

        let tcp_snap_cursor = init_len / 2;
        let mut tcp_enc = Rc4State::init_from_key(b"tcp-unified-gap-clock-test").unwrap();
        let mut cipher_tcp = Vec::with_capacity(plain_tcp_all.len());
        let mut tcp_snap_state = None;
        for (i, &b) in plain_tcp_all.iter().enumerate() {
            if i == tcp_snap_cursor {
                tcp_snap_state = Some(tcp_enc.clone());
            }
            cipher_tcp.push(b ^ tcp_enc.step());
        }

        let s1 = init_len / 3;
        let s2 = (init_len * 2) / 3;
        let tcp_pkts = vec![
            CapturedTcpPacket {
                frame: 1,
                observed_at_ms: 1_000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 10_000,
                flags: 0x18,
                payload: cipher_tcp[0..s1].to_vec(),
            },
            CapturedTcpPacket {
                frame: 2,
                observed_at_ms: 5_000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 10_000 + s1 as u32,
                flags: 0x18,
                payload: cipher_tcp[s1..s2].to_vec(),
            },
            CapturedTcpPacket {
                frame: 3,
                observed_at_ms: 8_000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 10_000 + s2 as u32,
                flags: 0x18,
                payload: cipher_tcp[s2..init_len].to_vec(),
            },
        ];
        let tcp_snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Tcp,
            remote_endpoint: None,
            rc4_state: tcp_snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145b7ff98,
            snapshot_at_ms: 5_500,
            snapshot_at_utc: "2026-12-25T00:00:05.500Z".to_string(),
            total_bytes_read: 1040,
        };

        let mut tcp_handoff = align_tcp_init_buffer(&tcp_pkts, &tcp_snapshot, &schema).unwrap();
        let tcp_now = gap_clock_now_ms();
        // Push an out-of-order TCP packet (skipping 10 bytes) with skewed observed_at_ms=9_000.
        let (push_chunks, push_gaps) = tcp_handoff
            .cipher
            .push(
                TcpPacket {
                    seq: 10_000 + init_len as u64 + 10,
                    data: cipher_tcp[init_len + 10..].to_vec(),
                    observed_at_ms: 9_000,
                    frame: 4,
                },
                tcp_now,
            )
            .unwrap();
        assert!(push_chunks.is_empty());
        assert!(push_gaps.is_empty());
        assert!(tcp_handoff.cipher.drain(tcp_now).unwrap().is_empty());

        // Tick 1000 ms later on the unified clock must NOT trigger premature gap recovery.
        let (early_chunks, early_gaps) = tcp_handoff.cipher.tick(tcp_now + 1_000).unwrap();
        assert!(early_chunks.is_empty());
        assert!(early_gaps.is_empty());

        // Tick past 3000 ms recovers the 10-byte gap and preserves observed_at_ms=9_000 metadata.
        let (late_chunks, late_gaps) = tcp_handoff.cipher.tick(tcp_now + 3_500).unwrap();
        assert_eq!(late_gaps.len(), 1);
        assert_eq!(late_gaps[0].bytes, 10);
        assert_eq!(late_gaps[0].resume_observed_at_ms, 9_000);
        assert_eq!(late_chunks.len(), 1);
        assert_eq!(late_chunks[0].observed_at_ms, 9_000);
        assert_eq!(late_chunks[0].plain, plain_tcp_live[10..]);
    }

    #[test]
    fn init_blocks_preserve_per_chunk_timestamps_and_replay_into_decoder() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();
        let sample_bodies = build_sample_rpc_bodies(&schema);

        // --- Part 1: KCP with nonzero win_start and non-zero prefix garbage recovers all early blocks ---
        let mut plain_kcp = vec![0xFFu8; 40];
        let mut kcp_count = 0usize;
        while plain_kcp.len() < 36 * 1024 {
            let body = &sample_bodies[kcp_count % 2];
            plain_kcp.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_kcp.extend_from_slice(body);
            kcp_count += 1;
        }
        let kcp_snap_cursor = (plain_kcp.len() * 3) / 4;
        let mut enc_kcp = Rc4State::init_from_key(b"kcp-init-replay-nonzero-win").unwrap();
        let expected_kcp_origin = enc_kcp.clone();
        let mut cipher_kcp = Vec::with_capacity(plain_kcp.len());
        let mut kcp_snap_state = None;
        for (i, &b) in plain_kcp.iter().enumerate() {
            if i == kcp_snap_cursor {
                kcp_snap_state = Some(enc_kcp.clone());
            }
            cipher_kcp.push(b ^ enc_kcp.step());
        }

        let conv = 0x55AA_33CCu32;
        let src_ip = Ipv4Addr::new(42, 186, 150, 22);
        let dst_ip = Ipv4Addr::new(192, 168, 31, 222);
        let remote = RemoteEndpoint {
            address: src_ip,
            port: 21308,
        };
        let chunk_sz = 300usize;
        let total_chunks = (cipher_kcp.len() + chunk_sz - 1) / chunk_sz;
        let mut kcp_pkts = Vec::with_capacity(total_chunks);
        for (i, ch) in cipher_kcp.chunks(chunk_sz).enumerate() {
            let ts = 1_000 + ((i as i64) * 10_000) / (total_chunks as i64);
            kcp_pkts.push(CapturedUdpPacket {
                frame: (i + 1) as u64,
                observed_at_ms: ts,
                src_ip,
                src_port: 21308,
                dst_ip,
                dst_port: 63514,
                payload: encode_kcp_seg(conv, IKCP_CMD_PUSH, 70_000 + i as u32, ch),
            });
        }
        let kcp_snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Kcp,
            remote_endpoint: Some(remote),
            rc4_state: kcp_snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145ea9438,
            snapshot_at_ms: 8_500,
            snapshot_at_utc: "2026-12-25T00:00:08.500Z".to_string(),
            total_bytes_read: 1040,
        };

        let mut kcp_handoff =
            align_kcp_init_buffer(&kcp_pkts, KcpEnvelope::Direct, remote, &kcp_snapshot, &schema)
                .unwrap();
        assert_eq!(kcp_handoff.alignment.cursor, Some(kcp_snap_cursor));
        assert_eq!(
            kcp_handoff.alignment.state_at_start.as_ref(),
            Some(&expected_kcp_origin)
        );
        assert_eq!(kcp_handoff.alignment.discarded_prefix_bytes, Some(40));
        assert_eq!(kcp_handoff.init_blocks.len(), kcp_count);
        assert!(kcp_handoff.init_blocks.first().unwrap().observed_at_ms < 2_000);
        assert!(kcp_handoff.init_blocks.last().unwrap().observed_at_ms >= 9_000);

        // --- Part 2: Replay TCP init_blocks through ProtoDecoderWorker right after handoff ---
        let mut plain_tcp = Vec::new();
        for idx in 0..12usize {
            let body = &sample_bodies[idx % 2];
            plain_tcp.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_tcp.extend_from_slice(body);
        }
        let tcp_snap_cursor = plain_tcp.len() / 2;
        let mut enc_tcp = Rc4State::init_from_key(b"tcp-init-replay-decoder-test").unwrap();
        let mut cipher_tcp = Vec::with_capacity(plain_tcp.len());
        let mut tcp_snap_state = None;
        for (i, &b) in plain_tcp.iter().enumerate() {
            if i == tcp_snap_cursor {
                tcp_snap_state = Some(enc_tcp.clone());
            }
            cipher_tcp.push(b ^ enc_tcp.step());
        }
        let s1 = cipher_tcp.len() / 3;
        let s2 = (cipher_tcp.len() * 2) / 3;
        let tcp_pkts = vec![
            CapturedTcpPacket {
                frame: 1,
                observed_at_ms: 1_000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 20_000,
                flags: 0x18,
                payload: cipher_tcp[0..s1].to_vec(),
            },
            CapturedTcpPacket {
                frame: 2,
                observed_at_ms: 5_000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 20_000 + s1 as u32,
                flags: 0x18,
                payload: cipher_tcp[s1..s2].to_vec(),
            },
            CapturedTcpPacket {
                frame: 3,
                observed_at_ms: 8_000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 20_000 + s2 as u32,
                flags: 0x18,
                payload: cipher_tcp[s2..].to_vec(),
            },
        ];
        let tcp_snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Tcp,
            remote_endpoint: None,
            rc4_state: tcp_snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145b7ff98,
            snapshot_at_ms: 5_500,
            snapshot_at_utc: "2026-12-25T00:00:05.500Z".to_string(),
            total_bytes_read: 1040,
        };

        let mut tcp_handoff = align_tcp_init_buffer(&tcp_pkts, &tcp_snapshot, &schema).unwrap();
        let expected_ts: Vec<i64> = tcp_handoff
            .init_blocks
            .iter()
            .map(|b| b.observed_at_ms)
            .collect();
        let expected_mi: Vec<u16> = tcp_handoff
            .init_blocks
            .iter()
            .map(|b| b.method_index)
            .collect();
        assert_eq!(expected_ts.len(), 12);

        let live_schema = GateClientSchema::load_from_resources(&res_dir).unwrap();
        let dict = SchemaDictionary::load_for_build(&res_dir, None, None).unwrap();
        let mut decoder = ProtoDecoderWorker::new(live_schema, dict, Default::default());
        let stop = AtomicBool::new(false);
        let (tx, rx) = async_channel::bounded::<CaptureServiceEvent>(64);
        let mut ordinal = 0u64;

        replay_init_blocks(
            &mut decoder,
            std::mem::take(&mut tcp_handoff.init_blocks),
            &stop,
            &tx,
            &mut ordinal,
        );
        assert!(tcp_handoff.init_blocks.is_empty());
        assert_eq!(ordinal, 12);

        for idx in 0..12usize {
            match rx.try_recv().unwrap() {
                CaptureServiceEvent::Decoded {
                    ordinal: ord,
                    observed_at_ms,
                    output,
                    ..
                } => {
                    assert_eq!(ord, (idx + 1) as u64);
                    assert_eq!(observed_at_ms, expected_ts[idx]);
                    assert_eq!(output.method_index, expected_mi[idx]);
                }
                other => panic!("expected Decoded event, got {other:?}"),
            }
        }
        assert!(rx.try_recv().is_err());

        // Also replay a subset of KCP init_blocks to verify KCP handoff blocks decode cleanly.
        let kcp_take: Vec<_> = std::mem::take(&mut kcp_handoff.init_blocks)
            .into_iter()
            .take(8)
            .collect();
        replay_init_blocks(&mut decoder, kcp_take, &stop, &tx, &mut ordinal);
        assert_eq!(ordinal, 20);
    }

    #[test]
    fn tcp_init_handoff_uses_windowed_alignment_for_large_prefix_clock_skew_and_nonzero_win_start() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();
        let sample_bodies = build_sample_rpc_bodies(&schema);

        // 1. Mid-frame prefix > 256 bytes (1024B) that previously failed fixed max_prefix=256.
        let mut plain_prefixed = vec![0xFFu8; 1_024];
        for idx in 0..12usize {
            let body = &sample_bodies[idx % 2];
            plain_prefixed.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_prefixed.extend_from_slice(body);
        }
        let pref_snap_cursor = 1_024 + (plain_prefixed.len() - 1_024) / 2;
        let mut enc1 = Rc4State::init_from_key(b"tcp-large-prefix-1024-test").unwrap();
        let mut cipher1 = Vec::with_capacity(plain_prefixed.len());
        let mut snap1 = None;
        for (i, &b) in plain_prefixed.iter().enumerate() {
            if i == pref_snap_cursor {
                snap1 = Some(enc1.clone());
            }
            cipher1.push(b ^ enc1.step());
        }
        let p1 = cipher1.len() / 2;
        let pkts1 = vec![
            CapturedTcpPacket {
                frame: 1,
                observed_at_ms: 1_000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 30_000,
                flags: 0x18,
                payload: cipher1[0..p1].to_vec(),
            },
            CapturedTcpPacket {
                frame: 2,
                observed_at_ms: 6_000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: 30_000 + p1 as u32,
                flags: 0x18,
                payload: cipher1[p1..].to_vec(),
            },
        ];
        let snapshot1 = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Tcp,
            remote_endpoint: None,
            rc4_state: snap1.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145b7ff98,
            snapshot_at_ms: 5_000,
            snapshot_at_utc: "2026-12-25T00:00:05.000Z".to_string(),
            total_bytes_read: 1040,
        };
        let handoff1 = align_tcp_init_buffer(&pkts1, &snapshot1, &schema).unwrap();
        assert_eq!(handoff1.alignment.cursor, Some(pref_snap_cursor));
        assert_eq!(handoff1.alignment.discarded_prefix_bytes, Some(1_024));
        assert_eq!(handoff1.init_blocks.len(), 12);

        // 2. Clock skew > 3s (+19s skew between observed_at_ms and snapshot_at_ms).
        let skewed_snapshot = Rc4SnapshotResult {
            snapshot_at_ms: 25_000,
            ..snapshot1.clone()
        };
        let handoff2 = align_tcp_init_buffer(&pkts1, &skewed_snapshot, &schema).unwrap();
        assert_eq!(handoff2.alignment.cursor, Some(pref_snap_cursor));
        assert_eq!(handoff2.init_blocks.len(), 12);

        // 3. Non-zero win_start > 0 rewinds state_at_start back to origin, recovers early blocks,
        //    and keeps OrderedCipher + BlockStream aligned for subsequent live TCP segments.
        let mut plain_init = vec![0xFFu8; 50];
        let mut init_record_count = 0usize;
        while plain_init.len() < 36 * 1024 {
            let body = &sample_bodies[init_record_count % 2];
            plain_init.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_init.extend_from_slice(body);
            init_record_count += 1;
        }
        let init_len = plain_init.len();

        let mut plain_live = Vec::new();
        for live_idx in 0..3usize {
            let body = &sample_bodies[live_idx % 2];
            plain_live.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_live.extend_from_slice(body);
        }
        let mut plain_all = Vec::with_capacity(init_len + plain_live.len());
        plain_all.extend_from_slice(&plain_init);
        plain_all.extend_from_slice(&plain_live);

        let snap_cursor3 = (init_len * 3) / 4;
        let mut enc3 = Rc4State::init_from_key(b"tcp-nonzero-win-start-rewind-test").unwrap();
        let expected_origin_state = enc3.clone();
        let mut cipher3 = Vec::with_capacity(plain_all.len());
        let mut snap3 = None;
        for (i, &b) in plain_all.iter().enumerate() {
            if i == snap_cursor3 {
                snap3 = Some(enc3.clone());
            }
            cipher3.push(b ^ enc3.step());
        }

        let origin_seq = 40_000u32;
        let chunk_sz = 400usize;
        let cipher_init = &cipher3[..init_len];
        let total_chunks = (cipher_init.len() + chunk_sz - 1) / chunk_sz;
        let mut pkts3 = Vec::with_capacity(total_chunks);
        let mut off = 0usize;
        for (i, ch) in cipher_init.chunks(chunk_sz).enumerate() {
            let ts = 1_000 + ((i as i64) * 10_000) / (total_chunks as i64);
            pkts3.push(CapturedTcpPacket {
                frame: (i + 1) as u64,
                observed_at_ms: ts,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: origin_seq.wrapping_add(off as u32),
                flags: 0x18,
                payload: ch.to_vec(),
            });
            off += ch.len();
        }
        let snapshot3 = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Tcp,
            remote_endpoint: None,
            rc4_state: snap3.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145b7ff98,
            snapshot_at_ms: 8_500,
            snapshot_at_utc: "2026-12-25T00:00:08.500Z".to_string(),
            total_bytes_read: 1040,
        };

        let mut handoff3 = align_tcp_init_buffer(&pkts3, &snapshot3, &schema).unwrap();
        assert_eq!(handoff3.alignment.cursor, Some(snap_cursor3));
        assert_eq!(
            handoff3.alignment.state_at_start.as_ref(),
            Some(&expected_origin_state)
        );
        assert_eq!(handoff3.alignment.discarded_prefix_bytes, Some(50));
        assert_eq!(handoff3.origin_seq, origin_seq as u64);
        assert_eq!(handoff3.init_blocks.len(), init_record_count);
        assert!(handoff3.init_blocks.first().unwrap().observed_at_ms < 2_000);
        assert!(handoff3.init_blocks.last().unwrap().observed_at_ms >= 9_000);

        let live_now = gap_clock_now_ms();
        let (mut chunks, gaps) = handoff3
            .cipher
            .push(
                TcpPacket {
                    seq: origin_seq.wrapping_add(init_len as u32) as u64,
                    data: cipher3[init_len..].to_vec(),
                    observed_at_ms: 15_555,
                    frame: 9999,
                },
                live_now,
            )
            .unwrap();
        assert!(gaps.is_empty());
        chunks.extend(handoff3.cipher.drain(live_now).unwrap());
        let mut live_blocks = Vec::new();
        for ch in chunks {
            let (blks, _) = handoff3
                .block_stream
                .push(
                    &ch.plain,
                    FragmentMeta {
                        seq: ch.seq,
                        observed_at_ms: ch.observed_at_ms,
                        frame: ch.frame,
                    },
                )
                .unwrap();
            live_blocks.extend(blks);
        }
        assert_eq!(live_blocks.len(), 3);
        for blk in &live_blocks {
            assert_eq!(blk.observed_at_ms, 15_555);
            assert_eq!(blk.frame, 9999);
        }
    }

    #[test]
    fn tcp_init_handoff_chunks_heavy_burst_without_exceeding_probe_budget() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();
        let sample_bodies = build_sample_rpc_bodies(&schema);

        // > 1.16 MiB within ±3s around snapshot_at_ms previously tripped max_probe_pairs (300M).
        let mut plain = Vec::with_capacity(1_300 * 1024);
        let mut record_count = 0usize;
        while plain.len() < 1_280 * 1024 {
            let body = &sample_bodies[record_count % 2];
            plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain.extend_from_slice(body);
            record_count += 1;
        }
        let snap_cursor = 64 * 1024;
        let mut enc = Rc4State::init_from_key(b"tcp-heavy-burst-probe-budget-test").unwrap();
        let mut cipher = Vec::with_capacity(plain.len());
        let mut snap_state = None;
        for (i, &b) in plain.iter().enumerate() {
            if i == snap_cursor {
                snap_state = Some(enc.clone());
            }
            cipher.push(b ^ enc.step());
        }

        let origin_seq = 50_000u32;
        let chunk_sz = 1_400usize;
        let total_chunks = (cipher.len() + chunk_sz - 1) / chunk_sz;
        let mut pkts = Vec::with_capacity(total_chunks);
        let mut off = 0usize;
        for (i, ch) in cipher.chunks(chunk_sz).enumerate() {
            let ts = 5_000 + ((i as i64) * 1_000) / (total_chunks as i64);
            pkts.push(CapturedTcpPacket {
                frame: (i + 1) as u64,
                observed_at_ms: ts,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: origin_seq.wrapping_add(off as u32),
                flags: 0x18,
                payload: ch.to_vec(),
            });
            off += ch.len();
        }
        let snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Tcp,
            remote_endpoint: None,
            rc4_state: snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145b7ff98,
            snapshot_at_ms: 5_500,
            snapshot_at_utc: "2026-12-25T00:00:05.500Z".to_string(),
            total_bytes_read: 1040,
        };

        let handoff = align_tcp_init_buffer(&pkts, &snapshot, &schema).unwrap();
        assert_eq!(handoff.alignment.cursor, Some(snap_cursor));
        assert_eq!(handoff.init_blocks.len(), record_count);
    }

    #[test]
    fn fail_fast_waiting_schema_detail_formats_not_published_and_error_cases() {
        let sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let gd = "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2";

        let d1 = format_waiting_schema_detail(sha, None, None);
        assert_eq!(
            d1,
            "等待新版协议字典适配：官网尚未发布 abcdef012345 协议字典，每 5 分钟自动检查"
        );

        let d2 = format_waiting_schema_detail(sha, Some(gd), None);
        assert_eq!(
            d2,
            "等待新版协议字典适配：官网尚未发布 abcdef012345 协议字典（MANIFEST 34ee586c），每 5 分钟自动检查"
        );

        let d3 = format_waiting_schema_detail(sha, Some(gd), Some("配置服务 HTTP 503"));
        assert_eq!(
            d3,
            "等待新版协议字典适配：获取 abcdef012345（MANIFEST 34ee586c） 官网协议字典失败（配置服务 HTTP 503），每 5 分钟自动检查"
        );

        let d4 = format_waiting_schema_detail(sha, None, Some("   "));
        assert_eq!(d4, d1);
    }

    #[test]
    fn live_ready_status_distinguishes_local_runtime_from_signed_and_builtin() {
        let (m_builtin, d_builtin) = format_live_ready_status(
            TransportProtocol::Kcp,
            "\\Device\\NPF_{AAA}",
            "cn-20261212-34ee58-preset10487",
            10487,
            SchemaSource::Builtin,
        );
        assert_eq!(m_builtin, "采集已就绪");
        assert!(d_builtin.contains("cn-20261212-34ee58-preset10487 (10487)"));
        assert!(!d_builtin.contains("local-runtime-schema"));

        let (m_remote, d_remote) = format_live_ready_status(
            TransportProtocol::Tcp,
            "\\Device\\NPF_{BBB}",
            "cn-20261225-remote-preset10612",
            10612,
            SchemaSource::RemoteSigned,
        );
        assert_eq!(m_remote, "采集已就绪");
        assert!(d_remote.contains("10612"));
        assert!(!d_remote.contains("仅本地浮窗"));

        let (m_local, d_local) = format_live_ready_status(
            TransportProtocol::Kcp,
            "\\Device\\NPF_{CCC}",
            "local-runtime-10612",
            10612,
            SchemaSource::LocalRuntime,
        );
        assert_eq!(m_local, "采集已就绪（仅本地）");
        assert!(d_local.contains("local-runtime-schema"));
        assert!(d_local.contains("仅本地浮窗"));
    }

    #[test]
    fn live_session_metadata_and_cache_strip_decoder_proof_for_non_remote_sources() {
        let proof = DecoderProof {
            payload: "{\"format\":1}".to_string(),
            signature: "deadbeef".to_string(),
        };
        let gd = GameDataProfile {
            manifest_sha256: Some("34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2".to_string()),
        };

        assert_eq!(
            sanitize_decoder_proof(SchemaSource::RemoteSigned, Some(proof.clone())),
            Some(proof.clone())
        );
        assert_eq!(
            sanitize_decoder_proof(SchemaSource::Builtin, Some(proof.clone())),
            None
        );
        assert_eq!(
            sanitize_decoder_proof(SchemaSource::LocalRuntime, Some(proof.clone())),
            None
        );

        let meta_remote = build_live_session_metadata(
            "sess-remote".to_string(),
            1234,
            "a".repeat(64),
            gd.clone(),
            TransportProtocol::Kcp,
            "\\Device\\NPF_{AAA}".to_string(),
            10612,
            "cn-remote-10612".to_string(),
            "b".repeat(64),
            SchemaSource::RemoteSigned,
            Some(proof.clone()),
        );
        assert_eq!(meta_remote.schema_source, SchemaSource::RemoteSigned);
        assert_eq!(meta_remote.schema_profile_id, "cn-remote-10612");
        assert_eq!(meta_remote.schema_sha256, "b".repeat(64));
        assert_eq!(meta_remote.decoder_proof, Some(proof.clone()));

        let meta_local = build_live_session_metadata(
            "sess-local".to_string(),
            1234,
            "a".repeat(64),
            gd.clone(),
            TransportProtocol::Kcp,
            "\\Device\\NPF_{AAA}".to_string(),
            10612,
            "local-runtime-10612".to_string(),
            "c".repeat(64),
            SchemaSource::LocalRuntime,
            Some(proof.clone()),
        );
        assert_eq!(meta_local.schema_source, SchemaSource::LocalRuntime);
        assert_eq!(meta_local.decoder_proof, None);

        let meta_builtin = build_live_session_metadata(
            "sess-builtin".to_string(),
            1234,
            "a".repeat(64),
            gd,
            TransportProtocol::Tcp,
            "\\Device\\NPF_{AAA}".to_string(),
            10487,
            "cn-20261212-34ee58-preset10487".to_string(),
            "d".repeat(64),
            SchemaSource::Builtin,
            Some(proof.clone()),
        );
        assert_eq!(meta_builtin.schema_source, SchemaSource::Builtin);
        assert_eq!(meta_builtin.decoder_proof, None);

        // Verify CachedResolvedSchema keying and non-remote proof stripping.
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let builtin_dict = SchemaDictionary::load_for_build(&res_dir, None, None).unwrap();
        assert_eq!(builtin_dict.source, SchemaSource::Builtin);
        let key = SchemaCacheKey {
            pid: 42,
            process_start_filetime: 999,
            image_sha256: "a".repeat(64),
            manifest_sha256: Some("e".repeat(64)),
        };
        let cached = CachedResolvedSchema {
            key: key.clone(),
            dict: builtin_dict,
            decoder_proof: Some(proof),
            remote_profile: None,
        };
        let (reused_dict, reused_proof) = cached
            .reusable_for_source(&key, SchemaSource::Builtin)
            .expect("matching key & source should hit");
        assert_eq!(reused_dict.source, SchemaSource::Builtin);
        assert_eq!(reused_proof, None);
        assert!(cached.reusable_for_source(&key, SchemaSource::RemoteSigned).is_none());

        let changed_manifest_key = SchemaCacheKey {
            manifest_sha256: Some("f".repeat(64)),
            ..key.clone()
        };
        assert!(
            cached
                .reusable_for_source(&changed_manifest_key, SchemaSource::Builtin)
                .is_none()
        );
        let changed_pid_key = SchemaCacheKey { pid: 43, ..key };
        assert!(
            cached
                .reusable_for_source(&changed_pid_key, SchemaSource::Builtin)
                .is_none()
        );
    }

    #[test]
    fn runtime_schema_backoff_rate_limits_diagnostics_and_throttles_tier5_scans() {
        let key_a = SchemaCacheKey {
            pid: 1001,
            process_start_filetime: 555_555,
            image_sha256: "a".repeat(64),
            manifest_sha256: Some("b".repeat(64)),
        };
        let key_b = SchemaCacheKey {
            manifest_sha256: Some("c".repeat(64)),
            ..key_a.clone()
        };

        let t0 = Instant::now();
        let mut backoff = RuntimeSchemaBackoff::default();
        assert!(!backoff.is_scan_backed_off(&key_a, t0));

        // 1st Unavailable: emits Diagnostic once and permits 1 quick retry after 20s.
        assert!(backoff.record_unavailable(&key_a, t0));
        let t_20s = t0 + Duration::from_secs(20);
        assert!(!backoff.is_scan_backed_off(&key_a, t_20s));

        // 2nd Unavailable (20s later): suppresses Diagnostic (rate-limited strictly by
        // (SchemaCacheKey, Instant), ignoring volatile elapsed_ms reason text) and engages
        // 5-minute Tier 5 scan backoff.
        assert!(!backoff.record_unavailable(&key_a, t_20s));
        assert!(backoff.is_scan_backed_off(&key_a, t0 + Duration::from_secs(40)));
        assert!(backoff.is_scan_backed_off(
            &key_a,
            t_20s + RUNTIME_SCHEMA_RETRY_BACKOFF - Duration::from_secs(1)
        ));

        // Once 5-minute scan backoff expires, Tier 5 scan is allowed again and Diagnostic
        // cooldown (from t0) has also elapsed.
        let t_after_backoff = t_20s + RUNTIME_SCHEMA_RETRY_BACKOFF;
        assert!(t_after_backoff.saturating_duration_since(t0) >= UNAVAILABLE_DIAG_COOLDOWN);
        assert!(!backoff.is_scan_backed_off(&key_a, t_after_backoff));
        assert!(backoff.record_unavailable(&key_a, t_after_backoff));
        assert!(backoff.is_scan_backed_off(&key_a, t_after_backoff + Duration::from_secs(20)));

        // Switching key (e.g. MANIFEST changed) resets both scan throttle and Diagnostic rate-limit.
        assert!(!backoff.is_scan_backed_off(&key_b, t_after_backoff + Duration::from_secs(20)));
        backoff.sync_key(&key_b);
        assert!(backoff.record_unavailable(&key_b, t_after_backoff + Duration::from_secs(20)));
        assert!(!backoff.is_scan_backed_off(&key_b, t_after_backoff + Duration::from_secs(40)));

        // Explicit reset (WaitingGame / NotReady / Extracted) clears all state.
        assert!(!backoff.record_unavailable(&key_b, t_after_backoff + Duration::from_secs(40)));
        assert!(backoff.is_scan_backed_off(&key_b, t_after_backoff + Duration::from_secs(60)));
        backoff.reset();
        assert!(!backoff.is_scan_backed_off(&key_b, t_after_backoff + Duration::from_secs(60)));
        assert!(backoff.record_unavailable(&key_b, t_after_backoff + Duration::from_secs(60)));
    }

    #[test]
    fn emit_diagnostic_delivers_event_with_level_and_message() {
        let (tx, rx) = async_channel::bounded::<CaptureServiceEvent>(8);
        emit_diagnostic(&tx, "warn", "profile resolver failed");
        match rx.try_recv().unwrap() {
            CaptureServiceEvent::Diagnostic { level, message } => {
                assert_eq!(level, "warn");
                assert_eq!(message, "profile resolver failed");
            }
            other => panic!("expected Diagnostic event, got {other:?}"),
        }
    }

    #[test]
    fn tcp_init_handoff_partitions_contiguous_runs_and_prebuffers_future_segments() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();
        let sample_bodies = build_sample_rpc_bodies(&schema);

        let mut plain = Vec::new();
        for idx in 0..18usize {
            let body = &sample_bodies[idx % 2];
            plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain.extend_from_slice(body);
        }
        let snap_cursor = plain.len() / 3;
        let mut enc = Rc4State::init_from_key(b"tcp-partition-future-runs-test").unwrap();
        let mut cipher = Vec::with_capacity(plain.len());
        let mut snap_state = None;
        for (i, &b) in plain.iter().enumerate() {
            if i == snap_cursor {
                snap_state = Some(enc.clone());
            }
            cipher.push(b ^ enc.step());
        }

        let part = cipher.len() / 5;
        let c0 = &cipher[0..part];
        let c1 = &cipher[part..part * 2];
        let c2 = &cipher[part * 2..part * 3];
        let c3 = &cipher[part * 3..part * 4];
        let c4 = &cipher[part * 4..];

        let origin_seq = 60_000u32;
        let mk_tcp = |frame: u64, ts: i64, seq_raw: u32, payload: &[u8]| CapturedTcpPacket {
            frame,
            observed_at_ms: ts,
            src_ip: Ipv4Addr::new(42, 186, 1, 2),
            src_port: 12345,
            dst_ip: Ipv4Addr::new(192, 168, 1, 10),
            dst_port: 50000,
            seq_raw,
            flags: 0x18,
            payload: payload.to_vec(),
        };

        // Case 1: Out-of-order segment across the init cutoff (`c3` arrives live, `c4` landed early).
        let pkts = vec![
            mk_tcp(1, 1_000, origin_seq, c0),
            mk_tcp(2, 4_000, origin_seq.wrapping_add(part as u32), c1),
            mk_tcp(3, 7_000, origin_seq.wrapping_add((part * 2) as u32), c2),
            mk_tcp(4, 9_000, origin_seq.wrapping_add((part * 4) as u32), c4),
        ];
        let snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Tcp,
            remote_endpoint: None,
            rc4_state: snap_state.clone().unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145b7ff98,
            snapshot_at_ms: 4_500,
            snapshot_at_utc: "2026-12-25T19:00:04.500Z".to_string(),
            total_bytes_read: 1040,
        };

        let mut handoff = align_tcp_init_buffer(&pkts, &snapshot, &schema).unwrap();
        assert_eq!(handoff.alignment.cursor, Some(snap_cursor));
        assert_eq!(handoff.origin_seq, origin_seq as u64);
        assert!(!handoff.init_blocks.is_empty());
        assert!(handoff.remaining_packets.is_empty());

        // Pre-buffered future_runs must use `gap_clock_now_ms()`, so ticking within 3000 ms
        // must NOT trigger a premature gap even though packet `observed_at_ms` is 9000 ms.
        let now = gap_clock_now_ms();
        let (t_chunks, t_gaps) = handoff.cipher.tick(now + 1_500).unwrap();
        assert!(t_chunks.is_empty());
        assert!(t_gaps.is_empty());

        // Deliver missing bridging segment `c3`: cipher drains BOTH `c3` and pre-buffered `c4`
        // seamlessly with zero gaps and preserved original timestamps.
        let (mut push_chunks, push_gaps) = handoff
            .cipher
            .push(
                TcpPacket {
                    seq: origin_seq.wrapping_add((part * 3) as u32) as u64,
                    data: c3.to_vec(),
                    observed_at_ms: 8_500,
                    frame: 5,
                },
                now + 1_600,
            )
            .unwrap();
        assert!(push_gaps.is_empty());
        push_chunks.extend(handoff.cipher.drain(now + 1_600).unwrap());
        assert_eq!(push_chunks.len(), 2);
        assert_eq!(push_chunks[0].observed_at_ms, 8_500);
        assert_eq!(push_chunks[0].frame, 5);
        assert_eq!(push_chunks[1].observed_at_ms, 9_000);
        assert_eq!(push_chunks[1].frame, 4);
        let mut recovered = Vec::new();
        for ch in push_chunks {
            recovered.extend_from_slice(&ch.plain);
        }
        assert_eq!(recovered, plain[part * 3..]);

        // Case 2: Late post-snapshot gap where `c3` never arrives -> gap timeout recovers `c4`.
        let mut handoff_gap = align_tcp_init_buffer(&pkts, &snapshot, &schema).unwrap();
        let gap_now = gap_clock_now_ms();
        let (late_chunks, late_gaps) = handoff_gap.cipher.tick(gap_now + 3_500).unwrap();
        assert_eq!(late_gaps.len(), 1);
        assert_eq!(late_gaps[0].bytes, c3.len() as u64);
        assert_eq!(late_gaps[0].resume_observed_at_ms, 9_000);
        assert_eq!(late_chunks.len(), 1);
        assert_eq!(late_chunks[0].observed_at_ms, 9_000);
        assert_eq!(late_chunks[0].plain, plain[part * 4..]);

        // Case 3: Early pre-snapshot gap across 32-bit wraparound -> aligns on the later
        // snapshot-covering contiguous run (`runs[1]`).
        let wrap_origin = 0u32.wrapping_sub((part / 2) as u32);
        let pkts_with_early_gap = vec![
            mk_tcp(1, 200, wrap_origin.wrapping_sub(2_000), &[0xAAu8; 32]),
            mk_tcp(2, 1_000, wrap_origin, c0),
            mk_tcp(3, 4_000, wrap_origin.wrapping_add(part as u32), c1),
            mk_tcp(4, 7_000, wrap_origin.wrapping_add((part * 2) as u32), c2),
            mk_tcp(5, 8_000, wrap_origin.wrapping_add((part * 3) as u32), c3),
            mk_tcp(6, 9_000, wrap_origin.wrapping_add((part * 4) as u32), c4),
        ];
        let handoff_early =
            align_tcp_init_buffer(&pkts_with_early_gap, &snapshot, &schema).unwrap();
        assert_eq!(handoff_early.origin_seq, wrap_origin as u64);
        assert_eq!(handoff_early.alignment.cursor, Some(snap_cursor));
        assert_eq!(handoff_early.init_blocks.len(), 18);
        assert!(handoff_early.remaining_packets.is_empty());
    }

    #[test]
    fn live_tcp_packet_processes_fin_piggybacked_payload_and_breaks_immediately_on_rst() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();
        let sample_bodies = build_sample_rpc_bodies(&schema);

        let mut plain_init = Vec::new();
        for idx in 0..12usize {
            let body = &sample_bodies[idx % 2];
            plain_init.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_init.extend_from_slice(body);
        }
        let init_len = plain_init.len();

        let mut plain_live = Vec::new();
        let mut expected_methods = Vec::new();
        for idx in 0..2usize {
            let body = &sample_bodies[idx % 2];
            expected_methods.push(u16::from_le_bytes([body[0], body[1]]));
            plain_live.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_live.extend_from_slice(body);
        }

        let mut plain_all = Vec::with_capacity(init_len + plain_live.len());
        plain_all.extend_from_slice(&plain_init);
        plain_all.extend_from_slice(&plain_live);

        let snap_cursor = init_len / 2;
        let mut enc = Rc4State::init_from_key(b"tcp-live-fin-piggyback-test").unwrap();
        let mut cipher = Vec::with_capacity(plain_all.len());
        let mut snap_state = None;
        for (i, &b) in plain_all.iter().enumerate() {
            if i == snap_cursor {
                snap_state = Some(enc.clone());
            }
            cipher.push(b ^ enc.step());
        }

        let origin_seq = 70_000u32;
        let s1 = init_len / 2;
        let init_pkts = vec![
            CapturedTcpPacket {
                frame: 1,
                observed_at_ms: 1_000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: origin_seq,
                flags: 0x18,
                payload: cipher[0..s1].to_vec(),
            },
            CapturedTcpPacket {
                frame: 2,
                observed_at_ms: 6_000,
                src_ip: Ipv4Addr::new(42, 186, 1, 2),
                src_port: 12345,
                dst_ip: Ipv4Addr::new(192, 168, 1, 10),
                dst_port: 50000,
                seq_raw: origin_seq.wrapping_add(s1 as u32),
                flags: 0x18,
                payload: cipher[s1..init_len].to_vec(),
            },
        ];
        let snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Tcp,
            remote_endpoint: None,
            rc4_state: snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145b7ff98,
            snapshot_at_ms: 5_000,
            snapshot_at_utc: "2026-12-25T19:00:05.000Z".to_string(),
            total_bytes_read: 1040,
        };
        let live_seq = origin_seq.wrapping_add(init_len as u32);

        let make_decoder = || {
            let live_schema = GateClientSchema::load_from_resources(&res_dir).unwrap();
            let dict = SchemaDictionary::load_for_build(&res_dir, None, None).unwrap();
            ProtoDecoderWorker::new(live_schema, dict, Default::default())
        };

        // 1. FIN+PSH+ACK (0x19) carrying final RPC payload: MUST decrypt & emit before breaking.
        let mut handoff_fin = align_tcp_init_buffer(&init_pkts, &snapshot, &schema).unwrap();
        let mut decoder_fin = make_decoder();
        let (tx_fin, rx_fin) = async_channel::bounded::<CaptureServiceEvent>(16);
        let mut ord_fin = 0u64;
        let fin_pkt = CapturedTcpPacket {
            frame: 3,
            observed_at_ms: 12_345,
            src_ip: Ipv4Addr::new(42, 186, 1, 2),
            src_port: 12345,
            dst_ip: Ipv4Addr::new(192, 168, 1, 10),
            dst_port: 50000,
            seq_raw: live_seq,
            flags: 0x19, // FIN | PSH | ACK
            payload: cipher[init_len..].to_vec(),
        };
        let keep_going = process_live_tcp_packet(
            fin_pkt,
            &mut handoff_fin.cipher,
            &mut handoff_fin.block_stream,
            &mut decoder_fin,
            &tx_fin,
            &mut ord_fin,
        )
        .unwrap();
        assert!(!keep_going, "FIN must terminate the live loop after draining payload");
        assert_eq!(ord_fin, 2);
        for (idx, &expected_mi) in expected_methods.iter().enumerate() {
            match rx_fin.try_recv().unwrap() {
                CaptureServiceEvent::Decoded {
                    ordinal,
                    observed_at_ms,
                    output,
                    ..
                } => {
                    assert_eq!(ordinal, (idx + 1) as u64);
                    assert_eq!(observed_at_ms, 12_345);
                    assert_eq!(output.method_index, expected_mi);
                }
                other => panic!("expected Decoded event, got {other:?}"),
            }
        }
        assert!(rx_fin.try_recv().is_err());

        // 2. RST+ACK (0x14) even with payload: MUST break immediately without emitting.
        let mut handoff_rst = align_tcp_init_buffer(&init_pkts, &snapshot, &schema).unwrap();
        let mut decoder_rst = make_decoder();
        let (tx_rst, rx_rst) = async_channel::bounded::<CaptureServiceEvent>(16);
        let mut ord_rst = 0u64;
        let rst_pkt = CapturedTcpPacket {
            frame: 4,
            observed_at_ms: 12_500,
            src_ip: Ipv4Addr::new(42, 186, 1, 2),
            src_port: 12345,
            dst_ip: Ipv4Addr::new(192, 168, 1, 10),
            dst_port: 50000,
            seq_raw: live_seq,
            flags: 0x14, // RST | ACK
            payload: cipher[init_len..].to_vec(),
        };
        let keep_going_rst = process_live_tcp_packet(
            rst_pkt,
            &mut handoff_rst.cipher,
            &mut handoff_rst.block_stream,
            &mut decoder_rst,
            &tx_rst,
            &mut ord_rst,
        )
        .unwrap();
        assert!(!keep_going_rst);
        assert_eq!(ord_rst, 0);
        assert!(rx_rst.try_recv().is_err());

        // 3. Normal PSH+ACK (0x18) continues loop, then pure FIN+ACK (0x11) terminates cleanly.
        let mut handoff_norm = align_tcp_init_buffer(&init_pkts, &snapshot, &schema).unwrap();
        let mut decoder_norm = make_decoder();
        let (tx_norm, rx_norm) = async_channel::bounded::<CaptureServiceEvent>(16);
        let mut ord_norm = 0u64;
        let norm_pkt = CapturedTcpPacket {
            frame: 5,
            observed_at_ms: 13_000,
            src_ip: Ipv4Addr::new(42, 186, 1, 2),
            src_port: 12345,
            dst_ip: Ipv4Addr::new(192, 168, 1, 10),
            dst_port: 50000,
            seq_raw: live_seq,
            flags: 0x18, // PSH | ACK
            payload: cipher[init_len..].to_vec(),
        };
        assert!(
            process_live_tcp_packet(
                norm_pkt,
                &mut handoff_norm.cipher,
                &mut handoff_norm.block_stream,
                &mut decoder_norm,
                &tx_norm,
                &mut ord_norm,
            )
            .unwrap()
        );
        assert_eq!(ord_norm, 2);
        assert!(rx_norm.try_recv().is_ok());
        assert!(rx_norm.try_recv().is_ok());

        let pure_fin = CapturedTcpPacket {
            frame: 6,
            observed_at_ms: 13_100,
            src_ip: Ipv4Addr::new(42, 186, 1, 2),
            src_port: 12345,
            dst_ip: Ipv4Addr::new(192, 168, 1, 10),
            dst_port: 50000,
            seq_raw: live_seq.wrapping_add(plain_live.len() as u32),
            flags: 0x11, // FIN | ACK
            payload: Vec::new(),
        };
        assert!(
            !process_live_tcp_packet(
                pure_fin,
                &mut handoff_norm.cipher,
                &mut handoff_norm.block_stream,
                &mut decoder_norm,
                &tx_norm,
                &mut ord_norm,
            )
            .unwrap()
        );
        assert_eq!(ord_norm, 2);
    }

    #[test]
    fn evaluate_connection_readiness_self_heals_stale_adapted_profile_before_tier5_and_preserves_backoff() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let catalog = ClientBuildCatalog::load(&res_dir).unwrap();
        let mut adapted_prof = catalog
            .profiles_by_sha256
            .values()
            .next()
            .expect("expected at least one built-in profile")
            .clone();
        let sha = "e".repeat(64);
        adapted_prof.id = "auto-adapted-test".to_string();
        adapted_prof.image_sha256 = sha.clone();

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!(
            "yysls_cap_conn_ready_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&data_dir).unwrap();
        save_cached_adapted_profile(&data_dir, &adapted_prof).unwrap();
        assert!(load_cached_adapted_profile(&data_dir, &sha).is_some());

        let key = SchemaCacheKey {
            pid: 9001,
            process_start_filetime: 123_456,
            image_sha256: sha.clone(),
            manifest_sha256: Some("f".repeat(64)),
        };
        let mut local_dict = SchemaDictionary::load_for_build(&res_dir, None, None).unwrap();
        local_dict.source = SchemaSource::LocalRuntime;
        let mut cached_schema = Some(CachedResolvedSchema {
            key: key.clone(),
            dict: local_dict,
            decoder_proof: None,
            remote_profile: None,
        });
        let mut backoff = RuntimeSchemaBackoff::default();
        let t0 = Instant::now();

        // 1. Startup splash / shader-compilation screen on a built-in profile (`used_local_adapted = false`):
        //    `StructureMismatch("连接结构校验未通过：G type")` returns `Recovering` BEFORE Tier 5 runs,
        //    never tripping `RuntimeSchemaBackoff` and leaving disk cache untouched.
        match evaluate_connection_readiness_result(
            Err(StateReadFailure::StructureMismatch(
                "连接结构校验未通过：G type".to_string(),
            )),
            false,
            &data_dir,
            &sha,
            &mut cached_schema,
            &mut backoff,
        ) {
            ConnectionCheckOutcome::Wait {
                status_kind,
                message,
                detail,
                sleep,
            } => {
                assert!(matches!(status_kind, CaptureStatusKind::Recovering));
                assert_eq!(message, "连接状态校验失败");
                assert!(detail.contains("G type"));
                assert_eq!(sleep, Duration::from_secs(8));
            }
            other => panic!("expected Wait(Recovering), got {other:?}"),
        }
        assert!(!backoff.is_scan_backed_off(&key, t0));
        assert!(load_cached_adapted_profile(&data_dir, &sha).is_some());
        assert!(cached_schema.is_some());

        // 2. Character select screen (`ConnectionNotReady`) returns `WaitingCharacter` (4s).
        match evaluate_connection_readiness_result(
            Err(StateReadFailure::ConnectionNotReady(
                "尚未进入角色连接".to_string(),
            )),
            true,
            &data_dir,
            &sha,
            &mut cached_schema,
            &mut backoff,
        ) {
            ConnectionCheckOutcome::Wait {
                status_kind,
                message,
                detail,
                sleep,
            } => {
                assert!(matches!(status_kind, CaptureStatusKind::WaitingCharacter));
                assert_eq!(message, "等待进入角色");
                assert_eq!(detail, "尚未进入角色连接");
                assert_eq!(sleep, Duration::from_secs(4));
            }
            other => panic!("expected Wait(WaitingCharacter), got {other:?}"),
        }
        // `ConnectionNotReady` is normal pre-login state and must NOT delete valid adapted profiles.
        assert!(load_cached_adapted_profile(&data_dir, &sha).is_some());

        // 3. Stale/corrupt `local-adapted-profiles/<sha>.json` (`used_local_adapted = true` + `StructureMismatch`):
        //    Purges `local-adapted-profiles/<sha>.json`, clears `LocalRuntime` cached schema, and resets backoff!
        let _ = backoff.record_unavailable(&key, t0);
        let _ = backoff.record_unavailable(&key, t0 + Duration::from_secs(20));
        assert!(backoff.is_scan_backed_off(&key, t0 + Duration::from_secs(30)));

        match evaluate_connection_readiness_result(
            Err(StateReadFailure::StructureMismatch(
                "RC4 vtable mismatch".to_string(),
            )),
            true,
            &data_dir,
            &sha,
            &mut cached_schema,
            &mut backoff,
        ) {
            ConnectionCheckOutcome::Wait {
                status_kind,
                sleep,
                ..
            } => {
                assert!(matches!(status_kind, CaptureStatusKind::Recovering));
                assert_eq!(sleep, Duration::from_secs(8));
            }
            other => panic!("expected Wait(Recovering), got {other:?}"),
        }
        assert!(
            load_cached_adapted_profile(&data_dir, &sha).is_none(),
            "stale local-adapted profile must be removed on StructureMismatch"
        );
        assert!(
            cached_schema.is_none(),
            "LocalRuntime cached_schema must be cleared when adapted profile is purged"
        );
        assert!(
            !backoff.is_scan_backed_off(&key, t0 + Duration::from_secs(30)),
            "runtime_backoff must be reset when purging a mismatched local-adapted profile"
        );

        // 4. Verified connection readiness passes `ConnectionReadiness` straight through for reuse.
        let endpoint = RemoteEndpoint {
            address: Ipv4Addr::new(42, 186, 150, 22),
            port: 21308,
        };
        match evaluate_connection_readiness_result(
            Ok(ConnectionReadiness {
                transport_protocol: TransportProtocol::Kcp,
                remote_endpoint: Some(endpoint),
            }),
            false,
            &data_dir,
            &sha,
            &mut cached_schema,
            &mut backoff,
        ) {
            ConnectionCheckOutcome::Ready(r) => {
                assert_eq!(r.transport_protocol, TransportProtocol::Kcp);
                assert_eq!(r.remote_endpoint, Some(endpoint));
            }
            other => panic!("expected Ready, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn kcp_init_handoff_iterates_all_snapshot_covering_runs_and_caps_future_prebuffer() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&res_dir).unwrap();
        let sample_bodies = build_sample_rpc_bodies(&schema);

        // Build ~10 KiB of framed RPCs for `run 1` (spanning snapshot at t = 6_000 ms)
        // plus 2 trailing segments after a second gap (`sn_bridge` missing, `run 2` pre-buffered).
        let mut plain_valid = Vec::with_capacity(12 * 1024);
        let mut record_count = 0usize;
        while plain_valid.len() < 10 * 1024 {
            let body = &sample_bodies[record_count % 2];
            plain_valid.extend_from_slice(&(body.len() as u32).to_le_bytes());
            plain_valid.extend_from_slice(body);
            record_count += 1;
        }
        let init_valid_len = plain_valid.len();
        let bridge_plain = vec![0x5Au8; 200];
        let future_plain = vec![0xA5u8; 240];
        plain_valid.extend_from_slice(&bridge_plain);
        plain_valid.extend_from_slice(&future_plain);

        let snap_cursor = init_valid_len / 2;
        let mut enc = Rc4State::init_from_key(b"kcp-multi-run-covers-snap-test").unwrap();
        let mut cipher_valid = Vec::with_capacity(plain_valid.len());
        let mut snap_state = None;
        for (i, &b) in plain_valid.iter().enumerate() {
            if i == snap_cursor {
                snap_state = Some(enc.clone());
            }
            cipher_valid.push(b ^ enc.step());
        }

        let conv = 0x7788_99AAu32;
        let src_ip = Ipv4Addr::new(42, 186, 150, 22);
        let dst_ip = Ipv4Addr::new(192, 168, 31, 222);
        let remote = RemoteEndpoint {
            address: src_ip,
            port: 21308,
        };
        let mk_udp = |frame: u64, ts: i64, sn: u32, payload: &[u8]| CapturedUdpPacket {
            frame,
            observed_at_ms: ts,
            src_ip,
            src_port: 21308,
            dst_ip,
            dst_port: 63514,
            payload: encode_kcp_seg(conv, IKCP_CMD_PUSH, sn, payload),
        };

        // --- Part A: `run 0` (0..4_500ms, 30 KiB unaligned combat tail) AND `run 1`
        //     (4_550..10_000ms, 10 KiB containing actual t=6_000ms snapshot) BOTH have
        //     `covers_snap == true`. `run 0` sorts first by `total_bytes`, fails alignment,
        //     and `align_kcp_init_buffer` MUST fall through `run_order` to align `run 1`!
        let mut pkts = Vec::new();
        let mut frame_no = 1u64;
        for i in 0..60u32 {
            let ts = 500 + (i as i64 * 4_000) / 60;
            pkts.push(mk_udp(frame_no, ts, 10_000 + i, &[0xCCu8; 512]));
            frame_no += 1;
        }
        // Gap at sn = 10_060! `run 1` starts at sn = 10_061.
        let run1_start_sn = 10_061u32;
        let run1_chunks: Vec<&[u8]> = cipher_valid[..init_valid_len].chunks(300).collect();
        for (i, ch) in run1_chunks.iter().enumerate() {
            let ts = 4_550 + ((i as i64) * 5_450) / (run1_chunks.len() as i64);
            pkts.push(mk_udp(frame_no, ts, run1_start_sn + i as u32, ch));
            frame_no += 1;
        }
        let bridge_sn = run1_start_sn + run1_chunks.len() as u32;
        let future_sn = bridge_sn + 1;
        // Skip `bridge_sn` and include `future_sn` (`run 2`) in init buffer.
        pkts.push(mk_udp(
            frame_no,
            10_500,
            future_sn,
            &cipher_valid[init_valid_len + bridge_plain.len()..],
        ));

        let snapshot = Rc4SnapshotResult {
            transport_protocol: TransportProtocol::Kcp,
            remote_endpoint: Some(remote),
            rc4_state: snap_state.unwrap(),
            raw_object: vec![0u8; 1040],
            expected_vtable: 0x145ea9438,
            snapshot_at_ms: 6_000,
            snapshot_at_utc: "2026-12-25T20:00:06.000Z".to_string(),
            total_bytes_read: 1040,
        };

        let mut handoff =
            align_kcp_init_buffer(&pkts, KcpEnvelope::Direct, remote, &snapshot, &schema).unwrap();
        assert_eq!(handoff.conversation, conv);
        assert_eq!(handoff.alignment.cursor, Some(snap_cursor));
        assert_eq!(handoff.init_blocks.len(), record_count);
        assert!(handoff.remaining_segments.is_empty());

        // Deliver missing `bridge_sn` via `push_live_segment`: drains both `bridge_sn` and `future_sn`.
        let bridge_seg = parse_segments(&encode_kcp_seg(
            conv,
            IKCP_CMD_PUSH,
            bridge_sn,
            &cipher_valid[init_valid_len..init_valid_len + bridge_plain.len()],
        ))
        .unwrap()
        .pop()
        .unwrap();
        let drained = handoff
            .push_live_segment(bridge_seg, 10_600, frame_no + 1, gap_clock_now_ms())
            .unwrap();
        assert_eq!(drained.len(), 2);
        let mut tail_plain = Vec::new();
        for ch in drained {
            tail_plain.extend_from_slice(&handoff.rc4_state.crypt(&ch.data));
        }
        assert_eq!(tail_plain, plain_valid[init_valid_len..]);

        // --- Part B: `future_runs` exceeding KcpStream's 4 MiB pending cap must NEVER corrupt
        //     `KcpStream::pending_bytes` past 4 MiB; overflow is queued in `remaining_segments`
        //     and drained seamlessly once the bridging segment arrives!
        let mut pkts_overflow: Vec<CapturedUdpPacket> = pkts
            .iter()
            .filter(|p| p.observed_at_ms <= 10_000 && p.observed_at_ms >= 4_550)
            .cloned()
            .collect();
        let overflow_seg_payload = vec![0x42u8; 1024];
        let total_future_segs = (MAX_KCP_PREBUFFER_BYTES / overflow_seg_payload.len()) + 200;
        let mut f_no = 50_000u64;
        for i in 0..total_future_segs {
            pkts_overflow.push(mk_udp(
                f_no,
                11_000,
                future_sn + i as u32,
                &overflow_seg_payload,
            ));
            f_no += 1;
        }

        let mut handoff_ov =
            align_kcp_init_buffer(&pkts_overflow, KcpEnvelope::Direct, remote, &snapshot, &schema)
                .unwrap();
        assert!(!handoff_ov.remaining_segments.is_empty());
        assert!(handoff_ov.kcp_stream.tick(gap_clock_now_ms()).is_ok());

        let bridge_seg_ov = parse_segments(&encode_kcp_seg(
            conv,
            IKCP_CMD_PUSH,
            bridge_sn,
            &cipher_valid[init_valid_len..init_valid_len + bridge_plain.len()],
        ))
        .unwrap()
        .pop()
        .unwrap();
        let drained_ov = handoff_ov
            .push_live_segment(bridge_seg_ov, 11_100, f_no + 1, gap_clock_now_ms())
            .unwrap();
        assert_eq!(drained_ov.len(), 1 + total_future_segs);
        assert!(handoff_ov.remaining_segments.is_empty());
    }

    #[test]
    fn probe_npcap_runs_without_panicking() {
        let report = probe_npcap();
        let _ = report.summary_line();
    }
}
