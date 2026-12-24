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
    use crate::session::{align_kcp_init_buffer, align_tcp_init_buffer};
    use std::net::Ipv4Addr;
    use yysls_memory::state_reader::{Rc4SnapshotResult, TransportProtocol};
    use yysls_proto::descriptor::GateClientSchema;
    use yysls_proto::framing::FragmentMeta;
    use yysls_proto::kcp::{
        IKCP_CMD_ACK, IKCP_CMD_PUSH, IKCP_CMD_WASK, IKCP_CMD_WINS, KcpEnvelope, RemoteEndpoint,
        parse_segments,
    };
    use yysls_proto::rc4::Rc4State;
    use yysls_proto::tcp::TcpPacket;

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

        // Now deliver missing live sn=50_003: KcpStream must emit BOTH 50_003 and pre-buffered 50_004!
        let seg3 = parse_segments(&encode_kcp_seg(conv, IKCP_CMD_PUSH, 50_003, c3))
            .unwrap()
            .pop()
            .unwrap();
        let chunks = handoff.kcp_stream.push(seg3, 8500, 6, 8500).unwrap();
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
    fn probe_npcap_runs_without_panicking() {
        let report = probe_npcap();
        let _ = report.summary_line();
    }
}
