pub mod l2_l4;
pub mod npcap_live;
pub mod probe;
pub mod session;

pub use probe::{NpcapAdapter, NpcapProbeReport, is_process_elevated, locate_wpcap_dll, probe_npcap};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l2_l4::{
        CapturedTcpPacket, DLT_EN10MB, DLT_NULL, ParsedL4Packet, parse_link_layer_packet,
    };
    use crate::session::align_tcp_init_buffer;
    use std::net::Ipv4Addr;
    use yysls_memory::state_reader::{Rc4SnapshotResult, TransportProtocol};
    use yysls_proto::descriptor::GateClientSchema;
    use yysls_proto::rc4::Rc4State;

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
    fn probe_npcap_runs_without_panicking() {
        let report = probe_npcap();
        let _ = report.summary_line();
    }
}
