pub mod descriptor;
pub mod framing;
pub mod kcp;
pub mod msgpack_rpc;
pub mod rc4;
pub mod schema_dict;
pub mod streams;
pub mod tcp;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::GateClientSchema;
    use crate::framing::{BlockStream, FragmentMeta, normalize_rpc_blocks};
    use crate::kcp::{IKCP_CMD_PUSH, KcpEnvelope, KcpStream, RemoteEndpoint, parse_segments, unwrap_datagram};
    use crate::rc4::{AlignConfig, Rc4State, find_framing_candidates};
    use crate::schema_dict::SchemaDictionary;
    use crate::streams::decode_salted_float64;
    use crate::tcp::{OrderedCipher, TcpPacket};
    use std::net::Ipv4Addr;

    #[test]
    fn rc4_step_backstep_exact_bijection() {
        let mut s = Rc4State::init_from_key(b"yysls-test-key-2026").unwrap();
        let initial = s.clone();
        let forward: Vec<u8> = (0..1024).map(|_| s.step()).collect();
        let mut backward = vec![0u8; 1024];
        for n in (0..1024).rev() {
            backward[n] = s.backstep();
        }
        assert_eq!(forward, backward);
        assert_eq!(s, initial);
    }

    #[test]
    fn rc4_native_object_roundtrip() {
        let state = Rc4State::init_from_key(b"secret").unwrap();
        let mut raw = vec![0u8; 0x410];
        let vtable = 0x145b7ff98u64;
        raw[0..8].copy_from_slice(&vtable.to_le_bytes());
        raw[8..12].copy_from_slice(&(state.i as u32).to_le_bytes());
        raw[12..16].copy_from_slice(&(state.j as u32).to_le_bytes());
        for (idx, &val) in state.s.iter().enumerate() {
            let off = 16 + idx * 4;
            raw[off..off + 4].copy_from_slice(&(val as u32).to_le_bytes());
        }
        let parsed = Rc4State::from_native_object(&raw, Some(vtable)).unwrap();
        assert_eq!(parsed, state);
    }

    #[test]
    fn zstd_and_plain_block_framing_and_alignment() {
        // Build 6 valid frames (mix of compressed & uncompressed, methodIndex 15/16)
        let mut plain = Vec::new();
        for idx in 0u16..6 {
            let mut body = Vec::new();
            body.extend_from_slice(&(15u16 + (idx % 2)).to_le_bytes());
            body.extend_from_slice(&[0u8; 8]);
            if idx % 2 == 0 {
                let comp = zstd::bulk::compress(&body, 3).unwrap();
                let n = (4 + comp.len()) as u32;
                plain.extend_from_slice(&(n | 0x8000_0000).to_le_bytes());
                plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
                plain.extend_from_slice(&comp);
            } else {
                plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
                plain.extend_from_slice(&body);
            }
        }

        let norm = normalize_rpc_blocks(&plain, 1024 * 1024, false).unwrap();
        assert_eq!(norm.records.len(), 6);
        assert_eq!(norm.tail_bytes, 0);

        // Encrypt with RC4, take a midstream snapshot at offset 25, and verify late alignment recovers cursor=25
        let mut enc = Rc4State::init_from_key(b"midstream-align-test").unwrap();
        let mut cipher = Vec::with_capacity(plain.len());
        let mut snapshot = None;
        for (idx, &b) in plain.iter().enumerate() {
            if idx == 25 {
                snapshot = Some(enc.clone());
            }
            cipher.push(b ^ enc.step());
        }
        let snap = snapshot.unwrap();
        let cands = find_framing_candidates(
            &snap,
            &cipher,
            &AlignConfig {
                min_cursor: 0,
                max_cursor: 40,
                max_prefix: 16,
                min_records: 6,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(cands.iter().any(|c| c.cursor == 25 && c.discarded_prefix_bytes == 0));
    }

    #[test]
    fn tcp_ordered_cipher_gap_recovery() {
        let base_state = Rc4State::init_from_key(b"tcp-gap-key").unwrap();
        let mut enc = base_state.clone();
        let plain = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let cipher = enc.crypt(plain);

        let mut oc = OrderedCipher::new(base_state, 1000, true).unwrap();
        // Send [0..10], drop [10..20], send [20..36]
        oc.push(
            TcpPacket {
                seq: 1000,
                data: cipher[0..10].to_vec(),
                observed_at_ms: 100,
                frame: 1,
            },
            100,
        )
        .unwrap();
        let c0 = oc.start(100).unwrap();
        assert_eq!(c0[0].plain, &plain[0..10]);

        oc.push(
            TcpPacket {
                seq: 1020,
                data: cipher[20..36].to_vec(),
                observed_at_ms: 200,
                frame: 2,
            },
            200,
        )
        .unwrap();
        let (c1, gaps) = oc.finish(5000).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].bytes, 10);
        assert_eq!(c1[0].plain, &plain[20..36]);
    }

    #[test]
    fn kcp_uu_ipv4_unwrap_and_reorder() {
        let mut pkt = Vec::new();
        // 10-byte uu-ipv4 relay header: 4B zero + 4B IPv4 + 2B BE port
        pkt.extend_from_slice(&[0, 0, 0, 0, 111, 222, 10, 20]);
        pkt.extend_from_slice(&9999u16.to_be_bytes());
        // 24-byte KCP PUSH header (conv=42, cmd=81, sn=1, len=4) + "ABCD"
        let mut kcp_hdr = [0u8; 24];
        kcp_hdr[0..4].copy_from_slice(&42u32.to_le_bytes());
        kcp_hdr[4] = IKCP_CMD_PUSH;
        kcp_hdr[12..16].copy_from_slice(&1u32.to_le_bytes());
        kcp_hdr[20..24].copy_from_slice(&4u32.to_le_bytes());
        pkt.extend_from_slice(&kcp_hdr);
        pkt.extend_from_slice(b"ABCD");

        let remote = RemoteEndpoint {
            address: Ipv4Addr::new(111, 222, 10, 20),
            port: 9999,
        };
        let unwrapped = unwrap_datagram(&pkt, Some(remote), None).unwrap();
        assert_eq!(unwrapped.envelope, KcpEnvelope::UuIpv4);
        let segs = parse_segments(unwrapped.body).unwrap();
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].conversation, 42);
        assert_eq!(segs[0].data, b"ABCD");

        let mut stream = KcpStream::new(42, 0, 3000);
        // Push sn=1 out of order first -> buffered
        let out1 = stream.push(segs[0].clone(), 100, 1, 100).unwrap();
        assert!(out1.is_empty());
        // Push sn=0 -> emits both sn=0 and sn=1 in order
        let mut seg0 = segs[0].clone();
        seg0.sequence = 0;
        seg0.data = b"0123".to_vec();
        let out2 = stream.push(seg0, 110, 2, 110).unwrap();
        assert_eq!(out2.len(), 2);
        assert_eq!(out2[0].data, b"0123");
        assert_eq!(out2[1].data, b"ABCD");
    }

    #[test]
    fn salted_float64_decodes_zero_and_xor_double() {
        let salt: i64 = 0x1234_5678_9abc_def0;
        assert_eq!(decode_salted_float64(0, salt).unwrap(), 0.0);
        let original = 12345.625_f64;
        let encoded = (original.to_bits() ^ (salt as u64)) as i64;
        assert!((decode_salted_float64(encoded, salt).unwrap() - original).abs() < 1e-12);
    }

    #[test]
    fn loads_upstream_protobuf_descriptors_and_schema_dict() {
        let dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&dir).unwrap();
        assert_eq!(schema.method_count(), 19);
        assert_eq!(schema.method_name(0), Some("seed_reply"));
        assert_eq!(schema.method_name(10), Some("update_aoi_props"));
        assert_eq!(schema.method_name(11), Some("entity_method"));
        assert_eq!(schema.method_name(12), Some("area_create_entity"));

        // Verify Ping (method 16) + Void (method 1) decode cleanly
        let mut bs = BlockStream::new();
        let mut stream_bytes = Vec::new();
        for mi in [1u16, 18u16, 1u16] {
            let body = mi.to_le_bytes();
            stream_bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
            stream_bytes.extend_from_slice(&body);
        }
        let (blocks, _) = bs
            .push(
                &stream_bytes,
                FragmentMeta {
                    seq: 0,
                    observed_at_ms: 1000,
                    frame: 1,
                },
            )
            .unwrap();
        assert_eq!(blocks.len(), 3);
        let (mi, _) = schema.decode_rpc_body(&blocks[0].body).unwrap();
        assert_eq!(mi, 1);

        let dict = SchemaDictionary::load_for_build(&dir, None, None).unwrap();
        assert_eq!(dict.preset_count, 10012);
        assert!(dict.index_of("is_in_boss_battle").is_some());
        assert!(dict.index_of("nickname").is_some());

        // Hotfixed client binary sharing unchanged HD MANIFEST (`34ee586c...`)
        // automatically selects the unique MANIFEST-matched 10487-field schema!
        let hotfix_dict = SchemaDictionary::load_for_build(
            &dir,
            Some("3c3e754f7f228429fc0f105a4cb3e1702daf19c429191f030eeefdd97db3f319"),
            Some("34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2"),
        )
        .unwrap();
        assert_eq!(hotfix_dict.profile_id, "cn-20261212-34ee58-preset10487");
        assert_eq!(hotfix_dict.preset_count, 10487);
    }
}
