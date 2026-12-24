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

    #[test]
    fn kcp_gap_since_resets_on_progress_and_uu_disambiguates_81_ip() {
        let mk_seg = |sn: u32, payload: &[u8]| crate::kcp::KcpSegment {
            conversation: 42,
            command: IKCP_CMD_PUSH,
            fragment: 0,
            sequence: sn,
            data: payload.to_vec(),
        };

        let mut stream = KcpStream::new(42, 0, 3000);
        assert!(stream.push(mk_seg(1, b"B"), 0, 1, 0).unwrap().is_empty());
        assert!(stream.push(mk_seg(3, b"D"), 2900, 2, 2900).unwrap().is_empty());
        // Filling sn=0 emits sn=0..=1 while sn=3 remains pending -> gap_since resets to 2950.
        let emitted = stream.push(mk_seg(0, b"A"), 2950, 3, 2950).unwrap();
        assert_eq!(emitted.len(), 2);
        assert!(stream.tick(3050).is_ok());
        assert!(stream.tick(5950).is_err());

        // UU-IPv4 packet whose remote IP starts with 81 (IKCP_CMD_PUSH) must still unwrap as UuIpv4.
        let mut uu_pkt = Vec::new();
        uu_pkt.extend_from_slice(&[0, 0, 0, 0, 81, 10, 20, 30]);
        uu_pkt.extend_from_slice(&9999u16.to_be_bytes());
        let mut kcp_hdr = [0u8; 24];
        kcp_hdr[0..4].copy_from_slice(&42u32.to_le_bytes());
        kcp_hdr[4] = IKCP_CMD_PUSH;
        kcp_hdr[12..16].copy_from_slice(&7u32.to_le_bytes());
        kcp_hdr[20..24].copy_from_slice(&4u32.to_le_bytes());
        uu_pkt.extend_from_slice(&kcp_hdr);
        uu_pkt.extend_from_slice(b"ABCD");
        let remote = RemoteEndpoint {
            address: Ipv4Addr::new(81, 10, 20, 30),
            port: 9999,
        };
        let unwrapped = unwrap_datagram(&uu_pkt, Some(remote), None).unwrap();
        assert_eq!(unwrapped.envelope, KcpEnvelope::UuIpv4);
        assert_eq!(parse_segments(unwrapped.body).unwrap()[0].sequence, 7);

        // Direct KCP packet with conv=0, cmd=81, len=10 (total 34 bytes) must stay Direct.
        let mut direct_pkt = vec![0u8; 34];
        direct_pkt[4] = IKCP_CMD_PUSH;
        direct_pkt[20..24].copy_from_slice(&10u32.to_le_bytes());
        let unwrapped_direct = unwrap_datagram(&direct_pkt, None, None).unwrap();
        assert_eq!(unwrapped_direct.envelope, KcpEnvelope::Direct);
    }

    #[test]
    fn tcp_ordered_cipher_unwraps_32bit_wrap_and_keeps_next_synced_on_err() {
        let base_state = Rc4State::init_from_key(b"tcp-wrap-key").unwrap();
        let mut enc = base_state.clone();
        let plain = b"0123456789ABCDEFabcdef0123456789XYZ!";
        let cipher = enc.crypt(plain);

        // Origin sits 16 bytes below 2^32; push wrapped packet (seq=0) BEFORE start().
        let origin = 0xffff_fff0u64;
        let mut oc = OrderedCipher::new(base_state.clone(), origin, true).unwrap();
        oc.push(
            TcpPacket {
                seq: 0,
                data: cipher[16..32].to_vec(),
                observed_at_ms: 100,
                frame: 1,
            },
            100,
        )
        .unwrap();
        oc.push(
            TcpPacket {
                seq: origin,
                data: cipher[0..16].to_vec(),
                observed_at_ms: 101,
                frame: 2,
            },
            101,
        )
        .unwrap();
        let started = oc.start(101).unwrap();
        let mut out: Vec<u8> = started.into_iter().flat_map(|c| c.plain).collect();
        oc.push(
            TcpPacket {
                seq: 16,
                data: cipher[32..36].to_vec(),
                observed_at_ms: 102,
                frame: 3,
            },
            102,
        )
        .unwrap();
        out.extend(oc.drain(102).unwrap().into_iter().flat_map(|c| c.plain));
        assert_eq!(out, plain);

        // Mid-loop retransmission error must not desync self.next from self.rc4.
        let mut oc2 = OrderedCipher::new(base_state, 1000, false).unwrap();
        oc2.push(
            TcpPacket {
                seq: 1000,
                data: cipher[0..4].to_vec(),
                observed_at_ms: 10,
                frame: 1,
            },
            10,
        )
        .unwrap();
        let mut bad = cipher[0..4].to_vec();
        bad[0] ^= 0xff;
        oc2.push(
            TcpPacket {
                seq: 1000,
                data: bad,
                observed_at_ms: 11,
                frame: 2,
            },
            11,
        )
        .unwrap();
        assert!(oc2.start(11).is_err());

        oc2.push(
            TcpPacket {
                seq: 1004,
                data: cipher[4..8].to_vec(),
                observed_at_ms: 12,
                frame: 3,
            },
            12,
        )
        .unwrap();
        let next_chunks = oc2.drain(12).unwrap();
        assert_eq!(next_chunks.len(), 1);
        assert_eq!(next_chunks[0].plain, &plain[4..8]);
    }

    #[test]
    fn rc4_short_cipher_returns_empty_without_panic() {
        let state = Rc4State::init_from_key(b"short-cipher").unwrap();
        let cfg = AlignConfig {
            min_records: 3,
            ..Default::default()
        };
        assert!(find_framing_candidates(&state, &[], &cfg).unwrap().is_empty());
        assert!(find_framing_candidates(&state, &[1, 2], &cfg).unwrap().is_empty());
        assert!(find_framing_candidates(&state, &[0u8; 17], &cfg).unwrap().is_empty());
    }

    #[test]
    fn msgpack_behit_missing_flags_and_high_bits_hit_result_code() {
        use crate::msgpack_rpc::{
            DamageHitEvent, METHOD_SINGLE_SYNC, SYNC_BEHIT_WITHOUT_ANIM, decode_area_sync_events,
        };
        use rmpv::Value as MpValue;
        use yysls_types::ActorId;

        let mk_hit = |flags: i64| DamageHitEvent {
            source_actor_hash: ActorId(1),
            target_actor_hash: ActorId(2),
            amount: 100.0,
            hurt: 0.0,
            raw_skill_id: None,
            raw_calcpoint_id: None,
            strength: None,
            absorbed_heal: None,
            damage_flags: flags,
            behit_param: "0".to_string(),
            sync_sub_index: None,
            envelope_method: METHOD_SINGLE_SYNC,
        };
        assert_eq!(mk_hit(1i64 << 32).hit_result_code(), None);
        assert_eq!(mk_hit(4i64 << 24).hit_result_code(), Some(4));
        assert_eq!(mk_hit(-1).hit_result_code(), None);
        assert!(!mk_hit(-1).is_buff_dmg());

        let mut inner_arr = vec![MpValue::Nil; 17];
        inner_arr[0] = MpValue::F64(500.0);
        inner_arr[1] = MpValue::F64(0.0);
        inner_arr[2] = MpValue::Binary(b"attacker".to_vec());
        inner_arr[13] = MpValue::Integer(rmpv::Integer::from(0i64));
        inner_arr[14] = MpValue::Nil;
        let mut inner_bytes = Vec::new();
        rmpv::encode::write_value(&mut inner_bytes, &MpValue::Array(inner_arr)).unwrap();

        let outer = MpValue::Array(vec![
            MpValue::Integer(rmpv::Integer::from(SYNC_BEHIT_WITHOUT_ANIM)),
            MpValue::Binary(inner_bytes),
        ]);
        let mut outer_bytes = Vec::new();
        rmpv::encode::write_value(&mut outer_bytes, &outer).unwrap();

        let batch = decode_area_sync_events(&outer_bytes, Some(ActorId(9)), METHOD_SINGLE_SYNC);
        assert_eq!(batch.damage_events.len(), 1);
        assert_eq!(batch.damage_events[0].damage_flags, -1);
        assert_eq!(batch.damage_events[0].hit_result_code(), None);
    }

    #[test]
    fn streams_sindex_hp_shield_bag_snapshot_and_guid_rebound_prune_state() {
        use crate::msgpack_rpc::hash_actor_id;
        use crate::streams::{EncounterEvent, MonitorControlEvent, ProtoDecoderWorker};
        use prost_reflect::prost::Message as _;
        use prost_reflect::{DynamicMessage, Kind, ReflectMessage, Value};
        use rustc_hash::FxHashMap;

        let dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&dir).unwrap();
        let dict = SchemaDictionary::load_for_build(
            &dir,
            Some("3c3e754f7f228429fc0f105a4cb3e1702daf19c429191f030eeefdd97db3f319"),
            Some("34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2"),
        )
        .unwrap();

        let set_f = |m: &mut DynamicMessage, name: &str, v: Value| {
            let f = m
                .descriptor()
                .fields()
                .find(|fd| fd.name() == name)
                .unwrap();
            m.set_field(&f, v);
        };
        let sub_desc = |parent: &prost_reflect::MessageDescriptor, field: &str| {
            let f = parent.fields().find(|fd| fd.name() == field).unwrap();
            match f.kind() {
                Kind::Message(d) => d,
                _ => panic!("expected message field {field}"),
            }
        };

        let aoi_prop_desc = schema.method_descriptor(10).unwrap().clone();
        let prop_item_desc = sub_desc(&aoi_prop_desc, "props");
        let prop_value_desc = sub_desc(&prop_item_desc, "name");
        let prop_dict_desc = sub_desc(&prop_item_desc, "dict");
        let create_desc = schema.method_descriptor(12).unwrap().clone();
        let aoi_guid_desc = schema.method_descriptor(9).unwrap().clone();

        let pv_sindex = |name: &str| {
            let idx = dict.index_of(name).unwrap();
            let mut m = DynamicMessage::new(prop_value_desc.clone());
            set_f(&mut m, "sindex", Value::U32(idx));
            Value::Message(m)
        };
        let pv_bytes = |b: &[u8]| {
            let mut m = DynamicMessage::new(prop_value_desc.clone());
            set_f(&mut m, "svalue", Value::Bytes(b.to_vec().into()));
            Value::Message(m)
        };
        let pv_i64 = |v: i64| {
            let mut m = DynamicMessage::new(prop_value_desc.clone());
            set_f(&mut m, "ivalue", Value::I64(v));
            Value::Message(m)
        };
        let pv_f64 = |v: f64| {
            let mut m = DynamicMessage::new(prop_value_desc.clone());
            set_f(&mut m, "dvalue", Value::F64(v));
            Value::Message(m)
        };
        let encode_rpc = |mi: u16, msg: &DynamicMessage| {
            let mut body = mi.to_le_bytes().to_vec();
            body.extend_from_slice(&msg.encode_to_vec());
            body
        };

        let mut rules = FxHashMap::default();
        rules.insert(1870156u32, -2i64);
        let mut worker = ProtoDecoderWorker::new(schema, dict.clone(), rules);

        // 1. AreaCreateEntityMsg for Npc boss_1 (guid=100) emits initial_snapshot invalidation.
        let mut create1 = DynamicMessage::new(create_desc.clone());
        set_f(&mut create1, "name", Value::Bytes(b"Npc".to_vec().into()));
        set_f(&mut create1, "id", Value::Bytes(b"boss_1".to_vec().into()));
        set_f(&mut create1, "guid", Value::U64(100));
        let out_create1 = worker.decode_body(&encode_rpc(12, &create1)).unwrap();
        let boss1 = hash_actor_id(b"boss_1");
        assert!(out_create1.attribute_events.iter().any(|e| {
            e.target_actor_hash == Some(boss1)
                && e.status == "invalidated"
                && e.reason.as_deref() == Some("initial_snapshot")
        }));

        // 2. sindex-encoded `hp_shield` decodes as TOTAL_HP_SHIELD.
        let mut shield_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut shield_item, "oper", Value::U32(8));
        set_f(
            &mut shield_item,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("hp_shield")]),
        );
        set_f(&mut shield_item, "value", pv_f64(4200.0));
        let mut prop_shield = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_shield, "guid", Value::U64(100));
        set_f(&mut prop_shield, "props", Value::List(vec![Value::Message(shield_item)]));
        let out_shield = worker.decode_body(&encode_rpc(10, &prop_shield)).unwrap();
        assert!(out_shield.attribute_events.iter().any(|e| {
            e.attribute.as_deref() == Some("TOTAL_HP_SHIELD")
                && e.status == "decoded-observation"
                && e.value == Some(4200.0)
        }));

        // 3. Container-level `buffs_data` & `attr` updates without dict synthesize invalidations.
        let mut bd_clear = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut bd_clear, "oper", Value::U32(2));
        set_f(&mut bd_clear, "path", Value::List(vec![pv_sindex("buffs_data")]));
        let mut attr_clear = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut attr_clear, "oper", Value::U32(2));
        set_f(&mut attr_clear, "path", Value::List(vec![pv_sindex("attr")]));
        let mut prop_clear = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_clear, "guid", Value::U64(100));
        set_f(
            &mut prop_clear,
            "props",
            Value::List(vec![Value::Message(bd_clear), Value::Message(attr_clear)]),
        );
        let out_clear = worker.decode_body(&encode_rpc(10, &prop_clear)).unwrap();
        assert!(out_clear.attribute_events.iter().any(|e| {
            e.attribute.as_deref() == Some("TOTAL_HP_SHIELD") && e.status == "unavailable"
        }));
        assert!(out_clear.attribute_events.iter().any(|e| {
            e.status == "invalidated"
                && e.reason.as_deref() == Some("unresolved_attribute_container_operation")
        }));

        // 4. bag_snapshot prunes stale buff_states so res_changed_record[-2] sees unique instance,
        // and container reset on res_changed_record (oper=2) clears resource_change_success.
        let mk_buff_item = |inst: &[u8], oper: u32| {
            let mut no_item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut no_item, "name", pv_sindex("No"));
            set_f(&mut no_item, "value", pv_i64(1870156));
            let mut d = DynamicMessage::new(prop_dict_desc.clone());
            set_f(&mut d, "item", Value::List(vec![Value::Message(no_item)]));
            let mut inst_item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut inst_item, "oper", Value::U32(oper));
            set_f(&mut inst_item, "name", pv_bytes(inst));
            set_f(&mut inst_item, "dict", Value::Message(d));
            inst_item
        };
        // First apply inst1
        let mut b1 = mk_buff_item(b"inst1", 11);
        set_f(
            &mut b1,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        let mut p_b1 = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_b1, "guid", Value::U64(100));
        set_f(&mut p_b1, "props", Value::List(vec![Value::Message(b1)]));
        worker.decode_body(&encode_rpc(10, &p_b1)).unwrap();

        // Snapshot ac_buffs with only inst2 -> must prune inst1!
        let mut snap_dict = DynamicMessage::new(prop_dict_desc.clone());
        set_f(
            &mut snap_dict,
            "item",
            Value::List(vec![Value::Message(mk_buff_item(b"inst2", 49))]),
        );
        let mut bag_snap = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut bag_snap, "oper", Value::U32(49));
        set_f(
            &mut bag_snap,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut bag_snap, "dict", Value::Message(snap_dict));
        let mut res_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut res_item, "oper", Value::U32(7));
        set_f(
            &mut res_item,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("res_changed_record"),
                pv_i64(-2),
            ]),
        );
        set_f(&mut res_item, "value", pv_f64(0.0));
        let mut p_snap = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_snap, "guid", Value::U64(100));
        set_f(
            &mut p_snap,
            "props",
            Value::List(vec![Value::Message(bag_snap), Value::Message(res_item)]),
        );
        let out_snap = worker.decode_body(&encode_rpc(10, &p_snap)).unwrap();
        assert!(out_snap.buff_events.iter().any(|b| {
            b.buff_no == Some(1870156) && b.resource_change_success == Some(true)
        }));

        // Container-level reset on res_changed_record (oper=2) clears resource_change_success.
        let mut res_reset = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut res_reset, "oper", Value::U32(2));
        set_f(
            &mut res_reset,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("res_changed_record"),
            ]),
        );
        let mut p_reset = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_reset, "guid", Value::U64(100));
        set_f(&mut p_reset, "props", Value::List(vec![Value::Message(res_reset)]));
        let out_reset = worker.decode_body(&encode_rpc(10, &p_reset)).unwrap();
        assert!(out_reset.buff_events.iter().any(|b| {
            b.buff_no == Some(1870156) && b.resource_change_success.is_none()
        }));

        // 5. Set positive Qi on boss_1 then rebind guid=100 to boss_2 -> emits Invalidate & TargetQiState(weak: None).
        let mut qi_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut qi_item, "oper", Value::U32(8));
        set_f(
            &mut qi_item,
            "path",
            Value::List(vec![
                pv_sindex("attr"),
                pv_sindex("dynamic_attr"),
                pv_bytes(b"2"),
            ]),
        );
        set_f(&mut qi_item, "value", pv_f64(100.0));
        let mut p_qi = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_qi, "guid", Value::U64(100));
        set_f(&mut p_qi, "props", Value::List(vec![Value::Message(qi_item)]));
        worker.decode_body(&encode_rpc(10, &p_qi)).unwrap();

        let mut create2 = DynamicMessage::new(create_desc.clone());
        set_f(&mut create2, "name", Value::Bytes(b"Npc".to_vec().into()));
        set_f(&mut create2, "id", Value::Bytes(b"boss_2".to_vec().into()));
        set_f(&mut create2, "guid", Value::U64(100));
        let out_rebind = worker.decode_body(&encode_rpc(12, &create2)).unwrap();
        assert!(out_rebind.monitor_events.iter().any(|m| matches!(
            m,
            MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: None, reason }
                if *a == boss1 && reason == "guid_rebound"
        )));
        assert!(out_rebind.encounter_events.iter().any(|e| matches!(
            e,
            EncounterEvent::TargetQiState { target_actor_hash, weak: None, .. }
                if *target_actor_hash == boss1
        )));

        // 6. AoiGuid.leave on guid=100 invalidates boss_2.
        let boss2 = hash_actor_id(b"boss_2");
        let mut leave_msg = DynamicMessage::new(aoi_guid_desc);
        set_f(&mut leave_msg, "guid", Value::U64(1));
        set_f(&mut leave_msg, "leave", Value::List(vec![Value::U64(100)]));
        let out_leave = worker.decode_body(&encode_rpc(9, &leave_msg)).unwrap();
        assert!(out_leave.monitor_events.iter().any(|m| matches!(
            m,
            MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: None, reason }
                if *a == boss2 && reason == "observed_aoi_leave"
        )));
    }
}
