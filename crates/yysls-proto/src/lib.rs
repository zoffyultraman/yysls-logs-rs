pub mod descriptor;
pub mod framing;
pub mod kcp;
pub mod msgpack_rpc;
pub mod rc4;
pub mod schema_dict;
pub mod streams;
pub mod tcp;

pub use schema_dict::{DecoderProof, REQUIRED_CORE_SCHEMA_KEYS, SchemaDictionary, SchemaSource};
pub use streams::{BuffEvent, EncounterNpc, NpcIdentityRow};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::GateClientSchema;
    use crate::framing::{BlockStream, FragmentMeta, normalize_rpc_blocks};
    use crate::kcp::{IKCP_CMD_PUSH, KcpEnvelope, KcpStream, RemoteEndpoint, parse_segments, unwrap_datagram};
    use crate::rc4::{AlignConfig, Rc4State, find_framing_candidates};
    use crate::schema_dict::{
        DecoderProof, REQUIRED_CORE_SCHEMA_KEYS, SchemaDictionary, SchemaSource,
    };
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

    #[test]
    fn streams_buff_invalidation_ordering_buffs_data_clear_and_unknown_opcode() {
        use crate::msgpack_rpc::hash_actor_id;
        use crate::streams::{MonitorControlEvent, ProtoDecoderWorker};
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

        let mk_buff_item = |inst: &[u8], oper: u32, buff_no: i64, from_id: Option<&[u8]>| {
            let mut no_item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut no_item, "name", pv_sindex("No"));
            set_f(&mut no_item, "value", pv_i64(buff_no));
            let mut items = vec![Value::Message(no_item)];
            if let Some(src) = from_id {
                let mut src_item = DynamicMessage::new(prop_item_desc.clone());
                set_f(&mut src_item, "name", pv_sindex("fromid"));
                set_f(&mut src_item, "value", pv_bytes(src));
                items.push(Value::Message(src_item));
            }
            let mut d = DynamicMessage::new(prop_dict_desc.clone());
            set_f(&mut d, "item", Value::List(items));
            let mut inst_item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut inst_item, "oper", Value::U32(oper));
            set_f(&mut inst_item, "name", pv_bytes(inst));
            set_f(&mut inst_item, "dict", Value::Message(d));
            inst_item
        };

        let mut rules = FxHashMap::default();
        rules.insert(1870156u32, -2i64);
        let mut worker = ProtoDecoderWorker::new(schema, dict.clone(), rules);

        let mut create_p1 = DynamicMessage::new(create_desc);
        set_f(&mut create_p1, "name", Value::Bytes(b"Avatar".to_vec().into()));
        set_f(&mut create_p1, "id", Value::Bytes(b"player_1".to_vec().into()));
        set_f(&mut create_p1, "guid", Value::U64(10));
        worker.decode_body(&encode_rpc(12, &create_p1)).unwrap();

        let p1 = hash_actor_id(b"player_1");
        let healer = hash_actor_id(b"healer_1");
        let inst1_key = hash_actor_id(b"inst1").to_hex_16();
        let inst2_key = hash_actor_id(b"inst2").to_hex_16();
        let inst_oc_key = hash_actor_id(b"inst_oc").to_hex_16();

        // (a1) Same AoiProp: [apply inst1, clear ac_buffs (oper=2)] -> inst1 must NOT be resurrected,
        // and Invalidate(ac_buffs) must appear AFTER Buff(inst1).
        let mut apply_inst1 = mk_buff_item(b"inst1", 11, 1058032, Some(b"healer_1"));
        set_f(
            &mut apply_inst1,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        let mut clear_ac = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut clear_ac, "oper", Value::U32(2));
        set_f(
            &mut clear_ac,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        let mut prop_apply_then_clear = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_apply_then_clear, "guid", Value::U64(10));
        set_f(
            &mut prop_apply_then_clear,
            "props",
            Value::List(vec![Value::Message(apply_inst1), Value::Message(clear_ac)]),
        );
        let out_ac = worker
            .decode_body(&encode_rpc(10, &prop_apply_then_clear))
            .unwrap();
        assert!(!worker.has_buff_state(p1, "ac_buffs", &inst1_key));
        let idx_buff = out_ac
            .monitor_events
            .iter()
            .position(|e| matches!(e, MonitorControlEvent::Buff(b) if b.kind == "apply_candidate"))
            .unwrap();
        let idx_inv = out_ac
            .monitor_events
            .iter()
            .position(|e| matches!(
                e,
                MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: Some(bag), .. }
                    if *a == p1 && bag == "ac_buffs"
            ))
            .unwrap();
        assert!(idx_buff < idx_inv);

        // (a2) Same AoiProp: [apply inst1, bag_snapshot ac_buffs { inst2 }] -> only inst2 remains.
        let mut apply_inst1_again = mk_buff_item(b"inst1", 11, 1058032, Some(b"healer_1"));
        set_f(
            &mut apply_inst1_again,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        let mut snap_dict = DynamicMessage::new(prop_dict_desc.clone());
        set_f(
            &mut snap_dict,
            "item",
            Value::List(vec![Value::Message(mk_buff_item(
                b"inst2",
                49,
                1058032,
                Some(b"healer_1"),
            ))]),
        );
        let mut bag_snap = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut bag_snap, "oper", Value::U32(49));
        set_f(
            &mut bag_snap,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut bag_snap, "dict", Value::Message(snap_dict));
        let mut prop_apply_then_snap = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_apply_then_snap, "guid", Value::U64(10));
        set_f(
            &mut prop_apply_then_snap,
            "props",
            Value::List(vec![
                Value::Message(apply_inst1_again),
                Value::Message(bag_snap),
            ]),
        );
        let out_snap = worker
            .decode_body(&encode_rpc(10, &prop_apply_then_snap))
            .unwrap();
        assert!(!worker.has_buff_state(p1, "ac_buffs", &inst1_key));
        assert!(worker.has_buff_state(p1, "ac_buffs", &inst2_key));
        let pos_b1 = out_snap
            .monitor_events
            .iter()
            .position(|e| matches!(e, MonitorControlEvent::Buff(b) if b.kind == "apply_candidate"))
            .unwrap();
        let pos_inv = out_snap
            .monitor_events
            .iter()
            .position(|e| matches!(
                e,
                MonitorControlEvent::Invalidate { reason, .. } if reason == "bag_snapshot"
            ))
            .unwrap();
        let pos_b2 = out_snap
            .monitor_events
            .iter()
            .position(|e| matches!(e, MonitorControlEvent::Buff(b) if b.kind == "snapshot"))
            .unwrap();
        assert!(pos_b1 < pos_inv && pos_inv < pos_b2);

        // (b) Same AoiProp: [remove inst2 (oper=4), bag_snapshot ac_buffs { inst1 }] ->
        // remove_candidate MUST preserve inst2's buff_no & source_actor_hash!
        let mut rem_inst2 = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut rem_inst2, "oper", Value::U32(4));
        set_f(
            &mut rem_inst2,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut rem_inst2, "name", pv_bytes(b"inst2"));
        let mut snap_dict2 = DynamicMessage::new(prop_dict_desc.clone());
        set_f(
            &mut snap_dict2,
            "item",
            Value::List(vec![Value::Message(mk_buff_item(
                b"inst1",
                49,
                1870156,
                Some(b"healer_1"),
            ))]),
        );
        let mut bag_snap2 = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut bag_snap2, "oper", Value::U32(49));
        set_f(
            &mut bag_snap2,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut bag_snap2, "dict", Value::Message(snap_dict2));
        let mut prop_rem_then_snap = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_rem_then_snap, "guid", Value::U64(10));
        set_f(
            &mut prop_rem_then_snap,
            "props",
            Value::List(vec![Value::Message(rem_inst2), Value::Message(bag_snap2)]),
        );
        let out_rem = worker
            .decode_body(&encode_rpc(10, &prop_rem_then_snap))
            .unwrap();
        let rem_ev = out_rem
            .buff_events
            .iter()
            .find(|b| b.kind == "remove_candidate")
            .expect("expected remove_candidate");
        assert_eq!(rem_ev.buff_no, Some(1058032));
        assert_eq!(rem_ev.source_actor_hash, Some(healer));

        // (c) Container-level `path = ["buffs_data"]` (`oper=2`, no `dict`) invalidates BOTH
        // `ac_buffs` & `oc_buffs` AND clears prior same-message `res_changed_record`.
        let mut apply_oc = mk_buff_item(b"inst_oc", 11, 1058032, Some(b"healer_1"));
        set_f(
            &mut apply_oc,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("oc_buffs")]),
        );
        let mut p_oc = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_oc, "guid", Value::U64(10));
        set_f(&mut p_oc, "props", Value::List(vec![Value::Message(apply_oc)]));
        worker.decode_body(&encode_rpc(10, &p_oc)).unwrap();
        assert!(worker.has_buff_state(p1, "ac_buffs", &inst1_key));
        assert!(worker.has_buff_state(p1, "oc_buffs", &inst_oc_key));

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
        let mut bd_clear = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut bd_clear, "oper", Value::U32(2));
        set_f(&mut bd_clear, "path", Value::List(vec![pv_sindex("buffs_data")]));
        let mut apply_post_clear = mk_buff_item(b"inst2", 11, 1870156, Some(b"healer_1"));
        set_f(
            &mut apply_post_clear,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        let mut prop_bd_clear = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_bd_clear, "guid", Value::U64(10));
        set_f(
            &mut prop_bd_clear,
            "props",
            Value::List(vec![
                Value::Message(res_item),
                Value::Message(bd_clear),
                Value::Message(apply_post_clear),
            ]),
        );
        let out_bd = worker
            .decode_body(&encode_rpc(10, &prop_bd_clear))
            .unwrap();
        assert!(!worker.has_buff_state(p1, "ac_buffs", &inst1_key));
        assert!(!worker.has_buff_state(p1, "oc_buffs", &inst_oc_key));
        assert!(worker.has_buff_state(p1, "ac_buffs", &inst2_key));
        assert!(out_bd.monitor_events.iter().any(|e| matches!(
            e,
            MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: Some(b), .. }
                if *a == p1 && b == "ac_buffs"
        )));
        assert!(out_bd.monitor_events.iter().any(|e| matches!(
            e,
            MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: Some(b), .. }
                if *a == p1 && b == "oc_buffs"
        )));
        // Pre-clear res_changed_record[-2]=0.0 must NOT bleed onto post-clear inst2!
        assert!(
            !out_bd
                .buff_events
                .iter()
                .any(|b| b.resource_change_success == Some(true))
        );

        // (c2) Container-level `path = ["buffs_data"]` snapshot (`oper=49`, WITH `dict`) omitting
        // `oc_buffs` must still invalidate the omitted `oc_buffs` bag and prior `res_changed_record`.
        let mut apply_oc2 = mk_buff_item(b"inst_oc", 11, 1058032, Some(b"healer_1"));
        set_f(
            &mut apply_oc2,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("oc_buffs")]),
        );
        let mut p_oc2 = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_oc2, "guid", Value::U64(10));
        set_f(&mut p_oc2, "props", Value::List(vec![Value::Message(apply_oc2)]));
        worker.decode_body(&encode_rpc(10, &p_oc2)).unwrap();
        assert!(worker.has_buff_state(p1, "ac_buffs", &inst2_key));
        assert!(worker.has_buff_state(p1, "oc_buffs", &inst_oc_key));

        let mut res_item2 = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut res_item2, "oper", Value::U32(7));
        set_f(
            &mut res_item2,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("res_changed_record"),
                pv_i64(-2),
            ]),
        );
        set_f(&mut res_item2, "value", pv_f64(0.0));
        let mut ac_snap_dict = DynamicMessage::new(prop_dict_desc.clone());
        set_f(
            &mut ac_snap_dict,
            "item",
            Value::List(vec![Value::Message(mk_buff_item(
                b"inst1",
                49,
                1870156,
                Some(b"healer_1"),
            ))]),
        );
        let mut ac_bag_in_bd = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut ac_bag_in_bd, "oper", Value::U32(49));
        set_f(&mut ac_bag_in_bd, "name", pv_sindex("ac_buffs"));
        set_f(&mut ac_bag_in_bd, "dict", Value::Message(ac_snap_dict));
        let mut bd_snap_dict = DynamicMessage::new(prop_dict_desc.clone());
        set_f(
            &mut bd_snap_dict,
            "item",
            Value::List(vec![Value::Message(ac_bag_in_bd)]),
        );
        let mut bd_snap = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut bd_snap, "oper", Value::U32(49));
        set_f(&mut bd_snap, "path", Value::List(vec![pv_sindex("buffs_data")]));
        set_f(&mut bd_snap, "dict", Value::Message(bd_snap_dict));
        let mut prop_bd_snap = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_bd_snap, "guid", Value::U64(10));
        set_f(
            &mut prop_bd_snap,
            "props",
            Value::List(vec![Value::Message(res_item2), Value::Message(bd_snap)]),
        );
        let out_bd_snap = worker
            .decode_body(&encode_rpc(10, &prop_bd_snap))
            .unwrap();
        assert!(!worker.has_buff_state(p1, "oc_buffs", &inst_oc_key));
        assert!(!worker.has_buff_state(p1, "ac_buffs", &inst2_key));
        assert!(worker.has_buff_state(p1, "ac_buffs", &inst1_key));
        assert!(out_bd_snap.monitor_events.iter().any(|e| matches!(
            e,
            MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: Some(b), reason }
                if *a == p1 && b == "oc_buffs" && reason == "bag_snapshot"
        )));
        assert!(
            !out_bd_snap
                .buff_events
                .iter()
                .any(|b| b.resource_change_success == Some(true))
        );

        // (d) Unknown buff instance opcode (oper=77) invalidates both buff bags without
        // emitting a `bag: None` entity-leave invalidation.
        let mut unk_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut unk_item, "oper", Value::U32(77));
        set_f(
            &mut unk_item,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut unk_item, "name", pv_bytes(b"inst1"));
        let mut prop_unk = DynamicMessage::new(aoi_prop_desc);
        set_f(&mut prop_unk, "guid", Value::U64(10));
        set_f(&mut prop_unk, "props", Value::List(vec![Value::Message(unk_item)]));
        let out_unk = worker.decode_body(&encode_rpc(10, &prop_unk)).unwrap();
        assert_eq!(worker.buff_state_count(), 0);
        assert!(out_unk.buff_events.iter().any(|b| b.kind == "unknown_operation"));
        assert!(out_unk.monitor_events.iter().any(|e| matches!(
            e,
            MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: Some(b), reason }
                if *a == p1 && b == "ac_buffs" && reason == "unknown_instance_opcode_77"
        )));
        assert!(out_unk.monitor_events.iter().any(|e| matches!(
            e,
            MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: Some(b), reason }
                if *a == p1 && b == "oc_buffs" && reason == "unknown_instance_opcode_77"
        )));
        assert!(!out_unk.monitor_events.iter().any(|e| matches!(
            e,
            MonitorControlEvent::Invalidate { bag: None, .. }
        )));
    }

    #[test]
    fn streams_space_cleanup_transport_gap_and_stale_guid_leave_protection() {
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

        let aoi_guid_desc = schema.method_descriptor(9).unwrap().clone();
        let aoi_prop_desc = schema.method_descriptor(10).unwrap().clone();
        let create_desc = schema.method_descriptor(12).unwrap().clone();
        let area_prop_desc = sub_desc(&create_desc, "props");
        let prop_item_desc = sub_desc(&aoi_prop_desc, "props");
        let prop_value_desc = sub_desc(&prop_item_desc, "name");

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
        let pv_bool = |v: bool| {
            let mut m = DynamicMessage::new(prop_value_desc.clone());
            set_f(&mut m, "bvalue", Value::Bool(v));
            Value::Message(m)
        };
        let encode_rpc = |mi: u16, msg: &DynamicMessage| {
            let mut body = mi.to_le_bytes().to_vec();
            body.extend_from_slice(&msg.encode_to_vec());
            body
        };

        let mut worker = ProtoDecoderWorker::new(schema, dict.clone(), FxHashMap::default());

        // 1. Create SpaceData (guid=500) and set is_in_boss_battle=true.
        let mut create_space = DynamicMessage::new(create_desc.clone());
        set_f(
            &mut create_space,
            "name",
            Value::Bytes(b"SpaceData".to_vec().into()),
        );
        set_f(
            &mut create_space,
            "id",
            Value::Bytes(b"space_1".to_vec().into()),
        );
        set_f(&mut create_space, "guid", Value::U64(500));
        worker.decode_body(&encode_rpc(12, &create_space)).unwrap();

        let mut boss_flag = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut boss_flag, "oper", Value::U32(7));
        set_f(
            &mut boss_flag,
            "path",
            Value::List(vec![pv_sindex("dungeon"), pv_sindex("is_in_boss_battle")]),
        );
        set_f(&mut boss_flag, "value", pv_bool(true));
        let mut prop_space = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_space, "guid", Value::U64(500));
        set_f(
            &mut prop_space,
            "props",
            Value::List(vec![Value::Message(boss_flag)]),
        );
        worker.decode_body(&encode_rpc(10, &prop_space)).unwrap();
        assert_eq!(worker.space_count(), 1);
        assert_eq!(worker.battle_state_count(), 1);

        // Leaving SpaceData (guid=500) must remove it from `spaces` & `battle_states`,
        // restoring mid-instance NPC fallback (`spaces.is_empty()`).
        let mut leave_space = DynamicMessage::new(aoi_guid_desc.clone());
        set_f(&mut leave_space, "guid", Value::U64(1));
        set_f(&mut leave_space, "leave", Value::List(vec![Value::U64(500)]));
        worker.decode_body(&encode_rpc(9, &leave_space)).unwrap();
        assert_eq!(worker.space_count(), 0);
        assert_eq!(worker.battle_state_count(), 0);

        let mut create_mid_npc = DynamicMessage::new(create_desc.clone());
        set_f(
            &mut create_mid_npc,
            "name",
            Value::Bytes(b"Npc".to_vec().into()),
        );
        set_f(
            &mut create_mid_npc,
            "id",
            Value::Bytes(b"mid_boss".to_vec().into()),
        );
        set_f(&mut create_mid_npc, "guid", Value::U64(601));
        let out_mid_npc = worker.decode_body(&encode_rpc(12, &create_mid_npc)).unwrap();
        let mid_boss = hash_actor_id(b"mid_boss");
        assert!(out_mid_npc.encounter_events.iter().any(|e| matches!(
            e,
            EncounterEvent::Identity(ctx) if ctx.npcs.iter().any(|n| n.actor_hash == mid_boss)
        )));

        // 2. Transport gap must also clear `spaces`, `guid_spaces`, and `npcs`.
        let mut create_space2 = DynamicMessage::new(create_desc.clone());
        set_f(
            &mut create_space2,
            "name",
            Value::Bytes(b"SpaceData".to_vec().into()),
        );
        set_f(
            &mut create_space2,
            "id",
            Value::Bytes(b"space_2".to_vec().into()),
        );
        set_f(&mut create_space2, "guid", Value::U64(501));
        worker.decode_body(&encode_rpc(12, &create_space2)).unwrap();
        assert_eq!(worker.space_count(), 1);
        let _ = worker.handle_transport_gap();
        assert_eq!(worker.space_count(), 0);
        assert_eq!(worker.battle_state_count(), 0);

        // 3. Entity recreated under newer guid2 before stale AoiGuid.leave([guid1]) arrives
        // must NOT wipe classes, salt/attr_states, or TargetQiState!
        let salt: i64 = 0x1122_3344_5566_7788;
        let mk_npc_with_salt = |guid: u64| {
            let mut salt_item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut salt_item, "oper", Value::U32(45));
            set_f(
                &mut salt_item,
                "path",
                Value::List(vec![pv_sindex("attr"), pv_sindex("salt")]),
            );
            set_f(&mut salt_item, "value", pv_i64(salt));
            let mut ap = DynamicMessage::new(area_prop_desc.clone());
            set_f(&mut ap, "props", Value::List(vec![Value::Message(salt_item)]));
            let mut msg = DynamicMessage::new(create_desc.clone());
            set_f(&mut msg, "name", Value::Bytes(b"Npc".to_vec().into()));
            set_f(&mut msg, "id", Value::Bytes(b"recreated_boss".to_vec().into()));
            set_f(&mut msg, "guid", Value::U64(guid));
            set_f(&mut msg, "props", Value::Message(ap));
            msg
        };
        let recreated = hash_actor_id(b"recreated_boss");
        worker
            .decode_body(&encode_rpc(12, &mk_npc_with_salt(700)))
            .unwrap();
        worker
            .decode_body(&encode_rpc(12, &mk_npc_with_salt(701)))
            .unwrap();

        // Stale leave for guid1=700 must be a no-op for `recreated_boss` (guid2=701 is still active).
        let mut stale_leave = DynamicMessage::new(aoi_guid_desc.clone());
        set_f(&mut stale_leave, "guid", Value::U64(1));
        set_f(&mut stale_leave, "leave", Value::List(vec![Value::U64(700)]));
        let out_stale = worker.decode_body(&encode_rpc(9, &stale_leave)).unwrap();
        assert!(out_stale.monitor_events.is_empty());

        // Subsequent TargetQiState and salted W_DEF on guid2=701 still decode cleanly!
        let mut qi_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut qi_item, "oper", Value::U32(7));
        set_f(
            &mut qi_item,
            "path",
            Value::List(vec![
                pv_sindex("attr"),
                pv_sindex("dynamic_attr"),
                pv_bytes(b"2"),
            ]),
        );
        set_f(&mut qi_item, "value", pv_f64(50.0));
        let encoded_def = (1200.0_f64.to_bits() ^ (salt as u64)) as i64;
        let mut def_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut def_item, "oper", Value::U32(7));
        set_f(
            &mut def_item,
            "path",
            Value::List(vec![pv_sindex("attr"), pv_sindex("W_DEF")]),
        );
        set_f(&mut def_item, "value", pv_i64(encoded_def));
        let mut prop_live = DynamicMessage::new(aoi_prop_desc);
        set_f(&mut prop_live, "guid", Value::U64(701));
        set_f(
            &mut prop_live,
            "props",
            Value::List(vec![Value::Message(qi_item), Value::Message(def_item)]),
        );
        let out_live = worker.decode_body(&encode_rpc(10, &prop_live)).unwrap();
        assert!(out_live.encounter_events.iter().any(|e| matches!(
            e,
            EncounterEvent::TargetQiState { target_actor_hash, current_qi: Some(v), weak: Some(false), .. }
                if *target_actor_hash == recreated && (*v - 50.0).abs() < 1e-9
        )));
        assert!(out_live.attribute_events.iter().any(|e| {
            e.target_actor_hash == Some(recreated)
                && e.attribute.as_deref() == Some("W_DEF")
                && e.status == "decoded-observation"
                && e.value.is_some_and(|v| (v - 1200.0).abs() < 1e-9)
        }));

        // Leaving guid2=701 (no remaining GUIDs) MUST invalidate `recreated_boss`.
        let mut final_leave = DynamicMessage::new(aoi_guid_desc);
        set_f(&mut final_leave, "guid", Value::U64(1));
        set_f(&mut final_leave, "leave", Value::List(vec![Value::U64(701)]));
        let out_final = worker.decode_body(&encode_rpc(9, &final_leave)).unwrap();
        assert!(out_final.monitor_events.iter().any(|m| matches!(
            m,
            MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: None, reason }
                if *a == recreated && reason == "observed_aoi_leave"
        )));
    }

    #[test]
    fn schema_dict_load_for_build_blocks_stale_client_fallback_on_unknown_manifest() {
        let dir = yysls_config::resolve_resources_dir().unwrap();
        let known_exe = "6dd09ae9028d6609da4911cf499d710a5d7fc5cf81e114cb843ce0962618dd9a";
        let unknown_manifest = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let known_manifest = "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2";

        // Known exe + unknown MANIFEST MUST error (never silently fall back to stale byClientSha256).
        let err = SchemaDictionary::load_for_build(&dir, Some(known_exe), Some(unknown_manifest));
        assert!(err.is_err());

        // Known exe + absent MANIFEST (legacy) still resolves via byClientSha256 as Builtin.
        let legacy_cli = SchemaDictionary::load_for_build(&dir, Some(known_exe), None).unwrap();
        assert_eq!(legacy_cli.preset_count, 10487);
        assert_eq!(legacy_cli.source, SchemaSource::Builtin);

        // Hotfix exe + known unique MANIFEST still resolves as Builtin.
        let hotfix = SchemaDictionary::load_for_build(
            &dir,
            Some("3c3e754f7f228429fc0f105a4cb3e1702daf19c429191f030eeefdd97db3f319"),
            Some(known_manifest),
        )
        .unwrap();
        assert_eq!(hotfix.preset_count, 10487);
        assert_eq!(hotfix.source, SchemaSource::Builtin);

        assert_eq!(SchemaSource::Builtin.as_str(), "builtin");
        assert!(SchemaSource::Builtin.is_upload_eligible());
        assert_eq!(SchemaSource::RemoteSigned.as_str(), "remote-signed");
        assert!(SchemaSource::RemoteSigned.is_upload_eligible());
        assert_eq!(SchemaSource::LocalRuntime.as_str(), "local-runtime-schema");
        assert!(!SchemaSource::LocalRuntime.is_upload_eligible());
    }

    #[test]
    fn schema_dict_from_runtime_names_validates_invariants_and_core_keys() {
        assert_eq!(REQUIRED_CORE_SCHEMA_KEYS.len(), 60);

        let build_valid = || {
            let mut non_empty: Vec<String> = REQUIRED_CORE_SCHEMA_KEYS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let pad_needed = 9_050usize - 1 - non_empty.len();
            for i in 0..pad_needed {
                non_empty.push(format!("zz_pad_{i:05}"));
            }
            non_empty.sort();
            let mut names = Vec::with_capacity(9_050);
            names.push(String::new());
            names.extend(non_empty);
            names
        };

        let valid = build_valid();
        assert_eq!(valid.len(), 9_050);
        let d1 = SchemaDictionary::from_runtime_names("local-9050".to_string(), valid.clone())
            .unwrap();
        let d2 = SchemaDictionary::from_runtime_names("local-9050".to_string(), valid.clone())
            .unwrap();
        assert_eq!(d1.source, SchemaSource::LocalRuntime);
        assert!(!d1.source.is_upload_eligible());
        assert_eq!(d1.preset_count, 9_050);
        assert_eq!(d1.sha256.len(), 64);
        assert_eq!(d1.sha256, d2.sha256);
        assert_eq!(d1.name_of(0), Some(""));
        assert!(d1.index_of("is_in_boss_battle").is_some());
        assert!(d1.index_of("W_DEF").is_some());

        // Real shipped 10487 dictionary must pass `from_runtime_names` cleanly.
        let dir = yysls_config::resolve_resources_dir().unwrap();
        let raw = std::fs::read(dir.join("config/schema-index-cn-20261212-34ee58-10487.json"))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let real_names: Vec<String> = json["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect();
        let real_local =
            SchemaDictionary::from_runtime_names("local-real-10487".to_string(), real_names)
                .unwrap();
        assert_eq!(real_local.preset_count, 10487);
        assert_eq!(real_local.source, SchemaSource::LocalRuntime);

        // Reject too short (< 9_000).
        assert!(
            SchemaDictionary::from_runtime_names("short".to_string(), valid[..8_999].to_vec())
                .is_err()
        );

        // Reject non-empty row 0.
        let mut bad_r0 = valid.clone();
        bad_r0[0] = "A".to_string();
        assert!(SchemaDictionary::from_runtime_names("bad-r0".to_string(), bad_r0).is_err());

        // Reject unsorted order.
        let mut unsorted = valid.clone();
        unsorted.swap(10, 11);
        assert!(SchemaDictionary::from_runtime_names("unsorted".to_string(), unsorted).is_err());

        // Reject duplicate names.
        let mut dup = valid.clone();
        dup[11] = dup[10].clone();
        assert!(SchemaDictionary::from_runtime_names("dup".to_string(), dup).is_err());

        // Reject invalid characters.
        let mut bad_chars = valid.clone();
        let last = bad_chars.len() - 1;
        bad_chars[last] = "zz_pad_bad-char!".to_string();
        assert!(SchemaDictionary::from_runtime_names("bad-chars".to_string(), bad_chars).is_err());

        // Reject overlong (> 128 bytes) name.
        let mut too_long = valid.clone();
        let last_idx = too_long.len() - 1;
        too_long[last_idx] = "z".repeat(129);
        assert!(SchemaDictionary::from_runtime_names("too-long".to_string(), too_long).is_err());

        // Reject missing required core key.
        let mut missing_core: Vec<String> = valid
            .into_iter()
            .filter(|n| n != "is_in_boss_battle")
            .collect();
        missing_core.push("zz_pad_99999".to_string());
        assert!(
            SchemaDictionary::from_runtime_names("missing-core".to_string(), missing_core).is_err()
        );
    }

    #[test]
    fn proto_decoder_worker_with_decoder_proof_only_emits_for_remote_signed() {
        use crate::streams::{EncounterEvent, EncounterIdentityContext, ProtoDecoderWorker};
        use prost_reflect::prost::Message as _;
        use prost_reflect::{DynamicMessage, Kind, ReflectMessage, Value};
        use rustc_hash::FxHashMap;

        let dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&dir).unwrap();
        let raw_10487 =
            std::fs::read(dir.join("config/schema-index-cn-20261212-34ee58-10487.json")).unwrap();
        let sha_10487 = "45f7976a63cdf001c1c7b5bf6c6042a236b76b936a6f977f69858d80a8b63c2f";
        let json: serde_json::Value = serde_json::from_slice(&raw_10487).unwrap();
        let real_names: Vec<String> = json["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect();

        let dict_builtin = SchemaDictionary::load_for_build(
            &dir,
            Some("6dd09ae9028d6609da4911cf499d710a5d7fc5cf81e114cb843ce0962618dd9a"),
            Some("34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2"),
        )
        .unwrap();
        let dict_remote = SchemaDictionary::from_bytes(
            "remote-10487".to_string(),
            10487,
            sha_10487,
            &raw_10487,
        )
        .unwrap();
        let dict_local =
            SchemaDictionary::from_runtime_names("local-10487".to_string(), real_names).unwrap();

        assert_eq!(dict_builtin.source, SchemaSource::Builtin);
        assert_eq!(dict_remote.source, SchemaSource::RemoteSigned);
        assert_eq!(dict_local.source, SchemaSource::LocalRuntime);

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
        let create_desc = schema.method_descriptor(12).unwrap().clone();
        let prop_item_desc = sub_desc(&aoi_prop_desc, "props");
        let prop_value_desc = sub_desc(&prop_item_desc, "name");

        let encode_rpc = |mi: u16, msg: &DynamicMessage| {
            let mut body = mi.to_le_bytes().to_vec();
            body.extend_from_slice(&msg.encode_to_vec());
            body
        };

        let mut create_npc = DynamicMessage::new(create_desc.clone());
        set_f(&mut create_npc, "name", Value::Bytes(b"Npc".to_vec().into()));
        set_f(
            &mut create_npc,
            "id",
            Value::Bytes(b"proof_boss".to_vec().into()),
        );
        set_f(&mut create_npc, "guid", Value::U64(401));
        let rpc_npc = encode_rpc(12, &create_npc);

        let mut create_space = DynamicMessage::new(create_desc);
        set_f(
            &mut create_space,
            "name",
            Value::Bytes(b"SpaceData".to_vec().into()),
        );
        set_f(
            &mut create_space,
            "id",
            Value::Bytes(b"proof_space".to_vec().into()),
        );
        set_f(&mut create_space, "guid", Value::U64(402));
        let rpc_space = encode_rpc(12, &create_space);

        let mut pv_sid_name = DynamicMessage::new(prop_value_desc.clone());
        set_f(
            &mut pv_sid_name,
            "sindex",
            Value::U32(dict_remote.index_of("dungeon_sid").unwrap()),
        );
        let mut pv_sid_val = DynamicMessage::new(prop_value_desc);
        set_f(&mut pv_sid_val, "ivalue", Value::I64(250));
        let mut sid_item = DynamicMessage::new(prop_item_desc);
        set_f(&mut sid_item, "oper", Value::U32(7));
        set_f(&mut sid_item, "path", Value::List(vec![Value::Message(pv_sid_name)]));
        set_f(&mut sid_item, "value", Value::Message(pv_sid_val));
        let mut prop_space = DynamicMessage::new(aoi_prop_desc);
        set_f(&mut prop_space, "guid", Value::U64(402));
        set_f(
            &mut prop_space,
            "props",
            Value::List(vec![Value::Message(sid_item)]),
        );
        let rpc_space_sid = encode_rpc(10, &prop_space);

        let proof = DecoderProof {
            payload: "eyJmb3JtYXQiOjF9".to_string(),
            signature: "c2lnbmF0dXJl".to_string(),
        };

        let run_worker = |dict: SchemaDictionary| -> (EncounterIdentityContext, EncounterIdentityContext) {
            let worker_schema = GateClientSchema::load_from_resources(&dir).unwrap();
            let mut worker = ProtoDecoderWorker::new(worker_schema, dict, FxHashMap::default())
                .with_decoder_proof(Some(proof.clone()));
            let out_npc = worker.decode_body(&rpc_npc).unwrap();
            let npc_ctx = out_npc
                .encounter_events
                .into_iter()
                .find_map(|e| match e {
                    EncounterEvent::Identity(c) => Some(c),
                    _ => None,
                })
                .expect("mid-instance NPC identity emitted");
            worker.decode_body(&rpc_space).unwrap();
            let out_space = worker.decode_body(&rpc_space_sid).unwrap();
            let space_ctx = out_space
                .encounter_events
                .into_iter()
                .find_map(|e| match e {
                    EncounterEvent::Identity(c) => Some(c),
                    _ => None,
                })
                .expect("SpaceData identity emitted");
            (npc_ctx, space_ctx)
        };

        let (remote_npc, remote_space) = run_worker(dict_remote);
        assert_eq!(remote_npc.decoder_proof.as_ref(), Some(&proof));
        assert_eq!(remote_space.decoder_proof.as_ref(), Some(&proof));
        let remote_val = serde_json::to_value(&remote_space).unwrap();
        assert_eq!(remote_val["decoderProof"]["payload"], "eyJmb3JtYXQiOjF9");
        assert_eq!(remote_val["decoderProof"]["signature"], "c2lnbmF0dXJl");

        let (builtin_npc, builtin_space) = run_worker(dict_builtin);
        assert_eq!(builtin_npc.decoder_proof, None);
        assert_eq!(builtin_space.decoder_proof, None);
        let builtin_val = serde_json::to_value(&builtin_space).unwrap();
        assert!(builtin_val.get("decoderProof").is_none());

        let (local_npc, local_space) = run_worker(dict_local);
        assert_eq!(local_npc.decoder_proof, None);
        assert_eq!(local_space.decoder_proof, None);
        let local_val = serde_json::to_value(&local_space).unwrap();
        assert!(local_val.get("decoderProof").is_none());

        // Legacy JSON without `decoderProof` deserializes cleanly with `None`.
        let parsed_legacy: EncounterIdentityContext = serde_json::from_value(builtin_val).unwrap();
        assert_eq!(parsed_legacy.decoder_proof, None);
    }

    #[test]
    fn streams_buff_event_tracks_start_ts_changed_across_apply_duration_patch_and_resource_patch() {
        use crate::streams::ProtoDecoderWorker;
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

        let mut create_boss = DynamicMessage::new(create_desc);
        set_f(&mut create_boss, "name", Value::Bytes(b"Npc".to_vec().into()));
        set_f(
            &mut create_boss,
            "id",
            Value::Bytes(b"mijin_boss".to_vec().into()),
        );
        set_f(&mut create_boss, "guid", Value::U64(90));
        worker.decode_body(&encode_rpc(12, &create_boss)).unwrap();

        // 1. Apply with start_ts + duration -> start_ts_changed == Some(true)
        let mut no_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut no_item, "name", pv_sindex("No"));
        set_f(&mut no_item, "value", pv_i64(1870156));
        let mut dur_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut dur_item, "name", pv_sindex("duration"));
        set_f(&mut dur_item, "value", pv_f64(150.0));
        let mut st_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut st_item, "name", pv_sindex("start_ts"));
        set_f(&mut st_item, "value", pv_f64(5000.0));
        let mut d1 = DynamicMessage::new(prop_dict_desc.clone());
        set_f(
            &mut d1,
            "item",
            Value::List(vec![
                Value::Message(no_item),
                Value::Message(dur_item),
                Value::Message(st_item),
            ]),
        );
        let mut apply_inst = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut apply_inst, "oper", Value::U32(11));
        set_f(
            &mut apply_inst,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut apply_inst, "name", pv_bytes(b"inst_mijin"));
        set_f(&mut apply_inst, "dict", Value::Message(d1));
        let mut p1 = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p1, "guid", Value::U64(90));
        set_f(&mut p1, "props", Value::List(vec![Value::Message(apply_inst)]));
        let out1 = worker.decode_body(&encode_rpc(10, &p1)).unwrap();
        assert_eq!(out1.buff_events.len(), 1);
        assert_eq!(out1.buff_events[0].kind, "apply_candidate");
        assert_eq!(out1.buff_events[0].start_ts_changed, Some(true));

        // 2. Update with ONLY duration (no start_ts) -> start_ts_changed == Some(false)
        let mut dur_item2 = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut dur_item2, "name", pv_sindex("duration"));
        set_f(&mut dur_item2, "value", pv_f64(180.0));
        let mut d2 = DynamicMessage::new(prop_dict_desc);
        set_f(&mut d2, "item", Value::List(vec![Value::Message(dur_item2)]));
        let mut upd_inst = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut upd_inst, "oper", Value::U32(12));
        set_f(
            &mut upd_inst,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut upd_inst, "name", pv_bytes(b"inst_mijin"));
        set_f(&mut upd_inst, "dict", Value::Message(d2));
        let mut p2 = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p2, "guid", Value::U64(90));
        set_f(&mut p2, "props", Value::List(vec![Value::Message(upd_inst)]));
        let out2 = worker.decode_body(&encode_rpc(10, &p2)).unwrap();
        assert_eq!(out2.buff_events.len(), 1);
        assert_eq!(out2.buff_events[0].kind, "update");
        assert_eq!(out2.buff_events[0].start_ts_changed, Some(false));
        assert_eq!(out2.buff_events[0].duration_seconds, Some(18.0));
        assert_eq!(out2.buff_events[0].raw_start_timestamp, Some(5000.0));

        // 3. res_changed_record synthesized field_patch -> start_ts_changed == Some(false)
        let mut res_item = DynamicMessage::new(prop_item_desc);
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
        let mut p3 = DynamicMessage::new(aoi_prop_desc);
        set_f(&mut p3, "guid", Value::U64(90));
        set_f(&mut p3, "props", Value::List(vec![Value::Message(res_item)]));
        let out3 = worker.decode_body(&encode_rpc(10, &p3)).unwrap();
        assert_eq!(out3.buff_events.len(), 1);
        assert_eq!(out3.buff_events[0].kind, "field_patch");
        assert_eq!(out3.buff_events[0].start_ts_changed, Some(false));
        assert_eq!(out3.buff_events[0].resource_change_success, Some(true));
    }

    #[test]
    fn streams_dynamic_npc_spawns_emits_encounter_npc_without_mutating_context() {
        use crate::EncounterNpc;
        use crate::msgpack_rpc::hash_actor_id;
        use crate::streams::{EncounterEvent, ProtoDecoderWorker};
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
        let create_desc = schema.method_descriptor(12).unwrap().clone();
        let area_prop_desc = sub_desc(&create_desc, "props");
        let prop_item_desc = sub_desc(&aoi_prop_desc, "props");
        let prop_value_desc = sub_desc(&prop_item_desc, "name");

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
        let pv_bool = |v: bool| {
            let mut m = DynamicMessage::new(prop_value_desc.clone());
            set_f(&mut m, "bvalue", Value::Bool(v));
            Value::Message(m)
        };
        let encode_rpc = |mi: u16, msg: &DynamicMessage| {
            let mut body = mi.to_le_bytes().to_vec();
            body.extend_from_slice(&msg.encode_to_vec());
            body
        };

        let mk_npc_prop = |key: &str, val: i64| {
            let mut item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut item, "path", Value::List(vec![pv_sindex(key)]));
            set_f(&mut item, "value", pv_i64(val));
            Value::Message(item)
        };

        let mut worker = ProtoDecoderWorker::new(schema, dict.clone(), FxHashMap::default());

        // 1. Create SpaceData and register ONLY `main_boss` in `dungeon.npcs`.
        let mut create_space = DynamicMessage::new(create_desc.clone());
        set_f(
            &mut create_space,
            "name",
            Value::Bytes(b"SpaceData".to_vec().into()),
        );
        set_f(
            &mut create_space,
            "id",
            Value::Bytes(b"boss2_space".to_vec().into()),
        );
        set_f(&mut create_space, "guid", Value::U64(500));
        let out_sp = worker.decode_body(&encode_rpc(12, &create_space)).unwrap();
        assert!(out_sp.dynamic_npc_spawns.is_empty());

        let mut sid_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut sid_item, "oper", Value::U32(7));
        set_f(&mut sid_item, "path", Value::List(vec![pv_sindex("dungeon_sid")]));
        set_f(&mut sid_item, "value", pv_i64(280));
        let mut gid_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut gid_item, "oper", Value::U32(7));
        set_f(
            &mut gid_item,
            "path",
            Value::List(vec![pv_sindex("dungeon"), pv_sindex("dungeon_game_id")]),
        );
        set_f(&mut gid_item, "value", pv_i64(620));
        let mut npc_reg_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut npc_reg_item, "oper", Value::U32(7));
        set_f(
            &mut npc_reg_item,
            "path",
            Value::List(vec![
                pv_sindex("dungeon"),
                pv_sindex("npcs"),
                pv_bytes(b"main_boss"),
            ]),
        );
        set_f(&mut npc_reg_item, "value", pv_i64(1));
        let mut prop_space = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_space, "guid", Value::U64(500));
        set_f(
            &mut prop_space,
            "props",
            Value::List(vec![
                Value::Message(sid_item),
                Value::Message(gid_item),
                Value::Message(npc_reg_item),
            ]),
        );
        worker.decode_body(&encode_rpc(10, &prop_space)).unwrap();

        // 2. Spawn main_boss (registered in dungeon.npcs with dser=1).
        let mut boss_ap = DynamicMessage::new(area_prop_desc.clone());
        set_f(
            &mut boss_ap,
            "props",
            Value::List(vec![
                mk_npc_prop("No", 24900036),
                mk_npc_prop("serial_id", 1),
            ]),
        );
        let mut create_boss = DynamicMessage::new(create_desc.clone());
        set_f(&mut create_boss, "name", Value::Bytes(b"Npc".to_vec().into()));
        set_f(
            &mut create_boss,
            "id",
            Value::Bytes(b"main_boss".to_vec().into()),
        );
        set_f(&mut create_boss, "guid", Value::U64(600));
        set_f(&mut create_boss, "props", Value::Message(boss_ap));
        let out_boss = worker.decode_body(&encode_rpc(12, &create_boss)).unwrap();
        let boss_actor = hash_actor_id(b"main_boss");
        assert_eq!(out_boss.dynamic_npc_spawns.len(), 1);
        let boss_spawn: &EncounterNpc = &out_boss.dynamic_npc_spawns[0];
        assert_eq!(boss_spawn.actor_hash, boss_actor);
        assert_eq!(boss_spawn.entity_class, "Npc");
        assert_eq!(boss_spawn.npc_template_no, Some(24900036));
        assert_eq!(boss_spawn.custom_value_id, None);
        assert_eq!(boss_spawn.serial_id, Some(1));
        assert_eq!(boss_spawn.dungeon_serial_id, 1);
        let boss_ctx = out_boss
            .encounter_events
            .iter()
            .find_map(|e| match e {
                EncounterEvent::Identity(c) => Some(c),
                _ => None,
            })
            .expect("registered boss emits EncounterEvent::Identity");
        assert_eq!(boss_ctx.npcs.len(), 1);
        assert_eq!(boss_ctx.npcs[0].actor_hash, boss_actor);

        // 3. Spawn a dynamic mechanic/add NPC NOT in SpaceData.dungeon.npcs.
        let mut add_ap = DynamicMessage::new(area_prop_desc);
        set_f(
            &mut add_ap,
            "props",
            Value::List(vec![
                mk_npc_prop("No", 24900037),
                mk_npc_prop("custom_value_id", 990001),
            ]),
        );
        let mut create_add = DynamicMessage::new(create_desc.clone());
        set_f(&mut create_add, "name", Value::Bytes(b"Npc".to_vec().into()));
        set_f(
            &mut create_add,
            "id",
            Value::Bytes(b"dyn_add_1".to_vec().into()),
        );
        set_f(&mut create_add, "guid", Value::U64(601));
        set_f(&mut create_add, "props", Value::Message(add_ap));
        let out_add = worker.decode_body(&encode_rpc(12, &create_add)).unwrap();
        let add_actor = hash_actor_id(b"dyn_add_1");
        assert_eq!(out_add.dynamic_npc_spawns.len(), 1);
        let add_spawn: &EncounterNpc = &out_add.dynamic_npc_spawns[0];
        assert_eq!(add_spawn.actor_hash, add_actor);
        assert_eq!(add_spawn.entity_class, "Npc");
        assert_eq!(add_spawn.npc_template_no, Some(24900037));
        assert_eq!(add_spawn.custom_value_id, Some(990001));
        assert_eq!(add_spawn.serial_id, None);
        assert_eq!(add_spawn.dungeon_serial_id, -1);
        // Must NOT emit or mutate EncounterIdentityContext!
        assert!(
            !out_add
                .encounter_events
                .iter()
                .any(|e| matches!(e, EncounterEvent::Identity(_)))
        );

        // 4. Subsequent SpaceData BossBattleState context still contains ONLY `main_boss`.
        let mut battle_item = DynamicMessage::new(prop_item_desc);
        set_f(&mut battle_item, "oper", Value::U32(7));
        set_f(
            &mut battle_item,
            "path",
            Value::List(vec![pv_sindex("dungeon"), pv_sindex("is_in_boss_battle")]),
        );
        set_f(&mut battle_item, "value", pv_bool(true));
        let mut prop_battle = DynamicMessage::new(aoi_prop_desc);
        set_f(&mut prop_battle, "guid", Value::U64(500));
        set_f(
            &mut prop_battle,
            "props",
            Value::List(vec![Value::Message(battle_item)]),
        );
        let out_battle = worker.decode_body(&encode_rpc(10, &prop_battle)).unwrap();
        let battle_ctx = out_battle
            .encounter_events
            .iter()
            .find_map(|e| match e {
                EncounterEvent::BossBattleState { context, .. } => Some(context),
                _ => None,
            })
            .expect("expected BossBattleState");
        assert_eq!(battle_ctx.npcs.len(), 1);
        assert_eq!(battle_ctx.npcs[0].actor_hash, boss_actor);

        // 5. Non-Npc entities (Avatar) must NOT populate `dynamic_npc_spawns`.
        let mut create_avatar = DynamicMessage::new(create_desc);
        set_f(
            &mut create_avatar,
            "name",
            Value::Bytes(b"Avatar".to_vec().into()),
        );
        set_f(
            &mut create_avatar,
            "id",
            Value::Bytes(b"player_x".to_vec().into()),
        );
        set_f(&mut create_avatar, "guid", Value::U64(602));
        let out_avatar = worker.decode_body(&encode_rpc(12, &create_avatar)).unwrap();
        assert!(out_avatar.dynamic_npc_spawns.is_empty());
    }

    #[test]
    fn streams_buff_removal_suppresses_untracked_field_patch_while_keeping_tracked_and_resource_patches()
    {
        use crate::msgpack_rpc::hash_actor_id;
        use crate::streams::{MonitorControlEvent, ProtoDecoderWorker};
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

        let mut create_boss = DynamicMessage::new(create_desc);
        set_f(&mut create_boss, "name", Value::Bytes(b"Npc".to_vec().into()));
        set_f(
            &mut create_boss,
            "id",
            Value::Bytes(b"boss_opt_a".to_vec().into()),
        );
        set_f(&mut create_boss, "guid", Value::U64(95));
        worker.decode_body(&encode_rpc(12, &create_boss)).unwrap();

        let boss = hash_actor_id(b"boss_opt_a");
        let healer = hash_actor_id(b"healer_opt_a");
        let inst_a_key = hash_actor_id(b"inst_opt_a").to_hex_16();
        let inst_unseen_key = hash_actor_id(b"inst_unseen").to_hex_16();

        // 1. Apply buff 1870156 on boss_opt_a
        let mut no_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut no_item, "name", pv_sindex("No"));
        set_f(&mut no_item, "value", pv_i64(1870156));
        let mut dur_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut dur_item, "name", pv_sindex("duration"));
        set_f(&mut dur_item, "value", pv_f64(150.0));
        let mut st_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut st_item, "name", pv_sindex("start_ts"));
        set_f(&mut st_item, "value", pv_f64(5000.0));
        let mut src_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut src_item, "name", pv_sindex("fromid"));
        set_f(&mut src_item, "value", pv_bytes(b"healer_opt_a"));
        let mut d1 = DynamicMessage::new(prop_dict_desc);
        set_f(
            &mut d1,
            "item",
            Value::List(vec![
                Value::Message(no_item),
                Value::Message(dur_item),
                Value::Message(st_item),
                Value::Message(src_item),
            ]),
        );
        let mut apply_inst = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut apply_inst, "oper", Value::U32(11));
        set_f(
            &mut apply_inst,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut apply_inst, "name", pv_bytes(b"inst_opt_a"));
        set_f(&mut apply_inst, "dict", Value::Message(d1));
        let mut p_apply = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_apply, "guid", Value::U64(95));
        set_f(
            &mut p_apply,
            "props",
            Value::List(vec![Value::Message(apply_inst)]),
        );
        let out_apply = worker.decode_body(&encode_rpc(10, &p_apply)).unwrap();
        assert_eq!(out_apply.buff_events.len(), 1);
        assert_eq!(out_apply.buff_events[0].kind, "apply_candidate");

        // 2. Legitimate active-buff direct field_patch on `duration` still emits normally
        let mut dur_patch = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut dur_patch, "oper", Value::U32(7));
        set_f(
            &mut dur_patch,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("ac_buffs"),
                pv_bytes(b"inst_opt_a"),
                pv_sindex("duration"),
            ]),
        );
        set_f(&mut dur_patch, "value", pv_f64(180.0));
        let mut p_dur = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_dur, "guid", Value::U64(95));
        set_f(
            &mut p_dur,
            "props",
            Value::List(vec![Value::Message(dur_patch)]),
        );
        let out_dur = worker.decode_body(&encode_rpc(10, &p_dur)).unwrap();
        assert_eq!(out_dur.buff_events.len(), 1);
        assert_eq!(out_dur.buff_events[0].kind, "field_patch");
        assert_eq!(out_dur.buff_events[0].duration_seconds, Some(18.0));
        assert_eq!(out_dur.buff_events[0].raw_start_timestamp, Some(5000.0));
        assert_eq!(out_dur.buff_events[0].start_ts_changed, Some(false));

        // 3. Legitimate `res_changed_record` field_patch on active buff still emits normally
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
        let mut p_res = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_res, "guid", Value::U64(95));
        set_f(
            &mut p_res,
            "props",
            Value::List(vec![Value::Message(res_item)]),
        );
        let out_res = worker.decode_body(&encode_rpc(10, &p_res)).unwrap();
        assert_eq!(out_res.buff_events.len(), 1);
        assert_eq!(out_res.buff_events[0].kind, "field_patch");
        assert_eq!(out_res.buff_events[0].buff_no, Some(1870156));
        assert_eq!(out_res.buff_events[0].resource_change_success, Some(true));

        // 4. Buff removal preceded by untracked sub-field items (`ex`, `runtimes`, nested path)
        // must emit ONLY `remove_candidate` (zero duplicate `field_patch`).
        let mut ex_del = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut ex_del, "oper", Value::U32(4));
        set_f(
            &mut ex_del,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("ac_buffs"),
                pv_bytes(b"inst_opt_a"),
                pv_sindex("ex"),
            ]),
        );
        let mut rt_patch = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut rt_patch, "oper", Value::U32(7));
        set_f(
            &mut rt_patch,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("ac_buffs"),
                pv_bytes(b"inst_opt_a"),
                pv_sindex("runtimes"),
            ]),
        );
        set_f(&mut rt_patch, "value", pv_i64(0));
        let mut nested_del = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut nested_del, "oper", Value::U32(4));
        set_f(
            &mut nested_del,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("ac_buffs"),
                pv_bytes(b"inst_opt_a"),
                pv_sindex("ex"),
                pv_bytes(b"sub_key"),
            ]),
        );
        let mut rem_inst = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut rem_inst, "oper", Value::U32(4));
        set_f(
            &mut rem_inst,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut rem_inst, "name", pv_bytes(b"inst_opt_a"));
        let mut p_rem = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_rem, "guid", Value::U64(95));
        set_f(
            &mut p_rem,
            "props",
            Value::List(vec![
                Value::Message(ex_del),
                Value::Message(rt_patch),
                Value::Message(nested_del),
                Value::Message(rem_inst),
            ]),
        );
        let out_rem = worker.decode_body(&encode_rpc(10, &p_rem)).unwrap();
        assert_eq!(out_rem.buff_events.len(), 1);
        assert_eq!(out_rem.buff_events[0].kind, "remove_candidate");
        assert_eq!(out_rem.buff_events[0].buff_no, Some(1870156));
        assert_eq!(out_rem.buff_events[0].duration_seconds, Some(18.0));
        assert_eq!(out_rem.buff_events[0].source_actor_hash, Some(healer));
        assert_eq!(
            out_rem
                .monitor_events
                .iter()
                .filter(|e| matches!(e, MonitorControlEvent::Buff(b) if b.kind == "field_patch"))
                .count(),
            0
        );
        assert!(!worker.has_buff_state(boss, "ac_buffs", &inst_a_key));

        // 5. Untracked sub-field on an unseen instance emits nothing and inserts no ghost state.
        let mut unseen_ex = DynamicMessage::new(prop_item_desc);
        set_f(&mut unseen_ex, "oper", Value::U32(4));
        set_f(
            &mut unseen_ex,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("ac_buffs"),
                pv_bytes(b"inst_unseen"),
                pv_sindex("ex"),
            ]),
        );
        let mut p_unseen = DynamicMessage::new(aoi_prop_desc);
        set_f(&mut p_unseen, "guid", Value::U64(95));
        set_f(
            &mut p_unseen,
            "props",
            Value::List(vec![Value::Message(unseen_ex)]),
        );
        let out_unseen = worker.decode_body(&encode_rpc(10, &p_unseen)).unwrap();
        assert!(out_unseen.buff_events.is_empty());
        assert!(!worker.has_buff_state(boss, "ac_buffs", &inst_unseen_key));
    }

    #[test]
    fn streams_mid_instance_recovered_space_emits_identity_on_npc_spawn() {
        use crate::msgpack_rpc::hash_actor_id;
        use crate::streams::{EncounterEvent, ProtoDecoderWorker};
        use prost_reflect::prost::Message as _;
        use prost_reflect::{DynamicMessage, Kind, ReflectMessage, Value};
        use rustc_hash::FxHashMap;
        use yysls_types::ActorId;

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
        let create_desc = schema.method_descriptor(12).unwrap().clone();
        let area_prop_desc = sub_desc(&create_desc, "props");
        let prop_item_desc = sub_desc(&aoi_prop_desc, "props");
        let prop_value_desc = sub_desc(&prop_item_desc, "name");

        let pv_sindex = |name: &str| {
            let idx = dict.index_of(name).unwrap();
            let mut m = DynamicMessage::new(prop_value_desc.clone());
            set_f(&mut m, "sindex", Value::U32(idx));
            Value::Message(m)
        };
        let pv_i64 = |v: i64| {
            let mut m = DynamicMessage::new(prop_value_desc.clone());
            set_f(&mut m, "ivalue", Value::I64(v));
            Value::Message(m)
        };
        let pv_bool = |v: bool| {
            let mut m = DynamicMessage::new(prop_value_desc.clone());
            set_f(&mut m, "bvalue", Value::Bool(v));
            Value::Message(m)
        };
        let encode_rpc = |mi: u16, msg: &DynamicMessage| {
            let mut body = mi.to_le_bytes().to_vec();
            body.extend_from_slice(&msg.encode_to_vec());
            body
        };
        let mk_npc_prop = |key: &str, val: i64| {
            let mut item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut item, "path", Value::List(vec![pv_sindex(key)]));
            set_f(&mut item, "value", pv_i64(val));
            Value::Message(item)
        };

        let mut worker = ProtoDecoderWorker::new(schema, dict.clone(), FxHashMap::default());

        // 1. Mid-instance attach: delta AoiProp with `dungeon.is_in_boss_battle` recovers
        // a SpaceState with `dungeon_sid = None`, `dungeon_game_id = None`, `npc_serials = {}`.
        let mut battle_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut battle_item, "oper", Value::U32(7));
        set_f(
            &mut battle_item,
            "path",
            Value::List(vec![pv_sindex("dungeon"), pv_sindex("is_in_boss_battle")]),
        );
        set_f(&mut battle_item, "value", pv_bool(true));
        let mut prop_recover = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_recover, "guid", Value::U64(500));
        set_f(
            &mut prop_recover,
            "props",
            Value::List(vec![Value::Message(battle_item)]),
        );
        let out_rec = worker.decode_body(&encode_rpc(10, &prop_recover)).unwrap();
        assert_eq!(worker.space_count(), 1);
        let recovered_space_hash = out_rec
            .encounter_events
            .iter()
            .find_map(|e| match e {
                EncounterEvent::BossBattleState { space_hash, .. } => Some(*space_hash),
                _ => None,
            })
            .expect("expected BossBattleState from recovered space");
        assert_ne!(recovered_space_hash, ActorId(0));

        // 2. Respawned Boss / Boss 2 spawns via AreaCreateEntityMsg(Npc) -> MUST emit Identity!
        let mut boss_ap = DynamicMessage::new(area_prop_desc.clone());
        set_f(
            &mut boss_ap,
            "props",
            Value::List(vec![
                mk_npc_prop("No", 23300013),
                mk_npc_prop("custom_value_id", 233000132),
                mk_npc_prop("serial_id", 1),
            ]),
        );
        let mut create_boss = DynamicMessage::new(create_desc.clone());
        set_f(&mut create_boss, "name", Value::Bytes(b"Npc".to_vec().into()));
        set_f(
            &mut create_boss,
            "id",
            Value::Bytes(b"respawned_boss".to_vec().into()),
        );
        set_f(&mut create_boss, "guid", Value::U64(601));
        set_f(&mut create_boss, "props", Value::Message(boss_ap));
        let out_boss = worker.decode_body(&encode_rpc(12, &create_boss)).unwrap();
        let boss_actor = hash_actor_id(b"respawned_boss");
        let id_ctx = out_boss
            .encounter_events
            .iter()
            .find_map(|e| match e {
                EncounterEvent::Identity(c) => Some(c),
                _ => None,
            })
            .expect("respawned Npc under recovered SpaceState must emit EncounterEvent::Identity");
        assert_eq!(id_ctx.space_hash, recovered_space_hash);
        assert_eq!(id_ctx.dungeon_sid, None);
        assert_eq!(id_ctx.dungeon_game_id, None);
        assert!(id_ctx.npcs.iter().any(|n| {
            n.actor_hash == boss_actor
                && n.npc_template_no == Some(23300013)
                && n.custom_value_id == Some(233000132)
                && n.dungeon_serial_id == 1
        }));

        // 3. Once SpaceState gains `dungeon_sid`, unregistered dynamic adds do NOT emit Identity.
        let mut sid_item = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut sid_item, "oper", Value::U32(7));
        set_f(&mut sid_item, "path", Value::List(vec![pv_sindex("dungeon_sid")]));
        set_f(&mut sid_item, "value", pv_i64(280));
        let mut prop_sid = DynamicMessage::new(aoi_prop_desc);
        set_f(&mut prop_sid, "guid", Value::U64(500));
        set_f(&mut prop_sid, "props", Value::List(vec![Value::Message(sid_item)]));
        worker.decode_body(&encode_rpc(10, &prop_sid)).unwrap();

        let mut add_ap = DynamicMessage::new(area_prop_desc);
        set_f(
            &mut add_ap,
            "props",
            Value::List(vec![mk_npc_prop("No", 24900037)]),
        );
        let mut create_add = DynamicMessage::new(create_desc);
        set_f(&mut create_add, "name", Value::Bytes(b"Npc".to_vec().into()));
        set_f(&mut create_add, "id", Value::Bytes(b"unreg_add".to_vec().into()));
        set_f(&mut create_add, "guid", Value::U64(602));
        set_f(&mut create_add, "props", Value::Message(add_ap));
        let out_add = worker.decode_body(&encode_rpc(12, &create_add)).unwrap();
        assert!(
            !out_add
                .encounter_events
                .iter()
                .any(|e| matches!(e, EncounterEvent::Identity(_)))
        );
    }

    #[test]
    fn streams_path_len_3_omitted_oper_triggers_unknown_operation_while_orphan_patch_stays_field_patch()
    {
        use crate::msgpack_rpc::hash_actor_id;
        use crate::streams::{MonitorControlEvent, ProtoDecoderWorker};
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

        let mut worker = ProtoDecoderWorker::new(schema, dict.clone(), FxHashMap::default());
        let mut create_p = DynamicMessage::new(create_desc);
        set_f(&mut create_p, "name", Value::Bytes(b"Avatar".to_vec().into()));
        set_f(
            &mut create_p,
            "id",
            Value::Bytes(b"player_omitted_oper".to_vec().into()),
        );
        set_f(&mut create_p, "guid", Value::U64(42));
        worker.decode_body(&encode_rpc(12, &create_p)).unwrap();

        let actor = hash_actor_id(b"player_omitted_oper");
        let inst_key = hash_actor_id(b"inst_live").to_hex_16();

        let mk_apply = || {
            let mut no_item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut no_item, "name", pv_sindex("No"));
            set_f(&mut no_item, "value", pv_i64(1058032));
            let mut dur_item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut dur_item, "name", pv_sindex("duration"));
            set_f(&mut dur_item, "value", pv_f64(150.0));
            let mut d = DynamicMessage::new(prop_dict_desc.clone());
            set_f(
                &mut d,
                "item",
                Value::List(vec![Value::Message(no_item), Value::Message(dur_item)]),
            );
            let mut apply = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut apply, "oper", Value::U32(11));
            set_f(
                &mut apply,
                "path",
                Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
            );
            set_f(&mut apply, "name", pv_bytes(b"inst_live"));
            set_f(&mut apply, "dict", Value::Message(d));
            let mut prop = DynamicMessage::new(aoi_prop_desc.clone());
            set_f(&mut prop, "guid", Value::U64(42));
            set_f(&mut prop, "props", Value::List(vec![Value::Message(apply)]));
            prop
        };

        // 1. Seed active buff state, then send real path_len == 3 PropItem omitting `oper` (no children).
        worker.decode_body(&encode_rpc(10, &mk_apply())).unwrap();
        assert!(worker.has_buff_state(actor, "ac_buffs", &inst_key));

        let mut omitted_empty = DynamicMessage::new(prop_item_desc.clone());
        set_f(
            &mut omitted_empty,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut omitted_empty, "name", pv_bytes(b"inst_live"));
        let mut prop_empty = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_empty, "guid", Value::U64(42));
        set_f(
            &mut prop_empty,
            "props",
            Value::List(vec![Value::Message(omitted_empty)]),
        );
        let out_empty = worker.decode_body(&encode_rpc(10, &prop_empty)).unwrap();
        assert_eq!(out_empty.buff_events.len(), 1);
        assert_eq!(out_empty.buff_events[0].kind, "unknown_operation");
        assert_eq!(out_empty.buff_events[0].raw_operation, Some(0));
        assert_eq!(worker.buff_state_count(), 0);
        assert!(out_empty.monitor_events.iter().any(|e| matches!(
            e,
            MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: Some(b), reason }
                if *a == actor && b == "ac_buffs" && reason == "unknown_instance_opcode_0"
        )));
        assert!(out_empty.monitor_events.iter().any(|e| matches!(
            e,
            MonitorControlEvent::Invalidate { target_actor_hash: Some(a), bag: Some(b), reason }
                if *a == actor && b == "oc_buffs" && reason == "unknown_instance_opcode_0"
        )));

        // 2. Real path_len == 3 PropItem omitting `oper` WITH a tracked child still triggers `unknown_operation`.
        worker.decode_body(&encode_rpc(10, &mk_apply())).unwrap();
        let mut child_dur = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut child_dur, "name", pv_sindex("duration"));
        set_f(&mut child_dur, "value", pv_f64(180.0));
        let mut d_child = DynamicMessage::new(prop_dict_desc.clone());
        set_f(&mut d_child, "item", Value::List(vec![Value::Message(child_dur)]));
        let mut omitted_with_child = DynamicMessage::new(prop_item_desc.clone());
        set_f(
            &mut omitted_with_child,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut omitted_with_child, "name", pv_bytes(b"inst_live"));
        set_f(&mut omitted_with_child, "dict", Value::Message(d_child));
        let mut prop_child = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut prop_child, "guid", Value::U64(42));
        set_f(
            &mut prop_child,
            "props",
            Value::List(vec![Value::Message(omitted_with_child)]),
        );
        let out_child = worker.decode_body(&encode_rpc(10, &prop_child)).unwrap();
        assert_eq!(out_child.buff_events.len(), 1);
        assert_eq!(out_child.buff_events[0].kind, "unknown_operation");
        assert_eq!(out_child.buff_events[0].raw_operation, Some(0));
        assert_eq!(worker.buff_state_count(), 0);

        // 3. Orphan path_len == 4 PropItem (even with `oper` omitted) synthesizes `field_patch` (`oper: None`).
        worker.decode_body(&encode_rpc(10, &mk_apply())).unwrap();
        let mut orphan_dur = DynamicMessage::new(prop_item_desc);
        set_f(
            &mut orphan_dur,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("ac_buffs"),
                pv_bytes(b"inst_live"),
                pv_sindex("duration"),
            ]),
        );
        set_f(&mut orphan_dur, "value", pv_f64(200.0));
        let mut prop_orphan = DynamicMessage::new(aoi_prop_desc);
        set_f(&mut prop_orphan, "guid", Value::U64(42));
        set_f(
            &mut prop_orphan,
            "props",
            Value::List(vec![Value::Message(orphan_dur)]),
        );
        let out_orphan = worker.decode_body(&encode_rpc(10, &prop_orphan)).unwrap();
        assert_eq!(out_orphan.buff_events.len(), 1);
        assert_eq!(out_orphan.buff_events[0].kind, "field_patch");
        assert_eq!(out_orphan.buff_events[0].raw_operation, None);
        assert_eq!(out_orphan.buff_events[0].duration_seconds, Some(20.0));
        assert!(worker.has_buff_state(actor, "ac_buffs", &inst_key));
    }

    #[test]
    fn schema_dict_load_for_build_handles_game_data_only_and_reserves_legacy_for_none_none() {
        let dir = yysls_config::resolve_resources_dir().unwrap();
        let unique_manifest = "34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2";
        let ambiguous_manifest = "df00f6a4d7933baee1b38e6fb72427e2fa583d43999ca0325fd555eb96d70053";
        let unknown_manifest = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

        // Unique MANIFEST without client SHA resolves its unique profile (NOT legacy-preset10012).
        let unique_dict =
            SchemaDictionary::load_for_build(&dir, None, Some(unique_manifest)).unwrap();
        assert_eq!(unique_dict.profile_id, "cn-20261212-34ee58-preset10487");
        assert_eq!(unique_dict.preset_count, 10487);
        assert_eq!(unique_dict.source, SchemaSource::Builtin);

        // Ambiguous MANIFEST (multiple distinct profiles) without client SHA MUST fail fast.
        assert!(SchemaDictionary::load_for_build(&dir, None, Some(ambiguous_manifest)).is_err());

        // Unknown MANIFEST without client SHA MUST fail fast (never fall back to legacy).
        assert!(SchemaDictionary::load_for_build(&dir, None, Some(unknown_manifest)).is_err());

        // Only (None, None) resolves legacyReplayProfileId.
        let legacy = SchemaDictionary::load_for_build(&dir, None, None).unwrap();
        assert_eq!(legacy.profile_id, "legacy-preset10012");
        assert_eq!(legacy.preset_count, 10012);
    }

    #[test]
    fn streams_bag_snapshot_preserves_unchanged_xueji_resource_state_and_tracks_skill_id_and_complete_fields()
    {
        use crate::msgpack_rpc::hash_actor_id;
        use crate::streams::ProtoDecoderWorker;
        use prost_reflect::prost::Message as _;
        use prost_reflect::{DynamicMessage, Kind, ReflectMessage, Value};
        use rustc_hash::FxHashMap;

        let default_ev = BuffEvent::default();
        assert_eq!(default_ev.skill_id, None);
        assert!(!default_ev.complete_fields);

        let dir = yysls_config::resolve_resources_dir().unwrap();
        let schema = GateClientSchema::load_from_resources(&dir).unwrap();
        let dict = SchemaDictionary::load_for_build(
            &dir,
            Some("3c3e754f7f228429fc0f105a4cb3e1702daf19c429191f030eeefdd97db3f319"),
            Some("34ee586c1ca412f83dc82162900a62a90227bd49b392b1656f77a17d28aac0c2"),
        )
        .unwrap();
        assert!(dict.index_of("skill_id").is_some());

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

        let mk_full_buff = |inst: &[u8],
                            oper: u32,
                            buff_no: i64,
                            dur: Option<f64>,
                            start_ts: Option<f64>,
                            from_id: Option<&[u8]>,
                            skill_id: Option<i64>| {
            let mut items = Vec::new();
            let mut no_item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut no_item, "name", pv_sindex("No"));
            set_f(&mut no_item, "value", pv_i64(buff_no));
            items.push(Value::Message(no_item));
            if let Some(d_val) = dur {
                let mut dur_item = DynamicMessage::new(prop_item_desc.clone());
                set_f(&mut dur_item, "name", pv_sindex("duration"));
                set_f(&mut dur_item, "value", pv_f64(d_val));
                items.push(Value::Message(dur_item));
            }
            if let Some(st_val) = start_ts {
                let mut st_item = DynamicMessage::new(prop_item_desc.clone());
                set_f(&mut st_item, "name", pv_sindex("start_ts"));
                set_f(&mut st_item, "value", pv_f64(st_val));
                items.push(Value::Message(st_item));
            }
            if let Some(src_bytes) = from_id {
                let mut src_item = DynamicMessage::new(prop_item_desc.clone());
                set_f(&mut src_item, "name", pv_sindex("fromid"));
                set_f(&mut src_item, "value", pv_bytes(src_bytes));
                items.push(Value::Message(src_item));
            }
            if let Some(sk) = skill_id {
                let mut sk_item = DynamicMessage::new(prop_item_desc.clone());
                set_f(&mut sk_item, "name", pv_sindex("skill_id"));
                set_f(&mut sk_item, "value", pv_i64(sk));
                items.push(Value::Message(sk_item));
            }
            let mut d = DynamicMessage::new(prop_dict_desc.clone());
            set_f(&mut d, "item", Value::List(items));
            let mut inst_item = DynamicMessage::new(prop_item_desc.clone());
            set_f(&mut inst_item, "oper", Value::U32(oper));
            set_f(&mut inst_item, "name", pv_bytes(inst));
            set_f(&mut inst_item, "dict", Value::Message(d));
            inst_item
        };

        let mut rules = FxHashMap::default();
        rules.insert(1870156u32, -2i64);
        let mut worker = ProtoDecoderWorker::new(schema, dict.clone(), rules);

        let mut create_p = DynamicMessage::new(create_desc);
        set_f(&mut create_p, "name", Value::Bytes(b"Avatar".to_vec().into()));
        set_f(&mut create_p, "id", Value::Bytes(b"player_xj".to_vec().into()));
        set_f(&mut create_p, "guid", Value::U64(88));
        worker.decode_body(&encode_rpc(12, &create_p)).unwrap();

        // 1. Incomplete apply (missing `start_ts`) emits complete_fields == false, skill_id == Some(20101001).
        let mut apply_inc = mk_full_buff(
            b"inst_inc",
            11,
            1058032,
            Some(150.0),
            None,
            Some(b"player_xj"),
            Some(20101001),
        );
        set_f(
            &mut apply_inc,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        let mut p_inc = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_inc, "guid", Value::U64(88));
        set_f(&mut p_inc, "props", Value::List(vec![Value::Message(apply_inc)]));
        let out_inc = worker.decode_body(&encode_rpc(10, &p_inc)).unwrap();
        assert_eq!(out_inc.buff_events.len(), 1);
        assert_eq!(out_inc.buff_events[0].skill_id, Some(20101001));
        assert!(!out_inc.buff_events[0].complete_fields);

        let inc_json = serde_json::to_value(&out_inc.buff_events[0]).unwrap();
        assert_eq!(inc_json["skill_id"], serde_json::json!(20101001));
        assert_eq!(inc_json["completeFields"], serde_json::json!(false));

        // Direct field_patch supplying `start_ts` turns `complete_fields` true while keeping `skill_id`.
        let mut st_patch = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut st_patch, "oper", Value::U32(7));
        set_f(
            &mut st_patch,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("ac_buffs"),
                pv_bytes(b"inst_inc"),
                pv_sindex("start_ts"),
            ]),
        );
        set_f(&mut st_patch, "value", pv_f64(900.0));
        let mut p_st = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_st, "guid", Value::U64(88));
        set_f(&mut p_st, "props", Value::List(vec![Value::Message(st_patch)]));
        let out_st = worker.decode_body(&encode_rpc(10, &p_st)).unwrap();
        assert_eq!(out_st.buff_events[0].skill_id, Some(20101001));
        assert!(out_st.buff_events[0].complete_fields);

        // Removing `inst_inc` preserves `skill_id` and `complete_fields == true` on `remove_candidate`.
        let mut rem_inc = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut rem_inc, "oper", Value::U32(4));
        set_f(
            &mut rem_inc,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut rem_inc, "name", pv_bytes(b"inst_inc"));
        let mut p_rem_inc = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_rem_inc, "guid", Value::U64(88));
        set_f(&mut p_rem_inc, "props", Value::List(vec![Value::Message(rem_inc)]));
        let out_rem_inc = worker.decode_body(&encode_rpc(10, &p_rem_inc)).unwrap();
        assert_eq!(out_rem_inc.buff_events[0].kind, "remove_candidate");
        assert_eq!(out_rem_inc.buff_events[0].skill_id, Some(20101001));
        assert!(out_rem_inc.buff_events[0].complete_fields);

        // 2. Apply complete `血祭 (1870156)` + `res_changed_record[-2] = 0.0`.
        let mut apply_xj = mk_full_buff(
            b"xj_1",
            11,
            1870156,
            Some(100.0),
            Some(5000.0),
            Some(b"player_xj"),
            Some(99001),
        );
        set_f(
            &mut apply_xj,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        let mut res_zero = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut res_zero, "oper", Value::U32(7));
        set_f(
            &mut res_zero,
            "path",
            Value::List(vec![
                pv_sindex("buffs_data"),
                pv_sindex("res_changed_record"),
                pv_i64(-2),
            ]),
        );
        set_f(&mut res_zero, "value", pv_f64(0.0));
        let mut p_xj = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_xj, "guid", Value::U64(88));
        set_f(
            &mut p_xj,
            "props",
            Value::List(vec![Value::Message(apply_xj), Value::Message(res_zero)]),
        );
        let out_xj = worker.decode_body(&encode_rpc(10, &p_xj)).unwrap();
        assert_eq!(out_xj.buff_events.len(), 2);
        assert!(out_xj.buff_events[0].complete_fields);
        assert_eq!(out_xj.buff_events[0].skill_id, Some(99001));
        assert_eq!(out_xj.buff_events[1].kind, "field_patch");
        assert_eq!(out_xj.buff_events[1].resource_change_success, Some(true));
        assert_eq!(out_xj.buff_events[1].skill_id, Some(99001));
        assert!(out_xj.buff_events[1].complete_fields);

        // 3. Bag-level `ac_buffs` `bag_snapshot` (`oper = 49`) re-listing unchanged `xj_1`
        // WITHOUT resending `res_changed_record` MUST preserve `resource_change_success = Some(true)`!
        let mut snap_dict = DynamicMessage::new(prop_dict_desc.clone());
        set_f(
            &mut snap_dict,
            "item",
            Value::List(vec![Value::Message(mk_full_buff(
                b"xj_1",
                49,
                1870156,
                Some(100.0),
                Some(5000.0),
                Some(b"player_xj"),
                Some(99001),
            ))]),
        );
        let mut bag_snap = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut bag_snap, "oper", Value::U32(49));
        set_f(
            &mut bag_snap,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut bag_snap, "dict", Value::Message(snap_dict));
        let mut p_bag_snap = DynamicMessage::new(aoi_prop_desc.clone());
        set_f(&mut p_bag_snap, "guid", Value::U64(88));
        set_f(
            &mut p_bag_snap,
            "props",
            Value::List(vec![Value::Message(bag_snap)]),
        );
        let out_bag_snap = worker.decode_body(&encode_rpc(10, &p_bag_snap)).unwrap();
        assert_eq!(out_bag_snap.buff_events.len(), 1);
        assert_eq!(out_bag_snap.buff_events[0].kind, "snapshot");
        assert_eq!(out_bag_snap.buff_events[0].resource_change_remaining, Some(0.0));
        assert_eq!(out_bag_snap.buff_events[0].resource_change_success, Some(true));
        assert_eq!(out_bag_snap.buff_events[0].skill_id, Some(99001));
        assert!(out_bag_snap.buff_events[0].complete_fields);

        // 4. Bag-level `ac_buffs` `bag_snapshot` re-listing BOTH `xj_1` AND a second `1870156` (`xj_2`)
        // creates multi-instance ambiguity -> clears `resource_change_remaining` to `None`!
        let mut ambig_dict = DynamicMessage::new(prop_dict_desc.clone());
        set_f(
            &mut ambig_dict,
            "item",
            Value::List(vec![
                Value::Message(mk_full_buff(
                    b"xj_1",
                    49,
                    1870156,
                    Some(100.0),
                    Some(5000.0),
                    Some(b"player_xj"),
                    Some(99001),
                )),
                Value::Message(mk_full_buff(
                    b"xj_2",
                    49,
                    1870156,
                    Some(100.0),
                    Some(5010.0),
                    Some(b"player_xj"),
                    None,
                )),
            ]),
        );
        let mut bag_snap_ambig = DynamicMessage::new(prop_item_desc.clone());
        set_f(&mut bag_snap_ambig, "oper", Value::U32(49));
        set_f(
            &mut bag_snap_ambig,
            "path",
            Value::List(vec![pv_sindex("buffs_data"), pv_sindex("ac_buffs")]),
        );
        set_f(&mut bag_snap_ambig, "dict", Value::Message(ambig_dict));
        let mut p_ambig = DynamicMessage::new(aoi_prop_desc);
        set_f(&mut p_ambig, "guid", Value::U64(88));
        set_f(
            &mut p_ambig,
            "props",
            Value::List(vec![Value::Message(bag_snap_ambig)]),
        );
        let out_ambig = worker.decode_body(&encode_rpc(10, &p_ambig)).unwrap();
        let xj1_key = hash_actor_id(b"xj_1").to_hex_16();
        let last_xj1 = out_ambig
            .buff_events
            .iter()
            .rev()
            .find(|b| b.buff_instance_hash.as_deref() == Some(xj1_key.as_str()))
            .unwrap();
        assert_eq!(last_xj1.kind, "field_patch");
        assert_eq!(last_xj1.resource_change_success, None);
    }
}
