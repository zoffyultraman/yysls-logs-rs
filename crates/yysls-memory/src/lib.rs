pub mod auto_adapt;
pub mod candidates;
pub mod decoder_profiles;
pub mod discover;
pub mod fingerprint;
pub mod runtime_schema;
pub mod state_reader;

pub use decoder_profiles::{
    RemoteResolveOutcome, VerifiedProofPreset, collect_verified_presets_from_reader,
    verify_decoder_proof,
};
pub use runtime_schema::{RuntimeSchemaOutcome, try_extract_runtime_schema_win32};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidates::{
        CandidateSelector, ConnectionCandidate, LoopbackRelay, build_candidates,
    };
    use crate::decoder_profiles::{
        ClientBuildCatalog, ClientBuildProfile, DecoderChannelConfig, DecoderEnvelope,
        RpcHandlerTypeSpec, StateOffsets, parse_ed25519_spki_pem, protocol_descriptor_digests,
        verify_decoder_envelope,
    };
    use crate::discover::{ConnectionCounts, DiscoveredGame, InterfaceSelection, TcpFlow, UdpEndpoint};
    use crate::fingerprint::manifest_path_for_exe;
    use crate::state_reader::{
        LuaStateReader, MemoryReader, TransportProtocol, lua_string_hash,
    };
    use anyhow::{Result, bail};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};
    use yysls_proto::kcp::{KcpEnvelope, RemoteEndpoint};
    use yysls_proto::rc4::Rc4State;

    struct SyntheticMemory {
        chunks: BTreeMap<u64, Vec<u8>>,
    }

    impl SyntheticMemory {
        fn new() -> Self {
            Self {
                chunks: BTreeMap::new(),
            }
        }
        fn put(&mut self, addr: u64, bytes: Vec<u8>) {
            self.chunks.insert(addr, bytes);
        }
    }

    impl MemoryReader for SyntheticMemory {
        fn read_exact(&mut self, addr: u64, len: usize) -> Result<Vec<u8>> {
            for (&base, data) in &self.chunks {
                if addr >= base && (addr - base) as usize + len <= data.len() {
                    let off = (addr - base) as usize;
                    return Ok(data[off..off + len].to_vec());
                }
            }
            bail!("unmapped synthetic address 0x{addr:x} len={len}");
        }
    }

    fn write_lua_string(mem: &mut SyntheticMemory, addr: u64, s: &str) {
        let mut buf = vec![0u8; 32 + s.len()];
        buf[8] = 4; // short string type
        buf[17] = s.len() as u8;
        buf[32..].copy_from_slice(s.as_bytes());
        mem.put(addr, buf);
    }

    fn write_lua_table_single(
        mem: &mut SyntheticMemory,
        table_addr: u64,
        nodes_addr: u64,
        key_str_addr: u64,
        seed: u32,
        key: &str,
        val: u64,
        val_tag: u8,
    ) {
        write_lua_string(mem, key_str_addr, key);
        let lg = 2u8; // 4 slots
        let slot = (lua_string_hash(seed, key.as_bytes()) as usize) & 3;
        let mut hdr = vec![0u8; 40];
        hdr[8] = 5; // LUA_TTABLE
        hdr[17] = lg;
        hdr[32..40].copy_from_slice(&nodes_addr.to_le_bytes());
        mem.put(table_addr, hdr);

        let mut nodes = vec![0u8; 4 * 24];
        let off = slot * 24;
        nodes[off..off + 8].copy_from_slice(&val.to_le_bytes());
        nodes[off + 8] = val_tag;
        nodes[off + 9] = 0x44; // short string key tag
        nodes[off + 16..off + 24].copy_from_slice(&key_str_addr.to_le_bytes());
        mem.put(nodes_addr, nodes);
    }

    #[test]
    fn loads_builtin_client_builds_and_spki_key() {
        let dir = yysls_config::resolve_resources_dir().unwrap();
        let catalog = ClientBuildCatalog::load(&dir).unwrap();
        assert!(catalog.profiles_by_sha256.len() >= 5);
        let channel = DecoderChannelConfig::load(&dir).unwrap();
        let vk = parse_ed25519_spki_pem(&channel.public_key).unwrap();
        assert_eq!(vk.as_bytes().len(), 32);
    }

    #[test]
    fn ed25519_remote_decoder_envelope_verify_roundtrip() {
        let dir = yysls_config::resolve_resources_dir().unwrap();
        let descs = protocol_descriptor_digests(&dir).unwrap();

        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let pub_bytes = signing.verifying_key().to_bytes();
        let mut spki_der = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki_der.extend_from_slice(&pub_bytes);
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            BASE64_STD.encode(&spki_der)
        );

        let image_sha = "b".repeat(64);
        let dict_raw = b"{\"rows\":[{\"index\":0,\"name\":\"test\"}]}";
        let dict_sha = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(dict_raw))
        };
        let payload_str = json!({
            "format": 1,
            "decoderABI": "yysls-034-typed",
            "id": "cn-test-build-2026",
            "imageSha256": image_sha,
            "descriptors": [descs[0], descs[1]],
            "stateOffsets": {
                "luaRootRva": "0x84a2e38",
                "wrapperVtableRva": "0x5c8ff98",
                "rc4VtableRva": "0x5c8c0d8"
            },
            "rpcHandlerType": {
                "registeredRva": "0x59dfca4",
                "expected": 21
            },
            "schema": {
                "id": "cn-test-schema-9999",
                "count": 10487,
                "sha256": dict_sha
            }
        })
        .to_string();

        let sig = signing.sign(payload_str.as_bytes());
        let env = DecoderEnvelope {
            payload: payload_str,
            signature: BASE64_STD.encode(sig.to_bytes()),
            dictionary: Some(BASE64_STD.encode(dict_raw)),
        };

        let verified = verify_decoder_envelope(&env, &image_sha, &dir, &pem).unwrap();
        assert_eq!(verified.profile.id, "cn-test-build-2026");
        assert_eq!(verified.dictionary_bytes, dict_raw);

        // Tampering payload fails signature check
        let mut tampered = env.clone();
        tampered.payload.push(' ');
        assert!(verify_decoder_envelope(&tampered, &image_sha, &dir, &pem).is_err());
    }

    #[test]
    fn lua_state_reader_recovers_exact_rc4_and_kcp_endpoint_from_synthetic_memory() {
        let mut mem = SyntheticMemory::new();
        let base: u64 = 0x1_4000_0000;
        let seed: u32 = 0x1234_5678;

        let lua_root_rva = 0x10_0000u64;
        let wrapper_vt_rva = 0x20_0000u64;
        let rc4_vt_rva = 0x20_1000u64;
        let reg_type_rva = 0x20_2000u64;

        // Registered rpc_handler type = 21
        mem.put(base + reg_type_rva, 21u16.to_le_bytes().to_vec());

        // luaRoot -> +8 lua_State -> +32 global_State
        let mut root = vec![0u8; 16];
        root[8..16].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());
        mem.put(base + lua_root_rva, root);

        let mut lstate = vec![0u8; 64];
        lstate[32..40].copy_from_slice(&0x2_0001_0000u64.to_le_bytes());
        mem.put(0x2_0000_0000, lstate);

        let mut gstate = vec![0u8; 112];
        gstate[64..72].copy_from_slice(&0x2_0002_0000u64.to_le_bytes()); // registry
        gstate[72] = 0x45; // table tag
        gstate[96..100].copy_from_slice(&seed.to_le_bytes());
        mem.put(0x2_0001_0000, gstate);

        // registry header (tt=5, sizearray=4, array=0x2_0003_0000)
        let mut reg = vec![0u8; 40];
        reg[8] = 5;
        reg[20..24].copy_from_slice(&4u32.to_le_bytes());
        reg[24..32].copy_from_slice(&0x2_0003_0000u64.to_le_bytes());
        mem.put(0x2_0002_0000, reg);

        // registry globals array[1] (offset 16) -> _G table
        let mut gv = vec![0u8; 32];
        gv[16..24].copy_from_slice(&0x2_0004_0000u64.to_le_bytes());
        gv[24] = 0x45;
        mem.put(0x2_0003_0000, gv);

        // _G["G"] -> G table (0x2_0005_0000)
        write_lua_table_single(
            &mut mem,
            0x2_0004_0000,
            0x2_0004_1000,
            0x2_0004_2000,
            seed,
            "G",
            0x2_0005_0000,
            0x45,
        );
        // G["net"] -> net custom instance (tt=12, tag=0x4c)
        write_lua_table_single(
            &mut mem,
            0x2_0005_0000,
            0x2_0005_1000,
            0x2_0005_2000,
            seed,
            "net",
            0x2_0006_0000,
            0x4c,
        );

        // Custom instance (tt=12) at 0x2_0006_0000 -> dict (tt=26) at 0x2_0006_1000 with cur_protocol="KCP" & _asio_gate_client
        let mut net_inst = vec![0u8; 40];
        net_inst[8] = 12;
        net_inst[32..40].copy_from_slice(&0x2_0006_1000u64.to_le_bytes());
        mem.put(0x2_0006_0000, net_inst);

        let mut net_dict = vec![0u8; 40];
        net_dict[8] = 26;
        net_dict[20] = 4; // 16 slots
        net_dict[24..32].copy_from_slice(&0x2_0006_2000u64.to_le_bytes());
        mem.put(0x2_0006_1000, net_dict);

        write_lua_string(&mut mem, 0x2_0006_3000, "cur_protocol");
        write_lua_string(&mut mem, 0x2_0006_3100, "KCP");
        write_lua_string(&mut mem, 0x2_0006_3200, "_asio_gate_client");

        let mut net_nodes = vec![0u8; 16 * 24];
        let s1 = (lua_string_hash(seed, b"cur_protocol") as usize) & 15;
        let mut s2 = (lua_string_hash(seed, b"_asio_gate_client") as usize) & 15;
        if s2 == s1 {
            s2 = (s2 + 1) & 15;
            let delta = (s2 as i32) - (s1 as i32);
            net_nodes[s1 * 24 + 12..s1 * 24 + 16].copy_from_slice(&delta.to_le_bytes());
        }
        net_nodes[s1 * 24..s1 * 24 + 8].copy_from_slice(&0x2_0006_3100u64.to_le_bytes());
        net_nodes[s1 * 24 + 8] = 0x44;
        net_nodes[s1 * 24 + 9] = 0x44;
        net_nodes[s1 * 24 + 16..s1 * 24 + 24].copy_from_slice(&0x2_0006_3000u64.to_le_bytes());

        net_nodes[s2 * 24..s2 * 24 + 8].copy_from_slice(&0x2_0007_0000u64.to_le_bytes());
        net_nodes[s2 * 24 + 8] = 0x4c;
        net_nodes[s2 * 24 + 9] = 0x44;
        net_nodes[s2 * 24 + 16..s2 * 24 + 24].copy_from_slice(&0x2_0006_3200u64.to_le_bytes());
        mem.put(0x2_0006_2000, net_nodes);

        // _asio_gate_client object (80 bytes, tt=12, dict@32, size@48=32, native_type@64=21, handler@72)
        let mut asio = vec![0u8; 80];
        asio[8] = 12;
        asio[32..40].copy_from_slice(&0x2_0007_1000u64.to_le_bytes());
        asio[48..56].copy_from_slice(&32u64.to_le_bytes());
        asio[64..66].copy_from_slice(&21u16.to_le_bytes());
        asio[72..80].copy_from_slice(&0x2_0008_0000u64.to_le_bytes());
        mem.put(0x2_0007_0000, asio);

        // asio dict with ip="111.222.10.20" and port=9999
        let mut asio_dict = vec![0u8; 40];
        asio_dict[8] = 26;
        asio_dict[20] = 4;
        asio_dict[24..32].copy_from_slice(&0x2_0007_2000u64.to_le_bytes());
        mem.put(0x2_0007_1000, asio_dict);

        write_lua_string(&mut mem, 0x2_0007_3000, "ip");
        write_lua_string(&mut mem, 0x2_0007_3100, "111.222.10.20");
        write_lua_string(&mut mem, 0x2_0007_3200, "port");

        let mut asio_nodes = vec![0u8; 16 * 24];
        let a1 = (lua_string_hash(seed, b"ip") as usize) & 15;
        let mut a2 = (lua_string_hash(seed, b"port") as usize) & 15;
        if a2 == a1 {
            a2 = (a2 + 1) & 15;
            let delta = (a2 as i32) - (a1 as i32);
            asio_nodes[a1 * 24 + 12..a1 * 24 + 16].copy_from_slice(&delta.to_le_bytes());
        }
        asio_nodes[a1 * 24..a1 * 24 + 8].copy_from_slice(&0x2_0007_3100u64.to_le_bytes());
        asio_nodes[a1 * 24 + 8] = 0x44;
        asio_nodes[a1 * 24 + 9] = 0x44;
        asio_nodes[a1 * 24 + 16..a1 * 24 + 24].copy_from_slice(&0x2_0007_3000u64.to_le_bytes());

        asio_nodes[a2 * 24..a2 * 24 + 8].copy_from_slice(&9999u64.to_le_bytes());
        asio_nodes[a2 * 24 + 8] = 3; // LUA_TNUMINT
        asio_nodes[a2 * 24 + 9] = 0x44;
        asio_nodes[a2 * 24 + 16..a2 * 24 + 24].copy_from_slice(&0x2_0007_3200u64.to_le_bytes());
        mem.put(0x2_0007_2000, asio_nodes);

        // Native chain: handler -> +8 impl -> +0x50 transform -> +0x10 wrapper -> +8 rc4_object
        let mut handler = vec![0u8; 32];
        handler[8..16].copy_from_slice(&0x2_0008_1000u64.to_le_bytes());
        mem.put(0x2_0008_0000, handler);

        let mut conn_impl = vec![0u8; 144];
        conn_impl[80..88].copy_from_slice(&0x2_0008_2000u64.to_le_bytes());
        mem.put(0x2_0008_1000, conn_impl);

        let mut trans = vec![0u8; 48];
        trans[16..24].copy_from_slice(&0x2_0008_3000u64.to_le_bytes());
        mem.put(0x2_0008_2000, trans);

        let mut wrapper = vec![0u8; 16];
        wrapper[0..8].copy_from_slice(&(base + wrapper_vt_rva).to_le_bytes());
        wrapper[8..16].copy_from_slice(&0x2_0008_4000u64.to_le_bytes());
        mem.put(0x2_0008_3000, wrapper);

        let expected_rc4 = Rc4State::init_from_key(b"phase2-native-rc4-test").unwrap();
        let mut rc4_raw = vec![0u8; 1040];
        rc4_raw[0..8].copy_from_slice(&(base + rc4_vt_rva).to_le_bytes());
        rc4_raw[8..12].copy_from_slice(&(expected_rc4.i as u32).to_le_bytes());
        rc4_raw[12..16].copy_from_slice(&(expected_rc4.j as u32).to_le_bytes());
        for (idx, &v) in expected_rc4.s.iter().enumerate() {
            rc4_raw[16 + idx * 4..20 + idx * 4].copy_from_slice(&(v as u32).to_le_bytes());
        }
        mem.put(0x2_0008_4000, rc4_raw);

        let profile = ClientBuildProfile {
            id: "test-profile".to_string(),
            image_sha256: "0".repeat(64),
            state_offsets: StateOffsets {
                lua_root_rva: format!("0x{lua_root_rva:x}"),
                wrapper_vtable_rva: format!("0x{wrapper_vt_rva:x}"),
                rc4_vtable_rva: format!("0x{rc4_vt_rva:x}"),
            },
            rpc_handler_type: Some(RpcHandlerTypeSpec {
                registered_rva: format!("0x{reg_type_rva:x}"),
                expected: 21,
            }),
            code_guards: Vec::new(),
        };

        let mut reader = LuaStateReader::new(mem, base, &profile);
        let snap = reader.snapshot_rc4().unwrap();
        assert_eq!(snap.transport_protocol, TransportProtocol::Kcp);
        assert_eq!(
            snap.remote_endpoint,
            Some(RemoteEndpoint {
                address: Ipv4Addr::new(111, 222, 10, 20),
                port: 9999
            })
        );
        assert_eq!(snap.rc4_state, expected_rc4);
    }

    #[test]
    fn manifest_path_supports_standard_and_binpatch_installs() {
        let (_, m1) = manifest_path_for_exe(Path::new(
            "D:/yysls/Engine/Binaries/Win64rh/yysls.exe",
        ))
        .unwrap();
        assert!(m1.ends_with(Path::new("LocalData/Patch/HD/v2/MANIFEST")));

        let (_, m2) = manifest_path_for_exe(Path::new(
            "D:/yysls/LocalData/Patch/BinPatch/Engine/Binaries/Win64r/yysls.exe",
        ))
        .unwrap();
        assert_eq!(
            m2,
            PathBuf::from("D:/yysls/LocalData/Patch/HD/v2/MANIFEST")
        );
    }

    #[test]
    fn candidate_selector_tiers_direct_before_https_before_loopback_and_builds_bpf() {
        let f_direct = TcpFlow {
            client_address: Ipv4Addr::new(192, 168, 1, 10),
            client_port: 50001,
            server_address: Ipv4Addr::new(42, 186, 10, 20),
            server_port: 12345,
            loopback: false,
        };
        let f_https = TcpFlow {
            client_address: Ipv4Addr::new(192, 168, 1, 10),
            client_port: 50002,
            server_address: Ipv4Addr::new(42, 186, 10, 21),
            server_port: 443,
            loopback: false,
        };
        let f_loop = TcpFlow {
            client_address: Ipv4Addr::new(127, 0, 0, 1),
            client_port: 50003,
            server_address: Ipv4Addr::new(127, 0, 0, 1),
            server_port: 16666,
            loopback: true,
        };
        let game = DiscoveredGame {
            pid: 1234,
            process_start_filetime: 1,
            process_start_utc: String::new(),
            image_base: 0x140000000,
            module_path: PathBuf::from("D:/yysls/Engine/Binaries/Win64r/yysls.exe"),
            flows: vec![f_loop.clone(), f_https.clone(), f_direct.clone()],
            interfaces: vec![],
            interface_selection: vec![
                InterfaceSelection {
                    interface: "\\Device\\NPF_Loopback".into(),
                    interface_index: None,
                    method: "game-owned-loopback".into(),
                    flow: f_loop.clone(),
                },
                InterfaceSelection {
                    interface: "\\Device\\NPF_{AAA}".into(),
                    interface_index: Some(1),
                    method: "bound-flow-route".into(),
                    flow: f_https.clone(),
                },
                InterfaceSelection {
                    interface: "\\Device\\NPF_{AAA}".into(),
                    interface_index: Some(1),
                    method: "pppoe-ethernet".into(),
                    flow: f_direct.clone(),
                },
            ],
            udp_endpoints: vec![UdpEndpoint {
                client_address: Ipv4Addr::new(0, 0, 0, 0),
                client_port: 55000,
            }],
            udp_routes: vec![],
            route_errors: vec![],
            connection_counts: ConnectionCounts::default(),
        };

        let cands = build_candidates(&game, TransportProtocol::Tcp, None);
        assert_eq!(cands.len(), 3);
        let mut sel = CandidateSelector::new();
        let first = sel.next(&cands, "ctx1", None).unwrap();
        assert_eq!(first.tier, 0);
        assert!(first.candidate.bpf_filter().unwrap().starts_with("pppoes and (tcp and src host 42.186.10.20"));
        let second = sel.next(&cands, "ctx1", None).unwrap();
        assert_eq!(second.tier, 1);
        let third = sel.next(&cands, "ctx1", None).unwrap();
        assert_eq!(third.tier, 2);

        // KCP uu-ipv4 BPF filter check
        let kcp = ConnectionCandidate::Kcp {
            interface: "\\Device\\NPF_Loopback".into(),
            endpoint: UdpEndpoint {
                client_address: Ipv4Addr::new(0, 0, 0, 0),
                client_port: 55000,
            },
            remote: RemoteEndpoint {
                address: Ipv4Addr::new(111, 222, 10, 20),
                port: 9999,
            },
            envelope: KcpEnvelope::UuIpv4,
            relay: Some(LoopbackRelay {
                address: Ipv4Addr::new(127, 0, 0, 1),
                port: 16666,
                client_address: Ipv4Addr::new(127, 0, 0, 1),
            }),
            pppoe: false,
        };
        assert!(kcp.bpf_filter().unwrap().contains("udp[8:4] = 0 and udp[12:4] = 0x6fde0a14 and udp[16:2] = 9999"));
    }

    #[test]
    fn auto_adapt_discovers_shifted_rvas_and_verifies_with_lua_state_reader() {
        use crate::auto_adapt::{
            AutoAdaptOutcome, PeSection, PeSectionLayout, auto_adapt_from_reader,
        };

        let mut mem = SyntheticMemory::new();
        let base: u64 = 0x1_4000_0000;
        let seed: u32 = 0x55AA_1234;

        let layout = PeSectionLayout {
            image_size: 0x0900_0000,
            rdata: PeSection {
                va: 0x0561_9000,
                vsize: 0x0080_0000,
            },
            data: PeSection {
                va: 0x07AA_3000,
                vsize: 0x00D0_0000,
            },
        };

        // Place luaRootRva shifted by +0x24000 from historical hint (0xC90EF8) inside `.data`
        let lua_root_rva = layout.data.va + 0x00CB_4EF8;
        let wrapper_vt_rva = layout.rdata.va + 0x0024_0000;
        let rc4_vt_rva = layout.rdata.va + 0x0023_C140;
        let reg_type_rva = layout.rdata.va + 0x005E_F200;

        // Populate `.rdata` page containing rpcHandlerType anchor (21 + dispatch_rpc...getpeername...enable_compressor)
        let rdata_page_rva = reg_type_rva & !0xFFF;
        let mut rdata_page = vec![0u8; 4096 + 64];
        let anchor_off = (reg_type_rva - rdata_page_rva) as usize;
        rdata_page[anchor_off..anchor_off + 4].copy_from_slice(&21u32.to_le_bytes());
        let sig_str = b"dispatch_rpc\0\0\0\0getpeername\0\0\0\0\0enable_compressor";
        rdata_page[anchor_off + 4..anchor_off + 4 + sig_str.len()].copy_from_slice(sig_str);
        mem.put(base + rdata_page_rva, rdata_page);

        // Populate `.data` page containing luaRoot static object (vtable in .rdata + lua_State* at +8)
        let data_page_rva = lua_root_rva & !0xFFF;
        let mut data_page = vec![0u8; 4096];
        let root_off = (lua_root_rva - data_page_rva) as usize;
        data_page[root_off..root_off + 8].copy_from_slice(&(base + layout.rdata.va + 0x100).to_le_bytes());
        data_page[root_off + 8..root_off + 16].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());
        mem.put(base + data_page_rva, data_page);

        let mut lstate = vec![0u8; 64];
        lstate[32..40].copy_from_slice(&0x2_0001_0000u64.to_le_bytes());
        mem.put(0x2_0000_0000, lstate);

        let mut gstate = vec![0u8; 112];
        gstate[64..72].copy_from_slice(&0x2_0002_0000u64.to_le_bytes());
        gstate[72] = 0x45;
        gstate[96..100].copy_from_slice(&seed.to_le_bytes());
        mem.put(0x2_0001_0000, gstate);

        let mut reg = vec![0u8; 40];
        reg[8] = 5;
        reg[20..24].copy_from_slice(&4u32.to_le_bytes());
        reg[24..32].copy_from_slice(&0x2_0003_0000u64.to_le_bytes());
        mem.put(0x2_0002_0000, reg);

        let mut gv = vec![0u8; 32];
        gv[16..24].copy_from_slice(&0x2_0004_0000u64.to_le_bytes());
        gv[24] = 0x45;
        mem.put(0x2_0003_0000, gv);

        write_lua_table_single(
            &mut mem,
            0x2_0004_0000,
            0x2_0004_1000,
            0x2_0004_2000,
            seed,
            "G",
            0x2_0005_0000,
            0x45,
        );
        write_lua_table_single(
            &mut mem,
            0x2_0005_0000,
            0x2_0005_1000,
            0x2_0005_2000,
            seed,
            "net",
            0x2_0006_0000,
            0x45,
        );
        write_lua_table_single(
            &mut mem,
            0x2_0006_0000,
            0x2_0006_1000,
            0x2_0006_2000,
            seed,
            "_asio_gate_client",
            0x2_0007_0000,
            0x4c,
        );

        let mut asio = vec![0u8; 80];
        asio[8] = 12;
        asio[48..56].copy_from_slice(&32u64.to_le_bytes());
        asio[64..66].copy_from_slice(&21u16.to_le_bytes());
        asio[72..80].copy_from_slice(&0x2_0008_0000u64.to_le_bytes());
        mem.put(0x2_0007_0000, asio);

        let mut handler = vec![0u8; 32];
        handler[8..16].copy_from_slice(&0x2_0008_1000u64.to_le_bytes());
        mem.put(0x2_0008_0000, handler);

        let mut conn_impl = vec![0u8; 144];
        conn_impl[80..88].copy_from_slice(&0x2_0008_2000u64.to_le_bytes());
        mem.put(0x2_0008_1000, conn_impl);

        let mut trans = vec![0u8; 48];
        trans[16..24].copy_from_slice(&0x2_0008_3000u64.to_le_bytes());
        mem.put(0x2_0008_2000, trans);

        let mut wrapper = vec![0u8; 16];
        wrapper[0..8].copy_from_slice(&(base + wrapper_vt_rva).to_le_bytes());
        wrapper[8..16].copy_from_slice(&0x2_0008_4000u64.to_le_bytes());
        mem.put(0x2_0008_3000, wrapper);

        let expected_rc4 = Rc4State::init_from_key(b"auto-adapt-rc4-proof").unwrap();
        let mut rc4_raw = vec![0u8; 1040];
        rc4_raw[0..8].copy_from_slice(&(base + rc4_vt_rva).to_le_bytes());
        rc4_raw[8..12].copy_from_slice(&(expected_rc4.i as u32).to_le_bytes());
        rc4_raw[12..16].copy_from_slice(&(expected_rc4.j as u32).to_le_bytes());
        for (idx, &v) in expected_rc4.s.iter().enumerate() {
            rc4_raw[16 + idx * 4..20 + idx * 4].copy_from_slice(&(v as u32).to_le_bytes());
        }
        mem.put(0x2_0008_4000, rc4_raw);

        let sha = "3c3e754f7f228429fc0f105a4cb3e1702daf19c429191f030eeefdd97db3f319";
        let outcome = auto_adapt_from_reader(&mut mem, base, sha, &layout).unwrap();
        let AutoAdaptOutcome::Adapted(profile) = outcome else {
            panic!("expected AutoAdaptOutcome::Adapted, got {outcome:?}");
        };
        assert_eq!(profile.state_offsets.lua_root_rva, format!("0x{lua_root_rva:x}"));
        assert_eq!(profile.state_offsets.wrapper_vtable_rva, format!("0x{wrapper_vt_rva:x}"));
        assert_eq!(profile.state_offsets.rc4_vtable_rva, format!("0x{rc4_vt_rva:x}"));
        let rht = profile.rpc_handler_type.as_ref().expect("rpcHandlerType found");
        assert_eq!(rht.registered_rva, format!("0x{reg_type_rva:x}"));
        assert_eq!(rht.expected, 21);

        // Now verify the exact discovered profile succeeds under standard bounded LuaStateReader!
        let mut reader = LuaStateReader::new(mem, base, &profile);
        let snap = reader.snapshot_rc4().unwrap();
        assert_eq!(snap.rc4_state, expected_rc4);
    }
}
