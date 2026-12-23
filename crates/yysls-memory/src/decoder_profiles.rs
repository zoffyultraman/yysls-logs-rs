//! Built-in `client-build.json` catalog and Ed25519-signed remote `decoder-profiles` resolver.
//!
//! 1:1 Rust port of `resources/tools/decoder-profiles.cjs`.

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_REMOTE_PROFILE_BYTES: usize = 3 * 1024 * 1024;
const NEGATIVE_BACKOFF: Duration = Duration::from_secs(5 * 60);

/// ASN.1 SubjectPublicKeyInfo (SPKI) prefix for a 32-byte Ed25519 public key (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateOffsets {
    #[serde(rename = "luaRootRva")]
    pub lua_root_rva: String,
    #[serde(rename = "wrapperVtableRva")]
    pub wrapper_vtable_rva: String,
    #[serde(rename = "rc4VtableRva")]
    pub rc4_vtable_rva: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcHandlerTypeSpec {
    #[serde(rename = "registeredRva")]
    pub registered_rva: String,
    pub expected: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeGuardSpec {
    pub rva: String,
    pub bytes: String,
    #[serde(default)]
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientBuildProfile {
    pub id: String,
    #[serde(rename = "imageSha256")]
    pub image_sha256: String,
    #[serde(rename = "stateOffsets")]
    pub state_offsets: StateOffsets,
    #[serde(rename = "rpcHandlerType", default)]
    pub rpc_handler_type: Option<RpcHandlerTypeSpec>,
    #[serde(rename = "codeGuards", default)]
    pub code_guards: Vec<CodeGuardSpec>,
}

#[derive(Debug, Clone, Deserialize)]
struct ClientBuildCatalogFile {
    pub id: String,
    #[serde(rename = "imageSha256")]
    pub image_sha256: String,
    #[serde(rename = "stateOffsets")]
    pub state_offsets: StateOffsets,
    #[serde(rename = "rpcHandlerType", default)]
    pub rpc_handler_type: Option<RpcHandlerTypeSpec>,
    #[serde(rename = "codeGuards", default)]
    pub code_guards: Vec<CodeGuardSpec>,
    #[serde(default)]
    pub profiles: Vec<ClientBuildProfile>,
}

#[derive(Debug, Clone)]
pub struct ClientBuildCatalog {
    pub profiles_by_sha256: BTreeMap<String, ClientBuildProfile>,
    pub labels: BTreeMap<String, String>,
}

impl ClientBuildCatalog {
    pub fn load(resources_dir: &Path) -> Result<Self> {
        let raw = fs::read(resources_dir.join("config/client-build.json"))
            .context("failed to read config/client-build.json")?;
        let parsed: ClientBuildCatalogFile = serde_json::from_slice(&raw)?;
        let mut profiles_by_sha256 = BTreeMap::new();
        let primary = ClientBuildProfile {
            id: parsed.id,
            image_sha256: parsed.image_sha256.clone(),
            state_offsets: parsed.state_offsets,
            rpc_handler_type: parsed.rpc_handler_type,
            code_guards: parsed.code_guards,
        };
        profiles_by_sha256.insert(primary.image_sha256.clone(), primary);
        for p in parsed.profiles {
            profiles_by_sha256.insert(p.image_sha256.clone(), p);
        }

        let labels: BTreeMap<String, String> = fs::read(resources_dir.join("config/client-build-labels.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();

        Ok(Self {
            profiles_by_sha256,
            labels,
        })
    }

    pub fn get(&self, image_sha256: &str) -> Option<&ClientBuildProfile> {
        self.profiles_by_sha256.get(image_sha256)
    }

    pub fn label(&self, image_sha256: &str) -> Option<&str> {
        self.labels.get(image_sha256).map(|s| s.as_str())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DecoderChannelConfig {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "baseUrl")]
    pub base_url: String,
    #[serde(rename = "publicKey")]
    pub public_key: String,
}

impl DecoderChannelConfig {
    pub fn load(resources_dir: &Path) -> Result<Self> {
        let raw = fs::read(resources_dir.join("config/decoder-channel.json"))
            .context("failed to read config/decoder-channel.json")?;
        Ok(serde_json::from_slice(&raw)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoderEnvelope {
    pub payload: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dictionary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteSchemaRef {
    pub id: String,
    pub count: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDecoderPayload {
    pub format: u32,
    #[serde(rename = "decoderABI")]
    pub decoder_abi: String,
    pub id: String,
    #[serde(rename = "imageSha256")]
    pub image_sha256: String,
    pub descriptors: Vec<String>,
    #[serde(rename = "stateOffsets")]
    pub state_offsets: StateOffsets,
    #[serde(rename = "rpcHandlerType", default)]
    pub rpc_handler_type: Option<RpcHandlerTypeSpec>,
    #[serde(rename = "codeGuards", default)]
    pub code_guards: Vec<CodeGuardSpec>,
    pub schema: RemoteSchemaRef,
}

#[derive(Debug, Clone)]
pub struct VerifiedRemoteProfile {
    pub profile: ClientBuildProfile,
    pub schema: RemoteSchemaRef,
    pub dictionary_bytes: Vec<u8>,
    pub envelope: DecoderEnvelope,
}

pub fn parse_hex_rva(s: &str) -> Result<u64> {
    let Some(hex_part) = s.strip_prefix("0x") else {
        bail!("invalid RVA (expected 0x prefix): {s}");
    };
    if hex_part.is_empty()
        || hex_part.len() > 8
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("invalid hex RVA format: {s}");
    }
    let val = u64::from_str_radix(hex_part, 16)?;
    if val < 4096 {
        bail!("RVA below 4096 rejected: {s}");
    }
    Ok(val)
}

pub fn parse_ed25519_spki_pem(pem: &str) -> Result<VerifyingKey> {
    let b64: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let der = BASE64_STD
        .decode(b64.as_bytes())
        .context("invalid base64 in Ed25519 PEM")?;
    if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
        bail!("unexpected Ed25519 SPKI DER layout (len={})", der.len());
    }
    let key_bytes: [u8; 32] = der[12..44].try_into().unwrap();
    VerifyingKey::from_bytes(&key_bytes).context("invalid Ed25519 public key bytes")
}

pub fn protocol_descriptor_digests(resources_dir: &Path) -> Result<[String; 2]> {
    let base = resources_dir.join("evidence/p0/runtime-rpc-analysis");
    let common = fs::read(base.join("common.proto.descriptor.bin"))?;
    let gate = fs::read(base.join("client_gate.proto.descriptor.bin"))?;
    Ok([
        hex::encode(Sha256::digest(&common)),
        hex::encode(Sha256::digest(&gate)),
    ])
}

fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.bytes()
            .all(|b| matches!(b, b'-' | b'a'..=b'z' | b'0'..=b'9'))
}

/// Strictly verify an Ed25519-signed remote `DecoderEnvelope` against the local descriptors and key.
pub fn verify_decoder_envelope(
    envelope: &DecoderEnvelope,
    image_sha256: &str,
    resources_dir: &Path,
    public_key_pem: &str,
) -> Result<VerifiedRemoteProfile> {
    if !is_valid_sha256(image_sha256) || envelope.payload.len() > 8192 {
        bail!("解码配置签名无效");
    }
    let vk = parse_ed25519_spki_pem(public_key_pem)?;
    let sig_bytes = BASE64_STD
        .decode(envelope.signature.as_bytes())
        .context("解码配置签名无效")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("解码配置签名无效"))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(envelope.payload.as_bytes(), &sig)
        .map_err(|_| anyhow::anyhow!("解码配置签名无效"))?;

    let payload: RemoteDecoderPayload =
        serde_json::from_str(&envelope.payload).context("解码配置 JSON 无效")?;
    let expected_descs = protocol_descriptor_digests(resources_dir)?;

    if payload.format != 1
        || !matches!(payload.decoder_abi.as_str(), "yysls-034" | "yysls-034-typed")
        || payload.image_sha256 != image_sha256
        || !is_valid_id(&payload.id)
        || payload.descriptors.len() != 2
        || payload.descriptors[0] != expected_descs[0]
        || payload.descriptors[1] != expected_descs[1]
    {
        bail!("解码配置与客户端或协议不符");
    }

    if payload.decoder_abi == "yysls-034-typed" {
        let Some(ref rht) = payload.rpc_handler_type else {
            bail!("无效的连接对象类型配置");
        };
        if rht.expected == 0 {
            bail!("无效的连接对象类型配置");
        }
        parse_hex_rva(&rht.registered_rva).context("无效的连接对象类型配置")?;
    } else if payload.rpc_handler_type.is_some() {
        bail!("连接对象类型需要新版读取器");
    }

    parse_hex_rva(&payload.state_offsets.lua_root_rva).context("解码位置无效")?;
    parse_hex_rva(&payload.state_offsets.wrapper_vtable_rva).context("解码位置无效")?;
    parse_hex_rva(&payload.state_offsets.rc4_vtable_rva).context("解码位置无效")?;

    if !is_valid_sha256(&payload.schema.sha256)
        || payload.schema.count == 0
        || payload.schema.count > 100_000
        || !is_valid_id(&payload.schema.id)
    {
        bail!("字段字典配置无效");
    }

    // Check if schema dictionary already exists locally or is supplied inline in the envelope
    let sp_raw = fs::read(resources_dir.join("config/schema-profiles.json"))?;
    let sp_val: serde_json::Value = serde_json::from_slice(&sp_raw)?;
    let local = sp_val
        .pointer(&format!("/profiles/{}", payload.schema.id))
        .cloned();

    let dictionary_bytes = if let Some(loc) = local {
        let loc_count = loc.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let loc_sha = loc.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
        let loc_file = loc.get("file").and_then(|v| v.as_str()).unwrap_or("");
        if loc_count != payload.schema.count || loc_sha != payload.schema.sha256 || loc_file.is_empty() {
            bail!("字段字典不匹配");
        }
        fs::read(resources_dir.join(loc_file))?
    } else if let Some(ref b64) = envelope.dictionary {
        if b64.len() > MAX_REMOTE_PROFILE_BYTES {
            bail!("字段字典过大");
        }
        BASE64_STD.decode(b64.as_bytes()).context("字段字典解码失败")?
    } else {
        bail!("字段字典不匹配");
    };

    let dict_sha = hex::encode(Sha256::digest(&dictionary_bytes));
    if dict_sha != payload.schema.sha256 {
        bail!("字段字典哈希不匹配");
    }

    let profile = ClientBuildProfile {
        id: payload.id,
        image_sha256: payload.image_sha256,
        state_offsets: payload.state_offsets,
        rpc_handler_type: payload.rpc_handler_type,
        code_guards: payload.code_guards,
    };

    Ok(VerifiedRemoteProfile {
        profile,
        schema: payload.schema,
        dictionary_bytes,
        envelope: envelope.clone(),
    })
}

/// Caching remote `decoder-profiles` fetcher with Ed25519 signature verification on every load.
pub struct ProfileResolver {
    cache_dir: PathBuf,
    resources_dir: PathBuf,
    channel: DecoderChannelConfig,
    last_miss: Option<(String, Instant)>,
}

impl ProfileResolver {
    pub fn new(data_dir: &Path, resources_dir: &Path) -> Result<Self> {
        let channel = DecoderChannelConfig::load(resources_dir)?;
        Ok(Self {
            cache_dir: data_dir.join("decoder-profiles"),
            resources_dir: resources_dir.to_path_buf(),
            channel,
            last_miss: None,
        })
    }

    pub fn resolve(&mut self, image_sha256: &str) -> Result<Option<VerifiedRemoteProfile>> {
        if !is_valid_sha256(image_sha256) {
            bail!("客户端指纹无效");
        }
        let cache_file = self.cache_dir.join(format!("{image_sha256}.json"));
        if cache_file.is_file() {
            if let Ok(raw) = fs::read(&cache_file) {
                if let Ok(env) = serde_json::from_slice::<DecoderEnvelope>(&raw) {
                    if let Ok(verified) = verify_decoder_envelope(
                        &env,
                        image_sha256,
                        &self.resources_dir,
                        &self.channel.public_key,
                    ) {
                        return Ok(Some(verified));
                    }
                }
            }
        }

        if let Some((ref last_img, until)) = self.last_miss {
            if last_img == image_sha256 && Instant::now() < until {
                return Ok(None);
            }
        }
        self.last_miss = Some((image_sha256.to_string(), Instant::now() + NEGATIVE_BACKOFF));

        let url = format!("{}{}.json", self.channel.base_url, image_sha256);
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let resp = client.get(&url).send()?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            bail!("配置服务 HTTP {}", resp.status().as_u16());
        }
        let mut buf = Vec::new();
        resp.take((MAX_REMOTE_PROFILE_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_REMOTE_PROFILE_BYTES {
            bail!("解码配置过大");
        }
        let env: DecoderEnvelope = serde_json::from_slice(&buf)?;
        let verified = verify_decoder_envelope(
            &env,
            image_sha256,
            &self.resources_dir,
            &self.channel.public_key,
        )?;

        yysls_storage::session_store::atomic_write_json(&cache_file, &env)?;
        Ok(Some(verified))
    }
}
