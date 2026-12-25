//! Built-in `client-build.json` catalog and Ed25519-signed remote `decoder-profiles` resolver.
//!
//! 1:1 Rust port of `resources/tools/decoder-profiles.cjs`.

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use yysls_proto::DecoderProof;
use yysls_storage::yylogs_pack::SourceReader;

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

#[derive(Debug, Clone)]
pub enum RemoteResolveOutcome {
    Verified {
        profile: VerifiedRemoteProfile,
        from_cache: bool,
    },
    NotPublished,
    BackedOff {
        remaining: Duration,
        last_error: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProofPreset {
    pub schema_id: String,
    pub schema_preset: usize,
    pub client_build_sha256: String,
    pub game_data_sha256: Option<String>,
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

pub(crate) fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.bytes()
            .all(|b| matches!(b, b'-' | b'a'..=b'z' | b'0'..=b'9'))
}

fn verify_payload_and_signature(
    payload_str: &str,
    signature_b64: &str,
    expected_client_sha256: Option<&str>,
    resources_dir: &Path,
    public_key_pem: &str,
) -> Result<RemoteDecoderPayload> {
    if let Some(exp) = expected_client_sha256 {
        if !is_valid_sha256(exp) {
            bail!("解码配置签名无效");
        }
    }
    if payload_str.len() > 8192 {
        bail!("解码配置签名无效");
    }
    let vk = parse_ed25519_spki_pem(public_key_pem)?;
    let sig_bytes = BASE64_STD
        .decode(signature_b64.as_bytes())
        .context("解码配置签名无效")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("解码配置签名无效"))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(payload_str.as_bytes(), &sig)
        .map_err(|_| anyhow::anyhow!("解码配置签名无效"))?;

    let payload: RemoteDecoderPayload =
        serde_json::from_str(payload_str).context("解码配置 JSON 无效")?;
    let expected_descs = protocol_descriptor_digests(resources_dir)?;

    if payload.format != 1
        || !matches!(payload.decoder_abi.as_str(), "yysls-034" | "yysls-034-typed")
        || !is_valid_sha256(&payload.image_sha256)
        || !is_valid_id(&payload.id)
        || payload.descriptors.len() != 2
        || payload.descriptors[0] != expected_descs[0]
        || payload.descriptors[1] != expected_descs[1]
    {
        bail!("解码配置与客户端或协议不符");
    }
    if let Some(exp) = expected_client_sha256 {
        if payload.image_sha256 != exp {
            bail!("解码配置与客户端或协议不符");
        }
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

    Ok(payload)
}

/// Strictly verify an Ed25519-signed offline `DecoderProof` without requiring dictionary bytes.
pub fn verify_decoder_proof(
    proof: &DecoderProof,
    expected_client_sha256: Option<&str>,
    resources_dir: &Path,
    public_key_pem: &str,
) -> Result<VerifiedProofPreset> {
    let payload = verify_payload_and_signature(
        &proof.payload,
        &proof.signature,
        expected_client_sha256,
        resources_dir,
        public_key_pem,
    )?;
    Ok(VerifiedProofPreset {
        schema_id: payload.schema.id,
        schema_preset: payload.schema.count,
        client_build_sha256: payload.image_sha256,
        game_data_sha256: None,
    })
}

/// Verify and collect all Ed25519-signed remote schema presets embedded in a `CaptureDir`
/// (`manifest.json` + `battles/*/battle.json`) or raw/parsed `.yylogs` archive (`battles/*/battle.json`).
pub fn collect_verified_presets_from_reader(
    reader: &SourceReader,
    resources_dir: &Path,
) -> Vec<VerifiedProofPreset> {
    let Ok(channel) = DecoderChannelConfig::load(resources_dir) else {
        return Vec::new();
    };
    collect_verified_presets_from_reader_with_key(reader, resources_dir, &channel.public_key)
}

fn collect_verified_presets_from_reader_with_key(
    reader: &SourceReader,
    resources_dir: &Path,
    public_key_pem: &str,
) -> Vec<VerifiedProofPreset> {
    let mut results: Vec<VerifiedProofPreset> = Vec::new();
    let mut seen_results: HashSet<(String, usize, String, Option<String>)> = HashSet::new();
    let mut proof_cache: HashMap<(String, String), Option<VerifiedProofPreset>> = HashMap::new();

    let mut push_unique = |item: VerifiedProofPreset| {
        let key = (
            item.schema_id.clone(),
            item.schema_preset,
            item.client_build_sha256.clone(),
            item.game_data_sha256.clone(),
        );
        if seen_results.insert(key) {
            results.push(item);
        }
    };

    let mut manifest_client_sha: Option<String> = None;
    let mut manifest_gd_sha: Option<String> = None;

    if let Ok(Some(manifest)) = reader.read_json("manifest.json") {
        let is_local_only = manifest
            .get("schemaSource")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("local-runtime-schema"))
            || manifest
                .pointer("/propertySchemaProfile/source")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("local-runtime-schema"))
            || manifest.get("uploadEligible").and_then(|v| v.as_bool()) == Some(false);
        if is_local_only {
            return Vec::new();
        }

        manifest_client_sha = manifest
            .get("clientBuildSha256")
            .and_then(|v| v.as_str())
            .filter(|s| is_valid_sha256(s))
            .map(|s| s.to_string());
        manifest_gd_sha = manifest
            .pointer("/gameData/manifestSha256")
            .and_then(|v| v.as_str())
            .filter(|s| is_valid_sha256(s))
            .map(|s| s.to_string());

        let manifest_preset = manifest
            .get("schemaPreset")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);
        let proof_val = manifest
            .pointer("/propertySchemaProfile/decoderProof")
            .or_else(|| manifest.get("decoderProof"));
        if let Some(pv) = proof_val {
            if let Ok(proof) = serde_json::from_value::<DecoderProof>(pv.clone()) {
                let cache_key = (proof.payload.clone(), proof.signature.clone());
                let verified_opt = proof_cache
                    .entry(cache_key)
                    .or_insert_with(|| {
                        verify_decoder_proof(
                            &proof,
                            manifest_client_sha.as_deref(),
                            resources_dir,
                            public_key_pem,
                        )
                        .ok()
                    })
                    .clone();
                if let Some(mut verified) = verified_opt {
                    if manifest_preset.map_or(true, |p| p == verified.schema_preset) {
                        verified.game_data_sha256 = manifest_gd_sha.clone();
                        push_unique(verified);
                    }
                }
            }
        }
    }

    let Ok(paths) = reader.list_paths() else {
        return results;
    };

    for rel in paths {
        let is_battle_json = rel
            .strip_prefix("battles/")
            .and_then(|rest| rest.strip_suffix("/battle.json"))
            .is_some_and(|key| !key.is_empty() && !key.contains('/'));
        if !is_battle_json {
            continue;
        }
        let Ok(Some(battle)) = reader.read_json(&rel) else {
            continue;
        };
        let Some(ctx) = battle.pointer("/clock/identityContext") else {
            continue;
        };
        let Some(ctx_preset) = ctx
            .get("preset")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
        else {
            continue;
        };
        let Some(proof_val) = ctx.get("decoderProof") else {
            continue;
        };
        let Ok(proof) = serde_json::from_value::<DecoderProof>(proof_val.clone()) else {
            continue;
        };
        let cache_key = (proof.payload.clone(), proof.signature.clone());
        let verified_opt = proof_cache
            .entry(cache_key)
            .or_insert_with(|| {
                verify_decoder_proof(
                    &proof,
                    manifest_client_sha.as_deref(),
                    resources_dir,
                    public_key_pem,
                )
                .ok()
            })
            .clone();
        let Some(mut verified) = verified_opt else {
            continue;
        };
        if verified.schema_preset != ctx_preset {
            continue;
        }
        let battle_gd_sha = battle
            .pointer("/source/gameData/manifestSha256")
            .and_then(|v| v.as_str())
            .filter(|s| is_valid_sha256(s))
            .map(|s| s.to_string())
            .or_else(|| manifest_gd_sha.clone());
        verified.game_data_sha256 = battle_gd_sha;
        push_unique(verified);
    }

    results
}

/// Strictly verify an Ed25519-signed remote `DecoderEnvelope` against the local descriptors and key.
pub fn verify_decoder_envelope(
    envelope: &DecoderEnvelope,
    image_sha256: &str,
    resources_dir: &Path,
    public_key_pem: &str,
) -> Result<VerifiedRemoteProfile> {
    let payload = verify_payload_and_signature(
        &envelope.payload,
        &envelope.signature,
        Some(image_sha256),
        resources_dir,
        public_key_pem,
    )?;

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
    last_miss: Option<(String, Instant, Option<String>)>,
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

    #[cfg(test)]
    fn with_channel(
        cache_dir: PathBuf,
        resources_dir: PathBuf,
        channel: DecoderChannelConfig,
    ) -> Self {
        Self {
            cache_dir,
            resources_dir,
            channel,
            last_miss: None,
        }
    }

    fn fetch_and_verify_remote(&self, image_sha256: &str) -> Result<Option<VerifiedRemoteProfile>> {
        let url = format!("{}{}.json", self.channel.base_url, image_sha256);
        let mut builder = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none());
        if self.channel.base_url.starts_with("http://127.0.0.1:") {
            builder = builder.no_proxy();
        }
        let client = builder.build()?;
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
        Ok(Some(verified))
    }

    pub fn resolve_detailed(&mut self, image_sha256: &str) -> Result<RemoteResolveOutcome> {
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
                        if self
                            .last_miss
                            .as_ref()
                            .is_some_and(|(img, _, _)| img == image_sha256)
                        {
                            self.last_miss = None;
                        }
                        return Ok(RemoteResolveOutcome::Verified {
                            profile: verified,
                            from_cache: true,
                        });
                    }
                }
            }
        }

        let now = Instant::now();
        if let Some((ref last_img, until, ref last_err)) = self.last_miss {
            if last_img == image_sha256 {
                if now < until {
                    return Ok(RemoteResolveOutcome::BackedOff {
                        remaining: until.saturating_duration_since(now),
                        last_error: last_err.clone(),
                    });
                }
            } else {
                self.last_miss = None;
            }
        }

        match self.fetch_and_verify_remote(image_sha256) {
            Ok(Some(verified)) => {
                self.last_miss = None;
                let _ = yysls_storage::session_store::atomic_write_json(
                    &cache_file,
                    &verified.envelope,
                );
                Ok(RemoteResolveOutcome::Verified {
                    profile: verified,
                    from_cache: false,
                })
            }
            Ok(None) => {
                self.last_miss = Some((
                    image_sha256.to_string(),
                    Instant::now() + NEGATIVE_BACKOFF,
                    None,
                ));
                Ok(RemoteResolveOutcome::NotPublished)
            }
            Err(err) => {
                self.last_miss = Some((
                    image_sha256.to_string(),
                    Instant::now() + NEGATIVE_BACKOFF,
                    Some(err.to_string()),
                ));
                Err(err)
            }
        }
    }

    pub fn resolve(&mut self, image_sha256: &str) -> Result<Option<VerifiedRemoteProfile>> {
        match self.resolve_detailed(image_sha256)? {
            RemoteResolveOutcome::Verified { profile, .. } => Ok(Some(profile)),
            RemoteResolveOutcome::NotPublished | RemoteResolveOutcome::BackedOff { .. } => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};
    use yysls_storage::yylogs_pack::{UploadFormatLimits, YylogsPackageBuilder};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "yysls_dp_test_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_test_keypair(seed_byte: u8) -> (SigningKey, String) {
        let signing = SigningKey::from_bytes(&[seed_byte; 32]);
        let pub_bytes = signing.verifying_key().to_bytes();
        let mut spki_der = ED25519_SPKI_PREFIX.to_vec();
        spki_der.extend_from_slice(&pub_bytes);
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            BASE64_STD.encode(&spki_der)
        );
        (signing, pem)
    }

    fn make_signed_envelope(
        signing: &SigningKey,
        resources_dir: &Path,
        image_sha: &str,
        schema_id: &str,
        schema_count: usize,
        descriptors_override: Option<[String; 2]>,
    ) -> (DecoderEnvelope, DecoderProof, Vec<u8>) {
        let descs = descriptors_override
            .unwrap_or_else(|| protocol_descriptor_digests(resources_dir).unwrap());
        let dict_raw = br#"{"rows":[{"index":0,"name":""},{"index":1,"name":"ABR_AVOID_PROB"}]}"#.to_vec();
        let dict_sha = hex::encode(Sha256::digest(&dict_raw));
        let payload_str = json!({
            "format": 1,
            "decoderABI": "yysls-034-typed",
            "id": "cn-test-build-20261225",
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
                "id": schema_id,
                "count": schema_count,
                "sha256": dict_sha
            }
        })
        .to_string();
        let sig_b64 = BASE64_STD.encode(signing.sign(payload_str.as_bytes()).to_bytes());
        let env = DecoderEnvelope {
            payload: payload_str.clone(),
            signature: sig_b64.clone(),
            dictionary: Some(BASE64_STD.encode(&dict_raw)),
        };
        let proof = DecoderProof {
            payload: payload_str,
            signature: sig_b64,
        };
        (env, proof, dict_raw)
    }

    #[test]
    fn verify_decoder_proof_accepts_valid_and_rejects_tampered() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let (signing, pem) = make_test_keypair(11);
        let image_sha = "a".repeat(64);
        let (_, proof, _) = make_signed_envelope(
            &signing,
            &res_dir,
            &image_sha,
            "cn-test-schema-10612",
            10612,
            None,
        );

        let verified = verify_decoder_proof(&proof, Some(&image_sha), &res_dir, &pem).unwrap();
        assert_eq!(verified.schema_id, "cn-test-schema-10612");
        assert_eq!(verified.schema_preset, 10612);
        assert_eq!(verified.client_build_sha256, image_sha);
        assert_eq!(verified.game_data_sha256, None);

        // Also accepts when expected_client_sha256 is None (raw .yylogs archive without manifest)
        let verified_any = verify_decoder_proof(&proof, None, &res_dir, &pem).unwrap();
        assert_eq!(verified_any.schema_preset, 10612);

        // Wrong expected client sha256 fails
        let other_sha = "c".repeat(64);
        assert!(verify_decoder_proof(&proof, Some(&other_sha), &res_dir, &pem).is_err());

        // Tampered payload fails Ed25519 verification
        let mut tampered_payload = proof.clone();
        tampered_payload.payload.push(' ');
        assert!(verify_decoder_proof(&tampered_payload, None, &res_dir, &pem).is_err());

        // Wrong public key fails
        let (_, wrong_pem) = make_test_keypair(22);
        assert!(verify_decoder_proof(&proof, None, &res_dir, &wrong_pem).is_err());

        // Signed payload with mismatched protocol descriptor digests fails
        let (_, bad_desc_proof, _) = make_signed_envelope(
            &signing,
            &res_dir,
            &image_sha,
            "cn-bad-desc",
            10612,
            Some(["0".repeat(64), "1".repeat(64)]),
        );
        assert!(verify_decoder_proof(&bad_desc_proof, None, &res_dir, &pem).is_err());
    }

    #[test]
    fn collect_verified_presets_handles_capture_dir_and_raw_yylogs() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let (signing, pem) = make_test_keypair(33);
        let client_sha = "d".repeat(64);
        let gd_sha = "e".repeat(64);
        let (_, valid_proof, _) = make_signed_envelope(
            &signing,
            &res_dir,
            &client_sha,
            "cn-remote-10612",
            10612,
            None,
        );
        let mut bad_sig_proof = valid_proof.clone();
        bad_sig_proof.signature = BASE64_STD.encode([0u8; 64]);

        // 1. CaptureDir with manifest.json + valid battle + mismatched preset battle + tampered battle
        let tmp = unique_temp_dir("collect");
        let cap_dir = tmp.join("capture");
        fs::create_dir_all(cap_dir.join("battles/b1")).unwrap();
        fs::create_dir_all(cap_dir.join("battles/b2")).unwrap();
        fs::create_dir_all(cap_dir.join("battles/b3")).unwrap();

        fs::write(
            cap_dir.join("manifest.json"),
            serde_json::to_vec(&json!({
                "schemaVersion": 1,
                "clientBuildSha256": client_sha,
                "gameData": { "manifestSha256": gd_sha },
                "schemaPreset": 10612,
                "schemaSource": "remote-signed",
                "uploadEligible": true,
                "propertySchemaProfile": {
                    "id": "cn-remote-10612",
                    "preset": 10612,
                    "source": "remote-signed",
                    "decoderProof": valid_proof,
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let battle_valid = json!({
            "id": "b1",
            "source": { "gameData": { "manifestSha256": gd_sha } },
            "clock": {
                "identityContext": {
                    "preset": 10612,
                    "decoderProof": valid_proof,
                }
            }
        });
        let battle_wrong_preset = json!({
            "id": "b2",
            "source": { "gameData": { "manifestSha256": gd_sha } },
            "clock": {
                "identityContext": {
                    "preset": 10999,
                    "decoderProof": valid_proof,
                }
            }
        });
        let battle_tampered = json!({
            "id": "b3",
            "source": { "gameData": { "manifestSha256": gd_sha } },
            "clock": {
                "identityContext": {
                    "preset": 10612,
                    "decoderProof": bad_sig_proof,
                }
            }
        });
        fs::write(
            cap_dir.join("battles/b1/battle.json"),
            serde_json::to_vec(&battle_valid).unwrap(),
        )
        .unwrap();
        fs::write(
            cap_dir.join("battles/b2/battle.json"),
            serde_json::to_vec(&battle_wrong_preset).unwrap(),
        )
        .unwrap();
        fs::write(
            cap_dir.join("battles/b3/battle.json"),
            serde_json::to_vec(&battle_tampered).unwrap(),
        )
        .unwrap();

        let dir_reader = SourceReader::open(&cap_dir, false, UploadFormatLimits::default()).unwrap();
        let found_dir = collect_verified_presets_from_reader_with_key(&dir_reader, &res_dir, &pem);
        assert_eq!(found_dir.len(), 1);
        assert_eq!(found_dir[0].schema_id, "cn-remote-10612");
        assert_eq!(found_dir[0].schema_preset, 10612);
        assert_eq!(found_dir[0].client_build_sha256, client_sha);
        assert_eq!(found_dir[0].game_data_sha256.as_deref(), Some(gd_sha.as_str()));

        // Local-only manifest is rejected completely
        fs::write(
            cap_dir.join("manifest.json"),
            serde_json::to_vec(&json!({
                "schemaVersion": 1,
                "schemaSource": "local-runtime-schema",
                "uploadEligible": false,
                "propertySchemaProfile": { "decoderProof": valid_proof }
            }))
            .unwrap(),
        )
        .unwrap();
        let found_local = collect_verified_presets_from_reader_with_key(&dir_reader, &res_dir, &pem);
        assert!(found_local.is_empty());

        // 2. Raw .yylogs archive (no manifest.json at all — verifies solely from battles/*/battle.json)
        let pkg_path = tmp.join("session.yylogs");
        let mut builder = YylogsPackageBuilder::create(
            &pkg_path,
            None,
            None,
            UploadFormatLimits::default(),
        )
        .unwrap();
        builder
            .write_member("battles/index.jsonl", |w| w.write_line(r#"{"id":"b1","path":"battles/b1/battle.json"}"#))
            .unwrap();
        builder
            .write_member("battles/b1/battle.json", |w| {
                w.write_bytes(&serde_json::to_vec(&battle_valid).unwrap())
            })
            .unwrap();
        builder
            .write_member("battles/b2/battle.json", |w| {
                w.write_bytes(&serde_json::to_vec(&battle_wrong_preset).unwrap())
            })
            .unwrap();
        builder
            .write_member("battles/b3/battle.json", |w| {
                w.write_bytes(&serde_json::to_vec(&battle_tampered).unwrap())
            })
            .unwrap();
        builder.finish(Vec::new()).unwrap();

        let pkg_reader = SourceReader::open(&pkg_path, false, UploadFormatLimits::default()).unwrap();
        let found_pkg = collect_verified_presets_from_reader_with_key(&pkg_reader, &res_dir, &pem);
        assert_eq!(found_pkg.len(), 1);
        assert_eq!(found_pkg[0].schema_preset, 10612);
        assert_eq!(found_pkg[0].game_data_sha256.as_deref(), Some(gd_sha.as_str()));

        // Also exercise the public `collect_verified_presets_from_reader` using a temp resources_dir
        // with our test public key in `config/decoder-channel.json`.
        let temp_res = tmp.join("resources");
        fs::create_dir_all(temp_res.join("config")).unwrap();
        fs::create_dir_all(temp_res.join("evidence/p0/runtime-rpc-analysis")).unwrap();
        fs::copy(
            res_dir.join("evidence/p0/runtime-rpc-analysis/common.proto.descriptor.bin"),
            temp_res.join("evidence/p0/runtime-rpc-analysis/common.proto.descriptor.bin"),
        )
        .unwrap();
        fs::copy(
            res_dir.join("evidence/p0/runtime-rpc-analysis/client_gate.proto.descriptor.bin"),
            temp_res.join("evidence/p0/runtime-rpc-analysis/client_gate.proto.descriptor.bin"),
        )
        .unwrap();
        fs::write(
            temp_res.join("config/decoder-channel.json"),
            serde_json::to_vec(&json!({
                "schemaVersion": 1,
                "baseUrl": "https://example.invalid/api/decoder-profiles/",
                "publicKey": pem,
            }))
            .unwrap(),
        )
        .unwrap();
        let found_pub = collect_verified_presets_from_reader(&pkg_reader, &temp_res);
        assert_eq!(found_pub, found_pkg);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_detailed_transitions_not_published_backed_off_error_and_verified() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let tmp = unique_temp_dir("resolver");
        let (signing, pem) = make_test_keypair(44);
        let sha_a = "1".repeat(64);
        let sha_b = "2".repeat(64);
        let (env_a, _, dict_a) = make_signed_envelope(
            &signing,
            &res_dir,
            &sha_a,
            "cn-remote-test-10612",
            10612,
            None,
        );
        let env_a_json = serde_json::to_vec(&env_a).unwrap();

        // Scripted HTTP responses served over localhost:
        // 1) 404 Not Found (for sha_a)
        // 2) 503 Service Unavailable (for sha_b — resets backoff because sha changed!)
        // 3) 200 OK with valid signed DecoderEnvelope (for sha_a after backoff expires)
        let responses: Arc<Mutex<Vec<(u16, Vec<u8>)>>> = Arc::new(Mutex::new(vec![
            (404, b"not found".to_vec()),
            (503, b"unavailable".to_vec()),
            (200, env_a_json),
        ]));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_responses = Arc::clone(&responses);
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let mut req = Vec::with_capacity(512);
                let mut chunk = [0u8; 512];
                while req.len() < 8192 {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req.extend_from_slice(&chunk[..n]);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let (status, body) = server_responses.lock().unwrap().remove(0);
                let reason = match status {
                    200 => "OK",
                    404 => "Not Found",
                    _ => "Service Unavailable",
                };
                let header = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
                stream.flush().unwrap();
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let mut drain = [0u8; 64];
                while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
            }
        });

        let channel = DecoderChannelConfig {
            schema_version: 1,
            base_url: format!("http://127.0.0.1:{}/", addr.port()),
            public_key: pem,
        };
        let mut resolver =
            ProfileResolver::with_channel(tmp.join("decoder-profiles"), res_dir, channel);

        // 1. 404 -> NotPublished
        let out1 = resolver.resolve_detailed(&sha_a).unwrap();
        assert!(matches!(out1, RemoteResolveOutcome::NotPublished));

        // 2. Immediate retry for same sha_a -> BackedOff { last_error: None }
        let out2 = resolver.resolve_detailed(&sha_a).unwrap();
        match out2 {
            RemoteResolveOutcome::BackedOff {
                remaining,
                last_error,
            } => {
                assert!(remaining > Duration::ZERO);
                assert!(last_error.is_none());
            }
            other => panic!("expected BackedOff, got {other:?}"),
        }

        // 3. Different sha_b resets backoff immediately -> hits server -> HTTP 503 -> Err
        let err_b = resolver.resolve_detailed(&sha_b).unwrap_err();
        assert!(err_b.to_string().contains("503"));

        // 4. Retry sha_b -> BackedOff with Some(last_error) containing "503"
        let out_b2 = resolver.resolve_detailed(&sha_b).unwrap();
        match out_b2 {
            RemoteResolveOutcome::BackedOff { last_error, .. } => {
                assert!(last_error.as_deref().is_some_and(|e| e.contains("503")));
            }
            other => panic!("expected BackedOff with error, got {other:?}"),
        }

        // 5. Switch back to sha_a -> resets sha_b backoff -> hits server -> 200 OK Verified(from_cache: false)
        let out3 = resolver.resolve_detailed(&sha_a).unwrap();
        match out3 {
            RemoteResolveOutcome::Verified {
                profile,
                from_cache,
            } => {
                assert!(!from_cache);
                assert_eq!(profile.schema.count, 10612);
                assert_eq!(profile.dictionary_bytes, dict_a);
            }
            other => panic!("expected Verified(from_cache=false), got {other:?}"),
        }

        // 6. Subsequent call hits on-disk Ed25519-verified cache (no 4th HTTP request!)
        let out4 = resolver.resolve_detailed(&sha_a).unwrap();
        match out4 {
            RemoteResolveOutcome::Verified {
                profile,
                from_cache,
            } => {
                assert!(from_cache);
                assert_eq!(profile.schema.count, 10612);
            }
            other => panic!("expected Verified(from_cache=true), got {other:?}"),
        }

        server.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_detailed_succeeds_when_cache_dir_is_unwritable() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let tmp = unique_temp_dir("unwritable_cache");
        // Occupy `cache_dir` with a regular file so `atomic_write_json` fails with an I/O error.
        let blocked_cache_dir = tmp.join("cache-dir-blocked-by-file");
        fs::write(&blocked_cache_dir, b"not a directory").unwrap();

        let (signing, pem) = make_test_keypair(55);
        let sha = "f".repeat(64);
        let (env, _, dict) = make_signed_envelope(
            &signing,
            &res_dir,
            &sha,
            "cn-remote-unwritable-10612",
            10612,
            None,
        );
        let env_json = serde_json::to_vec(&env).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let mut req = Vec::with_capacity(512);
            let mut chunk = [0u8; 512];
            while req.len() < 8192 {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req.extend_from_slice(&chunk[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                env_json.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&env_json).unwrap();
            stream.flush().unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
        });

        let channel = DecoderChannelConfig {
            schema_version: 1,
            base_url: format!("http://127.0.0.1:{}/", addr.port()),
            public_key: pem,
        };
        let mut resolver = ProfileResolver::with_channel(blocked_cache_dir.clone(), res_dir, channel);

        let out = resolver
            .resolve_detailed(&sha)
            .expect("cache write failure must not discard verified remote profile");
        match out {
            RemoteResolveOutcome::Verified {
                profile,
                from_cache,
            } => {
                assert!(!from_cache);
                assert_eq!(profile.schema.count, 10612);
                assert_eq!(profile.dictionary_bytes, dict);
            }
            other => panic!("expected Verified(from_cache=false), got {other:?}"),
        }
        assert!(
            !blocked_cache_dir.join(format!("{sha}.json")).exists(),
            "cache file should not exist when cache_dir is blocked by a file"
        );

        server.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }
}
