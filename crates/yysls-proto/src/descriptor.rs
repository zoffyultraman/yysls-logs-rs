//! Dynamic `proto2` descriptor loader (`common.proto.descriptor.bin` + `client_gate.proto.descriptor.bin`)
//! via `prost-reflect`, including strict recursive `IsInitialized()` checks required for RC4 alignment.

use anyhow::{Context, Result, bail};
use prost_reflect::prost::Message;
use prost_reflect::prost_types::FileDescriptorProto;
use prost_reflect::{Cardinality, DescriptorPool, DynamicMessage, MessageDescriptor, ReflectMessage, Value};
use std::collections::BTreeSet;
use std::path::Path;

pub struct GateClientSchema {
    methods: Vec<MessageDescriptor>,
    method_names: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RpcVerificationResult {
    pub valid: bool,
    pub checked_records: usize,
    pub distinct_methods: usize,
    pub records_with_known_fields: usize,
    pub error: Option<String>,
}

impl GateClientSchema {
    pub fn load_from_resources(resources_dir: &Path) -> Result<Self> {
        let base = resources_dir.join("evidence/p0/runtime-rpc-analysis");
        let common_bytes = std::fs::read(base.join("common.proto.descriptor.bin"))
            .context("failed to read common.proto.descriptor.bin")?;
        let gate_bytes = std::fs::read(base.join("client_gate.proto.descriptor.bin"))
            .context("failed to read client_gate.proto.descriptor.bin")?;
        Self::from_descriptor_bytes(&common_bytes, &gate_bytes)
    }

    pub fn from_descriptor_bytes(common_bytes: &[u8], gate_bytes: &[u8]) -> Result<Self> {
        let mut pool = DescriptorPool::new();
        let common_fd = FileDescriptorProto::decode(common_bytes)
            .context("failed to decode common.proto FileDescriptorProto")?;
        pool.add_file_descriptor_proto(common_fd)
            .context("failed to register common.proto in DescriptorPool")?;
        let gate_fd = FileDescriptorProto::decode(gate_bytes)
            .context("failed to decode client_gate.proto FileDescriptorProto")?;
        pool.add_file_descriptor_proto(gate_fd)
            .context("failed to register client_gate.proto in DescriptorPool")?;

        let service = pool
            .get_service_by_name("mobile.server.lua.IGateClient")
            .context("missing service mobile.server.lua.IGateClient")?;

        let mut methods = Vec::new();
        let mut method_names = Vec::new();
        for m in service.methods() {
            method_names.push(m.name().to_string());
            methods.push(m.input());
        }

        if methods.is_empty() {
            bail!("IGateClient service has zero methods");
        }

        Ok(Self {
            methods,
            method_names,
        })
    }

    pub fn method_count(&self) -> usize {
        self.methods.len()
    }

    pub fn method_name(&self, idx: u16) -> Option<&str> {
        self.method_names.get(idx as usize).map(|s| s.as_str())
    }

    pub fn method_descriptor(&self, idx: u16) -> Option<&MessageDescriptor> {
        self.methods.get(idx as usize)
    }

    /// Decode a complete RPC body (`u16LE methodIndex + protobuf payload`) and enforce
    /// `proto2` required field presence (`is_initialized`).
    pub fn decode_rpc_body(&self, body: &[u8]) -> Result<(u16, DynamicMessage)> {
        if body.len() < 2 {
            bail!("short RPC body ({} bytes)", body.len());
        }
        let mi = u16::from_le_bytes([body[0], body[1]]);
        let Some(desc) = self.methods.get(mi as usize) else {
            bail!("unknown server method index {mi} (count={})", self.methods.len());
        };
        let msg = DynamicMessage::decode(desc.clone(), &body[2..])?;
        if !is_initialized(&msg, 0) {
            bail!("missing required proto2 fields in method {mi} ({})", desc.name());
        }
        Ok((mi, msg))
    }

    /// Strict descriptor validation matching `resources/tools/verify-rpc-bodies-offline.py`.
    pub fn verify_rpc_bodies(&self, bodies: &[&[u8]], min_records: usize) -> RpcVerificationResult {
        let mut methods = BTreeSet::new();
        let mut nonempty = 0usize;
        let mut checked = 0usize;

        for body in bodies {
            match self.decode_rpc_body(body) {
                Ok((mi, msg)) => {
                    if msg.fields().next().is_some() {
                        nonempty += 1;
                    }
                    methods.insert(mi);
                    checked += 1;
                }
                Err(e) => {
                    return RpcVerificationResult {
                        valid: false,
                        checked_records: checked,
                        distinct_methods: methods.len(),
                        records_with_known_fields: nonempty,
                        error: Some(e.to_string()),
                    };
                }
            }
        }

        let valid = checked >= min_records && methods.len() >= 2 && nonempty >= 3;
        RpcVerificationResult {
            valid,
            checked_records: checked,
            distinct_methods: methods.len(),
            records_with_known_fields: nonempty,
            error: None,
        }
    }
}

/// Exact recursive `proto2` `IsInitialized()` check over a `DynamicMessage`.
pub fn is_initialized(msg: &DynamicMessage, depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    for field in msg.descriptor().fields() {
        if field.cardinality() == Cardinality::Required && !msg.has_field(&field) {
            return false;
        }
    }
    for (_, val) in msg.fields() {
        match val {
            Value::Message(sub) => {
                if !is_initialized(sub, depth + 1) {
                    return false;
                }
            }
            Value::List(items) => {
                for item in items {
                    if let Value::Message(sub) = item {
                        if !is_initialized(sub, depth + 1) {
                            return false;
                        }
                    }
                }
            }
            Value::Map(map) => {
                for v in map.values() {
                    if let Value::Message(sub) = v {
                        if !is_initialized(sub, depth + 1) {
                            return false;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    true
}
