// SPDX-License-Identifier: Apache-2.0
//! Runtime host dispatch validator enforcing opcode validity, non-null receiver handles,
//! `[SecureContext]`, static Vuro capability `effect(...)` masks, exposure, and arity.

use std::{collections::BTreeMap, fmt};
use vuro_open_idls::crypto::ct_eq;
use crate::ir::{effect_names, MemberOpKind, OpcodeEntry, WebAbiIr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchEntry {
    pub opcode: u32, pub domain_id: u16, pub domain: String, pub iface: String,
    pub member: String, pub symbol: String, pub kind: MemberOpKind, pub self_handle: bool,
    pub min_args: u16, pub max_args: u16, pub variadic: bool, pub required_effect_mask: u32,
    pub secure_context_required: bool, pub exposed: Vec<String>, pub sig_fnv1a: u64,
}

impl From<&OpcodeEntry> for DispatchEntry {
    fn from(o: &OpcodeEntry) -> Self {
        Self {
            opcode: o.opcode, domain_id: o.domain_id, domain: o.domain.clone(), iface: o.iface.clone(),
            member: o.member.clone(), symbol: o.symbol.clone(), kind: o.kind, self_handle: o.self_handle,
            min_args: o.min_args, max_args: o.max_args, variadic: o.variadic,
            required_effect_mask: o.effect_mask, secure_context_required: o.secure_context,
            exposed: o.exposed.clone(), sig_fnv1a: o.sig_fnv1a,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerContext { pub granted_effect_mask: u32, pub is_secure_context: bool, pub exposure: Option<String> }
impl CallerContext {
    pub fn window(granted_effect_mask: u32, is_secure_context: bool) -> Self { Self { granted_effect_mask, is_secure_context, exposure: Some("Window".into()) } }
    pub fn worker(granted_effect_mask: u32, is_secure_context: bool) -> Self { Self { granted_effect_mask, is_secure_context, exposure: Some("Worker".into()) } }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    UnknownOpcode { opcode: u32 },
    DuplicateOpcode { opcode: u32 },
    InvalidSelfHandle { opcode: u32, target: String },
    SecureContextRequired { opcode: u32, target: String },
    MissingEffect { opcode: u32, target: String, required: u32, granted: u32, missing: u32 },
    ExposureDenied { opcode: u32, target: String, caller: String, allowed: Vec<String> },
    ArityMismatch { opcode: u32, target: String, got: u16, min: u16, max: u16, variadic: bool },
    AbiFingerprintMismatch,
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownOpcode { opcode } => write!(f, "unknown WebABI opcode 0x{opcode:08x}"),
            Self::DuplicateOpcode { opcode } => write!(f, "duplicate WebABI opcode 0x{opcode:08x}"),
            Self::InvalidSelfHandle { opcode, target } => write!(f, "0x{opcode:08x} ({target}) requires non-zero handle"),
            Self::SecureContextRequired { opcode, target } => write!(f, "0x{opcode:08x} ({target}) requires [SecureContext]"),
            Self::MissingEffect { opcode, target, missing, .. } => write!(f, "0x{opcode:08x} ({target}) missing effect({})", effect_names(*missing).join(", ")),
            Self::ExposureDenied { opcode, target, caller, allowed } => write!(f, "0x{opcode:08x} ({target}) denied in '{caller}' (allowed: {})", allowed.join(", ")),
            Self::ArityMismatch { opcode, target, got, min, max, variadic } => write!(f, "0x{opcode:08x} ({target}) got {got} args, want {min}..{}", if *variadic { "inf".into() } else { max.to_string() }),
            Self::AbiFingerprintMismatch => write!(f, "ABI SHA-256 fingerprint mismatch"),
        }
    }
}
impl std::error::Error for DispatchError {}

#[derive(Debug, Clone)]
pub struct DispatchTable { abi_sha256: String, entries: Vec<DispatchEntry>, by_name: BTreeMap<String, u32> }
impl DispatchTable {
    pub fn from_ir(ir: &WebAbiIr) -> Result<Self, DispatchError> {
        Self::from_entries(ir.abi_sha256.clone(), ir.opcodes.iter().map(DispatchEntry::from).collect())
    }
    pub fn from_entries(abi_sha256: String, mut entries: Vec<DispatchEntry>) -> Result<Self, DispatchError> {
        entries.sort_by_key(|e| e.opcode);
        for w in entries.windows(2) {
            if w[0].opcode == w[1].opcode { return Err(DispatchError::DuplicateOpcode { opcode: w[0].opcode }); }
        }
        let by_name = entries.iter().map(|e| (format!("{}.{}", e.iface, e.symbol), e.opcode)).collect();
        Ok(Self { abi_sha256, entries, by_name })
    }
    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }
    pub fn abi_sha256(&self) -> &str { &self.abi_sha256 }
    pub fn entries(&self) -> &[DispatchEntry] { &self.entries }
    pub fn get(&self, opcode: u32) -> Option<&DispatchEntry> { self.entries.binary_search_by_key(&opcode, |e| e.opcode).ok().map(|i| &self.entries[i]) }
    pub fn opcode_of(&self, iface: &str, symbol: &str) -> Option<u32> { self.by_name.get(&format!("{iface}.{symbol}")).copied() }
    pub fn verify_fingerprint(&self, expected_hex: &str) -> Result<(), DispatchError> {
        ct_eq(self.abi_sha256.as_bytes(), expected_hex.as_bytes()).then_some(()).ok_or(DispatchError::AbiFingerprintMismatch)
    }
    pub fn validate_call(&self, ctx: &CallerContext, opcode: u32, self_handle: Option<u64>, arg_count: u16) -> Result<&DispatchEntry, DispatchError> {
        let e = self.get(opcode).ok_or(DispatchError::UnknownOpcode { opcode })?;
        let target = || format!("{}.{}", e.iface, e.symbol);
        if e.self_handle && matches!(self_handle, None | Some(0)) { return Err(DispatchError::InvalidSelfHandle { opcode, target: target() }); }
        if e.secure_context_required && !ctx.is_secure_context { return Err(DispatchError::SecureContextRequired { opcode, target: target() }); }
        let missing = e.required_effect_mask & !ctx.granted_effect_mask;
        if missing != 0 { return Err(DispatchError::MissingEffect { opcode, target: target(), required: e.required_effect_mask, granted: ctx.granted_effect_mask, missing }); }
        if let Some(ref env) = ctx.exposure {
            if !e.exposed.is_empty() && !e.exposed.iter().any(|x| x == "*" || x == env) {
                return Err(DispatchError::ExposureDenied { opcode, target: target(), caller: env.clone(), allowed: e.exposed.clone() });
            }
        }
        if arg_count < e.min_args || (!e.variadic && arg_count > e.max_args) {
            return Err(DispatchError::ArityMismatch { opcode, target: target(), got: arg_count, min: e.min_args, max: e.max_args, variadic: e.variadic });
        }
        Ok(e)
    }
}
