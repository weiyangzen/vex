// SPDX-License-Identifier: Apache-2.0
//! Canonical binary preimage encoders, RFC 8032 Ed25519 signers/verifiers, and semantic
//! membrane policy helpers for the VURO v1.3 companion `vuro:*@0.2.0` WIT open seams.
//! Strictly asymmetric RFC 8032 Ed25519 only — zero symmetric MAC or fallback accepted.

use std::collections::{BTreeMap, BTreeSet};

use vuro_open_idls::crypto::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, sha256};
use vuro_open_idls::protocol::{
    ActionResult, AuthenticatorKind, DispatchStatus, EgressRule, EgressUrlPolicy, HitlProposal,
    HitlSignedReceipt, LlmRole, ManifestError, RectF32, ResourceQuota, ResourceScope, RiskTier,
    ScopePermission, TaintLabel, VerifyError,
};

/// 21-byte domain separation tag (with trailing NUL) for `vuro:hitl-signed-receipt@0.2.0`.
pub const HITL_RECEIPT_DOMAIN_TAG_V2: &[u8] = b"vuro.hitl.receipt.v2\0";
/// 21-byte domain separation tag (with trailing NUL) for `vuro:agent-capability-manifest@0.2.0`.
pub const CAP_MANIFEST_DOMAIN_TAG_V2: &[u8] = b"vuro.cap.manifest.v2\0";
pub const DEFAULT_MAX_CLOCK_SKEW_MS: u64 = 30_000;
pub const MIN_HITL_NONCE_LEN: usize = 16;
pub const MAX_HITL_NONCE_LEN: usize = 64;
pub const MAX_MANIFEST_MEMORY_BYTES: u64 = 16u64 << 30;
pub const ORIGIN_HASH_LEN: usize = 32;

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let raw = s.as_bytes();
    if raw.len() % 2 != 0 {
        return Err(format!("odd hex length: {}", raw.len()));
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{c:02x}")),
    };
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Ok(out)
}

pub fn decode_hex_array<const N: usize>(s: &str) -> Result<[u8; N], String> {
    decode_hex(s)?
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected {N} bytes, got {}", v.len()))
}

#[inline] fn put_u16(out: &mut Vec<u8>, v: u16) { out.extend_from_slice(&v.to_le_bytes()); }
#[inline] fn put_u32(out: &mut Vec<u8>, v: u32) { out.extend_from_slice(&v.to_le_bytes()); }
#[inline] fn put_u64(out: &mut Vec<u8>, v: u64) { out.extend_from_slice(&v.to_le_bytes()); }
#[inline] fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, u32::try_from(b.len()).expect("field length fits u32"));
    out.extend_from_slice(b);
}
#[inline] fn put_str(out: &mut Vec<u8>, s: &str) { put_bytes(out, s.as_bytes()); }

// === 1. vuro:hitl-signed-receipt@0.2.0 ===

/// Canonical LE + u32-LE length-prefixed preimage prefixed by `"vuro.hitl.receipt.v2\0"`.
pub fn encode_hitl_receipt_v2_preimage(
    p: &HitlProposal,
    authenticator: AuthenticatorKind,
    signer_pubkey: &[u8],
    nonce: &[u8],
    signed_at_ms: u64,
) -> Vec<u8> {
    let mut pre = Vec::with_capacity(256);
    pre.extend_from_slice(HITL_RECEIPT_DOMAIN_TAG_V2);
    put_str(&mut pre, &p.proposal_id);
    put_str(&mut pre, &p.capability_scope);
    put_str(&mut pre, &p.action_summary);
    pre.push(p.risk as u8);
    put_bytes(&mut pre, &p.payload_sha256);
    put_u64(&mut pre, p.issued_at_ms);
    put_u64(&mut pre, p.expires_at_ms);
    pre.push(authenticator as u8);
    put_bytes(&mut pre, signer_pubkey);
    put_bytes(&mut pre, nonce);
    put_u64(&mut pre, signed_at_ms);
    pre
}

/// Sign a `HitlProposal` under `vuro.hitl.receipt.v2\0` with RFC 8032 Ed25519.
pub fn sign_hitl_receipt_v2(
    seed: &[u8; 32],
    proposal: HitlProposal,
    authenticator: AuthenticatorKind,
    nonce: Vec<u8>,
    signed_at_ms: u64,
) -> HitlSignedReceipt {
    let pubkey = ed25519_public_key(seed);
    let pre = encode_hitl_receipt_v2_preimage(&proposal, authenticator, &pubkey, &nonce, signed_at_ms);
    let sig = ed25519_sign(seed, &pre);
    HitlSignedReceipt {
        proposal, authenticator, signer_pubkey: pubkey.to_vec(), nonce, signed_at_ms,
        ed25519_signature: sig.to_vec(),
    }
}

pub fn authenticator_meets_risk(risk: RiskTier, auth: AuthenticatorKind) -> bool {
    match risk {
        RiskTier::Low | RiskTier::Elevated => true,
        RiskTier::Critical => !matches!(auth, AuthenticatorKind::SecureEnclavePin),
        RiskTier::Irreversible => matches!(auth, AuthenticatorKind::HardwareSecurityKey | AuthenticatorKind::ThresholdCosigner),
    }
}

/// Stateful single-use verifier pinned strictly to 32-byte Ed25519 public keys.
#[derive(Debug, Clone)]
pub struct HitlVerifierV2 {
    trusted_signers: Vec<[u8; 32]>,
    consumed_nonces: BTreeSet<([u8; 32], Vec<u8>)>,
    consumed_proposals: BTreeSet<String>,
    pub max_clock_skew_ms: u64,
}

impl HitlVerifierV2 {
    pub fn new(trusted_signers: Vec<[u8; 32]>) -> Self {
        Self { trusted_signers, consumed_nonces: BTreeSet::new(), consumed_proposals: BTreeSet::new(), max_clock_skew_ms: DEFAULT_MAX_CLOCK_SKEW_MS }
    }
    pub fn consumed_nonce_count(&self) -> usize { self.consumed_nonces.len() }

    pub fn verify_and_consume(
        &mut self,
        receipt: &HitlSignedReceipt,
        expected_payload_sha256: &[u8],
        now_unix_ms: u64,
    ) -> Result<HitlProposal, VerifyError> {
        let p = &receipt.proposal;
        if p.proposal_id.is_empty() || p.capability_scope.is_empty() || p.payload_sha256.len() != 32
            || expected_payload_sha256.len() != 32 || receipt.signer_pubkey.len() != 32
            || !(MIN_HITL_NONCE_LEN..=MAX_HITL_NONCE_LEN).contains(&receipt.nonce.len())
            || receipt.ed25519_signature.len() != 64 || p.expires_at_ms <= p.issued_at_ms
        {
            return Err(VerifyError::InvalidFrame);
        }
        if !ct_eq(&p.payload_sha256, expected_payload_sha256) {
            return Err(VerifyError::PayloadSha256Mismatch);
        }
        let pubkey: [u8; 32] = receipt.signer_pubkey.as_slice().try_into().map_err(|_| VerifyError::InvalidFrame)?;
        if !self.trusted_signers.iter().fold(false, |acc, k| acc | ct_eq(k, &pubkey)) {
            return Err(VerifyError::UntrustedSigner);
        }
        if !authenticator_meets_risk(p.risk, receipt.authenticator) {
            return Err(VerifyError::AuthenticatorInsufficient);
        }
        if now_unix_ms > p.expires_at_ms {
            return Err(VerifyError::ExpiredReceipt);
        }
        if receipt.signed_at_ms < p.issued_at_ms || receipt.signed_at_ms > now_unix_ms.saturating_add(self.max_clock_skew_ms) {
            return Err(VerifyError::ClockSkewFuture);
        }
        let sig: [u8; 64] = receipt.ed25519_signature.as_slice().try_into().map_err(|_| VerifyError::InvalidFrame)?;
        let pre = encode_hitl_receipt_v2_preimage(p, receipt.authenticator, &pubkey, &receipt.nonce, receipt.signed_at_ms);
        if !ed25519_verify(&pubkey, &pre, &sig) {
            return Err(VerifyError::InvalidEd25519Signature);
        }
        let key = (pubkey, receipt.nonce.clone());
        if self.consumed_nonces.contains(&key) || self.consumed_proposals.contains(&p.proposal_id) {
            return Err(VerifyError::NonceReplayed);
        }
        self.consumed_nonces.insert(key);
        self.consumed_proposals.insert(p.proposal_id.clone());
        Ok(p.clone())
    }
}

// === 2. vuro:agent-capability-manifest@0.2.0 ===

#[derive(Debug, Clone, PartialEq)]
pub struct CapabilityManifestV2 {
    pub manifest_id: String,
    pub agent_id: String,
    pub role: LlmRole,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub scopes: Vec<ResourceScope>,
    pub egress_rules: Vec<EgressRule>,
    pub quota: ResourceQuota,
    pub require_hitl_receipt_for_writes: bool,
    pub issuer_pubkey: Vec<u8>,
    pub manifest_sha256: Vec<u8>,
    pub ed25519_signature: Vec<u8>,
}

/// Canonical LE + u32-LE length-prefixed preimage prefixed by `"vuro.cap.manifest.v2\0"`.
pub fn encode_cap_manifest_v2_preimage(m: &CapabilityManifestV2) -> Vec<u8> {
    let mut pre = Vec::with_capacity(384);
    pre.extend_from_slice(CAP_MANIFEST_DOMAIN_TAG_V2);
    put_str(&mut pre, &m.manifest_id);
    put_str(&mut pre, &m.agent_id);
    pre.push(m.role as u8);
    put_u64(&mut pre, m.issued_at_ms);
    put_u64(&mut pre, m.expires_at_ms);
    put_u32(&mut pre, u32::try_from(m.scopes.len()).expect("scopes len fits u32"));
    for s in &m.scopes {
        put_str(&mut pre, &s.scope_ns);
        put_str(&mut pre, &s.path_pattern);
        pre.push(s.permission as u8);
        pre.push(s.max_input_taint);
        pre.push(u8::from(s.requires_hitl));
    }
    put_u32(&mut pre, u32::try_from(m.egress_rules.len()).expect("egress_rules len fits u32"));
    for r in &m.egress_rules {
        put_str(&mut pre, &r.host_pattern);
        put_u16(&mut pre, r.port);
        pre.push(u8::from(r.tls_required));
        pre.push(r.url_policy as u8);
        put_u64(&mut pre, r.max_response_bytes);
    }
    put_u64(&mut pre, m.quota.max_wall_ms);
    put_u64(&mut pre, m.quota.max_cpu_ms);
    put_u64(&mut pre, m.quota.max_memory_bytes);
    put_u32(&mut pre, m.quota.max_tool_calls);
    put_u64(&mut pre, m.quota.max_egress_bytes);
    pre.push(u8::from(m.require_hitl_receipt_for_writes));
    put_bytes(&mut pre, &m.issuer_pubkey);
    pre
}

pub fn sign_capability_manifest_v2(seed: &[u8; 32], mut m: CapabilityManifestV2) -> CapabilityManifestV2 {
    m.issuer_pubkey = ed25519_public_key(seed).to_vec();
    let pre = encode_cap_manifest_v2_preimage(&m);
    m.manifest_sha256 = sha256(&pre).to_vec();
    m.ed25519_signature = ed25519_sign(seed, &pre).to_vec();
    m
}

pub fn validate_capability_manifest_v2(
    m: &CapabilityManifestV2,
    trusted_issuers: Option<&[[u8; 32]]>,
    now_unix_ms: u64,
) -> Result<bool, ManifestError> {
    if m.manifest_id.is_empty() || m.agent_id.is_empty() || m.issuer_pubkey.len() != 32
        || m.manifest_sha256.len() != 32 || m.ed25519_signature.len() != 64 || m.expires_at_ms <= m.issued_at_ms
    {
        return Err(ManifestError::InvalidFrame);
    }
    let pre = encode_cap_manifest_v2_preimage(m);
    if !ct_eq(&sha256(&pre), &m.manifest_sha256) {
        return Err(ManifestError::ManifestSha256Mismatch);
    }
    let pubkey: [u8; 32] = m.issuer_pubkey.as_slice().try_into().map_err(|_| ManifestError::InvalidFrame)?;
    if let Some(allow) = trusted_issuers {
        if !allow.iter().fold(false, |acc, k| acc | ct_eq(k, &pubkey)) {
            return Err(ManifestError::UntrustedIssuer);
        }
    }
    let sig: [u8; 64] = m.ed25519_signature.as_slice().try_into().map_err(|_| ManifestError::InvalidFrame)?;
    if !ed25519_verify(&pubkey, &pre, &sig) {
        return Err(ManifestError::InvalidEd25519Signature);
    }
    if now_unix_ms > m.expires_at_ms {
        return Err(ManifestError::ExpiredManifest);
    }
    let q = &m.quota;
    if q.max_wall_ms == 0 || q.max_cpu_ms == 0 || q.max_cpu_ms > q.max_wall_ms
        || q.max_memory_bytes == 0 || q.max_memory_bytes > MAX_MANIFEST_MEMORY_BYTES || q.max_tool_calls == 0
    {
        return Err(ManifestError::InvalidQuota);
    }
    for s in &m.scopes {
        if s.scope_ns.is_empty() || s.path_pattern.is_empty() || s.max_input_taint > 4 {
            return Err(ManifestError::InvalidFrame);
        }
        if (m.role == LlmRole::QuarantinedReader && s.permission != ScopePermission::ReadOnly)
            || (m.role == LlmRole::PlannerDrafter && s.permission == ScopePermission::Execute)
        {
            return Err(ManifestError::QuarantinedWriteForbidden);
        }
        if s.permission != ScopePermission::ReadOnly
            && (m.require_hitl_receipt_for_writes || s.max_input_taint >= TaintLabel::ExternalUntrusted as u8)
            && !s.requires_hitl
        {
            return Err(ManifestError::UnapprovedTaintedWrite);
        }
    }
    for r in &m.egress_rules {
        if r.host_pattern.is_empty() || r.port == 0 { return Err(ManifestError::InvalidFrame); }
        if r.url_policy == EgressUrlPolicy::DynamicTaintedUrl { return Err(ManifestError::DynamicTaintedEgressForbidden); }
        if m.role == LlmRole::QuarantinedReader { return Err(ManifestError::QuarantinedEgressForbidden); }
        if r.max_response_bytes == 0 || r.max_response_bytes > q.max_egress_bytes { return Err(ManifestError::InvalidQuota); }
    }
    if m.role == LlmRole::QuarantinedReader && q.max_egress_bytes > 0 {
        return Err(ManifestError::QuarantinedEgressForbidden);
    }
    Ok(true)
}

#[derive(Debug, Clone)]
pub struct ManifestValidatorV2 { trusted_issuers: Vec<[u8; 32]> }
impl ManifestValidatorV2 {
    pub fn new(trusted_issuers: Vec<[u8; 32]>) -> Self { Self { trusted_issuers } }
    pub fn validate(&self, m: &CapabilityManifestV2, now_unix_ms: u64) -> Result<bool, ManifestError> {
        validate_capability_manifest_v2(m, Some(&self.trusted_issuers), now_unix_ms)
    }
}

// === 3. vuro:semantic-membrane@0.2.0 ===

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProvenanceChannel { Web = 0, Mail = 1, Extension = 2, Local = 3 }

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionOpV2 { Focus = 0, Activate = 1, SetValue = 2, SelectRange = 3, ScrollDelta = 4, Dismiss = 5, Navigate = 6 }

#[derive(Debug, Clone, PartialEq)]
pub struct SemanticNodeV2 {
    pub node_id: u64, pub parent_id: Option<u64>, pub role: String, pub label: String,
    pub value_preview: Option<String>, pub bounds: RectF32, pub taint: TaintLabel,
    pub channel: ProvenanceChannel, pub interactive: bool, pub focused: bool, pub revision: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SemanticDiffV2 {
    pub base_revision: u64, pub next_revision: u64, pub origin_hash: [u8; ORIGIN_HASH_LEN],
    pub upserted: Vec<SemanticNodeV2>, pub removed_ids: Vec<u64>,
    pub focus_node_id: Option<u64>, pub max_taint: TaintLabel,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActionIntentV2 {
    pub intent_id: String, pub target_node_id: u64, pub expected_revision: u64, pub op: ActionOpV2,
    pub text_payload: Option<String>, pub dx: f32, pub dy: f32,
    pub caller_taint: TaintLabel, pub caller_channel: ProvenanceChannel,
    pub hitl_receipt_nonce: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct SemanticMembraneV2 {
    revision: u64,
    origin_hash: [u8; ORIGIN_HASH_LEN],
    nodes: BTreeMap<u64, SemanticNodeV2>,
    focus_node_id: Option<u64>,
}

impl SemanticMembraneV2 {
    pub fn new(initial_revision: u64, origin_label: &[u8]) -> Self {
        Self { revision: initial_revision, origin_hash: sha256(origin_label), nodes: BTreeMap::new(), focus_node_id: None }
    }
    pub fn upsert_node(&mut self, node: SemanticNodeV2) {
        self.revision = self.revision.max(node.revision);
        self.nodes.insert(node.node_id, node);
    }
    pub fn snapshot_diff(&self, since_revision: u64) -> SemanticDiffV2 {
        let upserted: Vec<_> = self.nodes.values().filter(|n| n.revision > since_revision).cloned().collect();
        let max_taint = upserted.iter().map(|n| n.taint).max().unwrap_or(TaintLabel::TrustedSystem);
        SemanticDiffV2 { base_revision: since_revision, next_revision: self.revision, origin_hash: self.origin_hash, upserted, removed_ids: Vec::new(), focus_node_id: self.focus_node_id, max_taint }
    }
    pub fn dispatch_action(&mut self, intent: &ActionIntentV2) -> ActionResult {
        let res = |status, applied_revision, resulting_taint, msg: &str| ActionResult { status, applied_revision, resulting_taint, diagnostic: msg.into() };
        let Some(node) = self.nodes.get_mut(&intent.target_node_id) else {
            return res(DispatchStatus::NodeNotFound, self.revision, intent.caller_taint, "target node not found");
        };
        let joined = node.taint.max(intent.caller_taint);
        if intent.expected_revision != self.revision {
            return res(DispatchStatus::RejectedStaleRevision, self.revision, joined, "stale semantic revision");
        }
        let mutating = matches!(intent.op, ActionOpV2::Activate | ActionOpV2::SetValue | ActionOpV2::Dismiss | ActionOpV2::Navigate);
        if mutating && joined == TaintLabel::QuarantinedPayload {
            return res(DispatchStatus::RejectedTaintEscalation, self.revision, joined, "quarantined mutation forbidden");
        }
        let has_nonce = intent.hitl_receipt_nonce.as_ref().is_some_and(|n| (MIN_HITL_NONCE_LEN..=MAX_HITL_NONCE_LEN).contains(&n.len()));
        let cross_nav = intent.op == ActionOpV2::Navigate && intent.caller_channel != ProvenanceChannel::Local && intent.caller_channel != node.channel;
        if ((mutating && joined >= TaintLabel::ExternalUntrusted) || cross_nav) && !has_nonce {
            return res(DispatchStatus::HitlReceiptRequired, self.revision, joined, "HITL receipt nonce required");
        }
        self.revision += 1;
        node.revision = self.revision;
        node.taint = joined;
        if matches!(intent.op, ActionOpV2::Focus | ActionOpV2::Activate) { node.focused = true; self.focus_node_id = Some(node.node_id); }
        if intent.op == ActionOpV2::SetValue { node.value_preview = intent.text_payload.clone(); }
        res(DispatchStatus::Applied, self.revision, joined, "ok")
    }
}
