// SPDX-License-Identifier: Apache-2.0
//! Deterministic golden-vector emitter and strict verifier for VURO v1.3 open seams.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::mem::{align_of, offset_of, size_of};

use vuro_host_abi_v2::{
    compute_ring_layout, crc32_ieee, VuroBufferLeaseV2, VuroFrameDesc, VuroLeaseTokenV2,
    VuroShmRingHdr, VURO_FRAME_INLINE_CAP, VURO_HOST_ABI_CACHE_LINE, VURO_HOST_ABI_V2_VERSION,
    VURO_LEASE_V2_MAGIC, VURO_SHM_RING_MAGIC,
};
use vuro_open_idls::crypto::{ct_eq, ed25519_public_key, ed25519_verify, sha256};
use vuro_open_idls::protocol::{
    AuthenticatorKind, EgressRule, EgressUrlPolicy, HitlProposal, HitlSignedReceipt, JsonVal,
    LlmRole, ResourceQuota, ResourceScope, RiskTier, ScopePermission, VerifyError,
};

use crate::wire_v2::{
    decode_hex, decode_hex_array, encode_cap_manifest_v2_preimage, encode_hex,
    encode_hitl_receipt_v2_preimage, sign_capability_manifest_v2, sign_hitl_receipt_v2,
    validate_capability_manifest_v2, CapabilityManifestV2, HitlVerifierV2,
    CAP_MANIFEST_DOMAIN_TAG_V2, HITL_RECEIPT_DOMAIN_TAG_V2,
};

pub const GOLDEN_VECTORS_SCHEMA: &str = "vuro.open_seam_golden_vectors.v1_3";
const TEST_SEED_NOTE: &str = "TEST-ONLY deterministic RFC 8032 Ed25519 seed; never use in production";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAbiV2LayoutVector {
    pub abi_version: u16, pub cache_line_bytes: usize, pub ring_magic_u64: u64,
    pub lease_v2_magic_u32: u32, pub ring_hdr_size: usize, pub ring_hdr_align: usize,
    pub ring_hdr_desc_offset_field: usize, pub ring_hdr_head_seq_offset: usize,
    pub ring_hdr_tail_seq_offset: usize, pub frame_desc_size: usize, pub frame_desc_align: usize,
    pub frame_desc_inline_data_offset: usize, pub frame_inline_cap: usize,
    pub lease_v2_size: usize, pub lease_v2_align: usize, pub lease_v2_state_offset: usize,
    pub lease_v2_epoch_offset: usize, pub lease_v2_aba_gen_offset: usize,
    pub lease_v2_lease_counts_offset: usize, pub lease_v2_byte_len_offset: usize,
    pub lease_v2_max_byte_len_offset: usize, pub lease_v2_data_offset_offset: usize,
    pub lease_token_v2_size: usize, pub sample_ring_required_bytes: usize,
    pub crc32_ieee_check_input: String, pub crc32_ieee_check_u32: u32,
}

impl HostAbiV2LayoutVector {
    pub fn measure_live() -> Self {
        let sample = compute_ring_layout(16, 32, 256).expect("valid canonical ring layout");
        Self {
            abi_version: VURO_HOST_ABI_V2_VERSION, cache_line_bytes: VURO_HOST_ABI_CACHE_LINE,
            ring_magic_u64: VURO_SHM_RING_MAGIC, lease_v2_magic_u32: VURO_LEASE_V2_MAGIC,
            ring_hdr_size: size_of::<VuroShmRingHdr>(), ring_hdr_align: align_of::<VuroShmRingHdr>(),
            ring_hdr_desc_offset_field: offset_of!(VuroShmRingHdr, desc_offset),
            ring_hdr_head_seq_offset: offset_of!(VuroShmRingHdr, head_seq),
            ring_hdr_tail_seq_offset: offset_of!(VuroShmRingHdr, tail_seq),
            frame_desc_size: size_of::<VuroFrameDesc>(), frame_desc_align: align_of::<VuroFrameDesc>(),
            frame_desc_inline_data_offset: offset_of!(VuroFrameDesc, inline_data),
            frame_inline_cap: VURO_FRAME_INLINE_CAP,
            lease_v2_size: size_of::<VuroBufferLeaseV2>(), lease_v2_align: align_of::<VuroBufferLeaseV2>(),
            lease_v2_state_offset: offset_of!(VuroBufferLeaseV2, state),
            lease_v2_epoch_offset: offset_of!(VuroBufferLeaseV2, epoch),
            lease_v2_aba_gen_offset: offset_of!(VuroBufferLeaseV2, aba_gen),
            lease_v2_lease_counts_offset: offset_of!(VuroBufferLeaseV2, lease_counts),
            lease_v2_byte_len_offset: offset_of!(VuroBufferLeaseV2, byte_len),
            lease_v2_max_byte_len_offset: offset_of!(VuroBufferLeaseV2, max_byte_len),
            lease_v2_data_offset_offset: offset_of!(VuroBufferLeaseV2, data_offset),
            lease_token_v2_size: size_of::<VuroLeaseTokenV2>(),
            sample_ring_required_bytes: sample.total_bytes,
            crc32_ieee_check_input: "123456789".into(),
            crc32_ieee_check_u32: crc32_ieee(b"123456789"),
        }
    }

    fn numeric_fields(&self) -> [(&'static str, u64); 23] {
        [
            ("abi_version", u64::from(self.abi_version)),
            ("cache_line_bytes", self.cache_line_bytes as u64),
            ("ring_hdr_size", self.ring_hdr_size as u64),
            ("ring_hdr_align", self.ring_hdr_align as u64),
            ("ring_hdr_desc_offset_field", self.ring_hdr_desc_offset_field as u64),
            ("ring_hdr_head_seq_offset", self.ring_hdr_head_seq_offset as u64),
            ("ring_hdr_tail_seq_offset", self.ring_hdr_tail_seq_offset as u64),
            ("frame_desc_size", self.frame_desc_size as u64),
            ("frame_desc_align", self.frame_desc_align as u64),
            ("frame_desc_inline_data_offset", self.frame_desc_inline_data_offset as u64),
            ("frame_inline_cap", self.frame_inline_cap as u64),
            ("lease_v2_size", self.lease_v2_size as u64),
            ("lease_v2_align", self.lease_v2_align as u64),
            ("lease_v2_state_offset", self.lease_v2_state_offset as u64),
            ("lease_v2_epoch_offset", self.lease_v2_epoch_offset as u64),
            ("lease_v2_aba_gen_offset", self.lease_v2_aba_gen_offset as u64),
            ("lease_v2_lease_counts_offset", self.lease_v2_lease_counts_offset as u64),
            ("lease_v2_byte_len_offset", self.lease_v2_byte_len_offset as u64),
            ("lease_v2_max_byte_len_offset", self.lease_v2_max_byte_len_offset as u64),
            ("lease_v2_data_offset_offset", self.lease_v2_data_offset_offset as u64),
            ("lease_token_v2_size", self.lease_token_v2_size as u64),
            ("sample_ring_required_bytes_16x32x256", self.sample_ring_required_bytes as u64),
            ("crc32_ieee_check_u32", u64::from(self.crc32_ieee_check_u32)),
        ]
    }
}

#[derive(Debug, Clone)]
pub struct HitlV2GoldenVector {
    pub id: String, pub seed: [u8; 32], pub payload_ascii: String,
    pub receipt: HitlSignedReceipt, pub preimage: Vec<u8>, pub verify_now_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ManifestV2GoldenVector {
    pub id: String, pub seed: [u8; 32], pub manifest: CapabilityManifestV2,
    pub preimage: Vec<u8>, pub verify_now_ms: u64,
}

#[derive(Debug, Clone)]
pub struct GoldenVectorBundle {
    pub layout: HostAbiV2LayoutVector,
    pub hitl_vectors: Vec<HitlV2GoldenVector>,
    pub manifest_vectors: Vec<ManifestV2GoldenVector>,
}

fn seq_bytes<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|i| start.wrapping_add(i as u8))
}

#[allow(clippy::too_many_arguments)]
fn mk_hitl_vec(
    id: &str, seed_start: u8, proposal_id: &str, scope: &str, summary: &str,
    risk: RiskTier, payload: &str, auth: AuthenticatorKind, nonce: Vec<u8>,
    issued_at_ms: u64, signed_at_ms: u64, expires_at_ms: u64, verify_now_ms: u64,
) -> HitlV2GoldenVector {
    let seed = seq_bytes::<32>(seed_start);
    let proposal = HitlProposal {
        proposal_id: proposal_id.into(), capability_scope: scope.into(), action_summary: summary.into(),
        risk, payload_sha256: sha256(payload.as_bytes()).to_vec(), issued_at_ms, expires_at_ms,
    };
    let receipt = sign_hitl_receipt_v2(&seed, proposal, auth, nonce, signed_at_ms);
    let preimage = encode_hitl_receipt_v2_preimage(&receipt.proposal, auth, &receipt.signer_pubkey, &receipt.nonce, signed_at_ms);
    HitlV2GoldenVector { id: id.into(), seed, payload_ascii: payload.into(), receipt, preimage, verify_now_ms }
}

pub fn build_golden_vectors_v1_3() -> GoldenVectorBundle {
    let h1 = mk_hitl_vec(
        "hitl-v2-vec-01", 0x01, "prop-v2-0001", "ledger:transfer", "Approve outbound transfer #42 (250 units)",
        RiskTier::Critical, "vuro:open-seam:v1.3:ledger-transfer:id=42:amount=250",
        AuthenticatorKind::HardwareSecurityKey, seq_bytes::<16>(0xa1).to_vec(),
        1_760_000_000_000, 1_760_000_001_250, 1_760_000_060_000, 1_760_000_005_000,
    );
    let h2 = mk_hitl_vec(
        "hitl-v2-vec-02", 0x21, "prop-v2-0002", "vault:purge", "Irreversibly purge archived vault #99",
        RiskTier::Irreversible, "vuro:open-seam:v1.3:vault-purge:id=99:confirm=true",
        AuthenticatorKind::ThresholdCosigner, seq_bytes::<32>(0xc0).to_vec(),
        1_760_000_100_000, 1_760_000_102_500, 1_760_000_190_000, 1_760_000_110_000,
    );
    let seed_m1: [u8; 32] = seq_bytes(0x51);
    let m1 = sign_capability_manifest_v2(&seed_m1, CapabilityManifestV2 {
        manifest_id: "manifest-v2-0001".into(), agent_id: "agent-executor-01".into(),
        role: LlmRole::VerifiedExecutor, issued_at_ms: 1_760_000_000_000, expires_at_ms: 1_760_003_600_000,
        scopes: vec![
            ResourceScope { scope_ns: "mail".into(), path_pattern: "inbox/*".into(), permission: ScopePermission::ReadOnly, max_input_taint: 4, requires_hitl: false },
            ResourceScope { scope_ns: "mail".into(), path_pattern: "outbox/*".into(), permission: ScopePermission::AppendOnly, max_input_taint: 3, requires_hitl: true },
        ],
        egress_rules: vec![EgressRule { host_pattern: "api.example.invalid".into(), port: 443, tls_required: true, url_policy: EgressUrlPolicy::StaticExact, max_response_bytes: 65_536 }],
        quota: ResourceQuota { max_wall_ms: 15_000, max_cpu_ms: 5_000, max_memory_bytes: 128 << 20, max_tool_calls: 16, max_egress_bytes: 262_144 },
        require_hitl_receipt_for_writes: true, issuer_pubkey: Vec::new(), manifest_sha256: Vec::new(), ed25519_signature: Vec::new(),
    });
    let preimage_m1 = encode_cap_manifest_v2_preimage(&m1);
    GoldenVectorBundle {
        layout: HostAbiV2LayoutVector::measure_live(),
        hitl_vectors: vec![h1, h2],
        manifest_vectors: vec![ManifestV2GoldenVector { id: "manifest-v2-vec-01".into(), seed: seed_m1, manifest: m1, preimage: preimage_m1, verify_now_ms: 1_760_000_500_000 }],
    }
}

fn jstr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn render_golden_vectors_json(b: &GoldenVectorBundle) -> String {
    let l = &b.layout;
    let mut s = String::with_capacity(4096);
    let _ = writeln!(s, "{{");
    let _ = writeln!(s, "  \"schema\": {},", jstr(GOLDEN_VECTORS_SCHEMA));
    let _ = writeln!(s, "  \"wit_version\": \"0.2.0\",");
    let _ = writeln!(s, "  \"legacy_wit_version_frozen\": \"0.1.0\",");
    let _ = writeln!(s, "  \"hitl_signing_algorithm\": \"Ed25519-RFC8032\",");
    let _ = writeln!(s, "  \"hitl_symmetric_mac_allowed\": false,");
    let _ = writeln!(s, "  \"hitl_domain_tag_ascii\": \"vuro.hitl.receipt.v2\\\\0\",");
    let _ = writeln!(s, "  \"hitl_domain_tag_hex\": {},", jstr(&encode_hex(HITL_RECEIPT_DOMAIN_TAG_V2)));
    let _ = writeln!(s, "  \"manifest_signing_algorithm\": \"Ed25519-RFC8032\",");
    let _ = writeln!(s, "  \"manifest_domain_tag_ascii\": \"vuro.cap.manifest.v2\\\\0\",");
    let _ = writeln!(s, "  \"manifest_domain_tag_hex\": {},", jstr(&encode_hex(CAP_MANIFEST_DOMAIN_TAG_V2)));
    s.push_str("  \"host_abi_v2_layout\": {\n");
    let nums = l.numeric_fields();
    let _ = writeln!(s, "    \"abi_version\": {},", nums[0].1);
    let _ = writeln!(s, "    \"cache_line_bytes\": {},", nums[1].1);
    let _ = writeln!(s, "    \"ring_magic_ascii\": \"VURORING\",");
    let _ = writeln!(s, "    \"ring_magic_hex\": \"0x{:016x}\",", l.ring_magic_u64);
    let _ = writeln!(s, "    \"lease_v2_magic_ascii\": \"VLS2\",");
    let _ = writeln!(s, "    \"lease_v2_magic_hex\": \"0x{:08x}\",", l.lease_v2_magic_u32);
    for (k, v) in &nums[2..22] { let _ = writeln!(s, "    \"{k}\": {v},"); }
    let _ = writeln!(s, "    \"crc32_ieee_check_input\": {},", jstr(&l.crc32_ieee_check_input));
    let _ = writeln!(s, "    \"crc32_ieee_check_u32\": {},", l.crc32_ieee_check_u32);
    let _ = writeln!(s, "    \"crc32_ieee_check_hex\": \"0x{:08x}\"", l.crc32_ieee_check_u32);
    s.push_str("  },\n  \"hitl_v2_vectors\": [\n");
    for (i, v) in b.hitl_vectors.iter().enumerate() {
        let p = &v.receipt.proposal;
        let comma = if i + 1 < b.hitl_vectors.len() { "," } else { "" };
        let _ = write!(
            s,
            "    {{\n      \"id\": {},\n      \"note\": {},\n      \"seed_hex\": {},\n      \"signer_pubkey_hex\": {},\n\
             \x20     \"proposal\": {{\n        \"proposal_id\": {},\n        \"capability_scope\": {},\n\
             \x20       \"action_summary\": {},\n        \"risk\": {},\n        \"payload_ascii\": {},\n\
             \x20       \"payload_sha256_hex\": {},\n        \"issued_at_ms\": {},\n        \"expires_at_ms\": {}\n      }},\n\
             \x20     \"authenticator\": {},\n      \"nonce_hex\": {},\n      \"signed_at_ms\": {},\n\
             \x20     \"verify_now_ms\": {},\n      \"preimage_hex\": {},\n      \"ed25519_signature_hex\": {}\n    }}{comma}\n",
            jstr(&v.id), jstr(TEST_SEED_NOTE), jstr(&encode_hex(&v.seed)), jstr(&encode_hex(&v.receipt.signer_pubkey)),
            jstr(&p.proposal_id), jstr(&p.capability_scope), jstr(&p.action_summary), jstr(p.risk.as_str()),
            jstr(&v.payload_ascii), jstr(&encode_hex(&p.payload_sha256)), p.issued_at_ms, p.expires_at_ms,
            jstr(v.receipt.authenticator.as_str()), jstr(&encode_hex(&v.receipt.nonce)), v.receipt.signed_at_ms,
            v.verify_now_ms, jstr(&encode_hex(&v.preimage)), jstr(&encode_hex(&v.receipt.ed25519_signature)),
        );
    }
    s.push_str("  ],\n  \"manifest_v2_vectors\": [\n");
    for (i, v) in b.manifest_vectors.iter().enumerate() {
        let m = &v.manifest;
        let comma = if i + 1 < b.manifest_vectors.len() { "," } else { "" };
        let _ = write!(
            s,
            "    {{\n      \"id\": {},\n      \"note\": {},\n      \"seed_hex\": {},\n      \"issuer_pubkey_hex\": {},\n\
             \x20     \"manifest\": {{\n        \"manifest_id\": {},\n        \"agent_id\": {},\n        \"role\": {},\n\
             \x20       \"issued_at_ms\": {},\n        \"expires_at_ms\": {},\n        \"require_hitl_receipt_for_writes\": {},\n        \"scopes\": [\n",
            jstr(&v.id), jstr(TEST_SEED_NOTE), jstr(&encode_hex(&v.seed)), jstr(&encode_hex(&m.issuer_pubkey)),
            jstr(&m.manifest_id), jstr(&m.agent_id), jstr(m.role.as_str()),
            m.issued_at_ms, m.expires_at_ms, m.require_hitl_receipt_for_writes,
        );
        for (si, sc) in m.scopes.iter().enumerate() {
            let c = if si + 1 < m.scopes.len() { "," } else { "" };
            let _ = writeln!(s, "          {{ \"scope_ns\": {}, \"path_pattern\": {}, \"permission\": {}, \"max_input_taint\": {}, \"requires_hitl\": {} }}{c}", jstr(&sc.scope_ns), jstr(&sc.path_pattern), jstr(sc.permission.as_str()), sc.max_input_taint, sc.requires_hitl);
        }
        s.push_str("        ],\n        \"egress_rules\": [\n");
        for (ri, er) in m.egress_rules.iter().enumerate() {
            let c = if ri + 1 < m.egress_rules.len() { "," } else { "" };
            let _ = writeln!(s, "          {{ \"host_pattern\": {}, \"port\": {}, \"tls_required\": {}, \"url_policy\": {}, \"max_response_bytes\": {} }}{c}", jstr(&er.host_pattern), er.port, er.tls_required, jstr(er.url_policy.as_str()), er.max_response_bytes);
        }
        let _ = write!(
            s,
            "        ],\n        \"quota\": {{ \"max_wall_ms\": {}, \"max_cpu_ms\": {}, \"max_memory_bytes\": {}, \"max_tool_calls\": {}, \"max_egress_bytes\": {} }}\n      }},\n\
             \x20     \"verify_now_ms\": {},\n      \"preimage_hex\": {},\n      \"manifest_sha256_hex\": {},\n      \"ed25519_signature_hex\": {}\n    }}{comma}\n",
            m.quota.max_wall_ms, m.quota.max_cpu_ms, m.quota.max_memory_bytes, m.quota.max_tool_calls, m.quota.max_egress_bytes,
            v.verify_now_ms, jstr(&encode_hex(&v.preimage)), jstr(&encode_hex(&m.manifest_sha256)), jstr(&encode_hex(&m.ed25519_signature)),
        );
    }
    s.push_str("  ]\n}\n");
    s
}

type JObj<'a> = BTreeMap<&'a str, &'a JsonVal>;
fn req_str<'a>(m: &JObj<'a>, k: &'static str) -> Result<&'a str, String> {
    match JsonVal::req(m, k).map_err(|e| e.to_string())? { JsonVal::Str(s) => Ok(s), _ => Err(format!("{k}: expected string")) }
}
fn req_u64(m: &JObj<'_>, k: &'static str) -> Result<u64, String> {
    match JsonVal::req(m, k).map_err(|e| e.to_string())? { JsonVal::UInt(u) => Ok(*u), _ => Err(format!("{k}: expected u64")) }
}
fn req_bool(m: &JObj<'_>, k: &'static str) -> Result<bool, String> {
    match JsonVal::req(m, k).map_err(|e| e.to_string())? { JsonVal::Bool(b) => Ok(*b), _ => Err(format!("{k}: expected bool")) }
}
fn req_arr<'a>(m: &JObj<'a>, k: &'static str) -> Result<&'a [JsonVal], String> {
    match JsonVal::req(m, k).map_err(|e| e.to_string())? { JsonVal::Arr(a) => Ok(a), _ => Err(format!("{k}: expected array")) }
}
fn req_obj<'a>(m: &JObj<'a>, k: &'static str) -> Result<JObj<'a>, String> {
    JsonVal::req(m, k).map_err(|e| e.to_string())?.obj_map().map_err(|e| e.to_string())
}

pub fn verify_golden_vectors_json(json_src: &str) -> Result<(), String> {
    let root_val = JsonVal::parse(json_src).map_err(|e| format!("JSON parse failed: {e}"))?;
    let root = root_val.obj_map().map_err(|e| e.to_string())?;
    if req_str(&root, "schema")? != GOLDEN_VECTORS_SCHEMA || req_str(&root, "wit_version")? != "0.2.0" || req_str(&root, "legacy_wit_version_frozen")? != "0.1.0" {
        return Err("unexpected header schema or WIT versions".into());
    }
    if req_bool(&root, "hitl_symmetric_mac_allowed")? {
        return Err("symmetric MAC is strictly forbidden for HITL v2".into());
    }
    if decode_hex(req_str(&root, "hitl_domain_tag_hex")?)? != HITL_RECEIPT_DOMAIN_TAG_V2
        || decode_hex(req_str(&root, "manifest_domain_tag_hex")?)? != CAP_MANIFEST_DOMAIN_TAG_V2
    {
        return Err("domain tag hex mismatch".into());
    }
    let l = req_obj(&root, "host_abi_v2_layout")?;
    for (k, exp) in HostAbiV2LayoutVector::measure_live().numeric_fields() {
        let got = req_u64(&l, k)?;
        if got != exp { return Err(format!("{k}: got {got}, expected {exp}")); }
    }
    let hitl_arr = req_arr(&root, "hitl_v2_vectors")?;
    if hitl_arr.len() != 2 { return Err(format!("expected 2 hitl vectors, got {}", hitl_arr.len())); }
    for entry in hitl_arr {
        let obj = entry.obj_map().map_err(|e| e.to_string())?;
        let id = req_str(&obj, "id")?;
        let seed = decode_hex_array::<32>(req_str(&obj, "seed_hex")?)?;
        let pubkey = decode_hex_array::<32>(req_str(&obj, "signer_pubkey_hex")?)?;
        if !ct_eq(&ed25519_public_key(&seed), &pubkey) { return Err(format!("{id}: pubkey mismatch")); }
        let p_obj = req_obj(&obj, "proposal")?;
        let payload_sha = decode_hex_array::<32>(req_str(&p_obj, "payload_sha256_hex")?)?;
        if !ct_eq(&sha256(req_str(&p_obj, "payload_ascii")?.as_bytes()), &payload_sha) {
            return Err(format!("{id}: payload_sha256 mismatch"));
        }
        let proposal = HitlProposal {
            proposal_id: req_str(&p_obj, "proposal_id")?.into(), capability_scope: req_str(&p_obj, "capability_scope")?.into(),
            action_summary: req_str(&p_obj, "action_summary")?.into(),
            risk: RiskTier::from_kebab(req_str(&p_obj, "risk")?).map_err(|e| e.to_string())?,
            payload_sha256: payload_sha.to_vec(), issued_at_ms: req_u64(&p_obj, "issued_at_ms")?, expires_at_ms: req_u64(&p_obj, "expires_at_ms")?,
        };
        let auth = AuthenticatorKind::from_kebab(req_str(&obj, "authenticator")?).map_err(|e| e.to_string())?;
        let nonce = decode_hex(req_str(&obj, "nonce_hex")?)?;
        let signed_at_ms = req_u64(&obj, "signed_at_ms")?;
        let preimage = decode_hex(req_str(&obj, "preimage_hex")?)?;
        let sig = decode_hex_array::<64>(req_str(&obj, "ed25519_signature_hex")?)?;
        if preimage != encode_hitl_receipt_v2_preimage(&proposal, auth, &pubkey, &nonce, signed_at_ms) {
            return Err(format!("{id}: preimage mismatch"));
        }
        let mut flipped = sig;
        flipped[0] ^= 0x01;
        if !ed25519_verify(&pubkey, &preimage, &sig) || ed25519_verify(&pubkey, &preimage, &flipped) {
            return Err(format!("{id}: Ed25519 verify or flip rejection failed"));
        }
        let receipt = HitlSignedReceipt { proposal, authenticator: auth, signer_pubkey: pubkey.to_vec(), nonce, signed_at_ms, ed25519_signature: sig.to_vec() };
        let now = req_u64(&obj, "verify_now_ms")?;
        let mut verifier = HitlVerifierV2::new(vec![pubkey]);
        verifier.verify_and_consume(&receipt, &payload_sha, now).map_err(|e| format!("{id}: {e:?}"))?;
        if verifier.verify_and_consume(&receipt, &payload_sha, now) != Err(VerifyError::NonceReplayed) {
            return Err(format!("{id}: replay was not rejected"));
        }
    }
    let man_arr = req_arr(&root, "manifest_v2_vectors")?;
    if man_arr.len() != 1 { return Err(format!("expected 1 manifest vector, got {}", man_arr.len())); }
    let obj = man_arr[0].obj_map().map_err(|e| e.to_string())?;
    let seed = decode_hex_array::<32>(req_str(&obj, "seed_hex")?)?;
    let pubkey = decode_hex_array::<32>(req_str(&obj, "issuer_pubkey_hex")?)?;
    if !ct_eq(&ed25519_public_key(&seed), &pubkey) { return Err("manifest issuer pubkey mismatch".into()); }
    let m_obj = req_obj(&obj, "manifest")?;
    let scopes = req_arr(&m_obj, "scopes")?.iter().map(|sv| {
        let sm = sv.obj_map().map_err(|e| e.to_string())?;
        Ok(ResourceScope {
            scope_ns: req_str(&sm, "scope_ns")?.into(), path_pattern: req_str(&sm, "path_pattern")?.into(),
            permission: ScopePermission::from_kebab(req_str(&sm, "permission")?).map_err(|e| e.to_string())?,
            max_input_taint: u8::try_from(req_u64(&sm, "max_input_taint")?).map_err(|_| "taint > u8")?,
            requires_hitl: req_bool(&sm, "requires_hitl")?,
        })
    }).collect::<Result<Vec<_>, String>>()?;
    let egress_rules = req_arr(&m_obj, "egress_rules")?.iter().map(|ev| {
        let em = ev.obj_map().map_err(|e| e.to_string())?;
        Ok(EgressRule {
            host_pattern: req_str(&em, "host_pattern")?.into(),
            port: u16::try_from(req_u64(&em, "port")?).map_err(|_| "port > u16")?,
            tls_required: req_bool(&em, "tls_required")?,
            url_policy: EgressUrlPolicy::from_kebab(req_str(&em, "url_policy")?).map_err(|e| e.to_string())?,
            max_response_bytes: req_u64(&em, "max_response_bytes")?,
        })
    }).collect::<Result<Vec<_>, String>>()?;
    let qm = req_obj(&m_obj, "quota")?;
    let manifest = CapabilityManifestV2 {
        manifest_id: req_str(&m_obj, "manifest_id")?.into(), agent_id: req_str(&m_obj, "agent_id")?.into(),
        role: LlmRole::from_kebab(req_str(&m_obj, "role")?).map_err(|e| e.to_string())?,
        issued_at_ms: req_u64(&m_obj, "issued_at_ms")?, expires_at_ms: req_u64(&m_obj, "expires_at_ms")?,
        scopes, egress_rules,
        quota: ResourceQuota {
            max_wall_ms: req_u64(&qm, "max_wall_ms")?, max_cpu_ms: req_u64(&qm, "max_cpu_ms")?,
            max_memory_bytes: req_u64(&qm, "max_memory_bytes")?,
            max_tool_calls: u32::try_from(req_u64(&qm, "max_tool_calls")?).map_err(|_| "tool_calls > u32")?,
            max_egress_bytes: req_u64(&qm, "max_egress_bytes")?,
        },
        require_hitl_receipt_for_writes: req_bool(&m_obj, "require_hitl_receipt_for_writes")?,
        issuer_pubkey: pubkey.to_vec(),
        manifest_sha256: decode_hex_array::<32>(req_str(&obj, "manifest_sha256_hex")?)?.to_vec(),
        ed25519_signature: decode_hex_array::<64>(req_str(&obj, "ed25519_signature_hex")?)?.to_vec(),
    };
    if decode_hex(req_str(&obj, "preimage_hex")?)? != encode_cap_manifest_v2_preimage(&manifest) {
        return Err("manifest preimage mismatch".into());
    }
    validate_capability_manifest_v2(&manifest, Some(&[pubkey]), req_u64(&obj, "verify_now_ms")?)
        .map_err(|e| format!("manifest validation failed: {e:?}"))?;
    if json_src != render_golden_vectors_json(&build_golden_vectors_v1_3()) {
        return Err("golden vector JSON differs from canonical output".into());
    }
    Ok(())
}
