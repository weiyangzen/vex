//! ISO C11 FFI exports matching `include/vex_open_idls.h`.

use std::ffi::c_char;

use crate::crypto::{ed25519_public_key, ed25519_sign, ed25519_verify, sha256};
use crate::protocol::{
    AuthenticatorKind, CapabilityManifest, EgressRule, EgressUrlPolicy, HitlProposal,
    HitlSignedReceipt, HitlSignedReceiptHost, HitlVerifier, LlmRole, ResourceQuota,
    ResourceScope, RiskTier, ScopePermission, sign_capability_manifest, sign_hitl_receipt,
    validate_capability_manifest,
};

pub const VEX_IDL_OK: i32 = 0;
pub const VEX_IDL_ERR_NULL_PTR: i32 = -1;
pub const VEX_IDL_ERR_CODEC: i32 = -2;

#[repr(C)] #[derive(Clone, Copy)] pub struct VexIdlBytes { pub ptr: *const u8, pub len: usize }
#[repr(C)] #[derive(Clone, Copy)] pub struct VexIdlStr { pub ptr: *const c_char, pub len: usize }
#[repr(C)] #[derive(Clone, Copy)] pub struct VexHitlProposal {
    pub proposal_id: VexIdlStr, pub capability_scope: VexIdlStr, pub action_summary: VexIdlStr,
    pub risk: u32, pub payload_sha256: VexIdlBytes, pub issued_at_ms: u64, pub expires_at_ms: u64,
}
#[repr(C)] #[derive(Clone, Copy)] pub struct VexHitlSignedReceipt {
    pub proposal: VexHitlProposal, pub authenticator: u32, pub signer_pubkey: VexIdlBytes,
    pub nonce: VexIdlBytes, pub signed_at_ms: u64, pub ed25519_signature: VexIdlBytes,
}
#[repr(C)] #[derive(Clone, Copy)] pub struct VexResourceScope {
    pub scope_ns: VexIdlStr, pub path_pattern: VexIdlStr, pub permission: u32,
    pub max_input_taint: u8, pub requires_hitl: bool,
}
#[repr(C)] #[derive(Clone, Copy)] pub struct VexResourceScopeSlice { pub ptr: *const VexResourceScope, pub len: usize }
#[repr(C)] #[derive(Clone, Copy)] pub struct VexEgressRule {
    pub host_pattern: VexIdlStr, pub port: u16, pub tls_required: bool,
    pub url_policy: u32, pub max_response_bytes: u64,
}
#[repr(C)] #[derive(Clone, Copy)] pub struct VexEgressRuleSlice { pub ptr: *const VexEgressRule, pub len: usize }
#[repr(C)] #[derive(Clone, Copy)] pub struct VexResourceQuota {
    pub max_wall_ms: u64, pub max_cpu_ms: u64, pub max_memory_bytes: u64,
    pub max_tool_calls: u32, pub max_egress_bytes: u64,
}
#[repr(C)] #[derive(Clone, Copy)] pub struct VexCapabilityManifest {
    pub manifest_id: VexIdlStr, pub agent_id: VexIdlStr, pub role: u32,
    pub issued_at_ms: u64, pub expires_at_ms: u64, pub scopes: VexResourceScopeSlice,
    pub egress_rules: VexEgressRuleSlice, pub quota: VexResourceQuota,
    pub issuer_pubkey: VexIdlBytes, pub manifest_sha256: VexIdlBytes, pub ed25519_signature: VexIdlBytes,
}
pub struct VexHitlVerifier { inner: HitlVerifier }

unsafe fn decode_bytes(b: VexIdlBytes) -> Option<Vec<u8>> {
    if b.len == 0 { return Some(Vec::new()); }
    if b.ptr.is_null() || b.len > (1 << 20) { return None; }
    Some(unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec())
}
unsafe fn decode_str(s: VexIdlStr) -> Option<String> {
    if s.len == 0 { return Some(String::new()); }
    if s.ptr.is_null() || s.len > (1 << 20) { return None; }
    std::str::from_utf8(unsafe { std::slice::from_raw_parts(s.ptr.cast::<u8>(), s.len) }).ok().map(ToOwned::to_owned)
}
unsafe fn convert_proposal(p: &VexHitlProposal) -> Option<HitlProposal> {
    let risk = u8::try_from(p.risk).ok().and_then(|v| RiskTier::from_u8(v).ok())?;
    Some(HitlProposal {
        proposal_id: unsafe { decode_str(p.proposal_id) }?, capability_scope: unsafe { decode_str(p.capability_scope) }?,
        action_summary: unsafe { decode_str(p.action_summary) }?, risk,
        payload_sha256: unsafe { decode_bytes(p.payload_sha256) }?, issued_at_ms: p.issued_at_ms, expires_at_ms: p.expires_at_ms,
    })
}
unsafe fn convert_manifest(m: &VexCapabilityManifest) -> Option<CapabilityManifest> {
    let role = u8::try_from(m.role).ok().and_then(|v| LlmRole::from_u8(v).ok())?;
    if (m.scopes.len > 0 && m.scopes.ptr.is_null()) || m.scopes.len > 4096 { return None; }
    if (m.egress_rules.len > 0 && m.egress_rules.ptr.is_null()) || m.egress_rules.len > 4096 { return None; }
    let mut scopes = Vec::with_capacity(m.scopes.len);
    if m.scopes.len > 0 {
        for s in unsafe { std::slice::from_raw_parts(m.scopes.ptr, m.scopes.len) } {
            let permission = u8::try_from(s.permission).ok().and_then(|v| ScopePermission::from_u8(v).ok())?;
            scopes.push(ResourceScope {
                scope_ns: unsafe { decode_str(s.scope_ns) }?, path_pattern: unsafe { decode_str(s.path_pattern) }?,
                permission, max_input_taint: s.max_input_taint, requires_hitl: s.requires_hitl,
            });
        }
    }
    let mut egress_rules = Vec::with_capacity(m.egress_rules.len);
    if m.egress_rules.len > 0 {
        for r in unsafe { std::slice::from_raw_parts(m.egress_rules.ptr, m.egress_rules.len) } {
            let url_policy = u8::try_from(r.url_policy).ok().and_then(|v| EgressUrlPolicy::from_u8(v).ok())?;
            egress_rules.push(EgressRule {
                host_pattern: unsafe { decode_str(r.host_pattern) }?, port: r.port,
                tls_required: r.tls_required, url_policy, max_response_bytes: r.max_response_bytes,
            });
        }
    }
    Some(CapabilityManifest {
        manifest_id: unsafe { decode_str(m.manifest_id) }?, agent_id: unsafe { decode_str(m.agent_id) }?,
        role, issued_at_ms: m.issued_at_ms, expires_at_ms: m.expires_at_ms, scopes, egress_rules,
        quota: ResourceQuota {
            max_wall_ms: m.quota.max_wall_ms, max_cpu_ms: m.quota.max_cpu_ms, max_memory_bytes: m.quota.max_memory_bytes,
            max_tool_calls: m.quota.max_tool_calls, max_egress_bytes: m.quota.max_egress_bytes,
        },
        issuer_pubkey: unsafe { decode_bytes(m.issuer_pubkey) }?,
        manifest_sha256: unsafe { decode_bytes(m.manifest_sha256) }?,
        ed25519_signature: unsafe { decode_bytes(m.ed25519_signature) }?,
    })
}

#[no_mangle] pub extern "C" fn vex_idl_spec_count() -> u32 { 3 }

#[no_mangle]
pub unsafe extern "C" fn vex_idl_sha256(data: *const u8, len: usize, out_digest: *mut u8) -> i32 {
    if out_digest.is_null() || (len > 0 && data.is_null()) { return VEX_IDL_ERR_NULL_PTR; }
    let d = sha256(if len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(data, len) } });
    unsafe { std::ptr::copy_nonoverlapping(d.as_ptr(), out_digest, 32) };
    VEX_IDL_OK
}
#[no_mangle]
pub unsafe extern "C" fn vex_idl_ed25519_public_key(seed: *const u8, out_pubkey: *mut u8) -> i32 {
    if seed.is_null() || out_pubkey.is_null() { return VEX_IDL_ERR_NULL_PTR; }
    let mut s = [0u8; 32];
    unsafe { std::ptr::copy_nonoverlapping(seed, s.as_mut_ptr(), 32) };
    let pk = ed25519_public_key(&s);
    unsafe { std::ptr::copy_nonoverlapping(pk.as_ptr(), out_pubkey, 32) };
    VEX_IDL_OK
}
#[no_mangle]
pub unsafe extern "C" fn vex_idl_ed25519_sign(seed: *const u8, msg: *const u8, msg_len: usize, out_sig: *mut u8) -> i32 {
    if seed.is_null() || out_sig.is_null() || (msg_len > 0 && msg.is_null()) { return VEX_IDL_ERR_NULL_PTR; }
    let mut s = [0u8; 32];
    unsafe { std::ptr::copy_nonoverlapping(seed, s.as_mut_ptr(), 32) };
    let sig = ed25519_sign(&s, if msg_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(msg, msg_len) } });
    unsafe { std::ptr::copy_nonoverlapping(sig.as_ptr(), out_sig, 64) };
    VEX_IDL_OK
}
#[no_mangle]
pub unsafe extern "C" fn vex_idl_ed25519_verify(pubkey: *const u8, msg: *const u8, msg_len: usize, sig: *const u8) -> i32 {
    if pubkey.is_null() || sig.is_null() || (msg_len > 0 && msg.is_null()) { return VEX_IDL_ERR_NULL_PTR; }
    let (mut pk, mut sg) = ([0u8; 32], [0u8; 64]);
    unsafe { std::ptr::copy_nonoverlapping(pubkey, pk.as_mut_ptr(), 32); std::ptr::copy_nonoverlapping(sig, sg.as_mut_ptr(), 64); }
    let m = if msg_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(msg, msg_len) } };
    if ed25519_verify(&pk, m, &sg) { VEX_IDL_OK } else { VEX_IDL_ERR_CODEC }
}
#[no_mangle]
pub unsafe extern "C" fn vex_idl_hitl_verifier_create(trusted_pubkeys_flat: *const u8, key_count: usize) -> *mut VexHitlVerifier {
    if key_count > 0 && trusted_pubkeys_flat.is_null() { return std::ptr::null_mut(); }
    let mut keys = Vec::with_capacity(key_count);
    for i in 0..key_count {
        let mut k = [0u8; 32];
        unsafe { std::ptr::copy_nonoverlapping(trusted_pubkeys_flat.add(i * 32), k.as_mut_ptr(), 32) };
        keys.push(k);
    }
    Box::into_raw(Box::new(VexHitlVerifier { inner: HitlVerifier::new(keys) }))
}
#[no_mangle]
pub unsafe extern "C" fn vex_idl_hitl_verifier_destroy(verifier: *mut VexHitlVerifier) {
    if !verifier.is_null() { drop(unsafe { Box::from_raw(verifier) }); }
}
#[no_mangle]
pub unsafe extern "C" fn vex_idl_hitl_sign_c_receipt(
    seed: *const u8, proposal: *const VexHitlProposal, authenticator: u32, nonce: VexIdlBytes,
    signed_at_ms: u64, out_pubkey: *mut u8, out_sig: *mut u8,
) -> i32 {
    if seed.is_null() || proposal.is_null() || out_pubkey.is_null() || out_sig.is_null() { return VEX_IDL_ERR_NULL_PTR; }
    let Some(prop) = (unsafe { convert_proposal(&*proposal) }) else { return VEX_IDL_ERR_CODEC; };
    let Some(auth) = u8::try_from(authenticator).ok().and_then(|v| AuthenticatorKind::from_u8(v).ok()) else { return VEX_IDL_ERR_CODEC; };
    let Some(nonce_vec) = (unsafe { decode_bytes(nonce) }) else { return VEX_IDL_ERR_CODEC; };
    let mut s = [0u8; 32];
    unsafe { std::ptr::copy_nonoverlapping(seed, s.as_mut_ptr(), 32) };
    let signed = sign_hitl_receipt(&s, prop, auth, nonce_vec, signed_at_ms);
    unsafe {
        std::ptr::copy_nonoverlapping(signed.signer_pubkey.as_ptr(), out_pubkey, 32);
        std::ptr::copy_nonoverlapping(signed.ed25519_signature.as_ptr(), out_sig, 64);
    }
    VEX_IDL_OK
}
#[no_mangle]
pub unsafe extern "C" fn vex_idl_hitl_verify_c_receipt(
    verifier: *mut VexHitlVerifier, receipt: *const VexHitlSignedReceipt, expected_sha256: *const u8, now_unix_ms: u64,
) -> i32 {
    if verifier.is_null() || receipt.is_null() || expected_sha256.is_null() { return VEX_IDL_ERR_NULL_PTR; }
    let r_c = unsafe { &*receipt };
    let Some(proposal) = (unsafe { convert_proposal(&r_c.proposal) }) else { return VEX_IDL_ERR_CODEC; };
    let Some(authenticator) = u8::try_from(r_c.authenticator).ok().and_then(|v| AuthenticatorKind::from_u8(v).ok()) else { return VEX_IDL_ERR_CODEC; };
    let (Some(signer_pubkey), Some(nonce), Some(ed25519_signature)) = (
        unsafe { decode_bytes(r_c.signer_pubkey) }, unsafe { decode_bytes(r_c.nonce) }, unsafe { decode_bytes(r_c.ed25519_signature) },
    ) else { return VEX_IDL_ERR_CODEC; };
    let r = HitlSignedReceipt { proposal, authenticator, signer_pubkey, nonce, signed_at_ms: r_c.signed_at_ms, ed25519_signature };
    match (unsafe { &mut *verifier }).inner.verify_and_consume(&r, unsafe { std::slice::from_raw_parts(expected_sha256, 32) }, now_unix_ms) {
        Ok(_) => VEX_IDL_OK, Err(e) => 100 + (e as i32),
    }
}
#[no_mangle]
pub unsafe extern "C" fn vex_idl_sign_c_manifest(
    seed: *const u8, manifest: *const VexCapabilityManifest, out_pubkey: *mut u8, out_sha256: *mut u8, out_sig: *mut u8,
) -> i32 {
    if seed.is_null() || manifest.is_null() || out_pubkey.is_null() || out_sha256.is_null() || out_sig.is_null() { return VEX_IDL_ERR_NULL_PTR; }
    let Some(m) = (unsafe { convert_manifest(&*manifest) }) else { return VEX_IDL_ERR_CODEC; };
    let mut s = [0u8; 32];
    unsafe { std::ptr::copy_nonoverlapping(seed, s.as_mut_ptr(), 32) };
    let signed = sign_capability_manifest(&s, m);
    unsafe {
        std::ptr::copy_nonoverlapping(signed.issuer_pubkey.as_ptr(), out_pubkey, 32);
        std::ptr::copy_nonoverlapping(signed.manifest_sha256.as_ptr(), out_sha256, 32);
        std::ptr::copy_nonoverlapping(signed.ed25519_signature.as_ptr(), out_sig, 64);
    }
    VEX_IDL_OK
}
#[no_mangle]
pub unsafe extern "C" fn vex_idl_validate_c_manifest(manifest: *const VexCapabilityManifest, now_unix_ms: u64) -> i32 {
    if manifest.is_null() { return VEX_IDL_ERR_NULL_PTR; }
    let Some(m) = (unsafe { convert_manifest(&*manifest) }) else { return VEX_IDL_ERR_CODEC; };
    match validate_capability_manifest(&m, None, now_unix_ms) { Ok(true) => VEX_IDL_OK, Ok(false) => VEX_IDL_ERR_CODEC, Err(e) => 200 + (e as i32) }
}
