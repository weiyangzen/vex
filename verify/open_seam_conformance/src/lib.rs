// SPDX-License-Identifier: Apache-2.0
//! VURO v1.3 Open-Seam Wire Conformance Harness (`top#M-010`).

pub mod vectors;
pub mod wire_v2;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use vuro_async_net_tls::{classify_ip_egress, EgressDenyReason, EgressPolicy};
use vuro_open_idls::{parse_and_validate_wit, WitDocument, WitParseError};
use vuro_os_sandbox::policy::{validate_clean_abs_path, validate_env_key, SandboxPolicy};

pub use vectors::{
    build_golden_vectors_v1_3, render_golden_vectors_json, verify_golden_vectors_json,
    GoldenVectorBundle, HitlV2GoldenVector, HostAbiV2LayoutVector, ManifestV2GoldenVector,
    GOLDEN_VECTORS_SCHEMA,
};
pub use wire_v2::{
    authenticator_meets_risk, decode_hex, decode_hex_array, encode_cap_manifest_v2_preimage,
    encode_hex, encode_hitl_receipt_v2_preimage, sign_capability_manifest_v2, sign_hitl_receipt_v2,
    validate_capability_manifest_v2, ActionIntentV2, ActionOpV2, CapabilityManifestV2,
    HitlVerifierV2, ManifestValidatorV2, ProvenanceChannel, SemanticDiffV2, SemanticMembraneV2,
    SemanticNodeV2, CAP_MANIFEST_DOMAIN_TAG_V2, DEFAULT_MAX_CLOCK_SKEW_MS,
    HITL_RECEIPT_DOMAIN_TAG_V2, MAX_HITL_NONCE_LEN, MAX_MANIFEST_MEMORY_BYTES, MIN_HITL_NONCE_LEN,
    ORIGIN_HASH_LEN,
};

pub const AGENT_CAPABILITY_MANIFEST_V0_2_WIT: &str = include_str!("../specs_v0_2/AgentCapabilityManifest.wit");
pub const HITL_SIGNED_RECEIPT_V0_2_WIT: &str = include_str!("../specs_v0_2/HitlSignedReceipt.wit");
pub const SEMANTIC_MEMBRANE_V0_2_WIT: &str = include_str!("../specs_v0_2/SemanticMembrane.wit");

pub const CANONICAL_V0_2_SPECS: [(&str, &str); 3] = [
    ("AgentCapabilityManifest.wit", AGENT_CAPABILITY_MANIFEST_V0_2_WIT),
    ("HitlSignedReceipt.wit", HITL_SIGNED_RECEIPT_V0_2_WIT),
    ("SemanticMembrane.wit", SEMANTIC_MEMBRANE_V0_2_WIT),
];

pub fn load_v0_2_specs() -> Result<Vec<WitDocument>, WitParseError> {
    CANONICAL_V0_2_SPECS.iter().map(|(n, s)| parse_and_validate_wit(n, s)).collect()
}

pub fn verify_platform_open_seams() -> Result<(), String> {
    let l = HostAbiV2LayoutVector::measure_live();
    if (l.ring_hdr_size, l.frame_desc_size, l.lease_v2_size) != (192, 64, 64) || l.crc32_ieee_check_u32 != 0xcbf4_3926 {
        return Err("PLT-015 host_abi_v2 layout or CRC32 mismatch".into());
    }
    SandboxPolicy::strict_compute().validate().map_err(|e| format!("PLT-017 policy: {e:?}"))?;
    validate_env_key("VURO_CONFORMANCE_MODE").map_err(|e| format!("PLT-017 env: {e:?}"))?;
    if validate_env_key("BAD=KEY").is_ok() { return Err("PLT-017 accepted malformed env key".into()); }
    validate_clean_abs_path(Path::new("/usr/bin")).map_err(|e| format!("PLT-017 path: {e:?}"))?;
    if validate_clean_abs_path(Path::new("relative/../escape")).is_ok() { return Err("PLT-017 accepted traversal path".into()); }

    let v0_1 = vuro_open_idls::load_canonical_specs().map_err(|e| format!("PLT-018: {e}"))?;
    if v0_1.len() != 3 || !v0_1.iter().all(|d| d.package.version == (0, 1, 0)) {
        return Err("PLT-018 frozen @0.1.0 WIT specs changed".into());
    }
    let _egress = EgressPolicy::default();
    if classify_ip_egress(IpAddr::V4(Ipv4Addr::LOCALHOST)) != Err(EgressDenyReason::Loopback)
        || classify_ip_egress(IpAddr::V6(Ipv6Addr::LOCALHOST)) != Err(EgressDenyReason::Loopback)
        || classify_ip_egress(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))).is_ok()
        || classify_ip_egress(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))).is_err()
    {
        return Err("PLT-019 SSRF egress classification invariant failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;

    use vuro_host_abi_v2::{
        compute_ring_layout, crc32_ieee, ExternalBufferLeaseV2, LeaseV2Error, RingConfig,
        RingError, ShmRegion, ShmRing, VuroBufferLeaseV2, VuroShmRingHdr, VURO_BUF_V2_DETACHED,
        VURO_CAP_BUF_ALL, VURO_CAP_RING_DEFAULT, VURO_LEASE_V2_MAGIC, VURO_SHM_RING_MAGIC,
    };
    use vuro_open_idls::crypto::{ed25519_public_key, sha256};
    use vuro_open_idls::protocol::{
        sign_hitl_receipt, AuthenticatorKind, DispatchStatus, EgressRule, EgressUrlPolicy,
        HitlProposal, LlmRole, ManifestError, RectF32, ResourceQuota, ResourceScope, RiskTier,
        ScopePermission, TaintLabel, VerifyError,
    };

    #[test]
    fn test_host_abi_v2_layout_and_crc32() {
        let l = HostAbiV2LayoutVector::measure_live();
        assert_eq!((l.abi_version, l.cache_line_bytes), (2, 64));
        assert_eq!(l.ring_magic_u64.to_be_bytes(), *b"VURORING");
        assert_eq!(l.lease_v2_magic_u32.to_be_bytes(), *b"VLS2");
        assert_eq!((l.ring_hdr_size, l.ring_hdr_align, l.ring_hdr_head_seq_offset, l.ring_hdr_tail_seq_offset), (192, 64, 64, 128));
        assert_eq!((l.frame_desc_size, l.frame_desc_align, l.frame_desc_inline_data_offset, l.frame_inline_cap), (64, 64, 40, 24));
        assert_eq!((l.lease_v2_size, l.lease_v2_align, l.lease_v2_state_offset, l.lease_v2_epoch_offset, l.lease_v2_aba_gen_offset), (64, 64, 4, 8, 16));
        assert_eq!((l.lease_v2_lease_counts_offset, l.lease_v2_byte_len_offset, l.lease_token_v2_size), (24, 32, 24));
        assert_eq!((crc32_ieee(b"123456789"), crc32_ieee(b"")), (0xcbf4_3926, 0));
    }

    #[test]
    fn test_shm_ring_spsc_inline_and_slab_roundtrip() {
        let cfg = RingConfig::spsc_default(8, 256, true);
        let layout = compute_ring_layout(cfg.ring_capacity, cfg.slab_slot_count, cfg.slab_slot_size).unwrap();
        let shm = ShmRegion::new_anonymous(layout.total_bytes).unwrap();
        let ring = ShmRing::init_in_shm(&shm, 0, cfg).unwrap();
        assert_eq!(unsafe { &*(shm.as_ptr() as *const VuroShmRingHdr) }.magic, VURO_SHM_RING_MAGIC);
        let slab_msg = vec![0x5au8; 180];
        ring.try_send(7, b"vuro-v1.3-inline").unwrap();
        ring.try_send(9, &slab_msg).unwrap();
        let peer = ShmRing::attach_in_shm(&shm, 0, VURO_CAP_RING_DEFAULT).unwrap();
        assert_eq!(peer.try_recv_zero_copy().unwrap().as_bytes(), b"vuro-v1.3-inline");
        assert_eq!(peer.try_recv_zero_copy().unwrap().as_bytes(), slab_msg.as_slice());
        assert!(matches!(peer.try_recv_zero_copy(), Err(RingError::RingEmpty)));
    }

    #[test]
    fn test_external_buffer_lease_v2_epoch_aba_gen_and_detach() {
        let shm = ShmRegion::new_anonymous(4096).unwrap();
        let lease = ExternalBufferLeaseV2::init_resizable(&shm, 0, 64, 64, 512, VURO_CAP_BUF_ALL).unwrap();
        let ctrl = unsafe { &*(shm.as_ptr() as *const VuroBufferLeaseV2) };
        assert_eq!(ctrl.magic, VURO_LEASE_V2_MAGIC);
        let (ep0, aba0) = (ctrl.epoch.load(Ordering::Acquire), ctrl.aba_gen.load(Ordering::Acquire));

        let (wtok, wptr, wlen) = lease.acquire_write_token().unwrap();
        assert_eq!(wlen, 64);
        assert!(matches!(lease.acquire_read_token(), Err(LeaseV2Error::LeaseBusy { .. })));
        unsafe { std::ptr::copy_nonoverlapping(b"VLS2-OK!".as_ptr(), wptr, 8) };
        lease.release_token(wtok).unwrap();

        let (rtok_r, rptr, rlen) = lease.acquire_read_token().unwrap();
        assert_eq!((rlen, unsafe { std::slice::from_raw_parts(rptr, 8) }), (64, &b"VLS2-OK!"[..]));
        assert!(matches!(lease.detach(), Err(LeaseV2Error::LeaseBusy { .. })));
        lease.release_token(rtok_r).unwrap();

        lease.resize(128).unwrap();
        assert_eq!((ctrl.epoch.load(Ordering::Acquire), ctrl.aba_gen.load(Ordering::Acquire)), (ep0 + 1, aba0));
        assert!(matches!(lease.release_token(rtok_r), Err(LeaseV2Error::StaleEpoch { .. })));

        let (rtok_d, _, new_len) = lease.acquire_read_token().unwrap();
        assert_eq!(new_len, 128);
        lease.release_token(rtok_d).unwrap();

        lease.detach().unwrap();
        assert_eq!(ctrl.state.load(Ordering::Acquire), VURO_BUF_V2_DETACHED);
        assert_eq!((ctrl.epoch.load(Ordering::Acquire), ctrl.aba_gen.load(Ordering::Acquire)), (ep0 + 2, aba0 + 1));
        assert!(matches!(lease.release_token(rtok_d), Err(LeaseV2Error::StaleAbaGeneration { .. })));
        assert!(matches!(lease.acquire_read_token(), Err(LeaseV2Error::Detached)));
        assert!(matches!(lease.acquire_write_token(), Err(LeaseV2Error::Detached)));
        assert!(matches!(lease.resize(64), Err(LeaseV2Error::Detached)));
    }

    #[test]
    fn test_wit_v0_2_specs_parse_spdx_packages_and_v0_1_frozen() {
        let docs = load_v0_2_specs().expect("all @0.2.0 WIT specs must parse");
        let ids: Vec<String> = docs.iter().map(|d| d.package.canonical_id()).collect();
        assert_eq!(ids, vec!["vuro:agent-capability-manifest@0.2.0", "vuro:hitl-signed-receipt@0.2.0", "vuro:semantic-membrane@0.2.0"]);
        for (name, src) in CANONICAL_V0_2_SPECS {
            assert!(src.starts_with("// SPDX-License-Identifier: Apache-2.0 OR CC0-1.0\n"), "{name} missing SPDX");
        }
        assert!(AGENT_CAPABILITY_MANIFEST_V0_2_WIT.contains("require-hitl-receipt-for-writes: bool"));
        assert!(AGENT_CAPABILITY_MANIFEST_V0_2_WIT.contains("vuro.cap.manifest.v2\\0"));
        assert!(HITL_SIGNED_RECEIPT_V0_2_WIT.contains("vuro.hitl.receipt.v2\\0") && HITL_SIGNED_RECEIPT_V0_2_WIT.contains("clock-skew-future"));
        assert!(!HITL_SIGNED_RECEIPT_V0_2_WIT.to_ascii_lowercase().contains("hmac"));
        for tok in ["enum provenance-channel", "origin-hash: list<u8>", "parent-id: option<u64>", "caller-channel: provenance-channel", "hitl-receipt-nonce: option<list<u8>>", "navigate,"] {
            assert!(SEMANTIC_MEMBRANE_V0_2_WIT.contains(tok), "missing token {tok}");
        }
        assert!(vuro_open_idls::load_canonical_specs().unwrap().iter().all(|d| d.package.version == (0, 1, 0)));
    }

    #[test]
    fn test_hitl_v2_verify_positive_negative_and_domain_separation() {
        let (seed_ok, seed_other) = ([0x33u8; 32], [0x44u8; 32]);
        let payload_hash = sha256(b"action:deploy:release-1.3");
        let prop = HitlProposal {
            proposal_id: "p-100".into(), capability_scope: "release:deploy".into(), action_summary: "Deploy v1.3".into(),
            risk: RiskTier::Critical, payload_sha256: payload_hash.to_vec(), issued_at_ms: 10_000, expires_at_ms: 60_000,
        };
        let receipt = sign_hitl_receipt_v2(&seed_ok, prop.clone(), AuthenticatorKind::HardwareSecurityKey, vec![0x99u8; 16], 12_000);
        let mut v = HitlVerifierV2::new(vec![ed25519_public_key(&seed_ok)]);

        let legacy = sign_hitl_receipt(&seed_ok, prop.clone(), AuthenticatorKind::HardwareSecurityKey, vec![0x99u8; 16], 12_000);
        assert_eq!(v.verify_and_consume(&legacy, &payload_hash, 15_000), Err(VerifyError::InvalidEd25519Signature));
        let mut short_nonce = receipt.clone(); short_nonce.nonce = vec![1u8; 8];
        assert_eq!(v.verify_and_consume(&short_nonce, &payload_hash, 15_000), Err(VerifyError::InvalidFrame));
        assert_eq!(v.verify_and_consume(&receipt, &sha256(b"wrong"), 15_000), Err(VerifyError::PayloadSha256Mismatch));
        assert_eq!(v.verify_and_consume(&sign_hitl_receipt_v2(&seed_other, prop.clone(), AuthenticatorKind::HardwareSecurityKey, vec![0x12u8; 16], 12_000), &payload_hash, 15_000), Err(VerifyError::UntrustedSigner));
        assert_eq!(v.verify_and_consume(&sign_hitl_receipt_v2(&seed_ok, prop.clone(), AuthenticatorKind::SecureEnclavePin, vec![0x13u8; 16], 12_000), &payload_hash, 15_000), Err(VerifyError::AuthenticatorInsufficient));
        assert_eq!(v.verify_and_consume(&receipt, &payload_hash, 60_001), Err(VerifyError::ExpiredReceipt));
        assert_eq!(v.verify_and_consume(&sign_hitl_receipt_v2(&seed_ok, prop.clone(), AuthenticatorKind::HardwareSecurityKey, vec![0x14u8; 16], 50_000), &payload_hash, 15_000), Err(VerifyError::ClockSkewFuture));
        assert_eq!(v.verify_and_consume(&sign_hitl_receipt_v2(&seed_ok, prop.clone(), AuthenticatorKind::HardwareSecurityKey, vec![0x15u8; 16], 9_999), &payload_hash, 15_000), Err(VerifyError::ClockSkewFuture));
        let mut flipped = receipt.clone(); flipped.ed25519_signature[63] ^= 0x01;
        assert_eq!(v.verify_and_consume(&flipped, &payload_hash, 15_000), Err(VerifyError::InvalidEd25519Signature));
        assert_eq!(v.verify_and_consume(&receipt, &payload_hash, 15_000), Ok(prop.clone()));
        assert_eq!(v.consumed_nonce_count(), 1);
        assert_eq!(v.verify_and_consume(&receipt, &payload_hash, 15_001), Err(VerifyError::NonceReplayed));
        assert_eq!(v.verify_and_consume(&sign_hitl_receipt_v2(&seed_ok, prop, AuthenticatorKind::HardwareSecurityKey, vec![0x77u8; 16], 12_500), &payload_hash, 15_002), Err(VerifyError::NonceReplayed));
    }

    #[test]
    fn test_manifest_v2_validate_positive_and_negative_cases() {
        let (seed_a, seed_b) = ([0x61u8; 32], [0x62u8; 32]);
        let val = ManifestValidatorV2::new(vec![ed25519_public_key(&seed_a)]);
        let base = CapabilityManifestV2 {
            manifest_id: "m-200".into(), agent_id: "exec-200".into(), role: LlmRole::VerifiedExecutor,
            issued_at_ms: 1_000, expires_at_ms: 10_000,
            scopes: vec![ResourceScope { scope_ns: "doc".into(), path_pattern: "drafts/*".into(), permission: ScopePermission::ReadWrite, max_input_taint: 1, requires_hitl: true }],
            egress_rules: vec![],
            quota: ResourceQuota { max_wall_ms: 5_000, max_cpu_ms: 2_000, max_memory_bytes: 32 << 20, max_tool_calls: 4, max_egress_bytes: 0 },
            require_hitl_receipt_for_writes: true, issuer_pubkey: vec![], manifest_sha256: vec![], ed25519_signature: vec![],
        };
        let signed = sign_capability_manifest_v2(&seed_a, base.clone());
        assert_eq!(val.validate(&signed, 2_000), Ok(true));
        assert_eq!(val.validate(&signed, 10_001), Err(ManifestError::ExpiredManifest));
        assert_eq!(val.validate(&sign_capability_manifest_v2(&seed_b, base.clone()), 2_000), Err(ManifestError::UntrustedIssuer));
        let mut bad_sha = signed.clone(); bad_sha.agent_id = "tampered".into();
        assert_eq!(val.validate(&bad_sha, 2_000), Err(ManifestError::ManifestSha256Mismatch));
        let mut bad_sig = signed; bad_sig.ed25519_signature[10] ^= 0x80;
        assert_eq!(val.validate(&bad_sig, 2_000), Err(ManifestError::InvalidEd25519Signature));
        let mut unguarded = base.clone(); unguarded.scopes[0].requires_hitl = false;
        assert_eq!(val.validate(&sign_capability_manifest_v2(&seed_a, unguarded), 2_000), Err(ManifestError::UnapprovedTaintedWrite));
        let mut qr_w = base.clone(); qr_w.role = LlmRole::QuarantinedReader;
        assert_eq!(val.validate(&sign_capability_manifest_v2(&seed_a, qr_w), 2_000), Err(ManifestError::QuarantinedWriteForbidden));
        let mut qr_e = base.clone(); qr_e.role = LlmRole::QuarantinedReader; qr_e.scopes.clear(); qr_e.quota.max_egress_bytes = 1024;
        assert_eq!(val.validate(&sign_capability_manifest_v2(&seed_a, qr_e), 2_000), Err(ManifestError::QuarantinedEgressForbidden));
        let mut dyn_e = base.clone(); dyn_e.quota.max_egress_bytes = 4096;
        dyn_e.egress_rules.push(EgressRule { host_pattern: "api.example.invalid".into(), port: 443, tls_required: true, url_policy: EgressUrlPolicy::DynamicTaintedUrl, max_response_bytes: 1024 });
        assert_eq!(val.validate(&sign_capability_manifest_v2(&seed_a, dyn_e), 2_000), Err(ManifestError::DynamicTaintedEgressForbidden));
        let mut bad_q = base; bad_q.quota.max_cpu_ms = 9_999;
        assert_eq!(val.validate(&sign_capability_manifest_v2(&seed_a, bad_q), 2_000), Err(ManifestError::InvalidQuota));
    }

    #[test]
    fn test_semantic_membrane_v2_taint_channel_and_navigate() {
        let mut mem = SemanticMembraneV2::new(5, b"https://example.invalid");
        mem.upsert_node(SemanticNodeV2 {
            node_id: 10, parent_id: Some(1), role: "link".into(), label: "Open invoice".into(), value_preview: None,
            bounds: RectF32 { x: 0.0, y: 0.0, width: 120.0, height: 24.0 },
            taint: TaintLabel::AuthenticatedUser, channel: ProvenanceChannel::Web, interactive: true, focused: false, revision: 6,
        });
        let diff = mem.snapshot_diff(5);
        assert_eq!((diff.origin_hash, diff.upserted.len(), diff.upserted[0].parent_id), (sha256(b"https://example.invalid"), 1, Some(1)));
        let base = ActionIntentV2 {
            intent_id: "nav-1".into(), target_node_id: 10, expected_revision: 6, op: ActionOpV2::Navigate,
            text_payload: None, dx: 0.0, dy: 0.0, caller_taint: TaintLabel::AuthenticatedUser,
            caller_channel: ProvenanceChannel::Mail, hitl_receipt_nonce: None,
        };
        assert_eq!(mem.dispatch_action(&base).status, DispatchStatus::HitlReceiptRequired);
        assert_eq!(mem.dispatch_action(&ActionIntentV2 { expected_revision: 4, ..base.clone() }).status, DispatchStatus::RejectedStaleRevision);
        assert_eq!(mem.dispatch_action(&ActionIntentV2 { caller_taint: TaintLabel::QuarantinedPayload, ..base.clone() }).status, DispatchStatus::RejectedTaintEscalation);
        assert_eq!(mem.dispatch_action(&ActionIntentV2 { target_node_id: 999, ..base.clone() }).status, DispatchStatus::NodeNotFound);
        assert_eq!(mem.dispatch_action(&ActionIntentV2 { hitl_receipt_nonce: Some(vec![0xabu8; 16]), ..base }).status, DispatchStatus::Applied);
    }

    #[test]
    fn test_golden_vectors_roundtrip_tamper_and_disk_sync() {
        let json = render_golden_vectors_json(&build_golden_vectors_v1_3());
        verify_golden_vectors_json(&json).expect("fresh vectors must verify");
        assert!(verify_golden_vectors_json(&json.replacen("3421780262", "1", 1)).is_err());
        assert!(verify_golden_vectors_json(&json.replacen("\"hitl_symmetric_mac_allowed\": false", "\"hitl_symmetric_mac_allowed\": true", 1)).is_err());
        let on_disk = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("golden_vectors_v1_3.json")).unwrap();
        verify_golden_vectors_json(&on_disk).expect("disk golden_vectors_v1_3.json must match canonical");
        verify_platform_open_seams().expect("platform open-seam cross-crate invariants must pass");
    }
}
