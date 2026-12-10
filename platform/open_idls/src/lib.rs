//! Apache-2.0/CC0 Open Protocol WIT IDLs (`SemanticMembrane.wit`, `HitlSignedReceipt.wit`,
//! `AgentCapabilityManifest.wit`), deterministic VURO/Rust/C11 binding generator, wire codecs,
//! and constant-time SHA-256/Ed25519 receipt & capability manifest validators.

pub mod c_abi;
pub mod codegen;
pub mod crypto;
pub mod protocol;
pub mod wit_ast;

pub use codegen::{emit_c11_header, emit_rust_bindings, emit_vuro_module};
pub use crypto::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, sha256, sha512};
pub use protocol::*;
pub use wit_ast::{
    PackageId, WitDocument, WitField, WitFunc, WitInterface, WitParseError, WitPrim, WitType,
    WitTypeDef, WitTypeKind, WitWorld, parse_and_validate_wit, validate_wit_document,
};

pub const SEMANTIC_MEMBRANE_WIT: &str = include_str!("../specs/SemanticMembrane.wit");
pub const HITL_SIGNED_RECEIPT_WIT: &str = include_str!("../specs/HitlSignedReceipt.wit");
pub const AGENT_CAPABILITY_MANIFEST_WIT: &str = include_str!("../specs/AgentCapabilityManifest.wit");

pub const CANONICAL_SPECS: [(&str, &str); 3] = [
    ("SemanticMembrane.wit", SEMANTIC_MEMBRANE_WIT),
    ("HitlSignedReceipt.wit", HITL_SIGNED_RECEIPT_WIT),
    ("AgentCapabilityManifest.wit", AGENT_CAPABILITY_MANIFEST_WIT),
];

pub fn load_canonical_specs() -> Result<Vec<WitDocument>, WitParseError> {
    CANONICAL_SPECS.iter().map(|(name, src)| parse_and_validate_wit(name, src)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn test_sha256_and_rfc8032_ed25519_official_vectors() {
        assert_eq!(&sha256(b""), unhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").as_slice());
        assert_eq!(&sha256(b"abc"), unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").as_slice());
        assert!(ct_eq(b"vuro-open-idl", b"vuro-open-idl") && !ct_eq(b"vuro-open-idl", b"vuro-open-idm"));
        for (sk_hex, pk_hex, msg, sig_hex) in [
            ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
             "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", &b""[..],
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
             "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", &[0x72u8][..],
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ] {
            let sk: [u8; 32] = unhex(sk_hex).try_into().unwrap();
            let pk: [u8; 32] = unhex(pk_hex).try_into().unwrap();
            let expected_sig: [u8; 64] = unhex(sig_hex).try_into().unwrap();
            assert_eq!(ed25519_public_key(&sk), pk);
            let sig = ed25519_sign(&sk, msg);
            assert_eq!(sig, expected_sig);
            assert!(ed25519_verify(&pk, msg, &sig));
            let mut bad = sig; bad[63] ^= 0x01;
            assert!(!ed25519_verify(&pk, msg, &bad) && !ed25519_verify(&pk, b"tampered", &sig));
            let mut non_canon = sig; non_canon[32..64].fill(0xff);
            assert!(!ed25519_verify(&pk, msg, &non_canon));
        }
    }

    #[test]
    fn test_wit_parser_canonical_and_adversarial_rejections() {
        let docs = load_canonical_specs().expect("canonical WIT specs must parse");
        assert_eq!(docs.len(), 3);
        assert_eq!(docs[0].package.canonical_id(), "vuro:semantic-membrane@0.1.0");
        assert_eq!(docs[1].package.canonical_id(), "vuro:hitl-signed-receipt@0.1.0");
        assert_eq!(docs[2].package.canonical_id(), "vuro:agent-capability-manifest@0.1.0");
        for bad in [
            "package vuro:no-spdx@0.1.0; interface i { enum e { a } }",
            "// SPDX-License-Identifier: Apache-2.0\npackage vuro:bad_ident@0.1.0; interface i { enum e { a } }",
            "// SPDX-License-Identifier: CC0-1.0\npackage vuro:undef@0.1.0; interface i { record r { f: missing-ty } }",
            "// SPDX-License-Identifier: Apache-2.0\npackage vuro:dup@0.1.0; interface i { enum e { a, a } }",
            "// SPDX-License-Identifier: Apache-2.0\npackage vuro:cyc@0.1.0; interface i { record a { b: b } record b { a: option<a> } }",
        ] {
            assert!(parse_and_validate_wit("bad.wit", bad).is_err(), "expected failure on: {bad}");
        }
    }

    #[test]
    fn test_vuro_v12_typechecks_all_generated_vx_modules() {
        for doc in &load_canonical_specs().unwrap() {
            let vuro_src = emit_vuro_module(doc);
            let out = vuro_v12::compile_source(format!("{}.vuro", doc.package.name), &vuro_src);
            assert!(out.is_ok(), "vuro_v12 failed on {}:\n{}\n{}", doc.source_name, vuro_src, out.diagnostics_json());
            assert!(out.hir.as_ref().unwrap().stats.externs >= 2);
        }
    }

    #[test]
    fn test_c11_header_sync_and_deterministic_rust_codegen() {
        let docs = load_canonical_specs().unwrap();
        let header_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("include/vuro_open_idls.h");
        assert_eq!(std::fs::read_to_string(&header_path).unwrap(), emit_c11_header(&docs));
        let rs1 = emit_rust_bindings(&docs);
        let rs2 = emit_rust_bindings(&docs);
        assert_eq!(rs1, rs2);
        assert!(rs1.contains("pub trait SemanticMembraneMembraneHost") && rs1.contains("pub trait HitlSignedReceiptHitlHost"));
        assert!(rs1.contains("pub trait AgentCapabilityManifestCapabilityHost"));
    }

    #[test]
    fn test_wire_codecs_roundtrip_and_adversarial_frames() {
        let diff = SemanticDiff {
            base_revision: 1, next_revision: 2,
            upserted: vec![SemanticNode {
                node_id: 42, parent_id: None, role: "button".into(), label: "Submit\nNow".into(),
                value_preview: Some("ok".into()), bounds: RectF32 { x: 1.5, y: -0.0, width: 80.0, height: 24.0 },
                taint: TaintLabel::AuthenticatedUser, interactive: true, focused: true, revision: 2,
            }],
            removed_ids: vec![7, 9], focus_node_id: Some(42), max_taint: TaintLabel::AuthenticatedUser,
        };
        let (bin, json) = (diff.to_binary_vec(), diff.encode_json());
        assert_eq!(SemanticDiff::from_binary_slice(&bin).unwrap(), SemanticDiff::decode_json(&json).unwrap());
        assert!(SemanticDiff::from_binary_slice(&bin[..bin.len() - 1]).is_err());
        let mut trailing = bin; trailing.push(0);
        assert_eq!(SemanticDiff::from_binary_slice(&trailing), Err(CodecError::TrailingBytes));
        assert_eq!(Vec::<u64>::from_binary_slice(&0xffff_ffffu32.to_le_bytes()), Err(CodecError::LengthLimitExceeded));
        assert!(TaintLabel::from_u8(99).is_err() && JsonVal::parse("{\"x\": \"\\ud800\"}").is_err());
    }

    #[test]
    fn test_semantic_membrane_taint_lattice() {
        let mut mem = SemanticMembraneState::new(10);
        mem.upsert_node(SemanticNode {
            node_id: 1, parent_id: None, role: "textbox".into(), label: "Input".into(), value_preview: None,
            bounds: RectF32 { x: 0.0, y: 0.0, width: 100.0, height: 20.0 },
            taint: TaintLabel::AuthenticatedUser, interactive: true, focused: false, revision: 11,
        });
        let stale = ActionIntent {
            intent_id: "i0".into(), target_node_id: 1, expected_revision: 9, op: ActionOp::Focus,
            text_payload: None, dx: 0.0, dy: 0.0, caller_taint: TaintLabel::AuthenticatedUser, hitl_receipt_nonce: None,
        };
        assert_eq!(mem.dispatch_action(&stale).status, DispatchStatus::RejectedStaleRevision);
        let q_mut = ActionIntent { expected_revision: 11, op: ActionOp::SetValue, text_payload: Some("x".into()), caller_taint: TaintLabel::QuarantinedPayload, ..stale.clone() };
        assert_eq!(mem.dispatch_action(&q_mut).status, DispatchStatus::RejectedTaintEscalation);
        let u_mut = ActionIntent { expected_revision: 11, op: ActionOp::Activate, caller_taint: TaintLabel::ExternalUntrusted, ..stale };
        assert_eq!(mem.dispatch_action(&u_mut).status, DispatchStatus::HitlReceiptRequired);
        assert_eq!(mem.dispatch_action(&ActionIntent { hitl_receipt_nonce: Some(vec![7u8; 16]), ..u_mut }).status, DispatchStatus::Applied);
    }

    #[test]
    fn test_hitl_verifier_replay_expiry_and_sha256_mismatch() {
        let seed = [0x42u8; 32];
        let payload_hash = sha256(b"transfer:amount=500");
        let proposal = HitlProposal {
            proposal_id: "prop-001".into(), capability_scope: "ledger:transfer".into(),
            action_summary: "Approve transfer".into(), risk: RiskTier::Critical,
            payload_sha256: payload_hash.to_vec(), issued_at_ms: 1_000, expires_at_ms: 5_000,
        };
        let receipt = sign_hitl_receipt(&seed, proposal.clone(), AuthenticatorKind::HardwareSecurityKey, vec![0xabu8; 16], 1_500);
        let mut verifier = HitlVerifier::new(vec![ed25519_public_key(&seed)]);
        assert_eq!(verifier.verify_and_consume(&receipt, &sha256(b"wrong"), 2_000), Err(VerifyError::PayloadSha256Mismatch));
        assert_eq!(verifier.verify_and_consume(&receipt, &payload_hash, 5_001), Err(VerifyError::ExpiredReceipt));
        assert_eq!(verifier.verify_and_consume(&receipt, &payload_hash, 2_000), Ok(proposal.clone()));
        assert_eq!(verifier.verify_and_consume(&receipt, &payload_hash, 2_001), Err(VerifyError::NonceReplayed));
        let irrev = HitlProposal { proposal_id: "prop-002".into(), risk: RiskTier::Irreversible, ..proposal };
        let weak = sign_hitl_receipt(&seed, irrev.clone(), AuthenticatorKind::PlatformBiometric, vec![0xcdu8; 16], 1_500);
        assert_eq!(verifier.verify_and_consume(&weak, &payload_hash, 2_000), Err(VerifyError::AuthenticatorInsufficient));
        let mut tampered = sign_hitl_receipt(&seed, irrev, AuthenticatorKind::HardwareSecurityKey, vec![0xefu8; 16], 1_500);
        tampered.ed25519_signature[0] ^= 0x80;
        assert_eq!(verifier.verify_and_consume(&tampered, &payload_hash, 2_000), Err(VerifyError::InvalidEd25519Signature));
    }

    #[test]
    fn test_manifest_validator_quarantined_reader_isolation_and_tampering() {
        let seed = [0x19u8; 32];
        let quota = ResourceQuota { max_wall_ms: 5_000, max_cpu_ms: 2_000, max_memory_bytes: 64 << 20, max_tool_calls: 8, max_egress_bytes: 0 };
        let ro = ResourceScope { scope_ns: "doc".into(), path_pattern: "inbox/*".into(), permission: ScopePermission::ReadOnly, max_input_taint: 4, requires_hitl: false };
        let valid_qr = sign_capability_manifest(&seed, CapabilityManifest {
            manifest_id: "m-001".into(), agent_id: "reader-1".into(), role: LlmRole::QuarantinedReader,
            issued_at_ms: 1_000, expires_at_ms: 9_000, scopes: vec![ro.clone()], egress_rules: vec![],
            quota: quota.clone(), issuer_pubkey: vec![], manifest_sha256: vec![], ed25519_signature: vec![],
        });
        assert_eq!(validate_capability_manifest(&valid_qr, None, 2_000), Ok(true));
        assert_eq!(validate_capability_manifest(&valid_qr, None, 9_001), Err(ManifestError::ExpiredManifest));
        for perm in [ScopePermission::AppendOnly, ScopePermission::ReadWrite, ScopePermission::Execute] {
            let bad_w = sign_capability_manifest(&seed, CapabilityManifest { scopes: vec![ResourceScope { permission: perm, requires_hitl: true, ..ro.clone() }], ..valid_qr.clone() });
            assert_eq!(validate_capability_manifest(&bad_w, None, 2_000), Err(ManifestError::QuarantinedWriteForbidden));
        }
        let dyn_rule = EgressRule { host_pattern: "api.example.org".into(), port: 443, tls_required: true, url_policy: EgressUrlPolicy::DynamicTaintedUrl, max_response_bytes: 4096 };
        for role in [LlmRole::QuarantinedReader, LlmRole::PlannerDrafter, LlmRole::VerifiedExecutor] {
            let bad_e = sign_capability_manifest(&seed, CapabilityManifest {
                role, egress_rules: vec![dyn_rule.clone()], quota: ResourceQuota { max_egress_bytes: 4096, ..quota.clone() }, ..valid_qr.clone()
            });
            assert_eq!(validate_capability_manifest(&bad_e, None, 2_000), Err(ManifestError::DynamicTaintedEgressForbidden));
        }
        let mut tampered = valid_qr; tampered.agent_id = "escalated".into();
        assert_eq!(validate_capability_manifest(&tampered, None, 2_000), Err(ManifestError::ManifestSha256Mismatch));
    }

    #[test]
    fn test_c_abi_null_pointer_guards() {
        assert_eq!(c_abi::vuro_idl_spec_count(), 3);
        unsafe {
            assert_eq!(c_abi::vuro_idl_sha256(std::ptr::null(), 4, std::ptr::null_mut()), c_abi::VURO_IDL_ERR_NULL_PTR);
            assert_eq!(c_abi::vuro_idl_ed25519_verify(std::ptr::null(), std::ptr::null(), 0, std::ptr::null()), c_abi::VURO_IDL_ERR_NULL_PTR);
            assert_eq!(c_abi::vuro_idl_validate_c_manifest(std::ptr::null(), 0), c_abi::VURO_IDL_ERR_NULL_PTR);
        }
    }

    #[test]
    fn test_manifest_validator_trusted_issuer_allowlist_and_quota_bounds() {
        let (seed_a, seed_b) = ([0x11u8; 32], [0x22u8; 32]);
        let validator = ManifestValidator::new(vec![ed25519_public_key(&seed_a)]);
        let mk = |max_wall_ms: u64, seed: &[u8; 32]| sign_capability_manifest(seed, CapabilityManifest {
            manifest_id: "m-q".into(), agent_id: "exec-1".into(), role: LlmRole::VerifiedExecutor,
            issued_at_ms: 100, expires_at_ms: 9_000, scopes: vec![], egress_rules: vec![],
            quota: ResourceQuota { max_wall_ms, max_cpu_ms: 100, max_memory_bytes: 1 << 20, max_tool_calls: 2, max_egress_bytes: 0 },
            issuer_pubkey: vec![], manifest_sha256: vec![], ed25519_signature: vec![],
        });
        assert_eq!(validator.validate_manifest(&mk(500, &seed_a), 200), Ok(true));
        assert_eq!(validator.validate_manifest(&mk(500, &seed_b), 200), Err(ManifestError::UntrustedIssuer));
        assert_eq!(validator.validate_manifest(&mk(0, &seed_a), 200), Err(ManifestError::InvalidQuota));
    }
}
