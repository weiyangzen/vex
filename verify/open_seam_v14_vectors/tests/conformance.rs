// SPDX-License-Identifier: Apache-2.0
//! Release conformance tests for Vuro open-seam `v1.4.0` (`top#M-012`).

#![forbid(unsafe_code)]

use std::path::PathBuf;

use vuro_open_idls::crypto::ed25519_public_key;
use vuro_open_seam_v14_vectors::content_neg::{
    evaluate_response, negotiate_representation, parse_accept_header, parse_strict_vuro_mode,
    validate_canonical_sri_sha384, ContentNegError, EvalPolicy, NegotiatedKind,
    DEFAULT_OFFERED_MIMES, MIME_HTML, MIME_TEXT_JS, MIME_VRB_BINARY, MIME_VURO_SOURCE,
};
use vuro_open_seam_v14_vectors::launch_uri::{
    expand_remote_launch_uri, validate_expanded_launch_uri, validate_launch_uri_template,
    LaunchUriError, SchemePolicy, DEFAULT_HOST_LAUNCH_URI_TEMPLATE,
};
use vuro_open_seam_v14_vectors::vectors::{generate_bundle, verify_on_disk, TEST_SIGNING_SEED};
use vuro_open_seam_v14_vectors::{
    decode_hex, PINNED_WEB_ABI_CONTAINERS, PINNED_WEB_ABI_DOMAINS, PINNED_WEB_ABI_OPCODES,
    PINNED_WEB_ABI_SECURE_OPCODES, PINNED_WEB_ABI_SHA256,
};
use vuro_pkg_vrb::crypto::verify_sri_sha384;
use vuro_pkg_vrb::error::ErrorKind;
use vuro_pkg_vrb::vrb2::{decode_and_verify_vrb2, TargetIsa, VRB_FLAG_CAPABILITY_SIGNED};
use vuro_vuroui_protocol::lease_frame::{Vls2SceneEnvelope, VLS2_ENVELOPE_BYTES};
use vuro_vuroui_protocol::patch::DirtyPatchV1;
use vuro_vuroui_protocol::soa_codec::{compute_header_crc32, decode_scene, SoaCodecError, OFF_COL_OFFSETS, OFF_CRC32};

fn wasm_vec() -> (Vec<u8>, String) {
    let b = generate_bundle().expect("bundle");
    let v = b.vrb2_positive.iter().find(|v| v.target_isa == "wasm32_mvp_simd").expect("wasm32");
    (decode_hex(&v.hex).expect("hex"), v.sri_sha384.clone())
}

#[test]
fn vrb2_positive_all_four_target_isas_verify() {
    let bundle = generate_bundle().expect("bundle");
    let pubkey = ed25519_public_key(&TEST_SIGNING_SEED);
    assert_eq!(bundle.vrb2_positive.len(), 4);
    let mut seen = Vec::new();
    for v in &bundle.vrb2_positive {
        let raw = decode_hex(&v.hex).expect("hex");
        let parsed = decode_and_verify_vrb2(&raw, Some(&pubkey)).expect("valid VRB2");
        assert_eq!(parsed.header.flags & VRB_FLAG_CAPABILITY_SIGNED, VRB_FLAG_CAPABILITY_SIGNED);
        assert!(parsed.trailer.is_some());
        assert_eq!(v.sri_sha384.len(), 71);
        verify_sri_sha384(&raw, &v.sri_sha384).expect("wire SRI");
        validate_canonical_sri_sha384(&v.header_sri_sha384).expect("header SRI");
        seen.push(parsed.header.target_isa);
    }
    assert_eq!(seen, TargetIsa::ALL);
}

#[test]
fn vrb2_negative_invalid_target_isa_zero_and_five() {
    let bundle = generate_bundle().expect("bundle");
    let pubkey = ed25519_public_key(&TEST_SIGNING_SEED);
    for (id, raw_isa) in [("vrb2_neg_isa_zero", 0u8), ("vrb2_neg_isa_five", 5u8)] {
        let v = bundle.vrb2_negative.iter().find(|x| x.id == id).expect(id);
        let err = decode_and_verify_vrb2(&decode_hex(&v.hex).expect("hex"), Some(&pubkey)).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidTargetIsa { raw: raw_isa });
    }
}

#[test]
fn vrb2_negative_trailer_sig_sri_and_post_sign_isa_tampers() {
    let bundle = generate_bundle().expect("bundle");
    let pubkey = ed25519_public_key(&TEST_SIGNING_SEED);
    let expected = [
        ("vrb2_neg_missing_trailer", ErrorKind::MissingSignatureTrailer),
        ("vrb2_neg_sig_bit_flip", ErrorKind::InvalidSignature),
        ("vrb2_neg_sri_tamper", ErrorKind::IntegrityMismatch),
        ("vrb2_neg_isa_tamper_header", ErrorKind::AttestationMismatch),
        ("vrb2_neg_isa_tamper_rehashed", ErrorKind::InvalidSignature),
    ];
    for (id, want) in expected {
        let v = bundle.vrb2_negative.iter().find(|x| x.id == id).expect(id);
        let raw = decode_hex(&v.hex).expect("hex");
        let err = decode_and_verify_vrb2(&raw, Some(&pubkey)).unwrap_err();
        assert_eq!(err.kind, want, "case {id}");
    }
    let (wasm_raw, wasm_sri) = wasm_vec();
    let mut wire_tampered = wasm_raw;
    wire_tampered[VRB2_BODY_FLIP_IDX] ^= 0x01;
    assert_eq!(verify_sri_sha384(&wire_tampered, &wasm_sri).unwrap_err().kind, ErrorKind::IntegrityMismatch);
}

const VRB2_BODY_FLIP_IDX: usize = 113;

#[test]
fn vurosoa1_positive_empty_tree_and_sparse_delta_decode() {
    let bundle = generate_bundle().expect("bundle");
    assert_eq!(bundle.vurosoa1_positive.len(), 3);
    for (v, expect_nodes, expect_delta) in [
        (&bundle.vurosoa1_positive[0], 0u32, false),
        (&bundle.vurosoa1_positive[1], 4u32, false),
        (&bundle.vurosoa1_positive[2], 1u32, true),
    ] {
        let raw = decode_hex(&v.hex).expect("hex");
        let view = decode_scene(&raw).expect("valid VUROSOA1");
        assert_eq!(view.header().node_count, expect_nodes);
        assert_eq!(view.header().is_delta(), expect_delta);
    }
    let tree_bytes = decode_hex(&bundle.vurosoa1_positive[1].hex).unwrap();
    let tree = decode_scene(&tree_bytes).unwrap();
    assert_eq!(tree.style_aux_slice(1), Some(b"Vuro v1.4".as_slice()));
}

#[test]
fn vurosoa1_negative_all_carry_valid_crc32_and_hit_structural_guards() {
    let bundle = generate_bundle().expect("bundle");
    assert_eq!(bundle.vurosoa1_negative.len(), 9);
    for v in &bundle.vurosoa1_negative {
        let raw = decode_hex(&v.hex).expect("hex");
        let stored = u32::from_le_bytes(raw[OFF_CRC32..OFF_CRC32 + 4].try_into().unwrap());
        assert_eq!(compute_header_crc32(&raw), stored, "CRC-32 must be valid for {}", v.id);
        let err = decode_scene(&raw).unwrap_err();
        match v.id.as_str() {
            "soa_neg_partial_overlap" => {
                let o0 = u64::from_le_bytes(raw[OFF_COL_OFFSETS..OFF_COL_OFFSETS + 8].try_into().unwrap());
                let o8 = u64::from_le_bytes(raw[OFF_COL_OFFSETS + 64..OFF_COL_OFFSETS + 72].try_into().unwrap());
                assert_eq!((o8, o0), (192, 256));
                assert_eq!(err, SoaCodecError::OverlappingColumns { col_a: 0, col_b: 8 });
            }
            "soa_neg_aliased_col_offsets" => assert_eq!(err, SoaCodecError::OverlappingColumns { col_a: 0, col_b: 1 }),
            "soa_neg_unaligned_col_offset" => assert_eq!(err, SoaCodecError::UnalignedColumnOffset { col: 0, offset: 196, align: 64 }),
            "soa_neg_nan_x" => assert_eq!(err, SoaCodecError::NonFiniteFloat { col: 3, index: 1, bits: 0x7fc0_0000 }),
            "soa_neg_pos_inf_y" => assert_eq!(err, SoaCodecError::NonFiniteFloat { col: 4, index: 1, bits: 0x7f80_0000 }),
            "soa_neg_negative_width" => assert_eq!(err, SoaCodecError::NegativeDimension { col: 5, index: 2, bits: (-1.0f32).to_bits() }),
            "soa_neg_parent_cycle" => assert!(matches!(err, SoaCodecError::ParentCycle { .. })),
            "soa_neg_u64_max_overflow" => assert_eq!(err, SoaCodecError::ArithmeticOverflow { col: 8 }),
            "soa_neg_u32_max_col_len" => assert_eq!(err, SoaCodecError::ColumnLengthMismatch { col: 0, expected: 16, actual: u32::MAX }),
            other => panic!("unexpected negative vector {other}"),
        }
    }
}

#[test]
fn vuropat1_and_vls2scn1_companion_frames_roundtrip() {
    let bundle = generate_bundle().expect("bundle");
    let patch = DirtyPatchV1::decode_bytes(&decode_hex(&bundle.vuropat1_hex).unwrap()).expect("patch");
    assert_eq!(patch.base_node_count, 4);
    assert_eq!(patch.records.len(), 1);
    let raw_env: [u8; VLS2_ENVELOPE_BYTES] = decode_hex(&bundle.vls2scn1_hex).unwrap().try_into().unwrap();
    let env = Vls2SceneEnvelope::from_bytes(&raw_env).expect("envelope");
    assert_eq!(env.generation, 1);
    assert_eq!(env.byte_len as usize, bundle.vurosoa1_positive[1].byte_len);
}

#[test]
fn web_abi_v1_live_compilation_matches_pinned_digests_and_counts() {
    let bundle = generate_bundle().expect("bundle");
    let w = &bundle.web_abi_v1;
    assert_eq!(w.abi_sha256, PINNED_WEB_ABI_SHA256);
    assert_eq!(w.domains, PINNED_WEB_ABI_DOMAINS);
    assert_eq!(w.containers, PINNED_WEB_ABI_CONTAINERS);
    assert_eq!(w.opcodes, PINNED_WEB_ABI_OPCODES);
    assert_eq!(w.secure_context_opcodes, PINNED_WEB_ABI_SECURE_OPCODES);
    assert_eq!(w.secure_samples.len(), 3);
}

#[test]
fn content_negotiation_accept_ranking_and_edge_cases() {
    let ranges = parse_accept_header("application/vnd.vuro.vrb, text/html;q=0.8, */*;q=0.1").unwrap();
    assert_eq!(ranges.len(), 3);
    assert_eq!(negotiate_representation("application/vnd.vuro.vrb, text/html;q=0.8", &DEFAULT_OFFERED_MIMES).unwrap(), NegotiatedKind::VrbBinary);
    assert_eq!(negotiate_representation("application/vnd.vuro.vrb;q=0, application/vuro;q=0.7, text/html;q=0.5", &DEFAULT_OFFERED_MIMES).unwrap(), NegotiatedKind::VuroSource);
    assert_eq!(negotiate_representation("text/html, application/vnd.vuro.vrb;q=0.5", &DEFAULT_OFFERED_MIMES).unwrap(), NegotiatedKind::HtmlFallback);
    assert_eq!(negotiate_representation("image/png", &DEFAULT_OFFERED_MIMES).unwrap_err(), ContentNegError::NotAcceptable);
    assert!(matches!(parse_accept_header("text/html;q=1.5"), Err(ContentNegError::InvalidQValue(_))));
    assert!(matches!(parse_accept_header("*/html"), Err(ContentNegError::InvalidMediaRange(_))));
}

#[test]
fn content_negotiation_rejects_missing_headers_and_sovereign_downgrade() {
    let (bytes, sri) = wasm_vec();
    let strict_pol = EvalPolicy { origin_pinned_sovereign: true, require_sri_for_vrb: true, expected_sri: Some(&sri) };
    let valid = [("Content-Type", MIME_VRB_BINARY), ("Vary", "Accept"), ("X-Content-Type-Options", "nosniff"), ("Strict-Vuro-Mode", "sovereign; max-age=86400")];
    assert!(evaluate_response(&valid, strict_pol, Some(&bytes)).unwrap().sri_verified);
    assert_eq!(evaluate_response(&[("Content-Type", MIME_VRB_BINARY), ("X-Content-Type-Options", "nosniff")], EvalPolicy::default(), None).unwrap_err(), ContentNegError::MissingVaryAccept);
    assert_eq!(evaluate_response(&[("Content-Type", MIME_VURO_SOURCE), ("Vary", "Accept")], EvalPolicy::default(), None).unwrap_err(), ContentNegError::MissingNoSniff);
    assert_eq!(evaluate_response(&[("Content-Type", MIME_TEXT_JS)], strict_pol, None).unwrap_err(), ContentNegError::SovereignDowngradeRejected { content_type: MIME_TEXT_JS.into() });
    assert_eq!(evaluate_response(&[("Content-Type", MIME_HTML)], strict_pol, None).unwrap_err(), ContentNegError::SovereignDowngradeRejected { content_type: MIME_HTML.into() });
    assert_eq!(parse_strict_vuro_mode("sovereign; max-age=60").unwrap().max_age, 60);
    assert!(matches!(parse_strict_vuro_mode("sovereign"), Err(ContentNegError::InvalidStrictVuroMode(_))));
    assert!(matches!(evaluate_response(&[("Content-Type", "application/vuro\r\nX-Evil: 1")], EvalPolicy::default(), None), Err(ContentNegError::HeaderInjection(_))));
}

#[test]
fn launch_uri_default_and_custom_caller_template_roundtrip() {
    let (_, sri) = wasm_vec();
    let src = "https://modules.example.net/v1/demo.vrb?channel=stable&rev=4";
    let neutral = expand_remote_launch_uri(DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, src, &sri, "wasm32_mvp_simd").unwrap();
    assert!(neutral.starts_with("web+vrb://open?src=https%3A%2F%2F"));
    let parsed = validate_expanded_launch_uri(&neutral, SchemePolicy::OpenSeamNeutral).unwrap();
    assert_eq!((parsed.scheme.as_str(), parsed.https_url.as_str(), parsed.target_isa), ("web+vrb", src, TargetIsa::Wasm32MvpSimd));

    let custom_tpl = "acme-runner://open?src={https_url}&sri={sri_sha384}&isa={target_isa}";
    let custom = expand_remote_launch_uri(custom_tpl, SchemePolicy::CustomCaller, src, &sri, "wasm32_mvp_simd").unwrap();
    assert_eq!(validate_expanded_launch_uri(&custom, SchemePolicy::CustomCaller).unwrap().scheme, "acme-runner");
    assert!(matches!(validate_launch_uri_template(custom_tpl, SchemePolicy::OpenSeamNeutral), Err(LaunchUriError::NonNeutralProductScheme(_))));
}

#[test]
fn launch_uri_rejects_dangerous_schemes_private_ips_injection_and_non_wasm_isa() {
    let (_, sri) = wasm_vec();
    let ok = "https://cdn.example.org/app.vrb";
    assert!(matches!(expand_remote_launch_uri("javascript://x?src={https_url}&sri={sri_sha384}&isa={target_isa}", SchemePolicy::CustomCaller, ok, &sri, "wasm32_mvp_simd"), Err(LaunchUriError::ForbiddenScheme(_))));
    assert!(matches!(expand_remote_launch_uri("data://x?src={https_url}&sri={sri_sha384}&isa={target_isa}", SchemePolicy::CustomCaller, ok, &sri, "wasm32_mvp_simd"), Err(LaunchUriError::ForbiddenScheme(_))));
    assert!(matches!(expand_remote_launch_uri("file://x?src={https_url}&sri={sri_sha384}&isa={target_isa}", SchemePolicy::CustomCaller, ok, &sri, "wasm32_mvp_simd"), Err(LaunchUriError::ForbiddenScheme(_))));
    assert_eq!(expand_remote_launch_uri(DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, "http://cdn.example.org/a.vrb", &sri, "wasm32_mvp_simd").unwrap_err(), LaunchUriError::NonHttpsSource);
    assert_eq!(expand_remote_launch_uri(DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, "https://alice:pw@cdn.example.org/a.vrb", &sri, "wasm32_mvp_simd").unwrap_err(), LaunchUriError::EmbeddedCredentials);
    assert_eq!(expand_remote_launch_uri(DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, "https://cdn.example.org/a%0d%0ab", &sri, "wasm32_mvp_simd").unwrap_err(), LaunchUriError::EncodedControlByte);
    assert_eq!(expand_remote_launch_uri(DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, "https://cdn.example.org/a b", &sri, "wasm32_mvp_simd").unwrap_err(), LaunchUriError::ControlOrWhitespace);
    for priv_url in ["https://10.0.0.5/a.vrb", "https://172.16.1.1/a.vrb", "https://192.168.1.1/a.vrb", "https://100.64.0.1/a.vrb", "https://169.254.169.254/a.vrb", "https://[::1]/a.vrb", "https://[fc00::1]/a.vrb", "https://0x7f000001/a.vrb", "https://localhost/a.vrb"] {
        assert!(matches!(expand_remote_launch_uri(DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, priv_url, &sri, "wasm32_mvp_simd"), Err(LaunchUriError::PrivateIpOrLocalHost(_))), "{priv_url}");
    }
    assert!(matches!(expand_remote_launch_uri(DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, ok, &sri, "vurohir_bc"), Err(LaunchUriError::DisallowedRemoteIsa(_))));
    assert!(matches!(expand_remote_launch_uri(DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, ok, "", "wasm32_mvp_simd"), Err(LaunchUriError::InvalidSri(_))));
}

#[test]
fn launch_uri_rejects_duplicate_params_and_missing_placeholders() {
    let (_, sri) = wasm_vec();
    let bad_tpl = "web+vrb://open?src={https_url}&isa={target_isa}";
    assert!(matches!(validate_launch_uri_template(bad_tpl, SchemePolicy::OpenSeamNeutral), Err(LaunchUriError::MalformedTemplate(_))));
    let dup = format!("web+vrb://open?src=https%3A%2F%2Fa.example%2F1.vrb&src=https%3A%2F%2Fb.example%2F2.vrb&sri={sri}&isa=wasm32_mvp_simd");
    assert!(matches!(validate_expanded_launch_uri(&dup, SchemePolicy::OpenSeamNeutral), Err(LaunchUriError::DuplicateQueryParam(_))));
}

#[test]
fn on_disk_golden_vectors_and_manifest_match_regenerated_byte_for_byte() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest = dir.join("../../docs/open_seams/vrb_webabi_vuroui_v1_4.json");
    let vectors = dir.join("golden_vectors_v1_4.json");
    let summary = verify_on_disk(&manifest, &vectors).expect("disk parity");
    assert_eq!((summary.vrb2_positive, summary.vrb2_negative), (4, 7));
    assert_eq!((summary.vurosoa1_positive, summary.vurosoa1_negative), (3, 9));
    assert_eq!(summary.web_abi_opcodes, 543);
}

#[test]
fn golden_vector_generation_is_deterministic() {
    let a = generate_bundle().expect("run 1").render_json();
    let b = generate_bundle().expect("run 2").render_json();
    assert_eq!(a, b);
}
