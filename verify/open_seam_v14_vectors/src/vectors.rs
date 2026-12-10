// SPDX-License-Identifier: Apache-2.0
//! Deterministic `v1.4.0` open-seam golden vector generator and live cross-crate verifier.

use std::fmt::Write as _;
use std::path::Path;

use vuro_open_idls::crypto::{ct_eq, ed25519_public_key, sha256};
use vuro_pkg_vrb::crypto::{compute_sri_sha384, hex_encode, verify_sri_sha384};
use vuro_pkg_vrb::effects::EffectSet;
use vuro_pkg_vrb::vrb2::{
    compute_envelope_sri_sha384, decode_and_verify_vrb2, encode_vrb2, TargetIsa, Vrb2BuildSpec,
    VRB2_ATTEST_FIXED_LEN, VRB2_ATTEST_MAGIC, VRB2_HEADER_LEN, VRB2_MAGIC, VRB2_MIN_TRAILER_LEN,
    VRB2_SIGNING_DOMAIN, VRB2_VERSION, VRB_FLAG_CAPABILITY_SIGNED, VRB_FLAG_HAS_DWARF,
    VRB_FLAG_HAS_SOURCEMAP,
};
use vuro_vuroui_protocol::lease_frame::{
    Vls2SceneEnvelope, MSG_TYPE_SCENE_DELTA, MSG_TYPE_SCENE_SNAPSHOT, VLS2_ENVELOPE_BYTES,
    VLS2_ENVELOPE_MAGIC,
};
use vuro_vuroui_protocol::patch::{DirtyPatchV1, DIRTY_PATCH_HEADER_LEN, DIRTY_PATCH_MAGIC, DIRTY_PATCH_VERSION};
use vuro_vuroui_protocol::soa_codec::{
    compute_header_crc32, decode_scene, SceneNodeRow, SoaCodecError, SoaScene, WidgetKind,
    CACHE_LINE_BYTES, COLUMN_COUNT, COL_ELEM_SIZES, FLAG_ALLOW_EMPTY_SHARED, FLAG_DELTA_PATCH,
    HEADER_LEN, NODE_INTERACTIVE, NODE_VISIBLE, OFF_COL_BYTE_LENS, OFF_COL_OFFSETS, OFF_CRC32,
    OFF_TOTAL_BYTES, ROOT_PARENT, VUROSOA1_MAGIC, VUROSOA1_VERSION,
};
use vuro_web_abi_v1::{
    compile_standard_corpus, emit_all, CallerContext, DispatchError, DispatchTable, InterfaceKind,
    SCHEMA_TAG, SCHEMA_VERSION, STANDARD_DOMAIN_COUNT,
};

use crate::content_neg::{
    evaluate_response, negotiate_representation, EvalPolicy, NegotiatedKind,
    DEFAULT_OFFERED_MIMES, MIME_HTML, MIME_TEXT_JS, MIME_VRB_BINARY, MIME_VURO_SOURCE,
};
use crate::launch_uri::{expand_remote_launch_uri, validate_expanded_launch_uri, SchemePolicy, DEFAULT_HOST_LAUNCH_URI_TEMPLATE};
use crate::{
    decode_hex, escape_json, sha256_hex, ConformanceError, PINNED_WEB_ABI_CONTAINERS,
    PINNED_WEB_ABI_DOMAINS, PINNED_WEB_ABI_HEADER_SHA256, PINNED_WEB_ABI_MANIFEST_SHA256,
    PINNED_WEB_ABI_OPCODES, PINNED_WEB_ABI_SECURE_OPCODES, PINNED_WEB_ABI_SHA256,
    PINNED_WEB_ABI_VURO_SHA256, RELEASE_TAG_STATUS, TARGET_SEMVER, VECTORS_SCHEMA,
};

/// Public deterministic RFC 8032 Ed25519 test seed (conformance vectors only; never production).
pub const TEST_SIGNING_SEED: [u8; 32] = [
    0x14, 0x01, 0x56, 0x55, 0x52, 0x4f, 0x76, 0x32, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44,
    0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x07, 0x24, 0x42, 0x68, 0x86,
];

#[derive(Debug, Clone)]
pub struct Vrb2PosVector {
    pub id: String, pub target_isa: String, pub target_isa_u8: u8, pub flags: u32,
    pub effect_mask: u64, pub attestation_text: String, pub public_key_hex: String,
    pub header_sri_sha384: String, pub sri_sha384: String, pub byte_len: usize, pub hex: String,
}
#[derive(Debug, Clone)]
pub struct Vrb2NegVector { pub id: String, pub mutation: String, pub expected_code: String, pub byte_len: usize, pub hex: String }
#[derive(Debug, Clone)]
pub struct VuroSoaPosVector { pub id: String, pub node_count: u32, pub flags: u16, pub generation: u64, pub crc32: u32, pub byte_len: usize, pub hex: String }
#[derive(Debug, Clone)]
pub struct VuroSoaNegVector { pub id: String, pub mutation: String, pub expected_error: String, pub crc32: u32, pub byte_len: usize, pub hex: String }
#[derive(Debug, Clone)]
pub struct SecureContextSample {
    pub iface: String, pub member: String, pub symbol: String, pub opcode_hex: String,
    pub required_effect_mask: u32, pub self_handle: bool, pub min_args: u16,
}
#[derive(Debug, Clone)]
pub struct WebAbiSnapshot {
    pub abi_sha256: String, pub domains: usize, pub containers: usize, pub opcodes: usize,
    pub secure_context_opcodes: usize, pub vuro_bytes: usize, pub vuro_sha256: String,
    pub header_bytes: usize, pub header_sha256: String, pub manifest_bytes: usize,
    pub manifest_sha256: String, pub secure_samples: Vec<SecureContextSample>,
}
#[derive(Debug, Clone)]
pub struct GoldenBundle {
    pub public_key_hex: String, pub vrb2_positive: Vec<Vrb2PosVector>, pub vrb2_negative: Vec<Vrb2NegVector>,
    pub vurosoa1_positive: Vec<VuroSoaPosVector>, pub vurosoa1_negative: Vec<VuroSoaNegVector>,
    pub vuropat1_hex: String, pub vuropat1_crc32: u32, pub vls2scn1_hex: String, pub vls2scn1_crc32: u32,
    pub web_abi_v1: WebAbiSnapshot, pub sample_default_launch_uri: String, pub sample_custom_launch_uri: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifySummary {
    pub vrb2_positive: usize, pub vrb2_negative: usize, pub vurosoa1_positive: usize, pub vurosoa1_negative: usize,
    pub web_abi_opcodes: usize, pub web_abi_secure_opcodes: usize, pub content_neg_checks: usize,
    pub launch_uri_checks: usize, pub vectors_sha256: String,
}

fn ce(ctx: &str, err: impl ToString) -> ConformanceError { ConformanceError::new(ctx, err.to_string()) }
fn rd32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().expect("4")) }
fn rd64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().expect("8")) }
fn wr32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
fn wr64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }
fn fix_crc(frame: &mut [u8]) -> u32 { let c = compute_header_crc32(frame); wr32(frame, OFF_CRC32, c); c }

fn sample_payload_for(isa: TargetIsa) -> &'static [u8] {
    match isa {
        TargetIsa::Wasm32MvpSimd => b"\x00asm\x01\x00\x00\x00vuro-wasm32",
        TargetIsa::NativeAotArm64 => b"VUROA64\x01\x00\x00\x80\xd2\xc0\x03\x5f\xd6",
        TargetIsa::NativeAotX86_64 => b"VUROX64\x01\x31\xc0\xc3\x90\x90\x90\x90\x90",
        TargetIsa::VuroHirBc => b"VHIR\x01\x04\x00\x00\x01\x02\x03\x04",
    }
}

fn build_scene_n(count: u32, with_aux: bool, mutate_btn: bool) -> Result<SoaScene, ConformanceError> {
    let mut scene = SoaScene::new();
    scene.bump_generation();
    if mutate_btn { scene.bump_generation(); }
    let text_ref = if with_aux { scene.intern_aux_bytes(b"Vuro v1.4").map_err(|e| ce("soa", e))?.to_raw() } else { 0 };
    for i in 0..count {
        let parent = if i == 0 { ROOT_PARENT } else { 0 };
        let (kind, flags, x, w, color, sref) = match i {
            0 => (WidgetKind::Container, NODE_VISIBLE, 0.0, 640.0, 0x1014_1aff, 0),
            1 => (WidgetKind::Text, NODE_VISIBLE, 16.0, 200.0, 0xf2f4_f8ff, text_ref),
            2 if mutate_btn => (WidgetKind::Button, NODE_VISIBLE | NODE_INTERACTIVE, 32.0, 144.0, 0x2563_ebff, 2),
            2 => (WidgetKind::Button, NODE_VISIBLE | NODE_INTERACTIVE, 16.0, 120.0, 0x1d4e_d8ff, 2),
            _ => (WidgetKind::Canvas, NODE_VISIBLE, (i as f32) * 8.0, 64.0, 0x3341_55ff, i as u64),
        };
        scene.push_node(SceneNodeRow::new(i + 1, parent, kind, flags, [x, 12.0, w, 32.0], color, sref)).map_err(|e| ce("soa", e))?;
    }
    Ok(scene)
}

fn build_partial_overlap_9_nodes() -> Result<Vec<u8>, ConformanceError> {
    let raw9 = build_scene_n(9, false, false)?.encode().map_err(|e| ce("soa", e))?;
    let mut out = vec![0u8; 768];
    out[..HEADER_LEN].copy_from_slice(&raw9[..HEADER_LEN]);
    wr32(&mut out, OFF_TOTAL_BYTES, 768);
    // Col 8 spans [192, 264) (72B); col 0 spans [256, 292) (36B) -> 8B partial overlap, both 64B-aligned.
    for (col, new_off) in [256u64, 320, 384, 448, 512, 576, 640, 704, 192].into_iter().enumerate() {
        let (old_off, len) = (rd64(&raw9, OFF_COL_OFFSETS + col * 8) as usize, rd32(&raw9, OFF_COL_BYTE_LENS + col * 4) as usize);
        wr64(&mut out, OFF_COL_OFFSETS + col * 8, new_off);
        if col != 0 { out[new_off as usize..new_off as usize + len].copy_from_slice(&raw9[old_off..old_off + len]); }
    }
    fix_crc(&mut out);
    Ok(out)
}

fn check_wire_constants() -> Result<(), ConformanceError> {
    let ok = VRB2_MAGIC == *b"VRB2" && VRB2_VERSION == 2 && VRB2_HEADER_LEN == 112
        && VRB_FLAG_CAPABILITY_SIGNED == 0x0001 && VRB_FLAG_HAS_SOURCEMAP == 0x0002 && VRB_FLAG_HAS_DWARF == 0x0004
        && VRB2_SIGNING_DOMAIN == b"vuro.vrb2.module.v1\0" && VRB2_ATTEST_MAGIC == *b"VEAT"
        && VRB2_ATTEST_FIXED_LEN == 52 && VRB2_MIN_TRAILER_LEN == 148
        && VUROSOA1_MAGIC == *b"VUROSOA1" && VUROSOA1_VERSION == 1 && HEADER_LEN == 192 && CACHE_LINE_BYTES == 64
        && COLUMN_COUNT == 9 && COL_ELEM_SIZES == [4, 4, 4, 4, 4, 4, 4, 4, 8] && ROOT_PARENT == u32::MAX
        && DIRTY_PATCH_MAGIC == *b"VUROPAT1" && DIRTY_PATCH_VERSION == 1 && DIRTY_PATCH_HEADER_LEN == 48
        && VLS2_ENVELOPE_MAGIC == *b"VLS2SCN1" && VLS2_ENVELOPE_BYTES == 64
        && MSG_TYPE_SCENE_SNAPSHOT == 0x5655_0001 && MSG_TYPE_SCENE_DELTA == 0x5655_0002
        && SCHEMA_TAG == "vuro.web_abi.v1" && SCHEMA_VERSION == 1 && STANDARD_DOMAIN_COUNT == PINNED_WEB_ABI_DOMAINS;
    ok.then_some(()).ok_or_else(|| ce("constants", "frozen v1.4 wire constant drifted"))
}

fn build_web_abi_snapshot() -> Result<WebAbiSnapshot, ConformanceError> {
    let ir = compile_standard_corpus().map_err(|es| ce("web_abi_v1", format!("{} compile errors", es.len())))?;
    let containers = ir.interfaces.iter().filter(|i| matches!(i.kind, InterfaceKind::Interface | InterfaceKind::CallbackInterface | InterfaceKind::Namespace)).count();
    let secure_context_opcodes = ir.opcodes.iter().filter(|o| o.secure_context).count();
    let emitted = emit_all(&ir);
    let table = DispatchTable::from_ir(&ir).map_err(|e| ce("web_abi_v1", e))?;
    let mut secure_samples = Vec::with_capacity(3);
    for (iface, member) in [("SubtleCrypto", "digest"), ("GPU", "requestAdapter"), ("Clipboard", "readText")] {
        let e = table.entries().iter().find(|x| x.iface == iface && x.member == member).ok_or_else(|| ce("web_abi_v1", format!("missing {iface}.{member}")))?;
        let sh = e.self_handle.then_some(1u64);
        match table.validate_call(&CallerContext::window(u32::MAX, false), e.opcode, sh, e.min_args) {
            Err(DispatchError::SecureContextRequired { opcode, .. }) if opcode == e.opcode => {}
            other => return Err(ce("web_abi_v1", format!("{iface}.{member} expected SecureContextRequired, got {other:?}"))),
        }
        table.validate_call(&CallerContext::window(e.required_effect_mask, true), e.opcode, sh, e.min_args).map_err(|er| ce("web_abi_v1", er))?;
        secure_samples.push(SecureContextSample {
            iface: e.iface.clone(), member: e.member.clone(), symbol: e.symbol.clone(),
            opcode_hex: format!("0x{:08x}", e.opcode), required_effect_mask: e.required_effect_mask,
            self_handle: e.self_handle, min_args: e.min_args,
        });
    }
    Ok(WebAbiSnapshot {
        abi_sha256: ir.abi_sha256, domains: ir.domains.len(), containers, opcodes: ir.opcodes.len(),
        secure_context_opcodes, vuro_bytes: emitted.vuro.len(), vuro_sha256: sha256_hex(emitted.vuro.as_bytes()),
        header_bytes: emitted.c11_header.len(), header_sha256: sha256_hex(emitted.c11_header.as_bytes()),
        manifest_bytes: emitted.manifest_json.len(), manifest_sha256: sha256_hex(emitted.manifest_json.as_bytes()),
        secure_samples,
    })
}

/// Deterministically generates all Vuro open-seam `v1.4.0` conformance vectors.
pub fn generate_bundle() -> Result<GoldenBundle, ConformanceError> {
    check_wire_constants()?;
    let pubkey = ed25519_public_key(&TEST_SIGNING_SEED);
    let public_key_hex = hex_encode(&pubkey);
    let effects = EffectSet::ALLOC.union(EffectSet::IO);
    let (mut vrb2_positive, mut wasm_raw, mut wasm_body_end, mut wasm_sri) = (Vec::with_capacity(4), Vec::new(), 0, String::new());
    for isa in TargetIsa::ALL {
        let payload = sample_payload_for(isa);
        let meta = format!("{{\"pkg\":\"vuro.seam.vec\",\"ver\":\"1.4.0\",\"isa\":\"{isa}\"}}");
        let spec = Vrb2BuildSpec {
            target_isa: isa, debug_flags: 0, effects,
            merkle_root: sha256(format!("vuro.open_seam.v1_4.merkle:{isa}").as_bytes()),
            payload, metadata: meta.as_bytes(), sourcemap: &[], signing_seed: Some(&TEST_SIGNING_SEED),
        };
        let raw = encode_vrb2(&spec).map_err(|e| ce("vrb2", e))?;
        let parsed = decode_and_verify_vrb2(&raw, Some(&pubkey)).map_err(|e| ce("vrb2", e))?;
        let sri = compute_sri_sha384(&raw);
        let att_text = parsed.trailer.as_ref().map(|t| t.attestation.canonical_text.clone()).unwrap_or_default();
        if isa == TargetIsa::Wasm32MvpSimd {
            wasm_raw = raw.clone();
            wasm_body_end = VRB2_HEADER_LEN + payload.len() + meta.len();
            wasm_sri = sri.clone();
        }
        vrb2_positive.push(Vrb2PosVector {
            id: format!("vrb2_signed_{isa}"), target_isa: isa.as_str().into(), target_isa_u8: isa.as_u8(),
            flags: parsed.header.flags, effect_mask: parsed.header.effect_mask, attestation_text: att_text,
            public_key_hex: public_key_hex.clone(), header_sri_sha384: parsed.header.sri_string(),
            sri_sha384: sri, byte_len: raw.len(), hex: hex_encode(&raw),
        });
    }
    let vneg = |id: &str, mutation: &str, code: &str, mut b: Vec<u8>, f: &dyn Fn(&mut Vec<u8>)| {
        f(&mut b);
        Vrb2NegVector { id: id.into(), mutation: mutation.into(), expected_code: code.into(), byte_len: b.len(), hex: hex_encode(&b) }
    };
    let vrb2_negative = vec![
        vneg("vrb2_neg_isa_zero", "header[6] = 0", "E2212", wasm_raw.clone(), &|b| b[6] = 0),
        vneg("vrb2_neg_isa_five", "header[6] = 5", "E2212", wasm_raw.clone(), &|b| b[6] = 5),
        vneg("vrb2_neg_missing_trailer", "strip VEAT+pubkey+sig while CAPABILITY_SIGNED set", "E2215", wasm_raw.clone(), &|b| b.truncate(wasm_body_end)),
        vneg("vrb2_neg_sig_bit_flip", "flip LSB of final Ed25519 signature byte", "E2217", wasm_raw.clone(), &|b| { let l = b.len() - 1; b[l] ^= 0x01; }),
        vneg("vrb2_neg_sri_tamper", "flip MSB of header[64] embedded SHA-384 digest", "E2214", wasm_raw.clone(), &|b| b[64] ^= 0x80),
        vneg("vrb2_neg_isa_tamper_header", "mutate header[6] from 1 to 2 post-signing", "E2216", wasm_raw.clone(), &|b| b[6] = 2),
        vneg("vrb2_neg_isa_tamper_rehashed", "mutate header[6] and VEAT[6] to 2 and recompute header SHA-384 without re-signing", "E2217", wasm_raw, &|b| {
            b[6] = 2; b[wasm_body_end + 6] = 2;
            let (p_len, m_len) = (rd32(b, 20) as usize, rd32(b, 24) as usize);
            let sri = compute_envelope_sri_sha384(b[0..64].try_into().expect("64"), &b[112..112 + p_len], &b[112 + p_len..112 + p_len + m_len], &[]);
            b[64..112].copy_from_slice(&sri);
        }),
    ];
    let empty_raw = SoaScene::new().encode_compact_empty().map_err(|e| ce("soa", e))?;
    let (scene4, scene4_next) = (build_scene_n(4, true, false)?, build_scene_n(4, true, true)?);
    let scene4_raw = scene4.encode().map_err(|e| ce("soa", e))?;
    let patch = DirtyPatchV1::from_diff(&scene4, &scene4_next).map_err(|e| ce("patch", e))?;
    let delta_raw = patch.to_sparse_vurosoa1().map_err(|e| ce("patch", e))?;
    let vuropat1_raw = patch.encode_bytes().map_err(|e| ce("patch", e))?;
    let scene4_crc = rd32(&scene4_raw, OFF_CRC32);
    let vls2scn1_raw = Vls2SceneEnvelope {
        buffer_id: 0, ctrl_offset: 256, epoch: 1, aba_gen: 1, generation: 1,
        byte_len: scene4_raw.len() as u32, crc32: scene4_crc, flags: 0, reserved: 0,
    }.to_bytes();
    let vurosoa1_positive = vec![
        VuroSoaPosVector { id: "soa_pos_empty_0_nodes".into(), node_count: 0, flags: FLAG_ALLOW_EMPTY_SHARED, generation: 0, crc32: rd32(&empty_raw, OFF_CRC32), byte_len: empty_raw.len(), hex: hex_encode(&empty_raw) },
        VuroSoaPosVector { id: "soa_pos_ui_tree_4_nodes".into(), node_count: 4, flags: u16::from_le_bytes([scene4_raw[10], scene4_raw[11]]), generation: 1, crc32: scene4_crc, byte_len: scene4_raw.len(), hex: hex_encode(&scene4_raw) },
        VuroSoaPosVector { id: "soa_pos_sparse_delta_1_of_4".into(), node_count: 1, flags: FLAG_DELTA_PATCH, generation: 2, crc32: rd32(&delta_raw, OFF_CRC32), byte_len: delta_raw.len(), hex: hex_encode(&delta_raw) },
    ];
    let raw4 = build_scene_n(4, false, false)?.encode().map_err(|e| ce("soa", e))?;
    let raw8 = build_scene_n(8, false, false)?.encode().map_err(|e| ce("soa", e))?;
    let partial = build_partial_overlap_9_nodes()?;
    let sneg = |id: &str, mutation: &str, expected: &str, mut b: Vec<u8>, f: &dyn Fn(&mut Vec<u8>)| {
        f(&mut b);
        let crc = fix_crc(&mut b);
        VuroSoaNegVector { id: id.into(), mutation: mutation.into(), expected_error: expected.into(), crc32: crc, byte_len: b.len(), hex: hex_encode(&b) }
    };
    let vurosoa1_negative = vec![
        VuroSoaNegVector { id: "soa_neg_partial_overlap".into(), mutation: "9-node col8 [192,264) overlaps col0 [256,292) by 8B (both 64B-aligned, valid CRC-32)".into(), expected_error: "OverlappingColumns".into(), crc32: rd32(&partial, OFF_CRC32), byte_len: partial.len(), hex: hex_encode(&partial) },
        sneg("soa_neg_aliased_col_offsets", "col_offsets[1] = col_offsets[0] (192)", "OverlappingColumns", raw4.clone(), &|b| { let o0 = rd64(b, OFF_COL_OFFSETS); wr64(b, OFF_COL_OFFSETS + 8, o0); }),
        sneg("soa_neg_unaligned_col_offset", "col_offsets[0] = 196 (not multiple of 64)", "UnalignedColumnOffset", raw4.clone(), &|b| wr64(b, OFF_COL_OFFSETS, 196)),
        sneg("soa_neg_nan_x", "x[1] = 0x7fc00000 (quiet NaN)", "NonFiniteFloat", raw4.clone(), &|b| { let o = rd64(b, OFF_COL_OFFSETS + 24) as usize; wr32(b, o + 4, 0x7fc0_0000); }),
        sneg("soa_neg_pos_inf_y", "y[1] = 0x7f800000 (+inf)", "NonFiniteFloat", raw4.clone(), &|b| { let o = rd64(b, OFF_COL_OFFSETS + 32) as usize; wr32(b, o + 4, f32::INFINITY.to_bits()); }),
        sneg("soa_neg_negative_width", "width[2] = -1.0f32 (0xbf800000)", "NegativeDimension", raw4.clone(), &|b| { let o = rd64(b, OFF_COL_OFFSETS + 40) as usize; wr32(b, o + 8, (-1.0f32).to_bits()); }),
        sneg("soa_neg_parent_cycle", "parent_idx[1] = 2 and parent_idx[2] = 1", "ParentCycle", raw4.clone(), &|b| { let o = rd64(b, OFF_COL_OFFSETS + 8) as usize; wr32(b, o + 4, 2); wr32(b, o + 8, 1); }),
        sneg("soa_neg_u64_max_overflow", "8-node col_offsets[8] = u64::MAX - 63 (64B-aligned) + len 64 overflows u64::MAX", "ArithmeticOverflow", raw8, &|b| wr64(b, OFF_COL_OFFSETS + 64, u64::MAX - 63)),
        sneg("soa_neg_u32_max_col_len", "col_byte_lens[0] = u32::MAX", "ColumnLengthMismatch", raw4, &|b| wr32(b, OFF_COL_BYTE_LENS, u32::MAX)),
    ];
    let url = "https://cdn.example.org/apps/hello-v1.4.vrb";
    Ok(GoldenBundle {
        public_key_hex, vrb2_positive, vrb2_negative, vurosoa1_positive, vurosoa1_negative,
        vuropat1_crc32: rd32(&vuropat1_raw, 40), vuropat1_hex: hex_encode(&vuropat1_raw),
        vls2scn1_crc32: rd32(&vls2scn1_raw, 60), vls2scn1_hex: hex_encode(&vls2scn1_raw),
        web_abi_v1: build_web_abi_snapshot()?,
        sample_default_launch_uri: expand_remote_launch_uri(DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, url, &wasm_sri, "wasm32_mvp_simd").map_err(|e| ce("launch_uri", e))?,
        sample_custom_launch_uri: expand_remote_launch_uri("example-host://launch?src={https_url}&sri={sri_sha384}&isa={target_isa}", SchemePolicy::CustomCaller, url, &wasm_sri, "wasm32_mvp_simd").map_err(|e| ce("launch_uri", e))?,
    })
}

fn soa_err_tag(err: &SoaCodecError) -> &'static str {
    match err {
        SoaCodecError::OverlappingColumns { .. } => "OverlappingColumns",
        SoaCodecError::UnalignedColumnOffset { .. } => "UnalignedColumnOffset",
        SoaCodecError::NonFiniteFloat { .. } => "NonFiniteFloat",
        SoaCodecError::NegativeDimension { .. } => "NegativeDimension",
        SoaCodecError::ParentCycle { .. } => "ParentCycle",
        SoaCodecError::ArithmeticOverflow { .. } => "ArithmeticOverflow",
        SoaCodecError::ColumnLengthMismatch { .. } => "ColumnLengthMismatch",
        _ => "Other",
    }
}

/// Runs the content-negotiation and anti-downgrade conformance matrix; returns check count.
pub fn verify_content_neg_matrix(wasm_bytes: &[u8], wasm_sri: &str) -> Result<usize, ConformanceError> {
    if negotiate_representation("application/vnd.vuro.vrb, text/html;q=0.8", &DEFAULT_OFFERED_MIMES).map_err(|e| ce("content_neg", e))? != NegotiatedKind::VrbBinary {
        return Err(ce("content_neg", "expected VRB binary win"));
    }
    if negotiate_representation("application/vuro;q=0.9, text/html;q=0.5", &DEFAULT_OFFERED_MIMES).map_err(|e| ce("content_neg", e))? != NegotiatedKind::VuroSource {
        return Err(ce("content_neg", "expected Vuro source win"));
    }
    let ok_hdrs = [("Content-Type", MIME_VRB_BINARY), ("Vary", "Accept, Accept-Encoding"), ("X-Content-Type-Options", "nosniff"), ("Strict-Vuro-Mode", "sovereign; max-age=31536000; includeSubDomains")];
    let ev = evaluate_response(&ok_hdrs, EvalPolicy { origin_pinned_sovereign: true, require_sri_for_vrb: true, expected_sri: Some(wasm_sri) }, Some(wasm_bytes)).map_err(|e| ce("content_neg", e))?;
    if !ev.sri_verified || ev.strict_policy.is_none_or(|p| p.max_age != 31_536_000 || !p.include_subdomains) {
        return Err(ce("content_neg", "expected verified SRI and strict policy"));
    }
    if evaluate_response(&[("Content-Type", MIME_VRB_BINARY), ("X-Content-Type-Options", "nosniff")], EvalPolicy::default(), None).is_ok()
        || evaluate_response(&[("Content-Type", MIME_VURO_SOURCE), ("Vary", "Accept")], EvalPolicy::default(), None).is_ok()
    {
        return Err(ce("content_neg", "missing mandatory Vary/nosniff header accepted"));
    }
    for down in [MIME_TEXT_JS, "application/javascript", MIME_HTML] {
        if evaluate_response(&[("Content-Type", down)], EvalPolicy { origin_pinned_sovereign: true, ..EvalPolicy::default() }, None).is_ok() {
            return Err(ce("content_neg", format!("sovereign downgrade to {down} accepted")));
        }
    }
    let bad_sri = format!("sha384-{}", "A".repeat(64));
    if evaluate_response(&ok_hdrs, EvalPolicy { origin_pinned_sovereign: true, require_sri_for_vrb: true, expected_sri: Some(&bad_sri) }, Some(wasm_bytes)).is_ok() {
        return Err(ce("content_neg", "tampered SRI accepted"));
    }
    Ok(9)
}

/// Runs the launch URI-template expansion and negative injection matrix; returns check count.
pub fn verify_launch_uri_matrix(wasm_sri: &str) -> Result<usize, ConformanceError> {
    let url = "https://cdn.example.org/apps/hello-v1.4.vrb";
    for (tpl, pol, want) in [
        (DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, "web+vrb"),
        ("example-host://launch?src={https_url}&sri={sri_sha384}&isa={target_isa}", SchemePolicy::CustomCaller, "example-host"),
    ] {
        let exp = expand_remote_launch_uri(tpl, pol, url, wasm_sri, "wasm32_mvp_simd").map_err(|e| ce("launch_uri", e))?;
        let p = validate_expanded_launch_uri(&exp, pol).map_err(|e| ce("launch_uri", e))?;
        if (p.scheme.as_str(), p.https_url.as_str(), p.sri_sha384.as_str()) != (want, url, wasm_sri) {
            return Err(ce("launch_uri", "roundtrip mismatch"));
        }
    }
    let (d, n, c) = (DEFAULT_HOST_LAUNCH_URI_TEMPLATE, SchemePolicy::OpenSeamNeutral, SchemePolicy::CustomCaller);
    let negs = [
        ("javascript://open?src={https_url}&sri={sri_sha384}&isa={target_isa}", c, url, wasm_sri, "wasm32_mvp_simd"),
        ("data://open?src={https_url}&sri={sri_sha384}&isa={target_isa}", c, url, wasm_sri, "wasm32_mvp_simd"),
        ("file://open?src={https_url}&sri={sri_sha384}&isa={target_isa}", c, url, wasm_sri, "wasm32_mvp_simd"),
        ("vendorapp://open?src={https_url}&sri={sri_sha384}&isa={target_isa}", n, url, wasm_sri, "wasm32_mvp_simd"),
        (d, n, "http://cdn.example.org/a.vrb", wasm_sri, "wasm32_mvp_simd"),
        (d, n, "https://user:pass@cdn.example.org/a.vrb", wasm_sri, "wasm32_mvp_simd"),
        (d, n, "https://cdn.example.org/a.vrb\r\nX-Inject:1", wasm_sri, "wasm32_mvp_simd"),
        (d, n, "https://cdn.example.org/a b.vrb", wasm_sri, "wasm32_mvp_simd"),
        (d, n, "https://127.0.0.1/a.vrb", wasm_sri, "wasm32_mvp_simd"),
        (d, n, "https://169.254.169.254/latest", wasm_sri, "wasm32_mvp_simd"),
        (d, n, "https://[::ffff:10.0.0.1]/a.vrb", wasm_sri, "wasm32_mvp_simd"),
        (d, n, url, "sha256-notallowed", "wasm32_mvp_simd"),
        (d, n, url, wasm_sri, "vurohir_bc"),
        (d, n, url, wasm_sri, "native_aot_arm64"),
    ];
    for (i, (tpl, pol, u, sri, isa)) in negs.into_iter().enumerate() {
        if expand_remote_launch_uri(tpl, pol, u, sri, isa).is_ok() { return Err(ce("launch_uri", format!("neg #{i} passed"))); }
    }
    Ok(2 + negs.len())
}

impl GoldenBundle {
    /// Renders deterministic canonical JSON (one structured line per golden vector entry).
    pub fn render_json(&self) -> String {
        let mut s = String::with_capacity(24 * 1024);
        let _ = write!(s, "{{\n  \"schema\": \"{VECTORS_SCHEMA}\",\n  \"target_semver\": \"{TARGET_SEMVER}\",\n  \"spdx\": \"Apache-2.0\",\n  \"test_signing_seed_hex\": \"{}\",\n  \"test_public_key_hex\": \"{}\",\n  \"vrb2_positive\": [\n", hex_encode(&TEST_SIGNING_SEED), self.public_key_hex);
        for (i, v) in self.vrb2_positive.iter().enumerate() {
            let cm = if i + 1 < self.vrb2_positive.len() { "," } else { "" };
            let _ = writeln!(s, "    {{\"id\":\"{}\",\"target_isa\":\"{}\",\"target_isa_u8\":{},\"flags\":{},\"effect_mask\":{},\"attestation_text\":\"{}\",\"public_key_hex\":\"{}\",\"header_sri_sha384\":\"{}\",\"sri_sha384\":\"{}\",\"byte_len\":{},\"hex\":\"{}\"}}{cm}",
                escape_json(&v.id), escape_json(&v.target_isa), v.target_isa_u8, v.flags, v.effect_mask, escape_json(&v.attestation_text), v.public_key_hex, v.header_sri_sha384, v.sri_sha384, v.byte_len, v.hex);
        }
        let _ = writeln!(s, "  ],\n  \"vrb2_negative\": [");
        for (i, v) in self.vrb2_negative.iter().enumerate() {
            let cm = if i + 1 < self.vrb2_negative.len() { "," } else { "" };
            let _ = writeln!(s, "    {{\"id\":\"{}\",\"mutation\":\"{}\",\"expected_code\":\"{}\",\"byte_len\":{},\"hex\":\"{}\"}}{cm}", escape_json(&v.id), escape_json(&v.mutation), escape_json(&v.expected_code), v.byte_len, v.hex);
        }
        let _ = writeln!(s, "  ],\n  \"vurosoa1_positive\": [");
        for (i, v) in self.vurosoa1_positive.iter().enumerate() {
            let cm = if i + 1 < self.vurosoa1_positive.len() { "," } else { "" };
            let _ = writeln!(s, "    {{\"id\":\"{}\",\"node_count\":{},\"flags\":{},\"generation\":{},\"crc32\":{},\"byte_len\":{},\"hex\":\"{}\"}}{cm}", escape_json(&v.id), v.node_count, v.flags, v.generation, v.crc32, v.byte_len, v.hex);
        }
        let _ = writeln!(s, "  ],\n  \"vurosoa1_negative\": [");
        for (i, v) in self.vurosoa1_negative.iter().enumerate() {
            let cm = if i + 1 < self.vurosoa1_negative.len() { "," } else { "" };
            let _ = writeln!(s, "    {{\"id\":\"{}\",\"mutation\":\"{}\",\"expected_error\":\"{}\",\"crc32\":{},\"byte_len\":{},\"hex\":\"{}\"}}{cm}", escape_json(&v.id), escape_json(&v.mutation), escape_json(&v.expected_error), v.crc32, v.byte_len, v.hex);
        }
        let w = &self.web_abi_v1;
        let _ = write!(s, "  ],\n  \"vuropat1_delta\": {{\"crc32\":{},\"byte_len\":{},\"hex\":\"{}\"}},\n  \"vls2scn1_envelope\": {{\"crc32\":{},\"byte_len\":{},\"hex\":\"{}\"}},\n  \"web_abi_v1\": {{\n    \"abi_sha256\": \"{}\",\n    \"counts\": {{\"domains\":{},\"containers\":{},\"opcodes\":{},\"secure_context_opcodes\":{}}},\n    \"emitted\": {{\"web_abi_v1.vuro\":{{\"bytes\":{},\"sha256\":\"{}\"}},\"vuro_web_abi_v1.h\":{{\"bytes\":{},\"sha256\":\"{}\"}},\"web_abi_v1_manifest.json\":{{\"bytes\":{},\"sha256\":\"{}\"}}}},\n    \"secure_context_samples\": [\n",
            self.vuropat1_crc32, self.vuropat1_hex.len() / 2, self.vuropat1_hex, self.vls2scn1_crc32, self.vls2scn1_hex.len() / 2, self.vls2scn1_hex,
            w.abi_sha256, w.domains, w.containers, w.opcodes, w.secure_context_opcodes,
            w.vuro_bytes, w.vuro_sha256, w.header_bytes, w.header_sha256, w.manifest_bytes, w.manifest_sha256);
        for (i, sc) in w.secure_samples.iter().enumerate() {
            let cm = if i + 1 < w.secure_samples.len() { "," } else { "" };
            let _ = writeln!(s, "      {{\"iface\":\"{}\",\"member\":\"{}\",\"symbol\":\"{}\",\"opcode\":\"{}\",\"required_effect_mask\":{},\"self_handle\":{},\"min_args\":{}}}{cm}", sc.iface, sc.member, sc.symbol, sc.opcode_hex, sc.required_effect_mask, sc.self_handle, sc.min_args);
        }
        let _ = write!(s, "    ]\n  }},\n  \"sample_launch_uris\": {{\n    \"default_neutral\": \"{}\",\n    \"custom_caller_example\": \"{}\"\n  }}\n}}\n",
            escape_json(&self.sample_default_launch_uri), escape_json(&self.sample_custom_launch_uri));
        s
    }

    /// Re-verifies every serialized vector and pinned digest inside this bundle.
    pub fn verify_all(&self) -> Result<VerifySummary, ConformanceError> {
        check_wire_constants()?;
        let pubkey = ed25519_public_key(&TEST_SIGNING_SEED);
        let (mut wasm_bytes, mut wasm_sri) = (Vec::new(), String::new());
        for v in &self.vrb2_positive {
            let raw = decode_hex(&v.hex)?;
            let p = decode_and_verify_vrb2(&raw, Some(&pubkey)).map_err(|e| ce(&v.id, e))?;
            if p.header.target_isa.as_u8() != v.target_isa_u8 || p.header.sri_string() != v.header_sri_sha384 { return Err(ce(&v.id, "header mismatch")); }
            verify_sri_sha384(&raw, &v.sri_sha384).map_err(|e| ce(&v.id, e))?;
            if v.target_isa == "wasm32_mvp_simd" { wasm_bytes = raw; wasm_sri = v.sri_sha384.clone(); }
        }
        for v in &self.vrb2_negative {
            match decode_and_verify_vrb2(&decode_hex(&v.hex)?, Some(&pubkey)) {
                Err(e) if e.code() == v.expected_code => {}
                other => return Err(ce(&v.id, format!("expected {}, got {other:?}", v.expected_code))),
            }
        }
        for v in &self.vurosoa1_positive {
            let raw = decode_hex(&v.hex)?;
            if compute_header_crc32(&raw) != v.crc32 { return Err(ce(&v.id, "CRC-32 mismatch")); }
            let view = decode_scene(&raw).map_err(|e| ce(&v.id, e))?;
            if view.header().node_count != v.node_count || view.header().generation != v.generation { return Err(ce(&v.id, "metadata mismatch")); }
        }
        for v in &self.vurosoa1_negative {
            let raw = decode_hex(&v.hex)?;
            if compute_header_crc32(&raw) != v.crc32 || rd32(&raw, OFF_CRC32) != v.crc32 { return Err(ce(&v.id, "negative vector lacks valid CRC-32")); }
            match decode_scene(&raw) {
                Err(ref e) if soa_err_tag(e) == v.expected_error => {}
                other => return Err(ce(&v.id, format!("expected {}, got {other:?}", v.expected_error))),
            }
        }
        DirtyPatchV1::decode_bytes(&decode_hex(&self.vuropat1_hex)?).map_err(|e| ce("vuropat1", e))?;
        let env_raw: [u8; VLS2_ENVELOPE_BYTES] = decode_hex(&self.vls2scn1_hex)?.try_into().map_err(|_| ce("vls2scn1", "expected 64B"))?;
        Vls2SceneEnvelope::from_bytes(&env_raw).map_err(|e| ce("vls2scn1", e))?;
        let w = &self.web_abi_v1;
        let ok = ct_eq(w.abi_sha256.as_bytes(), PINNED_WEB_ABI_SHA256.as_bytes())
            && (w.domains, w.containers, w.opcodes, w.secure_context_opcodes)
                == (PINNED_WEB_ABI_DOMAINS, PINNED_WEB_ABI_CONTAINERS, PINNED_WEB_ABI_OPCODES, PINNED_WEB_ABI_SECURE_OPCODES)
            && ct_eq(w.vuro_sha256.as_bytes(), PINNED_WEB_ABI_VURO_SHA256.as_bytes())
            && ct_eq(w.header_sha256.as_bytes(), PINNED_WEB_ABI_HEADER_SHA256.as_bytes())
            && ct_eq(w.manifest_sha256.as_bytes(), PINNED_WEB_ABI_MANIFEST_SHA256.as_bytes());
        if !ok { return Err(ce("web_abi_v1", "pinned WebABI v1 count or SHA-256 mismatch")); }
        Ok(VerifySummary {
            vrb2_positive: self.vrb2_positive.len(), vrb2_negative: self.vrb2_negative.len(),
            vurosoa1_positive: self.vurosoa1_positive.len(), vurosoa1_negative: self.vurosoa1_negative.len(),
            web_abi_opcodes: w.opcodes, web_abi_secure_opcodes: w.secure_context_opcodes,
            content_neg_checks: verify_content_neg_matrix(&wasm_bytes, &wasm_sri)?,
            launch_uri_checks: verify_launch_uri_matrix(&wasm_sri)?,
            vectors_sha256: sha256_hex(self.render_json().as_bytes()),
        })
    }
}

/// Regenerates the golden vectors, asserts byte-for-byte parity on disk, and cross-checks manifest pins.
pub fn verify_on_disk(manifest_path: &Path, vectors_path: &Path) -> Result<VerifySummary, ConformanceError> {
    let bundle = generate_bundle()?;
    let summary = bundle.verify_all()?;
    let expected = bundle.render_json();
    let actual = std::fs::read_to_string(vectors_path).map_err(|e| ce("io", format!("{}: {e}", vectors_path.display())))?;
    if !ct_eq(actual.as_bytes(), expected.as_bytes()) {
        return Err(ce("vectors", "on-disk golden_vectors_v1_4.json differs from regenerated output"));
    }
    let manifest = std::fs::read_to_string(manifest_path).map_err(|e| ce("io", format!("{}: {e}", manifest_path.display())))?;
    for needle in [
        summary.vectors_sha256.as_str(), PINNED_WEB_ABI_SHA256, PINNED_WEB_ABI_VURO_SHA256,
        PINNED_WEB_ABI_HEADER_SHA256, PINNED_WEB_ABI_MANIFEST_SHA256, RELEASE_TAG_STATUS,
        DEFAULT_HOST_LAUNCH_URI_TEMPLATE,
    ] {
        if !manifest.contains(needle) { return Err(ce("manifest", format!("missing pinned token `{needle}`"))); }
    }
    Ok(summary)
}
