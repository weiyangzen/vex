// SPDX-License-Identifier: Apache-2.0
//! Unit, integration, determinism, dispatch-guard, and adversarial tests for `vuro-web-abi-v1`.

use std::collections::BTreeSet;
use vuro_web_abi_v1::ir::MemberOpKind;
use vuro_web_abi_v1::{
    compile_specs, compile_standard_corpus, effect_mask_from_name, effect_names, emit_all,
    parse_document, verify_opcode_table, CallerContext, Diagnostic, DispatchEntry, DispatchError,
    DispatchTable, DomainSpec, InterfaceKind, PrimType, ResolvedType, WebAbiIr, EFFECT_AUDIO,
    EFFECT_CLIPBOARD, EFFECT_CRYPTO, EFFECT_DOM, EFFECT_GPU, EFFECT_NET, EFFECT_STORAGE,
    SCHEMA_TAG, STANDARD_CORPUS,
};

fn single(src: &str) -> Result<WebAbiIr, Vec<Diagnostic>> {
    compile_specs(&[DomainSpec { domain_id: 1, name: "test", file_name: "test.webidl", effect_mask: EFFECT_DOM, force_secure_context: false, source: src }])
}

fn expect_code(src: &str, code: &str) {
    let errs = single(src).expect_err(&format!("expected {code} for: {src}"));
    assert!(errs.iter().any(|e| e.code == code), "expected {code}, got: {errs:#?}");
}

#[test]
fn all_nine_domains_and_required_interfaces_compile_cleanly() {
    let ir = compile_standard_corpus().expect("9-domain corpus must compile");
    let doms: Vec<&str> = ir.domains.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(doms, ["dom_events", "cssom", "canvas2d", "webgpu", "network", "storage", "webcrypto", "webaudio", "clipboard"]);
    assert!(ir.domains.iter().all(|d| d.interface_count > 0 && d.opcode_count > 0));
    let required = [
        "Event", "EventTarget", "Node", "Element", "Document", "Window", "CustomEvent",
        "CSSStyleDeclaration", "CSSRule", "CSSStyleSheet", "DOMRectReadOnly", "ResizeObserver",
        "HTMLCanvasElement", "CanvasRenderingContext2D", "ImageData", "Path2D",
        "GPU", "GPUAdapter", "GPUDevice", "GPUBuffer", "GPUTexture", "GPUShaderModule", "GPUCommandEncoder", "GPUQueue",
        "Headers", "Request", "Response", "ReadableStream", "WritableStream", "WebSocket", "WebTransport",
        "IDBFactory", "IDBDatabase", "IDBTransaction", "IDBObjectStore", "StorageManager", "FileSystemDirectoryHandle", "FileSystemFileHandle",
        "Crypto", "SubtleCrypto", "CryptoKey",
        "BaseAudioContext", "AudioContext", "AudioNode", "GainNode", "OscillatorNode",
        "Clipboard", "ClipboardItem",
    ];
    for name in required { assert!(ir.find_interface(name).is_some(), "missing interface {name}"); }
    assert_eq!(ir.abi_sha256.len(), 64);
    assert!(ir.abi_sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    verify_opcode_table(&ir.opcodes).expect("opcode table invariants");
}

#[test]
fn partial_interface_and_cross_domain_merge() {
    let ir = compile_standard_corpus().unwrap();
    for (i, s) in [("Document", "get_activeElement"), ("Document", "hasFocus"), ("CanvasRenderingContext2D", "beginPath"), ("Element", "getBoundingClientRect"), ("Element", "get_style")] {
        assert!(ir.find_opcode(i, s).is_some(), "missing {i}.{s}");
    }
    for (sym, extra) in [("get_gpu", EFFECT_GPU), ("get_crypto", EFFECT_CRYPTO), ("get_clipboard", EFFECT_CLIPBOARD), ("get_storage", EFFECT_STORAGE)] {
        let op = ir.find_opcode("Window", sym).unwrap();
        assert_eq!(op.effect_mask, EFFECT_DOM | extra);
        assert!(op.secure_context);
    }
}

#[test]
fn includes_mixin_merge_and_sorted_order() {
    let ir = compile_standard_corpus().unwrap();
    assert_eq!(ir.find_interface("Element").unwrap().mixins, ["ChildNode", "ParentNode"]);
    assert_eq!(ir.find_interface("Document").unwrap().mixins, ["ParentNode"]);
    assert_eq!(ir.find_interface("Window").unwrap().mixins, ["WindowOrWorkerFetch"]);
    assert_eq!(ir.find_interface("Request").unwrap().mixins, ["Body"]);
    assert_eq!(ir.find_interface("Response").unwrap().mixins, ["Body"]);
    assert_eq!(ir.find_opcode("Window", "fetch").unwrap().effect_mask, EFFECT_DOM | EFFECT_NET);
    assert!(ir.find_opcode("GPUBuffer", "get_label").is_some() && ir.find_opcode("GPUBuffer", "set_label").is_some());
}

#[test]
fn typedef_chain_and_qualifiers_resolve() {
    let ir = compile_standard_corpus().unwrap();
    assert_eq!(ir.typedefs.iter().find(|t| t.name == "HashAlgorithmIdentifier").unwrap().target.canonical_name(), "(object or DOMString)");
    assert_eq!(ir.typedefs.iter().find(|t| t.name == "GPUSize64").unwrap().target.canonical_name(), "unsigned long long[EnforceRange]");
}

#[test]
fn iterables_callbacks_namespaces_variadics_maplike_setlike() {
    let ir = compile_standard_corpus().unwrap();
    assert_eq!(ir.find_interface("EventListener").unwrap().kind, InterfaceKind::CallbackInterface);
    let ns = ir.find_interface("GPUBufferUsage").unwrap();
    assert_eq!(ns.kind, InterfaceKind::Namespace);
    assert!(ns.consts.iter().any(|c| c.name == "VERTEX"));
    assert_eq!(ir.find_opcode("CSSStyleSheet", "iter_values").unwrap().kind, MemberOpKind::Iterable);
    assert_eq!(ir.find_opcode("Headers", "iter_entries").unwrap().kind, MemberOpKind::Iterable);
    assert_eq!(ir.find_opcode("ReadableStream", "async_iter_values").unwrap().kind, MemberOpKind::AsyncIterable);
    assert_eq!(ir.find_opcode("FileSystemDirectoryHandle", "async_iter_entries").unwrap().kind, MemberOpKind::AsyncIterable);
    let from_rect = ir.find_opcode("DOMRectReadOnly", "fromRect").unwrap();
    assert!(from_rect.is_static && !from_rect.self_handle);
    assert!(ir.find_opcode("Element", "append").unwrap().variadic);
    assert!(ir.find_opcode("CSSStyleDeclaration", "set_color").is_some());
    let syn = single("interface Store { maplike<DOMString, long>; }; interface Tags { readonly setlike<USVString>; };").unwrap();
    assert!(syn.find_opcode("Store", "map_get").is_some() && syn.find_opcode("Store", "map_set").is_some());
    assert!(syn.find_opcode("Tags", "set_has").is_some() && syn.find_opcode("Tags", "set_add").is_none());
}

#[test] fn typedef_cycles_rejected() {
    expect_code("typedef A A;", "E2330");
    let errs = single("typedef B A; typedef C B; typedef A C;").unwrap_err();
    assert!(errs[0].code == "E2330" && errs[0].message.contains("->"));
}
#[test] fn interface_inheritance_cycles_rejected() {
    expect_code("interface Self : Self {};", "E2333");
    expect_code("interface A : B {}; interface B : C {}; interface C : A {};", "E2333");
}
#[test] fn dictionary_inheritance_and_value_cycles_rejected() {
    expect_code("dictionary A : B {}; dictionary B : A {};", "E2333");
    expect_code("dictionary Node { Node next; };", "E2337");
    expect_code("dictionary Base { long x = 0; }; dictionary Sub : Base { long x = 1; };", "E2328");
}
#[test] fn unknown_or_invalid_base_interface_rejected() {
    expect_code("interface Child : MissingParent {};", "E2331");
    expect_code("enum E { \"a\" }; interface Child : E {};", "E2332");
    expect_code("interface I {}; dictionary D : I {};", "E2332");
}
#[test] fn unknown_types_and_mixin_value_types_rejected() {
    expect_code("interface A { GhostType make(); };", "E2334");
    expect_code("dictionary D { GhostType field; };", "E2334");
    expect_code("interface mixin M { readonly attribute long x; }; interface A { M get(); };", "E2335");
    expect_code("namespace N { const long X = 1; }; interface A { N get(); };", "E2335");
}
#[test] fn duplicate_conflicting_members_rejected() {
    for src in [
        "interface A { attribute long x; attribute DOMString x; };",
        "interface A { attribute long x; undefined x(); };",
        "interface A { undefined f(); long f(long a); };",
        "interface A { undefined f(); }; partial interface A { undefined f(); };",
        "interface mixin M { undefined f(); }; interface A { undefined f(); }; A includes M;",
        "interface A { constructor(long a); constructor(DOMString b); };",
    ] { expect_code(src, "E2328"); }
}
#[test] fn invalid_partial_and_includes_targets_rejected() {
    expect_code("partial interface Ghost { undefined f(); };", "E2325");
    expect_code("partial dictionary Ghost { long x = 0; };", "E2325");
    expect_code("interface A {}; A includes MissingMixin;", "E2327");
    expect_code("interface mixin M {}; MissingIface includes M;", "E2327");
    expect_code("interface mixin M {}; interface A {}; A includes M; A includes M;", "E2326");
}
#[test] fn duplicate_symbols_enums_and_forbidden_ctors_rejected() {
    expect_code("interface A {}; interface A {};", "E2321");
    expect_code("interface A {}; dictionary A {};", "E2322");
    expect_code("enum E { \"x\", \"x\" };", "E2323");
    expect_code("enum Empty {};", "E2324");
    expect_code("namespace N { constructor(); };", "E2329");
    expect_code("callback interface Cb { constructor(); };", "E2329");
}
#[test] fn invalid_nullable_after_typedef_expansion_rejected() {
    expect_code("typedef long? MaybeLong; interface A { attribute MaybeLong? x; };", "E2336");
    expect_code("typedef Promise<long> PL; interface A { attribute PL? x; };", "E2336");
}
#[test] fn opcode_collision_and_domain_mismatch_rejected() {
    let ir = single("interface A { undefined f(); undefined g(); };").unwrap();
    let mut dup = ir.opcodes.clone();
    dup[1].opcode = dup[0].opcode;
    assert_eq!(verify_opcode_table(&dup).unwrap_err().code, "E2338");
    let entries: Vec<DispatchEntry> = dup.iter().map(DispatchEntry::from).collect();
    assert!(matches!(DispatchTable::from_entries(ir.abi_sha256, entries), Err(DispatchError::DuplicateOpcode { .. })));
    let mut bad_hi = ir.opcodes;
    bad_hi[0].opcode = 0x0009_0001;
    assert_eq!(verify_opcode_table(&bad_hi).unwrap_err().code, "E2338");
}

#[test]
fn secure_context_tagging_and_inheritance_propagation() {
    let ir = compile_standard_corpus().unwrap();
    for name in ["Crypto", "SubtleCrypto", "CryptoKey", "GPU", "GPUAdapter", "GPUDevice", "GPUBuffer", "GPUTexture", "GPUShaderModule", "GPUCommandEncoder", "GPUQueue", "WebTransport", "WebTransportBidirectionalStream", "Clipboard", "ClipboardItem", "StorageManager", "FileSystemHandle", "FileSystemFileHandle", "FileSystemDirectoryHandle", "FileSystemWritableFileStream"] {
        assert!(ir.find_interface(name).unwrap().secure_context, "{name} must be SecureContext");
        let ops: Vec<_> = ir.opcodes.iter().filter(|o| o.iface == name).collect();
        assert!(!ops.is_empty() && ops.iter().all(|o| o.secure_context));
    }
    assert!(!ir.find_opcode("Document", "createElement").unwrap().secure_context);
    assert!(!ir.find_opcode("Headers", "append").unwrap().secure_context);
    assert!(!ir.find_opcode("AudioContext", "resume").unwrap().secure_context);
    let prop = single("[SecureContext] interface Base { undefined a(); }; interface Derived : Base { undefined b(); };").unwrap();
    assert!(prop.find_interface("Derived").unwrap().secure_context && prop.find_opcode("Derived", "b").unwrap().secure_context);
}

#[test]
fn effect_masks_and_names_roundtrip() {
    for (bit, name) in [(EFFECT_DOM, "dom"), (EFFECT_GPU, "gpu"), (EFFECT_NET, "net"), (EFFECT_STORAGE, "storage"), (EFFECT_CRYPTO, "crypto"), (EFFECT_AUDIO, "audio"), (EFFECT_CLIPBOARD, "clipboard")] {
        assert_eq!(effect_mask_from_name(name), Some(bit));
        assert_eq!(effect_names(bit), [name]);
    }
    assert_eq!(effect_mask_from_name("unknown"), None);
    let ir = compile_standard_corpus().unwrap();
    assert_eq!(ir.find_opcode("CanvasRenderingContext2D", "fillRect").unwrap().effect_mask, EFFECT_DOM | EFFECT_GPU);
    assert_eq!(ir.find_opcode("AudioContext", "resume").unwrap().effect_mask, EFFECT_AUDIO);
}

#[test]
fn deterministic_compilation_and_emission_order_independent() {
    let ir1 = compile_standard_corpus().unwrap();
    let (mut rev, mut rot) = (STANDARD_CORPUS, STANDARD_CORPUS);
    rev.reverse();
    rot.rotate_left(4);
    let (ir2, ir3) = (compile_specs(&rev).unwrap(), compile_specs(&rot).unwrap());
    assert_eq!(ir1.abi_sha256, ir2.abi_sha256);
    assert_eq!(ir1.abi_sha256, ir3.abi_sha256);
    assert_eq!(emit_all(&ir1), emit_all(&ir2));
}

#[test]
fn opcode_layout_and_signature_hash_sensitivity() {
    let a = single("interface Svc { long ping(long x); };").unwrap();
    let b = single("interface Svc { long ping(double x); };").unwrap();
    assert_eq!(a.opcodes[0].opcode, 0x0001_0001);
    assert_ne!(a.opcodes[0].sig_fnv1a, b.opcodes[0].sig_fnv1a);
    assert_ne!(a.abi_sha256, b.abi_sha256);
    assert_eq!(a.opcodes[0].params[0].ty, ResolvedType::Prim(PrimType::Long, Default::default()));
}

#[test]
fn dispatch_guard_checks_all_boundaries() {
    let ir = compile_standard_corpus().unwrap();
    let tbl = DispatchTable::from_ir(&ir).unwrap();
    assert!(tbl.verify_fingerprint(&ir.abi_sha256).is_ok());
    assert_eq!(tbl.verify_fingerprint(&"0".repeat(64)), Err(DispatchError::AbiFingerprintMismatch));
    let fill = tbl.opcode_of("CanvasRenderingContext2D", "fillRect").unwrap();
    assert!(matches!(tbl.validate_call(&CallerContext::window(EFFECT_DOM, false), fill, Some(42), 4), Err(DispatchError::MissingEffect { missing, .. }) if missing == EFFECT_GPU));
    assert!(tbl.validate_call(&CallerContext::window(EFFECT_DOM | EFFECT_GPU, false), fill, Some(42), 4).is_ok());
    assert!(matches!(tbl.validate_call(&CallerContext::window(EFFECT_DOM | EFFECT_GPU, false), fill, Some(42), 3), Err(DispatchError::ArityMismatch { .. })));
    assert!(matches!(tbl.validate_call(&CallerContext::window(EFFECT_DOM | EFFECT_GPU, false), fill, Some(42), 5), Err(DispatchError::ArityMismatch { .. })));
    assert!(matches!(tbl.validate_call(&CallerContext::window(EFFECT_DOM | EFFECT_GPU, false), fill, None, 4), Err(DispatchError::InvalidSelfHandle { .. })));
    let append = tbl.opcode_of("Element", "append").unwrap();
    for argc in [0u16, 1, 16, 99] { assert!(tbl.validate_call(&CallerContext::window(EFFECT_DOM, false), append, Some(9), argc).is_ok()); }
    let clip = tbl.opcode_of("Clipboard", "writeText").unwrap();
    assert!(matches!(tbl.validate_call(&CallerContext::window(EFFECT_CLIPBOARD, false), clip, Some(1), 1), Err(DispatchError::SecureContextRequired { .. })));
    assert!(matches!(tbl.validate_call(&CallerContext::worker(EFFECT_CLIPBOARD, true), clip, Some(1), 1), Err(DispatchError::ExposureDenied { .. })));
    assert!(tbl.validate_call(&CallerContext::window(EFFECT_CLIPBOARD, true), clip, Some(1), 1).is_ok());
    assert!(matches!(tbl.validate_call(&CallerContext::window(u32::MAX, true), 0xffff_0001, Some(1), 0), Err(DispatchError::UnknownOpcode { .. })));
}

#[test]
fn emitters_match_ir_and_have_unique_c11_opcode_macros() {
    let ir = compile_standard_corpus().unwrap();
    let out = emit_all(&ir);
    for needle in ["extern \"webabi_v1\" {", "#[secure_context]", "effect(crypto);", "effect(dom, gpu);", "Slice<f32>"] {
        assert!(out.vuro.contains(needle), "missing {needle} in .vuro");
    }
    assert!(out.c11_header.contains(&format!("#define VURO_WEB_ABI_V1_SHA256 \"{}\"", ir.abi_sha256)));
    let macros: BTreeSet<&str> = out.c11_header.lines().filter_map(|l| l.strip_prefix("#define VURO_WEB_OP_")?.split_whitespace().next()).collect();
    assert_eq!(macros.len(), ir.opcodes.len());
    assert!(out.manifest_json.contains(SCHEMA_TAG) && out.manifest_json.contains(&ir.abi_sha256));
}

#[test]
fn malformed_webidl_produces_structured_diagnostics() {
    for (src, want) in [
        ("/* unterminated", "E2301"), ("enum E { \"unterminated\n };", "E2302"),
        ("interface A { const long X = 0x; };", "E2303"), ("interface A { const double X = 1e+; };", "E2303"),
        ("interface A { @ };", "E2304"), ("interface A { attribute long x };", "E2305"),
        ("bogus Foo {};", "E2306"), ("dictionary D { required long x = 1; };", "E2307"),
        ("interface A { undefined f(optional long... xs); };", "E2308"),
        ("interface A { undefined f(long... xs, long tail); };", "E2308"),
        ("interface A { undefined f(long x = 1); };", "E2309"),
        ("interface A { attribute long?? x; };", "E2311"), ("interface A { attribute Promise<long>? x; };", "E2311"),
        ("interface A { attribute (long) x; };", "E2312"), ("interface A { attribute record<long, DOMString> x; };", "E2313"),
    ] {
        let err = parse_document("bad.webidl", src).expect_err(&format!("expected {want} for {src}"));
        assert!(err.code == want && err.span.line >= 1 && err.span.col >= 1, "{src}: {err}");
    }
}

#[test] fn parser_depth_cap_rejects_excessive_nesting() {
    let nested = format!("typedef {}long{} Deep;", "sequence<".repeat(72), ">".repeat(72));
    assert_eq!(parse_document("deep.webidl", &nested).unwrap_err().code, "E2310");
}

#[test] fn domain_spec_metadata_validation() {
    assert_eq!(compile_specs(&[]).unwrap_err()[0].code, "E2320");
    let z = [DomainSpec { domain_id: 0, name: "z", file_name: "z.webidl", effect_mask: 1, force_secure_context: false, source: "" }];
    assert_eq!(compile_specs(&z).unwrap_err()[0].code, "E2320");
    let dup = [
        DomainSpec { domain_id: 1, name: "a", file_name: "a.webidl", effect_mask: 1, force_secure_context: false, source: "" },
        DomainSpec { domain_id: 1, name: "b", file_name: "b.webidl", effect_mask: 1, force_secure_context: false, source: "" },
    ];
    assert_eq!(compile_specs(&dup).unwrap_err()[0].code, "E2320");
}
