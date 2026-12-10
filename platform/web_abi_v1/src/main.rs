// SPDX-License-Identifier: Apache-2.0
//! `vuro-webidl-gen`: single-source batch `WebIDL -> VuroWebABI v1` CLI generator.

#![forbid(unsafe_code)]

use std::{env, fmt::Debug, fs, path::PathBuf, process::ExitCode};
use vuro_open_idls::crypto::sha256;
use vuro_web_abi_v1::{
    compile_specs, compile_standard_corpus, emit::json_escape, emit_all, ir::hex_encode,
    CallerContext, DispatchError, DispatchTable, DomainSpec, EFFECT_CLIPBOARD, EFFECT_CRYPTO,
    EFFECT_DOM, EFFECT_GPU, EFFECT_NET, EFFECT_STORAGE, STANDARD_CORPUS,
};

fn assert_err<T: Debug>(res: Result<T, DispatchError>, pred: impl FnOnce(&DispatchError) -> bool, label: &str) -> Result<(), String> {
    match res {
        Err(e) if pred(&e) => Ok(()),
        other => Err(format!("expected rejection for {label}, got {other:?}")),
    }
}

fn run_selftest() -> Result<String, String> {
    let ir = compile_standard_corpus().map_err(|es| es.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"))?;
    let mut rev = STANDARD_CORPUS;
    rev.reverse();
    let ir_rev = compile_specs(&rev).map_err(|es| es[0].to_string())?;
    if ir.abi_sha256 != ir_rev.abi_sha256 || ir.opcodes != ir_rev.opcodes {
        return Err("determinism mismatch across reversed domain input order".into());
    }
    let (b1, b2) = (emit_all(&ir), emit_all(&ir_rev));
    if b1 != b2 {
        return Err("emitted artifact byte mismatch across consecutive runs".into());
    }
    let table = DispatchTable::from_ir(&ir).map_err(|e| e.to_string())?;
    table.verify_fingerprint(&ir.abi_sha256).map_err(|e| e.to_string())?;

    let mut checks = 0u32;
    let op_doc = table.opcode_of("Document", "createElement").ok_or("missing Document.createElement")?;
    table.validate_call(&CallerContext::window(EFFECT_DOM, false), op_doc, Some(7), 1).map_err(|e| e.to_string())?;
    assert_err(table.validate_call(&CallerContext::window(0, false), op_doc, Some(7), 1), |e| matches!(e, DispatchError::MissingEffect { .. }), "missing effect")?;
    assert_err(table.validate_call(&CallerContext::window(EFFECT_DOM, false), op_doc, Some(0), 1), |e| matches!(e, DispatchError::InvalidSelfHandle { .. }), "null self handle")?;
    assert_err(table.validate_call(&CallerContext::window(EFFECT_DOM, false), op_doc, Some(7), 0), |e| matches!(e, DispatchError::ArityMismatch { .. }), "arity underflow")?;
    assert_err(table.validate_call(&CallerContext::window(EFFECT_DOM, false), 0xdead_beef, Some(1), 0), |e| matches!(e, DispatchError::UnknownOpcode { .. }), "unknown opcode")?;
    checks += 5;

    for (iface, sym, eff, args, has_self) in [
        ("SubtleCrypto", "digest", EFFECT_CRYPTO, 2u16, true),
        ("GPU", "requestAdapter", EFFECT_GPU, 0, true),
        ("WebTransport", "new", EFFECT_NET, 1, false),
        ("Clipboard", "readText", EFFECT_CLIPBOARD, 0, true),
        ("StorageManager", "getDirectory", EFFECT_STORAGE, 0, true),
    ] {
        let op = table.opcode_of(iface, sym).ok_or_else(|| format!("missing {iface}.{sym}"))?;
        let sh = has_self.then_some(1u64);
        assert_err(table.validate_call(&CallerContext::window(eff, false), op, sh, args), |e| matches!(e, DispatchError::SecureContextRequired { .. }), iface)?;
        table.validate_call(&CallerContext::window(eff, true), op, sh, args).map_err(|e| e.to_string())?;
        checks += 2;
    }
    let op_clip = table.opcode_of("Clipboard", "readText").unwrap();
    assert_err(table.validate_call(&CallerContext::worker(EFFECT_CLIPBOARD, true), op_clip, Some(1), 0), |e| matches!(e, DispatchError::ExposureDenied { .. }), "clipboard worker exposure")?;
    checks += 1;

    let neg_cases = [
        ("typedef B A; typedef A B;", "E2330"),
        ("interface A : B {}; interface B : A {};", "E2333"),
        ("interface A { MissingType f(); };", "E2334"),
        ("interface A { attribute long x; attribute DOMString x; };", "E2328"),
        ("interface Broken { attribute long ; };", "E2305"),
    ];
    for (src, want) in neg_cases {
        let spec = [DomainSpec { domain_id: 1, name: "neg", file_name: "neg.webidl", effect_mask: EFFECT_DOM, force_secure_context: false, source: src }];
        let errs = compile_specs(&spec).err().ok_or_else(|| format!("expected {want} for {src}"))?;
        if !errs.iter().any(|e| e.code == want) {
            return Err(format!("expected {want}, got {errs:?}"));
        }
    }
    Ok(format!(
        "{{\"status\":\"ok\",\"domains\":{},\"interfaces\":{},\"opcodes\":{},\"abi_sha256\":{},\"vuro_sha256\":{},\"c11_sha256\":{},\"manifest_sha256\":{},\"dispatch_checks\":{checks},\"adversarial_rejects\":{}}}",
        ir.domains.len(), ir.interfaces.len(), ir.opcodes.len(),
        json_escape(&ir.abi_sha256), json_escape(&hex_encode(&sha256(b1.vuro.as_bytes()))),
        json_escape(&hex_encode(&sha256(b1.c11_header.as_bytes()))), json_escape(&hex_encode(&sha256(b1.manifest_json.as_bytes()))),
        neg_cases.len(),
    ))
}

fn run_emit(dir: PathBuf) -> Result<String, String> {
    let ir = compile_standard_corpus().map_err(|es| es[0].to_string())?;
    let bundle = emit_all(&ir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut parts = Vec::new();
    for (name, bytes) in [
        ("web_abi_v1.vuro", bundle.vuro.as_bytes()),
        ("vuro_web_abi_v1.h", bundle.c11_header.as_bytes()),
        ("web_abi_v1_manifest.json", bundle.manifest_json.as_bytes()),
    ] {
        fs::write(dir.join(name), bytes).map_err(|e| e.to_string())?;
        parts.push(format!("{{\"file\":{},\"bytes\":{},\"sha256\":{}}}", json_escape(name), bytes.len(), json_escape(&hex_encode(&sha256(bytes)))));
    }
    Ok(format!(
        "{{\"status\":\"ok\",\"emit_dir\":{},\"domains\":{},\"interfaces\":{},\"opcodes\":{},\"abi_sha256\":{},\"files\":[{}]}}",
        json_escape(&dir.display().to_string()), ir.domains.len(), ir.interfaces.len(), ir.opcodes.len(), json_escape(&ir.abi_sha256), parts.join(","),
    ))
}

fn run_check(path: PathBuf) -> Result<String, String> {
    let src = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("input.webidl");
    let spec = [DomainSpec { domain_id: 1, name: "check", file_name: fname, effect_mask: EFFECT_DOM, force_secure_context: false, source: &src }];
    match compile_specs(&spec) {
        Ok(ir) => Ok(format!("{{\"status\":\"ok\",\"interfaces\":{},\"opcodes\":{},\"abi_sha256\":{}}}", ir.interfaces.len(), ir.opcodes.len(), json_escape(&ir.abi_sha256))),
        Err(es) => {
            let ds: Vec<String> = es.iter().map(|d| format!("{{\"code\":{},\"line\":{},\"col\":{},\"message\":{}}}", json_escape(d.code), d.span.line, d.span.col, json_escape(&d.message))).collect();
            println!("{{\"status\":\"error\",\"count\":{},\"diagnostics\":[{}]}}", es.len(), ds.join(","));
            Err(String::new())
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.as_slice() {
        [f] if f == "--selftest" => run_selftest(),
        [f, d] if f == "--emit-dir" => run_emit(PathBuf::from(d)),
        [f, p] if f == "--check" => run_check(PathBuf::from(p)),
        _ => { eprintln!("usage: vuro-webidl-gen [--selftest | --emit-dir <dir> | --check <file.webidl>]"); return ExitCode::from(2); }
    };
    match res {
        Ok(json) => { println!("{json}"); ExitCode::SUCCESS }
        Err(msg) => { if !msg.is_empty() { eprintln!("error: {msg}"); } ExitCode::FAILURE }
    }
}
