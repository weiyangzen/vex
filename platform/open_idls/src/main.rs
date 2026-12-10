//! `vuro-wit-gen`: Deterministic open protocol WIT validator & VURO/Rust/C11 binding generator CLI.

use std::fs;
use std::path::{Path, PathBuf};

use vuro_open_idls::{
    AuthenticatorKind, CapabilityManifest, EgressRule, EgressUrlPolicy, HitlProposal,
    HitlSignedReceiptHost, HitlVerifier, LlmRole, ManifestError, ResourceQuota, ResourceScope,
    RiskTier, ScopePermission, VerifyError, WireCodec, WitDocument, emit_c11_header,
    emit_rust_bindings, emit_vuro_module, load_canonical_specs, parse_and_validate_wit, sha256,
    sign_capability_manifest, sign_hitl_receipt, validate_capability_manifest,
};

fn hex_str(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

fn load_specs_from(dir: Option<&Path>) -> Result<Vec<WitDocument>, String> {
    let Some(d) = dir else { return load_canonical_specs().map_err(|e| e.to_string()); };
    ["SemanticMembrane.wit", "HitlSignedReceipt.wit", "AgentCapabilityManifest.wit"].iter().map(|name| {
        let p = d.join(name);
        let src = fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
        parse_and_validate_wit(name, &src).map_err(|e| e.to_string())
    }).collect()
}

fn run_self_test(docs: &[WitDocument]) -> Result<(), String> {
    let (seed, payload_sha) = ([0x5au8; 32], sha256(b"open-idl-self-test-payload"));
    let prop = HitlProposal {
        proposal_id: "self-prop-1".into(), capability_scope: "fs:write".into(), action_summary: "Write config".into(),
        risk: RiskTier::Critical, payload_sha256: payload_sha.to_vec(), issued_at_ms: 100, expires_at_ms: 10_000,
    };
    let receipt = sign_hitl_receipt(&seed, prop, AuthenticatorKind::HardwareSecurityKey, vec![0x11u8; 16], 500);
    let r_round = vuro_open_idls::HitlSignedReceipt::decode_json(&receipt.encode_json()).map_err(|e| e.to_string())?;
    if r_round.to_binary_vec() != receipt.to_binary_vec() { return Err("receipt wire mismatch".into()); }
    let mut pk = [0u8; 32]; pk.copy_from_slice(&receipt.signer_pubkey);
    let mut verifier = HitlVerifier::new(vec![pk]);
    if verifier.verify_and_consume(&receipt, &payload_sha, 1_000).is_err() { return Err("valid receipt failed".into()); }
    if verifier.verify_and_consume(&receipt, &payload_sha, 1_001) != Err(VerifyError::NonceReplayed) { return Err("replay check failed".into()); }
    let quota = ResourceQuota { max_wall_ms: 1000, max_cpu_ms: 500, max_memory_bytes: 8 << 20, max_tool_calls: 4, max_egress_bytes: 0 };
    let bad_qr = sign_capability_manifest(&seed, CapabilityManifest {
        manifest_id: "m-bad".into(), agent_id: "qr".into(), role: LlmRole::QuarantinedReader, issued_at_ms: 100, expires_at_ms: 9000,
        scopes: vec![ResourceScope { scope_ns: "kv".into(), path_pattern: "*".into(), permission: ScopePermission::ReadWrite, max_input_taint: 0, requires_hitl: true }],
        egress_rules: vec![EgressRule { host_pattern: "example.org".into(), port: 443, tls_required: true, url_policy: EgressUrlPolicy::DynamicTaintedUrl, max_response_bytes: 1024 }],
        quota, issuer_pubkey: vec![], manifest_sha256: vec![], ed25519_signature: vec![],
    });
    if validate_capability_manifest(&bad_qr, None, 1_000) != Err(ManifestError::QuarantinedWriteForbidden) {
        return Err("quarantined write not blocked".into());
    }
    println!("{{\"status\":\"ok\",\"specs\":{},\"c11_header_sha256\":\"{}\"}}", docs.len(), hex_str(&sha256(emit_c11_header(docs).as_bytes())));
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    let (mut specs_dir, mut out_dir, mut target, mut i) = (None, None, String::from("all"), 1usize);
    while i < args.len() {
        match args[i].as_str() {
            "--specs-dir" => { i += 1; specs_dir = args.get(i).map(PathBuf::from); }
            "--out-dir" => { i += 1; out_dir = args.get(i).map(PathBuf::from); }
            "--target" => { i += 1; target = args.get(i).cloned().unwrap_or_default(); }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }
    let docs = load_specs_from(specs_dir.as_deref())?;
    match cmd {
        "check" => {
            for d in &docs {
                let (t, f): (usize, usize) = (d.interfaces.iter().map(|x| x.types.len()).sum(), d.interfaces.iter().map(|x| x.funcs.len()).sum());
                println!("OK {} ({}) types={t} funcs={f}", d.source_name, d.package.canonical_id());
            }
            Ok(())
        }
        "self-test" => run_self_test(&docs),
        "emit" => {
            let out = out_dir.ok_or_else(|| "missing --out-dir <dir>".to_string())?;
            fs::create_dir_all(&out).map_err(|e| format!("mkdir {}: {e}", out.display()))?;
            if matches!(target.as_str(), "vuro" | "all") {
                for d in &docs { fs::write(out.join(format!("{}.vuro", d.package.name.replace('-', "_"))), emit_vuro_module(d)).map_err(|e| e.to_string())?; }
            }
            if matches!(target.as_str(), "rust" | "all") { fs::write(out.join("vuro_open_idls_gen.rs"), emit_rust_bindings(&docs)).map_err(|e| e.to_string())?; }
            if matches!(target.as_str(), "c11" | "all") { fs::write(out.join("vuro_open_idls.h"), emit_c11_header(&docs)).map_err(|e| e.to_string())?; }
            Ok(())
        }
        _ => Err("usage: vuro-wit-gen <check|self-test|emit> [--specs-dir DIR] [--target vuro|rust|c11|all] [--out-dir DIR]".into()),
    }
}

fn main() { if let Err(e) = run() { eprintln!("error: {e}"); std::process::exit(1); } }
