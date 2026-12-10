// SPDX-License-Identifier: Apache-2.0
//! CLI driver for Vuro open-seam `v1.4.0` golden vector emission, verification, and WebABI export.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use vuro_open_seam_v14_vectors::vectors::{generate_bundle, verify_on_disk};
use vuro_open_seam_v14_vectors::{
    escape_json, sha256_hex, PINNED_WEB_ABI_HEADER_SHA256, PINNED_WEB_ABI_MANIFEST_SHA256,
    PINNED_WEB_ABI_SHA256, PINNED_WEB_ABI_VURO_SHA256,
};
use vuro_web_abi_v1::{compile_standard_corpus, emit_all};

fn default_paths() -> (PathBuf, PathBuf) {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest = manifest_dir.join("../../docs/open_seams/vrb_webabi_vuroui_v1_4.json");
    let vectors = manifest_dir.join("golden_vectors_v1_4.json");
    (manifest, vectors)
}

fn usage() -> ! {
    eprintln!(
        "usage: vuro-v14-seam [--write-vectors [path] | --verify-all [--manifest <p>] [--vectors <p>] | --emit-web-abi <dir>]"
    );
    process::exit(2);
}

fn cmd_write_vectors(out: PathBuf) -> Result<(), String> {
    let bundle = generate_bundle().map_err(|e| e.to_string())?;
    let summary = bundle.verify_all().map_err(|e| e.to_string())?;
    let rendered = bundle.render_json();
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() { fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?; }
    }
    fs::write(&out, rendered.as_bytes()).map_err(|e| format!("write {}: {e}", out.display()))?;
    println!(
        "{{\"status\":\"ok\",\"action\":\"write-vectors\",\"path\":\"{}\",\"bytes\":{},\"sha256\":\"{}\",\"vrb2_pos\":{},\"vrb2_neg\":{},\"soa_pos\":{},\"soa_neg\":{}}}",
        escape_json(&out.display().to_string()),
        rendered.len(),
        summary.vectors_sha256,
        summary.vrb2_positive,
        summary.vrb2_negative,
        summary.vurosoa1_positive,
        summary.vurosoa1_negative,
    );
    Ok(())
}

fn cmd_verify_all(manifest: PathBuf, vectors: PathBuf) -> Result<(), String> {
    let summary = verify_on_disk(&manifest, &vectors).map_err(|e| e.to_string())?;
    println!(
        "{{\"status\":\"ok\",\"action\":\"verify-all\",\"vrb2_pos\":{},\"vrb2_neg\":{},\"soa_pos\":{},\"soa_neg\":{},\"web_abi_opcodes\":{},\"web_abi_secure_opcodes\":{},\"content_neg_checks\":{},\"launch_uri_checks\":{},\"vectors_sha256\":\"{}\"}}",
        summary.vrb2_positive,
        summary.vrb2_negative,
        summary.vurosoa1_positive,
        summary.vurosoa1_negative,
        summary.web_abi_opcodes,
        summary.web_abi_secure_opcodes,
        summary.content_neg_checks,
        summary.launch_uri_checks,
        summary.vectors_sha256,
    );
    Ok(())
}

fn cmd_emit_web_abi(dir: PathBuf) -> Result<(), String> {
    let ir = compile_standard_corpus().map_err(|es| format!("WebIDL compile errors: {}", es.len()))?;
    if ir.abi_sha256 != PINNED_WEB_ABI_SHA256 { return Err(format!("abi_sha256 drift: {}", ir.abi_sha256)); }
    let bundle = emit_all(&ir);
    let files = [
        ("web_abi_v1.vuro", bundle.vuro.as_bytes(), PINNED_WEB_ABI_VURO_SHA256),
        ("vuro_web_abi_v1.h", bundle.c11_header.as_bytes(), PINNED_WEB_ABI_HEADER_SHA256),
        ("web_abi_v1_manifest.json", bundle.manifest_json.as_bytes(), PINNED_WEB_ABI_MANIFEST_SHA256),
    ];
    fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all: {e}"))?;
    for (name, bytes, expected_sha) in files {
        let got = sha256_hex(bytes);
        if got != expected_sha { return Err(format!("{name} sha256 drift: got {got}, expected {expected_sha}")); }
        fs::write(dir.join(name), bytes).map_err(|e| format!("write {name}: {e}"))?;
    }
    println!("{{\"status\":\"ok\",\"action\":\"emit-web-abi\",\"dir\":\"{}\",\"abi_sha256\":\"{}\"}}", escape_json(&dir.display().to_string()), ir.abi_sha256);
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let (def_manifest, def_vectors) = default_paths();
    let result = match args.first().map(String::as_str) {
        Some("--write-vectors") => match args.len() {
            1 => cmd_write_vectors(def_vectors),
            2 => cmd_write_vectors(PathBuf::from(&args[1])),
            _ => usage(),
        },
        Some("--verify-all") => {
            let (mut manifest, mut vectors, mut i) = (def_manifest, def_vectors, 1usize);
            while i < args.len() {
                match args[i].as_str() {
                    "--manifest" if i + 1 < args.len() => { manifest = PathBuf::from(&args[i + 1]); i += 2; }
                    "--vectors" if i + 1 < args.len() => { vectors = PathBuf::from(&args[i + 1]); i += 2; }
                    _ => usage(),
                }
            }
            cmd_verify_all(manifest, vectors)
        }
        Some("--emit-web-abi") if args.len() == 2 => cmd_emit_web_abi(PathBuf::from(&args[1])),
        _ => usage(),
    };
    if let Err(err) = result {
        eprintln!("FAIL[vuro-v14-seam]: {err}");
        process::exit(1);
    }
}
