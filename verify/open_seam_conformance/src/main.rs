// SPDX-License-Identifier: Apache-2.0
//! CLI driver for VURO v1.3 open-seam golden-vector emission and conformance verification.

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use vuro_open_seam_conformance::{
    build_golden_vectors_v1_3, load_v0_2_specs, render_golden_vectors_json,
    verify_golden_vectors_json, verify_platform_open_seams,
};

fn usage() {
    eprintln!(
        "usage:\n  \
         vuro-open-seam-conformance --emit-vectors <path>\n  \
         vuro-open-seam-conformance --verify-vectors <path>\n  \
         vuro-open-seam-conformance --check-seams"
    );
}

fn emit_vectors(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
        }
    }
    let json = render_golden_vectors_json(&build_golden_vectors_v1_3());
    verify_golden_vectors_json(&json)?;
    fs::write(path, json.as_bytes()).map_err(|e| format!("write {} failed: {e}", path.display()))?;
    println!("[OK] emitted deterministic golden vectors to {}", path.display());
    Ok(())
}

fn verify_vectors(path: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {} failed: {e}", path.display()))?;
    verify_golden_vectors_json(&raw)?;
    println!("[OK] verified golden vectors in {}", path.display());
    Ok(())
}

fn check_seams() -> Result<(), String> {
    let docs = load_v0_2_specs().map_err(|e| format!("WIT @0.2.0 validation failed: {e}"))?;
    verify_platform_open_seams()?;
    let ids: Vec<String> = docs.iter().map(|d| d.package.canonical_id()).collect();
    println!("[OK] verified open seams and {} WIT specs: {}", ids.len(), ids.join(", "));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.as_slice() {
        [flag, path] if flag == "--emit-vectors" => emit_vectors(Path::new(path)),
        [flag, path] if flag == "--verify-vectors" => verify_vectors(Path::new(path)),
        [flag] if flag == "--check-seams" => check_seams(),
        _ => {
            usage();
            return ExitCode::from(2);
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("[FAIL] {msg}");
            ExitCode::FAILURE
        }
    }
}
