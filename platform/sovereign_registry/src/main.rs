// SPDX-License-Identifier: Apache-2.0
//! CLI driver `vuro-registry` for sovereign Merkle registry self-test and `--pure-sovereign` workflows.

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use vuro_pkg_vrb::{hex_decode_exact, TargetIsa};
use vuro_sovereign_registry::{
    audit_pure_sovereign_tree, build_pure_sovereign, run_selftest_json, verify_sovereign_dist,
    SovereignBuildConfig,
};

const DEV_EPHEMERAL_SEED: [u8; 32] = [0x5Au8; 32];

fn usage() {
    eprintln!(
        "usage:\n  vuro-registry --selftest\n  vuro-registry --build-sovereign <src_dir> --out <out_dir> [--target wasm32_mvp_simd|native_aot_arm64|native_aot_x86_64] [--seed-hex <64-hex>] [--webabi Interface.symbol]\n  vuro-registry --audit-sovereign <dir>\n  vuro-registry --verify-dist <dir> [--pubkey-hex <64-hex>]"
    );
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i).cloned().ok_or_else(|| format!("missing value for {flag}"))
}

fn run(args: &[String]) -> Result<String, String> {
    if args.len() < 2 || matches!(args[1].as_str(), "-h" | "--help") {
        usage();
        return if args.len() >= 2 { Ok(String::new()) } else { Err("expected command flag".into()) };
    }
    match args[1].as_str() {
        "--selftest" => run_selftest_json().map_err(|e| e.to_string()),
        "--audit-sovereign" => {
            let dir = args.get(2).ok_or("missing <dir> for --audit-sovereign")?;
            let audit = audit_pure_sovereign_tree(&PathBuf::from(dir)).map_err(|e| e.to_string())?;
            Ok(audit.to_json())
        }
        "--verify-dist" => {
            let dir = args.get(2).ok_or("missing <dir> for --verify-dist")?;
            let mut i = 3;
            let mut pinned = None;
            while i < args.len() {
                match args[i].as_str() {
                    "--pubkey-hex" => {
                        let hex = next_arg(args, &mut i, "--pubkey-hex")?;
                        pinned = Some(hex_decode_exact::<32>(&hex).map_err(|e| e.message)?);
                    }
                    other => return Err(format!("unknown flag `{other}`")),
                }
                i += 1;
            }
            let audit = verify_sovereign_dist(&PathBuf::from(dir), pinned.as_ref()).map_err(|e| e.to_string())?;
            Ok(audit.to_json())
        }
        "--build-sovereign" => {
            let src = PathBuf::from(args.get(2).ok_or("missing <src_dir> for --build-sovereign")?);
            let mut out: Option<PathBuf> = None;
            let mut target_isa = TargetIsa::Wasm32MvpSimd;
            let mut signing_seed = DEV_EPHEMERAL_SEED;
            let mut used_dev_seed = true;
            let mut webabi_imports = Vec::new();
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--out" => out = Some(PathBuf::from(next_arg(args, &mut i, "--out")?)),
                    "--target" => {
                        let t = next_arg(args, &mut i, "--target")?;
                        target_isa = TargetIsa::from_str_name(&t).map_err(|e| e.message)?;
                    }
                    "--seed-hex" => {
                        let hex = next_arg(args, &mut i, "--seed-hex")?;
                        signing_seed = hex_decode_exact::<32>(&hex).map_err(|e| e.message)?;
                        used_dev_seed = false;
                    }
                    "--webabi" => {
                        let spec = next_arg(args, &mut i, "--webabi")?;
                        let (iface, sym) = spec.split_once('.').ok_or("expected Interface.symbol for --webabi")?;
                        webabi_imports.push((iface.to_string(), sym.to_string()));
                    }
                    other => return Err(format!("unknown flag `{other}`")),
                }
                i += 1;
            }
            let out_dir = out.ok_or("missing required --out <out_dir>")?;
            if used_dev_seed {
                eprintln!("[WARN] using deterministic local dev signing seed; supply --seed-hex for release builds");
            }
            let cfg = SovereignBuildConfig { target_isa, signing_seed, max_allowed_effects: None, webabi_imports, scene: None };
            let report = build_pure_sovereign(&src, &out_dir, &cfg, None).map_err(|e| e.to_string())?;
            Ok(report.manifest_json.trim_end().to_string())
        }
        other => {
            usage();
            Err(format!("unknown command `{other}`"))
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match run(&args) {
        Ok(out) => {
            if !out.is_empty() {
                println!("{out}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
