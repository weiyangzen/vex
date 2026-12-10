// SPDX-License-Identifier: Apache-2.0
//! CLI entrypoint (`vuro-graduate`) for `mig#MIG-010`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use vuro_sovereign_graduation::{graduate_all, run_selftest, GraduateConfig, GraduationReceipt};

const USAGE: &str = "usage:\n  vuro-graduate --selftest [--rounds <n>] [--node <bin>]\n  vuro-graduate --graduate-all --out <dir> [--rounds <n>] [--node <bin>]";

enum Mode {
    Selftest,
    GraduateAll(PathBuf),
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<(Mode, GraduateConfig), String> {
    let mut it = args.into_iter().skip(1);
    let mut selftest = false;
    let mut grad_all = false;
    let mut out_dir: Option<PathBuf> = None;
    let mut cfg = GraduateConfig::default();
    let mut rounds_set = false;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--selftest" => selftest = true,
            "--graduate-all" => grad_all = true,
            "--out" => {
                let val = it.next().ok_or_else(|| "missing path after --out".to_string())?;
                out_dir = Some(PathBuf::from(val));
            }
            "--rounds" => {
                let raw = it.next().ok_or_else(|| "missing integer after --rounds".to_string())?;
                let n: usize = raw.parse().map_err(|_| format!("invalid --rounds value `{raw}`"))?;
                if n == 0 || n > 64 {
                    return Err("--rounds must be in 1..=64".into());
                }
                cfg.rounds = n;
                rounds_set = true;
            }
            "--node" => {
                cfg.node_bin = it.next().ok_or_else(|| "missing binary after --node".to_string())?;
            }
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown argument `{other}`\n{USAGE}")),
        }
    }
    match (selftest, grad_all) {
        (true, false) => {
            if !rounds_set {
                cfg.rounds = 1;
            }
            Ok((Mode::Selftest, cfg))
        }
        (false, true) => {
            let dir = out_dir.ok_or_else(|| format!("--graduate-all requires --out <dir>\n{USAGE}"))?;
            Ok((Mode::GraduateAll(dir), cfg))
        }
        _ => Err(format!("specify exactly one of --selftest or --graduate-all\n{USAGE}")),
    }
}

fn check_receipt(r: &GraduationReceipt) -> Result<(), String> {
    if r.apps_graduated != 12
        || r.total_tier_c_after != 0
        || r.total_js_bytes != 0
        || r.total_package_json_count != 0
        || r.total_node_modules_entries != 0
        || r.registry_tree_size != 12
        || !r.all_inclusion_proofs_verified
        || !r.consistency_chain_verified
        || r.contracts_verified != 12
        || r.contract_negative_rejects != 12
        || r.v8_matched != 12
        || r.v8_divergences != 0
    {
        return Err(format!(
            "graduation gate invariant failed: apps={} tier_c={} js_bytes={} divergences={}",
            r.apps_graduated, r.total_tier_c_after, r.total_js_bytes, r.v8_divergences
        ));
    }
    Ok(())
}

fn main() -> ExitCode {
    let (mode, cfg) = match parse_args(std::env::args()) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    let result = match mode {
        Mode::Selftest => run_selftest(&cfg),
        Mode::GraduateAll(dir) => graduate_all(&dir, &cfg),
    };
    match result {
        Ok(receipt) => {
            println!("{}", receipt.to_json());
            if let Err(err) = check_receipt(&receipt) {
                eprintln!("error: {err}");
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}
