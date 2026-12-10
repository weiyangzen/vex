// SPDX-License-Identifier: Apache-2.0
//! CLI entrypoint for `vuro-adapt`: supports `--adapt <src_dir> --out <out_dir>`,
//! `--absorb <pkg_dir> --out <out_dir>`, and `--selftest`.

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use vuro_hybrid_partitioner::{
    absorb_dir, adapt_dir, run_selftest, write_absorb_outputs, AbsorbConfig, PartitionConfig,
    TierCBoundaryPolicy,
};

fn usage() -> &'static str {
    "usage:\n  vuro-adapt --adapt <src_dir> --out <out_dir> [--name <pkg>] [--bridge-tier-c]\n  vuro-adapt --absorb <pkg_dir> --out <out_dir> [--bridge-tier-c]\n  vuro-adapt --selftest"
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{}", usage());
        return ExitCode::SUCCESS;
    }
    let mut adapt_src: Option<PathBuf> = None;
    let mut absorb_src: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut module_name: Option<String> = None;
    let mut policy = TierCBoundaryPolicy::PromoteCallerToTierC;
    let mut selftest = false;

    let mut i = 0usize;
    while i < args.len() {
        let next = |i: &mut usize, flag: &str| -> Result<String, String> {
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("missing argument for {flag}"))
        };
        let res: Result<(), String> = match args[i].as_str() {
            "--selftest" => { selftest = true; Ok(()) }
            "--bridge-tier-c" => { policy = TierCBoundaryPolicy::BridgeMarshaled; Ok(()) }
            "--adapt" => next(&mut i, "--adapt").map(|v| adapt_src = Some(PathBuf::from(v))),
            "--absorb" => next(&mut i, "--absorb").map(|v| absorb_src = Some(PathBuf::from(v))),
            "--out" => next(&mut i, "--out").map(|v| out_dir = Some(PathBuf::from(v))),
            "--name" => next(&mut i, "--name").map(|v| module_name = Some(v)),
            other => Err(format!("unknown argument `{other}`\n{}", usage())),
        };
        if let Err(msg) = res {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
        i += 1;
    }

    if selftest {
        return match run_selftest() {
            Ok(receipt) => { println!("{}", receipt.to_json()); ExitCode::SUCCESS }
            Err(err) => { eprintln!("selftest failed: {err}"); ExitCode::FAILURE }
        };
    }

    match (adapt_src, absorb_src, out_dir) {
        (Some(src), None, Some(out)) => {
            let name = module_name.unwrap_or_else(|| {
                src.file_name().and_then(|s| s.to_str()).unwrap_or("adapted-app").to_string()
            });
            let cfg = PartitionConfig { module_name: name, call_tier_c_policy: policy, ..PartitionConfig::default() };
            match adapt_dir(&src, &out, &cfg) {
                Ok((_plan, emitted)) => { print!("{}", emitted.adapt_report_json); ExitCode::SUCCESS }
                Err(err) => { eprintln!("adapt failed: {err}"); ExitCode::FAILURE }
            }
        }
        (None, Some(src), Some(out)) => {
            let cfg = AbsorbConfig { call_tier_c_policy: policy, ..AbsorbConfig::default() };
            match absorb_dir(&src, &cfg).and_then(|res| write_absorb_outputs(&out, &res).map(|()| res)) {
                Ok(res) => { print!("{}", res.report_json); ExitCode::SUCCESS }
                Err(err) => { eprintln!("absorb failed: {err}"); ExitCode::FAILURE }
            }
        }
        _ => {
            eprintln!("error: specify exactly one of --adapt or --absorb together with --out\n{}", usage());
            ExitCode::from(2)
        }
    }
}
