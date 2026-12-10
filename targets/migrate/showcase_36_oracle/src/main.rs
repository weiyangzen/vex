// SPDX-License-Identifier: Apache-2.0
//! CLI driver (`vuro-showcase-36`) for the `6 x 6 = 36` migration showcase oracle
//! and Test262 static-subset differential parity runner (`MIG-008`).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use vuro_showcase_36_oracle::{json_quote, run_oracle, run_selftest, OracleConfig};

const USAGE: &str = "usage: vuro-showcase-36 [--selftest] [--out <json_path>] [--rounds <N>] [--node <bin>] [--verify-divergence-guard]";

enum Mode {
    Run { out: Option<PathBuf>, rounds: usize },
    Selftest,
    VerifyDivergenceGuard,
}

fn parse_args() -> Result<(Mode, String), String> {
    let mut args = env::args().skip(1);
    let mut selftest = false;
    let mut guard = false;
    let mut out: Option<PathBuf> = None;
    let mut rounds: usize = 4;
    let mut node_bin = String::from("node");

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--selftest" => selftest = true,
            "--verify-divergence-guard" => guard = true,
            "--out" => {
                let p = args.next().ok_or("missing path argument for --out")?;
                out = Some(PathBuf::from(p));
            }
            "--rounds" => {
                let raw = args.next().ok_or("missing integer argument for --rounds")?;
                rounds = raw.parse::<usize>().map_err(|_| format!("invalid --rounds value `{raw}`"))?;
            }
            "--node" => {
                node_bin = args.next().ok_or("missing binary path for --node")?;
            }
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown flag `{other}`\n{USAGE}")),
        }
    }
    if selftest && guard {
        return Err("cannot combine --selftest and --verify-divergence-guard".into());
    }
    let mode = if selftest {
        Mode::Selftest
    } else if guard {
        Mode::VerifyDivergenceGuard
    } else {
        Mode::Run { out, rounds }
    };
    Ok((mode, node_bin))
}

fn main() -> ExitCode {
    let (mode, node_bin) = match parse_args() {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    match mode {
        Mode::Selftest => match run_selftest(&node_bin) {
            Ok(summary) => {
                println!("{}", summary.to_json());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{{\"status\":\"error\",\"error\":{}}}", json_quote(&err));
                ExitCode::FAILURE
            }
        },
        Mode::VerifyDivergenceGuard => {
            let cfg = OracleConfig { rounds: 1, node_bin, inject_divergence: true };
            match run_oracle(&cfg) {
                Ok(_) => {
                    eprintln!("{{\"status\":\"error\",\"error\":\"divergence guard unexpectedly passed\"}}");
                    ExitCode::from(2)
                }
                Err(err) => {
                    eprintln!("{{\"status\":\"divergence_detected\",\"error\":{}}}", json_quote(&err));
                    ExitCode::FAILURE
                }
            }
        }
        Mode::Run { out, rounds } => {
            let cfg = OracleConfig { rounds, node_bin, inject_divergence: false };
            match run_oracle(&cfg) {
                Ok(report) => {
                    if let Some(path) = out {
                        if let Some(parent) = path.parent() {
                            if !parent.as_os_str().is_empty() {
                                if let Err(e) = fs::create_dir_all(parent) {
                                    eprintln!("{{\"status\":\"error\",\"error\":{}}}", json_quote(&format!("mkdir failed: {e}")));
                                    return ExitCode::FAILURE;
                                }
                            }
                        }
                        if let Err(e) = fs::write(&path, report.to_json()) {
                            eprintln!("{{\"status\":\"error\",\"error\":{}}}", json_quote(&format!("write failed: {e}")));
                            return ExitCode::FAILURE;
                        }
                        println!("{}", report.summary_json());
                    } else {
                        print!("{}", report.to_json());
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{{\"status\":\"error\",\"error\":{}}}", json_quote(&err));
                    ExitCode::FAILURE
                }
            }
        }
    }
}
