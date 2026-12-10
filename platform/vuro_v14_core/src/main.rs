// SPDX-License-Identifier: Apache-2.0
//! CLI driver for the Vuro v1.4 general-purpose zero-GC language core checker.

use std::env;
use std::fs;
use std::process::ExitCode;

use vuro_v14_core::{check_module, diags_to_json, escape_json, selftest_report};

fn usage() {
    eprintln!("Usage: vuro-v14-check [--selftest | --check <file.vuro>]");
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--selftest" => match selftest_report() {
            Ok(summary) => {
                println!("{}", summary.to_json());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{{\"status\":\"error\",\"error\":\"{}\"}}", escape_json(&err));
                ExitCode::FAILURE
            }
        },
        [flag, path] if flag == "--check" => {
            let src = match fs::read_to_string(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!(
                        "{{\"status\":\"error\",\"path\":\"{}\",\"error\":\"{}\"}}",
                        escape_json(path),
                        escape_json(&e.to_string())
                    );
                    return ExitCode::FAILURE;
                }
            };
            match check_module(&src) {
                Ok(checked) => {
                    println!("{}", checked.to_json());
                    ExitCode::SUCCESS
                }
                Err(diags) => {
                    println!("{}", diags_to_json(&diags));
                    ExitCode::FAILURE
                }
            }
        }
        [flag] if flag == "--help" || flag == "-h" => {
            usage();
            ExitCode::SUCCESS
        }
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}
