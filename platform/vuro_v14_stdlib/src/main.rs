// SPDX-License-Identifier: Apache-2.0
//! CLI probe binary (`vuro-stdlib-check`) exercising every `vuro-v14-stdlib` module live.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use vuro_v14_stdlib::{run_selftest, CliError, CliParser};

fn main() -> ExitCode {
    let parser = CliParser::new(
        "vuro-stdlib-check",
        "Run live verification across the Vuro v1.4 zero-GC batteries-included stdlib.",
    )
    .bool_flag("selftest", Some('s'), "Execute live selftest checks and print JSON receipt");

    let args: Vec<String> = std::env::args().skip(1).collect();
    let matches = match parser.parse(&args) {
        Ok(m) => m,
        Err(CliError::HelpRequested(text)) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    if !matches.positionals().is_empty() {
        eprintln!("error: unexpected positional argument `{}`", matches.positionals()[0]);
        return ExitCode::from(2);
    }
    if !matches.get_bool("selftest") {
        eprintln!("error: pass --selftest or --help");
        return ExitCode::from(2);
    }

    match run_selftest() {
        Ok(receipt) => {
            println!("{}", receipt.to_json());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("selftest failed: {err}");
            ExitCode::FAILURE
        }
    }
}
