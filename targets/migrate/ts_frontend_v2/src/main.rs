// SPDX-License-Identifier: Apache-2.0
//! CLI driver `vuro-ts-v2` for `vuro-ts-frontend-v2`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use vuro_ts_frontend_v2::ast::SourceMode;
use vuro_ts_frontend_v2::dts::DtsResolver;
use vuro_ts_frontend_v2::{analyze_source, run_selftest, summarize_program, PARSER_BACKEND};
use vuro_v14_core::types::escape_json;
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--selftest" {
        return match run_selftest() {
            Ok(r) => { println!("{}", r.to_json()); ExitCode::SUCCESS }
            Err(e) => { eprintln!("{{\"status\":\"error\",\"message\":\"{}\"}}", escape_json(&e)); ExitCode::FAILURE }
        };
    }
    if args[0] == "--check" && args.len() >= 2 {
        let file = PathBuf::from(&args[1]);
        let mut dts_root: Option<PathBuf> = None;
        let mut i = 2;
        while i < args.len() {
            if args[i] == "--dts-root" && i + 1 < args.len() {
                dts_root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            } else {
                eprintln!("unknown argument: {}", args[i]);
                return ExitCode::from(2);
            }
        }
        let src = match std::fs::read_to_string(&file) {
            Ok(s) => s,
            Err(e) => { eprintln!("failed to read `{}`: {e}", file.display()); return ExitCode::FAILURE; }
        };
        let ambient = if let Some(root) = dts_root {
            let mut r = DtsResolver::with_root(root);
            if let Err(e) = r.load_directory() {
                eprintln!("failed to load `.d.ts` root: {e}");
                return ExitCode::FAILURE;
            }
            Some(r.into_index())
        } else { None };
        let mode = SourceMode::from_path(&file);
        let (parsed, report) = analyze_source(&src, mode, ambient.as_ref());
        let sum = summarize_program(&parsed.program);
        let dts_syms = ambient.as_ref().map_or(0, |a| a.total_symbols());
        let ok = parsed.diagnostics.is_empty();
        println!(
            "{{\"status\":\"{}\",\"backend\":\"{}\",\"file\":\"{}\",\"module_items\":{},\"statements\":{},\"snapshots\":{},\"switches\":{},\"dts_symbols\":{},\"diagnostics\":{}}}",
            if ok { "ok" } else { "error" },
            escape_json(PARSER_BACKEND),
            escape_json(&file.display().to_string()),
            sum.module_items,
            sum.statements,
            report.snapshots.len(),
            report.switches.len(),
            dts_syms,
            parsed.diagnostics.len(),
        );
        for d in &parsed.diagnostics {
            eprintln!("{}:{}:{}: [{}] {}", file.display(), d.span.line, d.span.col, d.code, d.message);
        }
        return if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
    eprintln!("usage: vuro-ts-v2 --selftest | --check <file> [--dts-root <dir>]");
    ExitCode::from(2)
}
