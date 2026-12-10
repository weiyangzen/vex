//! `vuro-v12` CLI — check, dump VuroHIR v1.2, and emit Lean 4 Translation Validation witnesses.

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use vuro_v12::{compile_source, write_witness_dir};

fn usage() {
    eprintln!(
        "Usage:\n  vuro-v12 check <file1.vuro> [file2.vuro ...]\n  vuro-v12 dump-hir <file.vuro>\n  vuro-v12 emit-witness <file.vuro> --out-dir <dir>"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        usage();
        return if args.is_empty() { ExitCode::FAILURE } else { ExitCode::SUCCESS };
    }

    match args[0].as_str() {
        "check" => cmd_check(&args[1..]),
        "dump-hir" => cmd_dump_hir(&args[1..]),
        "emit-witness" => cmd_emit_witness(&args[1..]),
        other => {
            eprintln!("error: unknown subcommand '{other}'");
            usage();
            ExitCode::FAILURE
        }
    }
}

fn cmd_check(files: &[String]) -> ExitCode {
    if files.is_empty() {
        eprintln!("error: check requires at least one .vuro file");
        return ExitCode::FAILURE;
    }
    let mut total_soa = 0u32;
    let mut total_fused = 0u32;
    let mut total_perceus = 0u32;
    let mut total_reactive = 0u32;
    let mut total_exports = 0u32;
    let mut total_shaders = 0u32;

    for path in files {
        let src = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: cannot read '{path}': {e}");
                return ExitCode::FAILURE;
            }
        };
        let out = compile_source(path, &src);
        if !out.is_ok() {
            eprintln!("{}", out.diagnostics_json());
            return ExitCode::FAILURE;
        }
        if let Some(hir) = out.hir {
            total_soa += hir.stats.soa_tables;
            total_fused += hir.stats.fused_pipelines;
            total_perceus += hir.stats.perceus_ops_inserted;
            total_reactive += hir.stats.reactive_nodes;
            total_exports += hir.stats.exports;
            total_shaders += hir.stats.shaders;
        }
    }

    println!(
        "OK: checked {} file(s) (soa_tables={}, fused_loops={}, perceus_ops={}, reactive_nodes={}, exports={}, shaders={})",
        files.len(),
        total_soa,
        total_fused,
        total_perceus,
        total_reactive,
        total_exports,
        total_shaders
    );
    ExitCode::SUCCESS
}

fn cmd_dump_hir(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!("error: dump-hir requires <file.vuro>");
        return ExitCode::FAILURE;
    };
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot read '{path}': {e}");
            return ExitCode::FAILURE;
        }
    };
    let out = compile_source(path, &src);
    if !out.is_ok() {
        eprintln!("{}", out.diagnostics_json());
        return ExitCode::FAILURE;
    }
    if let Some(hir) = out.hir {
        print!("{}", hir.format_dump());
    }
    ExitCode::SUCCESS
}

fn cmd_emit_witness(args: &[String]) -> ExitCode {
    let mut file_path: Option<&str> = None;
    let mut out_dir: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--out-dir" && i + 1 < args.len() {
            out_dir = Some(args[i + 1].as_str());
            i += 2;
        } else if file_path.is_none() {
            file_path = Some(args[i].as_str());
            i += 1;
        } else {
            eprintln!("error: unexpected argument '{}'", args[i]);
            return ExitCode::FAILURE;
        }
    }
    let (Some(path), Some(dir)) = (file_path, out_dir) else {
        eprintln!("error: emit-witness requires <file.vuro> --out-dir <dir>");
        return ExitCode::FAILURE;
    };
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot read '{path}': {e}");
            return ExitCode::FAILURE;
        }
    };
    let out = compile_source(path, &src);
    if !out.is_ok() {
        eprintln!("{}", out.diagnostics_json());
        return ExitCode::FAILURE;
    }
    let Some(hir) = out.hir else {
        eprintln!("error: no HIR generated for '{path}'");
        return ExitCode::FAILURE;
    };
    match write_witness_dir(&hir, Path::new(dir)) {
        Ok(paths) => {
            println!("WITNESS_OK: wrote {} witness file(s) to {}", paths.len(), dir);
            for p in paths {
                println!("  {}", p.display());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
