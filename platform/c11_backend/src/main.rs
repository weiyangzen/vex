//! Unified zero-friction `vuro` CLI (`check`, `emit-c11`, `build`, `run`, `detect-backend`).

use std::path::PathBuf;
use std::process::ExitCode;

use vuro_c11::{
    build_vx_source, compile_and_run_c11, compile_vx_to_c11, detect_best_backend, find_mlir_opt,
    BackendChoice, C11EmitOptions, TargetKind,
};
use vuro_v12::compile_source;

fn usage() {
    eprintln!(
        "vuro v0.1.2 — Zero-friction VURO v1.0-v1.2 CLI\n\
         Usage:\n\
         \x20 vuro check <file.vuro> [--json]\n\
         \x20 vuro emit-c11 <file.vuro> [--target native|c11|napi|faas] [--entry <fn>] [-o <out.c>]\n\
         \x20 vuro build <file.vuro> -o <out> [--backend auto|c11|mlir] [--target native|c11|napi|faas] [--emit-witness <dir>]\n\
         \x20 vuro run <file.vuro> [--backend auto|c11|mlir] [--entry <fn>] [--verbose]\n\
         \x20 vuro detect-backend"
    );
}

fn read_vx(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let json = args.iter().any(|a| a == "--json");
    let files: Vec<&str> = args.iter().filter(|a| *a != "--json").map(String::as_str).collect();
    if files.is_empty() { return Err("vuro check requires <file.vuro>".into()); }
    for path in files {
        let out = compile_source(path, &read_vx(path)?);
        if !out.is_ok() { eprintln!("{}", out.diagnostics_json()); return Err(format!("check failed for {path}")); }
        let hir = out.hir.as_ref().unwrap();
        if json {
            println!("{{\"status\":\"ok\",\"file\":\"{path}\",\"module\":\"{}\",\"soa_tables\":{},\"fused_pipelines\":{},\"reactive_nodes\":{},\"exports\":{}}}",
                hir.module_name, hir.stats.soa_tables, hir.stats.fused_pipelines, hir.stats.reactive_nodes, hir.stats.exports);
        } else {
            println!("[OK] {path} (module={}, soa_tables={}, fused_pipelines={}, reactive_nodes={}, exports={})",
                hir.module_name, hir.stats.soa_tables, hir.stats.fused_pipelines, hir.stats.reactive_nodes, hir.stats.exports);
        }
    }
    Ok(())
}

fn cmd_emit_c11(args: &[String]) -> Result<(), String> {
    let (mut file, mut target, mut out_path, mut entry_fn, mut i) = (None, TargetKind::C11, None, None, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--target" => { i += 1; target = TargetKind::parse(args.get(i).ok_or("--target needs value")?)?; }
            "-o" | "--output" => { i += 1; out_path = Some(args.get(i).ok_or("-o needs path")?.clone()); }
            "--entry" => { i += 1; entry_fn = Some(args.get(i).ok_or("--entry needs fn")?.clone()); }
            other => if file.is_none() { file = Some(other.to_string()); } else { return Err(format!("unexpected arg '{other}'")); }
        }
        i += 1;
    }
    let path = file.ok_or("vuro emit-c11 requires <file.vuro>")?;
    let opts = C11EmitOptions { target, entry_fn, emit_main_harness: target == TargetKind::Native };
    let (_hir, c_src) = compile_vx_to_c11(&path, &read_vx(&path)?, &opts)?;
    if let Some(op) = out_path { std::fs::write(&op, &c_src).map_err(|e| format!("failed to write '{op}': {e}"))?; }
    else { print!("{c_src}"); }
    Ok(())
}

fn cmd_build(args: &[String]) -> Result<(), String> {
    let (mut file, mut out_path, mut backend, mut target, mut witness_dir, mut i) =
        (None, None, BackendChoice::Auto, TargetKind::Native, None, 0);
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => { i += 1; out_path = Some(PathBuf::from(args.get(i).ok_or("-o needs path")?)); }
            "--backend" => { i += 1; backend = BackendChoice::parse(args.get(i).ok_or("--backend needs value")?)?; }
            "--target" => { i += 1; target = TargetKind::parse(args.get(i).ok_or("--target needs value")?)?; }
            "--emit-witness" => { i += 1; witness_dir = Some(PathBuf::from(args.get(i).ok_or("--emit-witness needs dir")?)); }
            other => if file.is_none() { file = Some(other.to_string()); } else { return Err(format!("unexpected arg '{other}'")); }
        }
        i += 1;
    }
    let path = file.ok_or("vuro build requires <file.vuro>")?;
    let out = out_path.ok_or("vuro build requires -o <out>")?;
    let res = build_vx_source(&path, &read_vx(&path)?, &out, backend, target, witness_dir.as_deref())?;
    eprintln!("[vuro] built {} (target={}, requested={}, detected={}, active={}, cc={}, compile_ms={:.1}, witnesses={})",
        res.output_path.display(), target.as_str(), backend.as_str(), res.detected_backend.as_str(),
        res.active_backend.as_str(), res.compiler, res.compile_ms, res.witness_files.len());
    Ok(())
}

fn cmd_run(args: &[String]) -> Result<i32, String> {
    let (mut file, mut backend, mut entry_fn, mut verbose, mut i) = (None, BackendChoice::Auto, None, false, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--backend" => { i += 1; backend = BackendChoice::parse(args.get(i).ok_or("--backend needs value")?)?; }
            "--entry" => { i += 1; entry_fn = Some(args.get(i).ok_or("--entry needs fn")?.clone()); }
            "--verbose" | "-v" => { verbose = true; }
            other => if file.is_none() { file = Some(other.to_string()); } else { return Err(format!("unexpected arg '{other}'")); }
        }
        i += 1;
    }
    let path = file.ok_or("vuro run requires <file.vuro>")?;
    let res = compile_and_run_c11(&path, &read_vx(&path)?, backend, entry_fn)?;
    if verbose {
        eprintln!("[vuro] run {path} (requested={}, detected={}, cc={}, cache={}, compile_ms={:.1}, run_ms={:.2})",
            backend.as_str(), res.detected_backend.as_str(), res.compiler,
            if res.cache_hit { "hit" } else { "miss" }, res.compile_ms, res.run_ms);
    }
    print!("{}", res.stdout);
    if !res.stderr.is_empty() { eprint!("{}", res.stderr); }
    Ok(res.exit_code)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 { usage(); return ExitCode::from(2); }
    match args[1].as_str() {
        "check" => cmd_check(&args[2..]).map_or_else(|e| { eprintln!("error: {e}"); ExitCode::FAILURE }, |()| ExitCode::SUCCESS),
        "emit-c11" => cmd_emit_c11(&args[2..]).map_or_else(|e| { eprintln!("error: {e}"); ExitCode::FAILURE }, |()| ExitCode::SUCCESS),
        "build" => cmd_build(&args[2..]).map_or_else(|e| { eprintln!("error: {e}"); ExitCode::FAILURE }, |()| ExitCode::SUCCESS),
        "run" => cmd_run(&args[2..]).map_or_else(|e| { eprintln!("error: {e}"); ExitCode::FAILURE }, |c| ExitCode::from(c as u8)),
        "detect-backend" => { println!("backend={} mlir_opt={}", detect_best_backend().as_str(), find_mlir_opt().unwrap_or_else(|| "none".into())); ExitCode::SUCCESS }
        "-h" | "--help" => { usage(); ExitCode::SUCCESS }
        other => { eprintln!("error: unknown subcommand '{other}'"); usage(); ExitCode::from(2) }
    }
}
