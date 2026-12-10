//! `vuro` Compiler CLI — check, emit-mlir, build, run, and bench-w8.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use vuro_frontend::{compile_workspace, generate_synthetic_workspace, load_sources_from_paths, CompileConfig};
use vuro_hir::{compile_to_hir_with_config, verify_ssa_dominance, HirConfig};
use vuro_mlir_backend::{
    compile_workspace_parallel, emit_gpu_mlir, emit_mlir_with_options, verify_mlir_syntax,
    BuildMode, DriverConfig, EmitOptions, OutputKind,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!(
            "VURO Compiler CLI (MLIR 20.1.2 + LLVM-20 + LLD-20)\n\
             USAGE:\n\
               vuro check <file.vuro ...>\n\
               vuro emit-mlir <file.vuro ...> [-o out.mlir] [--gpu] [--c-main]\n\
               vuro build <file.vuro ...> -o <out> [--release] [--target <triple>] [--obj] [--extra-c <file.c>] [--keep-temps]\n\
               vuro run <file.vuro> [--release] [-- args...]\n\
               vuro bench-w8 [--release] [--modules 100] [--loc 100000] [--threads N]"
        );
        return ExitCode::SUCCESS;
    }
    let res = match args[0].as_str() {
        "check" => cmd_check(&args[1..]),
        "emit-mlir" => cmd_emit_mlir(&args[1..]),
        "build" => cmd_build(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "bench-w8" => cmd_bench_w8(&args[1..]),
        other => Err(format!("unknown subcommand `{other}` (try `vuro --help`)")),
    };
    match res {
        Ok(code) => ExitCode::from(code),
        Err(msg) => { eprintln!("vuro error: {msg}"); ExitCode::FAILURE }
    }
}

fn cmd_check(args: &[String]) -> Result<u8, String> {
    if args.is_empty() { return Err("`vuro check` requires at least one `.vuro` input".into()); }
    let sources = load_sources_from_paths(&args.iter().map(PathBuf::from).collect::<Vec<_>>())?;
    let fe = compile_workspace(sources, &CompileConfig::default());
    if fe.has_errors() { eprintln!("{}", fe.diagnostics_json()); return Ok(1); }
    let hir = compile_to_hir_with_config(&fe.program, &HirConfig::default());
    for f in &hir.functions { verify_ssa_dominance(f)?; }
    println!(
        "[vuro check OK] modules={} lines={} fns={} soa_tables={} fused_loops={} gpu_loops={} fe_ms={:.2} hir_ms={:.2}",
        fe.stats.module_count, fe.stats.total_lines, hir.functions.len(), hir.soa_tables.len(),
        hir.stats.fusion.pipelines_fused, hir.stats.parallel.gpu_offload_loops, fe.stats.total_ms, hir.stats.total_ms,
    );
    Ok(0)
}

fn cmd_emit_mlir(args: &[String]) -> Result<u8, String> {
    let (mut paths, mut out_file, mut gpu, mut c_main, mut i) = (Vec::new(), None, false, false, 0);
    while i < args.len() {
        match args[i].as_str() {
            "-o" => { i += 1; out_file = Some(PathBuf::from(args.get(i).ok_or("`-o` requires a path")?)); }
            "--gpu" => gpu = true,
            "--c-main" => c_main = true,
            a if a.starts_with('-') => return Err(format!("unknown flag `{a}`")),
            p => paths.push(PathBuf::from(p)),
        }
        i += 1;
    }
    if paths.is_empty() { return Err("`vuro emit-mlir` requires at least one `.vuro` input".into()); }
    let sources = load_sources_from_paths(&paths)?;
    let fe = compile_workspace(sources, &CompileConfig::default());
    if fe.has_errors() { eprintln!("{}", fe.diagnostics_json()); return Ok(1); }
    let hir = compile_to_hir_with_config(&fe.program, &HirConfig::default());
    let mlir = if gpu { emit_gpu_mlir(&hir) } else { emit_mlir_with_options(&hir, &EmitOptions { emit_c_main: c_main, ..Default::default() }) };
    verify_mlir_syntax(&mlir)?;
    if let Some(p) = out_file { fs::write(&p, &mlir).map_err(|e| format!("write {}: {e}", p.display()))?; }
    else { print!("{mlir}"); }
    Ok(0)
}

fn cmd_build(args: &[String]) -> Result<u8, String> {
    let (mut paths, mut out_path, mut mode, mut target) = (Vec::new(), None, BuildMode::Dev, None);
    let (mut obj_only, mut extra_c, mut keep_temps, mut i) = (false, Vec::new(), false, 0);
    while i < args.len() {
        match args[i].as_str() {
            "-o" => { i += 1; out_path = Some(PathBuf::from(args.get(i).ok_or("`-o` requires a path")?)); }
            "--release" => mode = BuildMode::Release,
            "--dev" => mode = BuildMode::Dev,
            "--obj" => obj_only = true,
            "--keep-temps" => keep_temps = true,
            "--target" => { i += 1; target = Some(args.get(i).ok_or("`--target` requires a triple")?.clone()); }
            "--extra-c" => { i += 1; extra_c.push(PathBuf::from(args.get(i).ok_or("`--extra-c` requires a C file")?)); }
            a if a.starts_with('-') => return Err(format!("unknown flag `{a}`")),
            p => paths.push(PathBuf::from(p)),
        }
        i += 1;
    }
    if paths.is_empty() { return Err("`vuro build` requires at least one `.vuro` input".into()); }
    let out = out_path.unwrap_or_else(|| PathBuf::from(if obj_only { "a.o" } else { "a.out" }));
    let mut cfg = DriverConfig::for_executable(out, mode, target.as_deref())?;
    if obj_only { cfg.output_kind = OutputKind::ObjectFile; }
    cfg.extra_c_files = extra_c;
    cfg.keep_temps = keep_temps;
    let r = compile_workspace_parallel(load_sources_from_paths(&paths)?, &cfg)?;
    println!(
        "[vuro build OK] out={} bytes={} mode={} target={} shards={} fns={} fe_ms={:.2} hir_ms={:.2} backend_ms={:.2} link_ms={:.2} total_ms={:.2}",
        r.output_path.display(), r.output_bytes, r.mode.as_str(), r.target_triple, r.shards_compiled,
        r.functions_compiled, r.fe_ms, r.hir_ms, r.backend_ms, r.link_ms, r.total_ms,
    );
    Ok(0)
}

fn cmd_run(args: &[String]) -> Result<u8, String> {
    let (mut paths, mut mode, mut run_args, mut i) = (Vec::new(), BuildMode::Dev, Vec::new(), 0);
    while i < args.len() {
        match args[i].as_str() {
            "--" => { run_args.extend_from_slice(&args[i + 1..]); break; }
            "--release" => mode = BuildMode::Release,
            "--dev" => mode = BuildMode::Dev,
            a if a.starts_with('-') => return Err(format!("unknown flag `{a}`")),
            p => paths.push(PathBuf::from(p)),
        }
        i += 1;
    }
    if paths.is_empty() { return Err("`vuro run` requires a `.vuro` file".into()); }
    let bin = env::temp_dir().join(format!("vuro_run_{}", std::process::id()));
    let cfg = DriverConfig::for_executable(bin.clone(), mode, None)?;
    let _ = compile_workspace_parallel(load_sources_from_paths(&paths)?, &cfg)?;
    let status = Command::new(&bin).args(&run_args).status().map_err(|e| format!("exec {}: {e}", bin.display()))?;
    let _ = fs::remove_file(&bin);
    Ok(status.code().unwrap_or(1) as u8)
}

fn cmd_bench_w8(args: &[String]) -> Result<u8, String> {
    let (mut mode, mut modules, mut loc, mut i) = (BuildMode::Dev, 100usize, 100_000usize, 0);
    let mut threads = vuro_pal::sync::cpu_count().max(1);
    while i < args.len() {
        match args[i].as_str() {
            "--release" => mode = BuildMode::Release,
            "--dev" => mode = BuildMode::Dev,
            "--modules" => { i += 1; modules = args.get(i).ok_or("`--modules` requires N")?.parse().map_err(|_| "invalid `--modules`")?; }
            "--loc" => { i += 1; loc = args.get(i).ok_or("`--loc` requires N")?.parse().map_err(|_| "invalid `--loc`")?; }
            "--threads" => { i += 1; threads = args.get(i).ok_or("`--threads` requires N")?.parse().map_err(|_| "invalid `--threads`")?; }
            a => return Err(format!("unknown flag `{a}`")),
        }
        i += 1;
    }
    let out_bin = env::temp_dir().join(format!("vuro_w8_{}_{}", mode.as_str(), std::process::id()));
    let mut cfg = DriverConfig::for_executable(out_bin.clone(), mode, None)?;
    cfg.threads = threads;
    cfg.synthesize_dummy_main = true;
    cfg.export_all_symbols = true;
    cfg.verify_structural = false;
    let r = compile_workspace_parallel(generate_synthetic_workspace(modules, loc), &cfg)?;
    let ok = Command::new(&out_bin).status().map(|s| s.success()).unwrap_or(false);
    let _ = fs::remove_file(&out_bin);
    if !ok { return Err("compiled W8 binary failed to execute cleanly".into()); }
    println!(
        "[W8 {}] modules={} loc={} fns={} shards={} threads={} mlir_kb={} bin_kb={} fe_ms={:.2} hir_ms={:.2} backend_ms={:.2} link_ms={:.2} total_ms={:.2} total_s={:.3}",
        r.mode.as_str(), r.module_count, r.total_lines, r.functions_compiled, r.shards_compiled,
        r.threads_used, r.mlir_bytes / 1024, r.output_bytes / 1024,
        r.fe_ms, r.hir_ms, r.backend_ms, r.link_ms, r.total_ms, r.total_ms / 1000.0,
    );
    Ok(0)
}
