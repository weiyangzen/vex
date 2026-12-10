//! `vuro-dist` CLI — Single-Host 8-Target Cross-OS Matrix, Manifest Verifier, and `W8` Receipt Runner.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use vuro_frontend::load_sources_from_paths;
use vuro_mlir_backend::TargetConfig;

use vuro_cross_dist::default_targets_toml_path;
use vuro_cross_dist::matrix::{build_cross_matrix, MatrixOptions, TargetMatrix};
use vuro_cross_dist::package::{verify_manifest_file, DistManifest};
use vuro_cross_dist::w8_bench::{run_w8_benchmark, W8BenchConfig};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!(
            "VURO Single-Host Cross-OS Release Matrix CLI (`vuro-dist`)\n\
             USAGE:\n\
               vuro-dist inspect-matrix [--targets-toml <path>]\n\
               vuro-dist matrix [--targets-toml <path>] [--source <file.vuro> ...] [--out-dir <dir>] [--manifest <file.json>] [--execute-native] [--execute-wasm]\n\
               vuro-dist verify-manifest <dist_manifest.json>\n\
               vuro-dist bench-w8 [--trials 7] [--modules 100] [--loc 100000] [--threads N] [--vuro-bin <path>] [--out <receipt.json>]"
        );
        return ExitCode::SUCCESS;
    }
    let res = match args[0].as_str() {
        "inspect-matrix" => cmd_inspect_matrix(&args[1..]),
        "matrix" => cmd_matrix(&args[1..]),
        "verify-manifest" => cmd_verify_manifest(&args[1..]),
        "bench-w8" => cmd_bench_w8(&args[1..]),
        other => Err(format!("unknown subcommand `{other}`")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => { eprintln!("vuro-dist error: {msg}"); ExitCode::FAILURE }
    }
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i).map(String::as_str).ok_or_else(|| format!("`{flag}` requires a value"))
}

fn cmd_inspect_matrix(args: &[String]) -> Result<(), String> {
    let (mut toml_path, mut i) = (default_targets_toml_path(), 0);
    while i < args.len() {
        match args[i].as_str() {
            "--targets-toml" => toml_path = PathBuf::from(next_arg(args, &mut i, "--targets-toml")?),
            a => return Err(format!("unknown flag `{a}`")),
        }
        i += 1;
    }
    let m = TargetMatrix::load(&toml_path)?;
    println!("[vuro-dist inspect-matrix OK] host={} llvm={} targets={} jit_required=false", m.toolchain.host, m.toolchain.llvm_major, m.targets.len());
    for t in &m.targets {
        println!("  - {:26} fmt={:5} llvm={:26} linker={:9} pal=({},{},{},{})", t.triple, t.object_format, t.clang_target, t.linker_driver, t.pal_vmem, t.pal_sync, t.pal_io, t.pal_clock);
    }
    Ok(())
}

fn cmd_matrix(args: &[String]) -> Result<(), String> {
    let mut toml_path = default_targets_toml_path();
    let mut sources: Vec<PathBuf> = Vec::new();
    let mut out_dir = env::temp_dir().join(format!("vuro_cross_dist_{}", std::process::id()));
    let (mut manifest_path, mut exec_native, mut exec_wasm, mut i) = (None, false, false, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--targets-toml" => toml_path = PathBuf::from(next_arg(args, &mut i, "--targets-toml")?),
            "--source" => sources.push(PathBuf::from(next_arg(args, &mut i, "--source")?)),
            "--out-dir" => out_dir = PathBuf::from(next_arg(args, &mut i, "--out-dir")?),
            "--manifest" => manifest_path = Some(PathBuf::from(next_arg(args, &mut i, "--manifest")?)),
            "--execute-native" => exec_native = true,
            "--execute-wasm" => exec_wasm = true,
            a => return Err(format!("unknown flag `{a}`")),
        }
        i += 1;
    }
    if sources.is_empty() { sources.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/release_probe.vuro")); }
    let stem = sources[0].file_stem().and_then(|s| s.to_str()).unwrap_or("vuro_release").to_string();
    let opts = MatrixOptions {
        targets_toml: toml_path, sources: load_sources_from_paths(&sources)?, out_dir: out_dir.clone(),
        stem, execute_native: exec_native, execute_wasm: exec_wasm, emit_contract_asserts: true,
    };
    let (matrix, report) = build_cross_matrix(&opts)?;
    let manifest = DistManifest::from_report(TargetConfig::host_triple(), &matrix, &report);
    let mp = manifest_path.unwrap_or_else(|| out_dir.join("dist_manifest.json"));
    manifest.write_json(&mp)?;
    println!(
        "[vuro-dist matrix OK] targets={} lld_flavors=[{}] jit_required=false fe_ms={:.2} hir_ms={:.2} mlir_ms={:.2} total_ms={:.2} manifest={}",
        report.results.len(), report.lld_flavors_present.join(","), report.frontend_ms, report.hir_ms, report.mlir_lower_ms, report.total_ms, mp.display()
    );
    for r in &report.results {
        let plat = r.object_header.macho_platform.as_deref().map(|p| format!(" platform={p}")).unwrap_or_default();
        let linked = match (&r.linked_path, r.linked_bytes, r.executed_ok) {
            (Some(lp), Some(lb), Some(true)) => format!(" linked={} ({lb}B, exec=OK)", lp.display()),
            (Some(lp), Some(lb), _) => format!(" linked={} ({lb}B)", lp.display()),
            _ => String::new(),
        };
        println!(
            "  [OK] {:26} fmt={:19} mach={:24}{} obj={}B sha256={}.. linker={}{}",
            r.spec.triple, r.object_header.format, r.object_header.machine_type, plat, r.object_bytes, &r.object_sha256[..12], r.spec.linker_driver, linked
        );
    }
    Ok(())
}

fn cmd_verify_manifest(args: &[String]) -> Result<(), String> {
    let p = args.first().map(PathBuf::from).ok_or("`verify-manifest` requires a manifest JSON path")?;
    let s = verify_manifest_file(&p)?;
    println!("[vuro-dist verify-manifest OK] targets={} objects={} linked={} jit_required={}", s.targets_verified, s.objects_verified, s.linked_verified, s.jit_required);
    Ok(())
}

fn cmd_bench_w8(args: &[String]) -> Result<(), String> {
    let (mut cfg, mut i) = (W8BenchConfig::default(), 0);
    while i < args.len() {
        match args[i].as_str() {
            "--trials" => cfg.trials = next_arg(args, &mut i, "--trials")?.parse().map_err(|_| "invalid `--trials`")?,
            "--modules" => cfg.modules = next_arg(args, &mut i, "--modules")?.parse().map_err(|_| "invalid `--modules`")?,
            "--loc" => cfg.target_loc = next_arg(args, &mut i, "--loc")?.parse().map_err(|_| "invalid `--loc`")?,
            "--threads" => cfg.threads = Some(next_arg(args, &mut i, "--threads")?.parse().map_err(|_| "invalid `--threads`")?),
            "--vuro-bin" => cfg.vuro_bin = Some(PathBuf::from(next_arg(args, &mut i, "--vuro-bin")?)),
            "--out" => cfg.out_path = PathBuf::from(next_arg(args, &mut i, "--out")?),
            a => return Err(format!("unknown flag `{a}`")),
        }
        i += 1;
    }
    let r = run_w8_benchmark(&cfg)?;
    println!("[vuro-dist bench-w8 OK] host={} threads={} modules={} loc={} fns={} trials={}", r.host, r.cpu_threads, r.modules, r.loc, r.fns, r.trials_n);
    println!("  Dev (-O0):             mean={:.4}s sd={:.4}s 95%CI=[{:.4}s, {:.4}s] (±{:.4}s) budget<{:.2}s [PASS]", r.dev_stats.mean_s, r.dev_stats.sd_s, r.dev_stats.ci95_lower_s, r.dev_stats.ci95_upper_s, r.dev_stats.ci95_half_width_s, r.dev_stats.budget_s);
    println!("  Release (-O3 ThinLTO): mean={:.4}s sd={:.4}s 95%CI=[{:.4}s, {:.4}s] (±{:.4}s) budget<{:.2}s [PASS]", r.release_stats.mean_s, r.release_stats.sd_s, r.release_stats.ci95_lower_s, r.release_stats.ci95_upper_s, r.release_stats.ci95_half_width_s, r.release_stats.budget_s);
    println!("  Receipt saved: {}", cfg.out_path.display());
    Ok(())
}
