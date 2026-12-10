//! CLI entry point for `vuro-diff-fuzz` (Automated V8 vs VURO MLIR-20 Differential Fuzzer).

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use vuro_diff_fuzz::{
    generate_suite, run_suite, RunnerConfig, RunnerMode, DEFAULT_F64_REL_TOL,
};

fn usage() -> &'static str {
    "Usage: vuro-diff-fuzz [OPTIONS]\n\
     \x20 --seeds <N>           Number of randomized TS/JS programs to fuzz (default: 60)\n\
     \x20 --start-seed <S>      Starting SplitMix64 seed (default: 1)\n\
     \x20 --mode <auto|native|structural>  Execution mode (default: auto)\n\
     \x20 --jobs <N>            Parallel compile threads (default: min(16, cpus))\n\
     \x20 --receipt <PATH>      Write structured JSON receipt to PATH\n\
     \x20 --require-speedup     Fail if median or geomean compute speedup <= 1.0x\n\
     \x20 --keep-temps          Preserve temp work directories for debugging\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut seeds: usize = 60;
    let mut start_seed: u64 = 1;
    let mut cfg = RunnerConfig::default();
    let mut receipt_path: Option<PathBuf> = None;
    let mut require_speedup = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print!("{}", usage());
                return ExitCode::SUCCESS;
            }
            "--seeds" if i + 1 < args.len() => {
                i += 1;
                seeds = match args[i].parse() {
                    Ok(v) if v > 0 => v,
                    _ => {
                        eprintln!("invalid --seeds value: {}", args[i]);
                        return ExitCode::from(2);
                    }
                };
            }
            "--start-seed" if i + 1 < args.len() => {
                i += 1;
                start_seed = match args[i].parse() {
                    Ok(v) => v,
                    Err(_) => {
                        eprintln!("invalid --start-seed value: {}", args[i]);
                        return ExitCode::from(2);
                    }
                };
            }
            "--mode" if i + 1 < args.len() => {
                i += 1;
                cfg.mode = match args[i].as_str() {
                    "auto" => RunnerMode::Auto,
                    "native" => RunnerMode::Native,
                    "structural" => RunnerMode::Structural,
                    other => {
                        eprintln!("invalid --mode `{other}` (expected auto|native|structural)");
                        return ExitCode::from(2);
                    }
                };
            }
            "--jobs" if i + 1 < args.len() => {
                i += 1;
                cfg.jobs = match args[i].parse() {
                    Ok(v) if v > 0 => v,
                    _ => {
                        eprintln!("invalid --jobs value: {}", args[i]);
                        return ExitCode::from(2);
                    }
                };
            }
            "--receipt" if i + 1 < args.len() => {
                i += 1;
                receipt_path = Some(PathBuf::from(&args[i]));
            }
            "--require-speedup" => require_speedup = true,
            "--keep-temps" => cfg.keep_temps = true,
            other => {
                eprintln!("unknown argument: {other}\n{}", usage());
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    cfg.f64_rel_tol = DEFAULT_F64_REL_TOL;
    let cases = generate_suite(start_seed, seeds);
    let receipt = match run_suite(&cases, &cfg) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("DIFF_FUZZ_ERROR: {e}");
            return ExitCode::from(1);
        }
    };

    for o in &receipt.outcomes {
        if !o.structural_ok || !o.parity_ok {
            eprintln!(
                "FAIL seed={} family={} variant={}: {}",
                o.seed,
                o.family.as_str(),
                o.variant,
                o.error.as_deref().unwrap_or("unknown failure")
            );
        }
    }

    if let Some(path) = &receipt_path {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Err(e) = fs::create_dir_all(parent) {
                eprintln!("failed to create receipt dir {}: {e}", parent.display());
                return ExitCode::from(1);
            }
        }
        if let Err(e) = fs::write(path, receipt.to_json()) {
            eprintln!("failed to write receipt {}: {e}", path.display());
            return ExitCode::from(1);
        }
        println!("[RECEIPT] wrote {}", path.display());
    }

    println!(
        "DIFF_FUZZ_SUMMARY mode={} passed={}/{} mismatches={} wall_ms={:.1}",
        receipt.execution_mode,
        receipt.passed_cases,
        receipt.total_cases,
        receipt.mismatch_count,
        receipt.total_wall_ms
    );

    if receipt.speedup.compute_cases > 0 {
        let sp = &receipt.speedup;
        println!(
            "DIFF_FUZZ_SPEEDUP compute_cases={} median={:.2}x geomean={:.2}x mean={:.2}x min={:.2}x max={:.2}x total_v8_ms={:.2} total_vuro_ms={:.2}",
            sp.compute_cases,
            sp.median_speedup,
            sp.geomean_speedup,
            sp.mean_speedup,
            sp.min_speedup,
            sp.max_speedup,
            sp.total_v8_ms,
            sp.total_vuro_ms
        );
        for (fam, gm) in &receipt.family_geomean_speedup {
            println!("  family={fam} geomean_speedup={gm:.2}x");
        }
    }

    if receipt.mismatch_count > 0 || receipt.passed_cases != receipt.total_cases {
        eprintln!(
            "DIFF_FUZZ_FAIL: {} mismatches across {} cases",
            receipt.mismatch_count, receipt.total_cases
        );
        return ExitCode::from(1);
    }

    if require_speedup {
        let sp = &receipt.speedup;
        if sp.compute_cases == 0 || sp.median_speedup <= 1.0 || sp.geomean_speedup <= 1.0 {
            eprintln!(
                "DIFF_FUZZ_SPEEDUP_FAIL: expected median > 1.0x and geomean > 1.0x (got compute_cases={}, median={:.2}x, geomean={:.2}x)",
                sp.compute_cases, sp.median_speedup, sp.geomean_speedup
            );
            return ExitCode::from(1);
        }
    }

    ExitCode::SUCCESS
}
