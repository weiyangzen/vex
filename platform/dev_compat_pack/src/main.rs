//! `vuro-vibe` CLI — Vibe-Coder & AI-Agent Zero-Friction Pack (`check --json-fix`, `mcp`, `lsp`,
//! `napi-header`, `vibe init`, and `bench-corpus`).

use std::fs;
use std::io::{self, BufReader};
use std::path::PathBuf;
use std::process::ExitCode;

use vuro_dev_compat::{
    check_and_fix, emit_napi_v2_async_header, generate_napi_v2_bridge, init_vibe_workspace,
    run_50_case_benchmark, LspV13Server, McpServer, VibeInitOptions,
};

fn usage() {
    eprintln!(
        "vuro-vibe v0.1.3 — VURO Vibe-Coder & AI-Agent Zero-Friction Pack (Apache-2.0)\n\
         Usage:\n\
         \x20 vuro-vibe check <file.vuro> [--json-fix] [--apply-fixes] [--in-place] [-o <out.vuro>]\n\
         \x20 vuro-vibe vibe init <dir> [--bin <vuro-vibe-path>] [--with-starter]\n\
         \x20 vuro-vibe init <dir> [--bin <vuro-vibe-path>] [--with-starter]\n\
         \x20 vuro-vibe mcp\n\
         \x20 vuro-vibe lsp\n\
         \x20 vuro-vibe napi-header [-o <out.h>] [--vx <addon.vuro>]\n\
         \x20 vuro-vibe bench-corpus [--json]"
    );
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let (mut file, mut json_fix, mut apply_fixes, mut in_place, mut out_path, mut i) =
        (None, false, false, false, None, 0usize);
    while i < args.len() {
        match args[i].as_str() {
            "--json-fix" | "--json" => json_fix = true,
            "--apply-fixes" => apply_fixes = true,
            "--in-place" => in_place = true,
            "-o" | "--output" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("-o requires output path")?.clone());
            }
            other => {
                if file.is_none() {
                    file = Some(other.to_string());
                } else {
                    return Err(format!("unexpected argument '{other}'"));
                }
            }
        }
        i += 1;
    }
    let path = file.ok_or("vuro-vibe check requires <file.vuro>")?;
    let src = fs::read_to_string(&path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let rep = check_and_fix(&path, &src);

    if apply_fixes {
        if let Some(ref dst) = out_path {
            fs::write(dst, &rep.healed_source).map_err(|e| format!("failed to write '{dst}': {e}"))?;
        } else if in_place {
            fs::write(&path, &rep.healed_source).map_err(|e| format!("failed to write '{path}': {e}"))?;
        }
    }

    if json_fix {
        println!("{}", rep.to_json(apply_fixes));
    } else if apply_fixes && out_path.is_none() && !in_place {
        print!("{}", rep.healed_source);
    } else if rep.already_valid {
        println!("[OK] {path} valid (0 fixes needed)");
    } else if rep.healed_valid {
        println!("[HEALED] {path} ({} fixes computed in {} rounds)", rep.fixes.len(), rep.rounds);
    } else {
        eprintln!("{}", rep.final_diagnostics_json);
    }

    if (apply_fixes && rep.healed_valid) || rep.already_valid || (json_fix && rep.healed_valid) {
        Ok(())
    } else {
        Err(format!("unhealed diagnostics remain in '{path}'"))
    }
}

fn cmd_vibe_init(args: &[String]) -> Result<(), String> {
    let mut opts = VibeInitOptions::default();
    let (mut dir, mut i) = (None, 0usize);
    while i < args.len() {
        match args[i].as_str() {
            "--bin" => {
                i += 1;
                opts.vuro_vibe_bin = args.get(i).ok_or("--bin requires path")?.clone();
            }
            "--with-starter" => opts.with_starter = true,
            other => {
                if dir.is_none() {
                    dir = Some(PathBuf::from(other));
                } else {
                    return Err(format!("unexpected argument '{other}'"));
                }
            }
        }
        i += 1;
    }
    let target = dir.ok_or("vibe init requires <dir>")?;
    let rep = init_vibe_workspace(&target, &opts)?;
    println!(
        "[OK] initialized VURO vibe pack in {} ({} files)",
        rep.target_dir.display(),
        rep.written_files.len()
    );
    Ok(())
}

fn cmd_napi_header(args: &[String]) -> Result<(), String> {
    let (mut out_path, mut vx_path, mut i) = (None, None, 0usize);
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("-o requires path")?.clone());
            }
            "--vuro" => {
                i += 1;
                vx_path = Some(args.get(i).ok_or("--vx requires .vuro path")?.clone());
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
        i += 1;
    }
    let content = if let Some(vp) = vx_path {
        let src = fs::read_to_string(&vp).map_err(|e| format!("failed to read '{vp}': {e}"))?;
        generate_napi_v2_bridge(&vp, &src)?
    } else {
        emit_napi_v2_async_header().to_string()
    };
    if let Some(dst) = out_path {
        fs::write(&dst, &content).map_err(|e| format!("failed to write '{dst}': {e}"))?;
    } else {
        print!("{content}");
    }
    Ok(())
}

fn cmd_bench_corpus(args: &[String]) -> Result<(), String> {
    let as_json = args.iter().any(|a| a == "--json");
    let rep = run_50_case_benchmark();
    if as_json {
        println!("{}", rep.to_json());
    } else {
        println!(
            "[BENCH] LLM broken .vuro corpus: {}/{} healed ({:.1}%, SLA >= 98.0%, 1-pass exact={}/{}, {:.2} ms)",
            rep.healed_cases,
            rep.total_cases,
            rep.heal_rate_pct,
            rep.single_pass_exact_cases,
            rep.total_cases,
            rep.elapsed_ms
        );
    }
    if rep.meets_sla() {
        Ok(())
    } else {
        Err(format!("corpus heal rate {:.1}% below 98% SLA", rep.heal_rate_pct))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::from(2);
    }
    let res = match args[1].as_str() {
        "check" => cmd_check(&args[2..]),
        "vibe" if args.get(2).map(String::as_str) == Some("init") => cmd_vibe_init(&args[3..]),
        "init" => cmd_vibe_init(&args[2..]),
        "mcp" => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut srv = McpServer::new();
            srv.run_stdio(BufReader::new(stdin.lock()), stdout.lock()).map_err(|e| e.to_string())
        }
        "lsp" => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut srv = LspV13Server::new();
            match srv.run_stdio(BufReader::new(stdin.lock()), stdout.lock()) {
                Ok(0) => Ok(()),
                Ok(code) => return ExitCode::from(code as u8),
                Err(e) => Err(e.to_string()),
            }
        }
        "napi-header" => cmd_napi_header(&args[2..]),
        "bench-corpus" => cmd_bench_corpus(&args[2..]),
        "-h" | "--help" => {
            usage();
            Ok(())
        }
        other => {
            usage();
            Err(format!("unknown subcommand '{other}'"))
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
