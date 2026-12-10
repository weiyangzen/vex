//! `vuro-wasm` CLI — Pure-Rust Zero-LLVM `VuroHIR v1.2 -> Wasm32` Compiler.
//!
//! Usage:
//!   vuro-wasm build <file.vuro> --out-dir <dir> [--tv-bin <path/to/vuro_hir_tv>] [--initial-pages N]
//!   vuro-wasm inspect <file.wasm>

use std::path::PathBuf;
use std::process::ExitCode;

use vuro_wasm32::{build_vx_to_wasm, parse_wasm_sections, sha256_hex, WasmCompileOptions};

fn usage() {
    eprintln!(
        "vuro-wasm v0.1.2 — Zero-LLVM Pure-Rust VuroHIR v1.2 -> Wasm32 Compiler\n\
         Usage:\n\
         \x20 vuro-wasm build <file.vuro> --out-dir <dir> [--tv-bin <path/to/vuro_hir_tv>] [--initial-pages N]\n\
         \x20 vuro-wasm inspect <file.wasm>"
    );
}

fn cmd_build(args: &[String]) -> Result<(), String> {
    let (mut vx_path, mut out_dir, mut tv_bin, mut opts, mut i) =
        (None::<PathBuf>, None::<PathBuf>, None::<PathBuf>, WasmCompileOptions::default(), 0usize);
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" | "-o" => {
                i += 1;
                out_dir = Some(PathBuf::from(args.get(i).ok_or("--out-dir requires a directory")?));
            }
            "--tv-bin" => {
                i += 1;
                tv_bin = Some(PathBuf::from(args.get(i).ok_or("--tv-bin requires a path")?));
            }
            "--initial-pages" => {
                i += 1;
                opts.initial_pages = args.get(i).ok_or("--initial-pages requires a number")?
                    .parse::<u32>().map_err(|_| "invalid --initial-pages")?;
            }
            other => {
                if vx_path.is_none() {
                    vx_path = Some(PathBuf::from(other));
                } else {
                    return Err(format!("unexpected argument '{other}'"));
                }
            }
        }
        i += 1;
    }
    let vx = vx_path.ok_or("vuro-wasm build requires <file.vuro>")?;
    let dir = out_dir.ok_or("vuro-wasm build requires --out-dir <dir>")?;
    let rep = build_vx_to_wasm(&vx, &dir, tv_bin.as_deref(), &opts)?;
    println!(
        "[vuro-wasm] built {} -> {} ({}B, sha256={}.., name_sec={}B, dead_stripped={}, exports={}, lean_tv={}/{})",
        vx.display(),
        rep.wasm_path.display(),
        rep.wasm_bytes,
        &rep.wasm_sha256[..16],
        rep.name_section_bytes,
        rep.dead_stripped_funcs,
        rep.exported_funcs.len(),
        rep.lean_tv.passed_witnesses,
        rep.lean_tv.total_witnesses,
    );
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("vuro-wasm inspect requires <file.wasm>")?;
    let bytes = std::fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let secs = parse_wasm_sections(&bytes)?;
    println!("file={path} bytes={} sha256={} sections={}", bytes.len(), sha256_hex(&bytes), secs.len());
    for (id, len, name) in secs {
        match name {
            Some(n) => println!("  section id={id} (custom '{n}') len={len}B"),
            None => println!("  section id={id} len={len}B"),
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::from(2);
    }
    let res = match args[1].as_str() {
        "build" => cmd_build(&args[2..]),
        "inspect" => cmd_inspect(&args[2..]),
        "-h" | "--help" => { usage(); Ok(()) }
        other => Err(format!("unknown subcommand '{other}'")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
