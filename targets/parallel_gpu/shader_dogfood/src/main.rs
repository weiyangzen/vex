//! CLI driver for `vuro-shader-dogfood`:
//!   vuro-shader-dogfood compile <file.vuro> --out-dir <dir> [--tv-bin <path/to/vuro_hir_tv>]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use vuro_shader_dogfood::{compile_vuro_shader, write_bundle_outputs};

fn usage() {
    eprintln!(
        "usage: vuro-shader-dogfood compile <file.vuro> --out-dir <dir> [--tv-bin <path/to/vuro_hir_tv>]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] != "compile" {
        usage();
        return ExitCode::from(2);
    }

    let mut vx_path: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut tv_bin: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" if i + 1 < args.len() => {
                out_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--tv-bin" if i + 1 < args.len() => {
                tv_bin = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            arg if !arg.starts_with('-') && vx_path.is_none() => {
                vx_path = Some(PathBuf::from(arg));
                i += 1;
            }
            other => {
                eprintln!("unexpected argument: {other}");
                usage();
                return ExitCode::from(2);
            }
        }
    }

    let (Some(vx_path), Some(out_dir)) = (vx_path, out_dir) else {
        usage();
        return ExitCode::from(2);
    };

    let src = match fs::read_to_string(&vx_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read '{}': {e}", vx_path.display());
            return ExitCode::from(1);
        }
    };

    let stem = vx_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("shader")
        .to_string();

    let bundle = match compile_vuro_shader(&vx_path.display().to_string(), &src) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("compile error: {e}");
            return ExitCode::from(1);
        }
    };

    let (manifest_path, tv_report) =
        match write_bundle_outputs(&bundle, &stem, &out_dir, tv_bin.as_deref()) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("output/TV error: {e}");
                return ExitCode::from(1);
            }
        };

    println!(
        "SHADER_OK: module={} kernels={} ptx={}B wgsl={}B spv={}B lean_tv_checked={} lean_tv_passed={} manifest={}",
        bundle.ir.module_name,
        bundle.ir.kernels.len(),
        bundle.ptx.len(),
        bundle.wgsl.len(),
        bundle.spv.len(),
        tv_report.checked,
        tv_report.passed,
        manifest_path.display()
    );
    for r in &tv_report.results {
        println!("  {r}");
    }
    ExitCode::SUCCESS
}
