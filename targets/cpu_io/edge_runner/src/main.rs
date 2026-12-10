//! `vuro-edge-serve` CLI:
//! - `build-napi --vuro-dir <dir> --out-dir <out> [--tv-bin <path>] [--hardening-lib <path>] [--cc <cc>]`
//! - `serve <handler.vuro> --bind 127.0.0.1:0 --quota-bytes 65536 --timeout-ms 50 --max-depth 64 [--self-test]`
//! - `density --tenants 100 [--handler <handler.vuro>] [--quota-bytes 65536]`

use std::path::PathBuf;
use std::process::ExitCode;

use vuro_edge_serve::build_napi::{build_napi_addon, BuildNapiConfig};
use vuro_edge_serve::density::{run_density, DensityConfig};
use vuro_edge_serve::edge_server::{run_serve, ServeConfig};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let res = match args[0].as_str() {
        "build-napi" => cmd_build_napi(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
        "density" => cmd_density(&args[1..]),
        other => Err(format!("unknown subcommand '{other}' (expected build-napi | serve | density)")),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn print_usage() {
    println!(
        "Usage:\n  \
         vuro-edge-serve build-napi --vuro-dir <dir> --out-dir <out> [--tv-bin <vuro_hir_tv>] [--cc <cc>] [--hardening-lib <path>]\n  \
         vuro-edge-serve serve <handler.vuro> [--bind 127.0.0.1:0] [--quota-bytes 65536] [--timeout-ms 50] [--max-depth 64] [--self-test]\n  \
         vuro-edge-serve density [--tenants 100] [--handler <handler.vuro>] [--quota-bytes 65536]"
    );
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn cmd_build_napi(args: &[String]) -> Result<(), String> {
    let mut vx_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut tv_bin: Option<PathBuf> = None;
    let mut compiler: Option<String> = None;
    let mut hardening_lib: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vuro-dir" => vx_dir = Some(PathBuf::from(next_arg(args, &mut i, "--vuro-dir")?)),
            "--out-dir" => out_dir = Some(PathBuf::from(next_arg(args, &mut i, "--out-dir")?)),
            "--tv-bin" => tv_bin = Some(PathBuf::from(next_arg(args, &mut i, "--tv-bin")?)),
            "--cc" => compiler = Some(next_arg(args, &mut i, "--cc")?),
            "--hardening-lib" => hardening_lib = Some(PathBuf::from(next_arg(args, &mut i, "--hardening-lib")?)),
            other => return Err(format!("unknown flag '{other}' for build-napi")),
        }
        i += 1;
    }

    let cfg = BuildNapiConfig {
        vx_dir: vx_dir.ok_or_else(|| "build-napi requires --vuro-dir <dir>".to_string())?,
        out_dir: out_dir.ok_or_else(|| "build-napi requires --out-dir <dir>".to_string())?,
        tv_bin,
        compiler,
        hardening_lib,
    };
    let manifest = build_napi_addon(&cfg)?;
    println!("{}", manifest.to_json());
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut handler_vx: Option<PathBuf> = None;
    let mut bind = String::from("127.0.0.1:0");
    let mut quota_bytes: usize = 65_536;
    let mut timeout_ms: u64 = 50;
    let mut max_depth: usize = 64;
    let mut self_test = false;
    let mut compiler: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => bind = next_arg(args, &mut i, "--bind")?,
            "--quota-bytes" => quota_bytes = next_arg(args, &mut i, "--quota-bytes")?.parse().map_err(|_| "invalid --quota-bytes")?,
            "--timeout-ms" => timeout_ms = next_arg(args, &mut i, "--timeout-ms")?.parse().map_err(|_| "invalid --timeout-ms")?,
            "--max-depth" => max_depth = next_arg(args, &mut i, "--max-depth")?.parse().map_err(|_| "invalid --max-depth")?,
            "--cc" => compiler = Some(next_arg(args, &mut i, "--cc")?),
            "--self-test" => self_test = true,
            other if !other.starts_with('-') && handler_vx.is_none() => handler_vx = Some(PathBuf::from(other)),
            other => return Err(format!("unknown argument '{other}' for serve")),
        }
        i += 1;
    }

    let cfg = ServeConfig {
        handler_vx: handler_vx.ok_or_else(|| "serve requires <handler.vuro>".to_string())?,
        bind,
        quota_bytes,
        timeout_ms,
        max_depth,
        self_test,
        compiler,
    };
    if let Some(report) = run_serve(&cfg)? {
        println!("{}", report.to_json());
    }
    Ok(())
}

fn cmd_density(args: &[String]) -> Result<(), String> {
    let mut tenants: usize = 100;
    let mut handler_vx: Option<PathBuf> = None;
    let mut quota_bytes: usize = 65_536;
    let mut compiler: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tenants" => tenants = next_arg(args, &mut i, "--tenants")?.parse().map_err(|_| "invalid --tenants")?,
            "--handler" => handler_vx = Some(PathBuf::from(next_arg(args, &mut i, "--handler")?)),
            "--quota-bytes" => quota_bytes = next_arg(args, &mut i, "--quota-bytes")?.parse().map_err(|_| "invalid --quota-bytes")?,
            "--cc" => compiler = Some(next_arg(args, &mut i, "--cc")?),
            other => return Err(format!("unknown flag '{other}' for density")),
        }
        i += 1;
    }

    let report = run_density(&DensityConfig { tenants, handler_vx, compiler, quota_bytes })?;
    println!("{}", report.to_json());
    if !report.all_ok {
        return Err("density run had failing tenant invocations".into());
    }
    Ok(())
}
