//! `vuro-edge-pack` CLI — dead-strip packaging, ELF/Mach-O layout audit, and Node parity check.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use vuro_edge_pack::{audit_binary, pack_edge_binaries, verify_node_parity, PackConfig};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!(
            "vuro-edge-pack (CIO-003)\n\
             USAGE:\n  vuro-edge-pack pack --out-dir <dir> [--repo-root <dir>] [--skip-w4|--with-w4] [--audit-json <file>]\n\
             \x20 vuro-edge-pack audit <binary ...>\n\
             \x20 vuro-edge-pack verify-parity --bin-dir <dir> [--repo-root <dir>] [--node-bin <path>]"
        );
        return ExitCode::SUCCESS;
    }
    let res = match args[0].as_str() {
        "pack" => cmd_pack(&args[1..]),
        "audit" => cmd_audit(&args[1..]),
        "verify-parity" => cmd_verify_parity(&args[1..]),
        other => Err(format!("unknown subcommand `{other}`")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => { eprintln!("vuro-edge-pack error: {msg}"); ExitCode::FAILURE }
    }
}

fn default_repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors().nth(3).map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

fn cmd_pack(args: &[String]) -> Result<(), String> {
    let (mut out_dir, mut repo_root, mut include_w4, mut audit_json, mut i) =
        (None, default_repo_root(), cfg!(target_os = "linux"), None, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => { i += 1; out_dir = Some(PathBuf::from(args.get(i).ok_or("--out-dir needs path")?)); }
            "--repo-root" => { i += 1; repo_root = PathBuf::from(args.get(i).ok_or("--repo-root needs path")?); }
            "--skip-w4" => include_w4 = false,
            "--with-w4" => include_w4 = true,
            "--audit-json" => { i += 1; audit_json = Some(PathBuf::from(args.get(i).ok_or("--audit-json needs path")?)); }
            other => return Err(format!("unknown flag `{other}`")),
        }
        i += 1;
    }
    let report = pack_edge_binaries(&PackConfig::default_for(repo_root, out_dir.ok_or("`pack` requires --out-dir")?, include_w4))?;
    for a in &report.audits {
        println!(
            "[EDGE-AUDIT] {:<18} fmt={:<7} bytes={:<7} text={:<6} rodata={:<5} data={:<5} bss={:<6} pages4k={:<3} interp={} stripped={}",
            a.name, a.format.as_str(), a.file_bytes, a.text_bytes, a.rodata_bytes,
            a.data_bytes, a.bss_bytes, a.mapped_file_pages_4k, a.has_interp, a.is_stripped,
        );
    }
    if let Some(jp) = audit_json {
        if let Some(p) = jp.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(p).map_err(|e| format!("mkdir {}: {e}", p.display()))?;
        }
        fs::write(&jp, format!("{}\n", report.to_json())).map_err(|e| format!("write {}: {e}", jp.display()))?;
    }
    Ok(())
}

fn cmd_audit(args: &[String]) -> Result<(), String> {
    if args.is_empty() { return Err("`audit` requires at least one binary".into()); }
    for p in args { println!("{}", audit_binary(&PathBuf::from(p))?.to_json()); }
    Ok(())
}

fn cmd_verify_parity(args: &[String]) -> Result<(), String> {
    let (mut bin_dir, mut repo_root, mut node_bin, mut i) =
        (None, default_repo_root(), PathBuf::from("node"), 0);
    while i < args.len() {
        match args[i].as_str() {
            "--bin-dir" => { i += 1; bin_dir = Some(PathBuf::from(args.get(i).ok_or("--bin-dir needs path")?)); }
            "--repo-root" => { i += 1; repo_root = PathBuf::from(args.get(i).ok_or("--repo-root needs path")?); }
            "--node-bin" => { i += 1; node_bin = PathBuf::from(args.get(i).ok_or("--node-bin needs path")?); }
            other => return Err(format!("unknown flag `{other}`")),
        }
        i += 1;
    }
    let dir = bin_dir.ok_or("`verify-parity` requires --bin-dir")?;
    let bench = repo_root.join("benchmarks/v8");
    let cases: &[(&str, &str, &str, &str, u32, &[&str])] = &[
        ("W1", "W1_cold_start", "W1_cold_start.mjs", "fast", 1337, &[]),
        ("W1", "W1_cold_start", "W1_cold_start.mjs", "full", 1337, &[]),
        ("W1", "W1_cold_start", "W1_cold_start.mjs", "fast", 9256, &["--route", "/api/v1/items/99?limit=25"]),
        ("W1", "W1_cold_start", "W1_cold_start.mjs", "fast", 0, &["--route", "/missing/route?foo=bar"]),
        ("W2", "W2_memory_density", "W2_memory_density.mjs", "fast", 1337, &[]),
        ("W2", "W2_memory_density", "W2_memory_density.mjs", "fast", 4242, &[]),
    ];
    for &(wid, bin, script, mode, seed, extra) in cases {
        let r = verify_node_parity(&node_bin, &bench, &dir.join(bin), wid, script, mode, seed, extra)?;
        if !r.matched { return Err(format!("{wid} mismatch (mode={mode} seed={seed}): node={} vuro={}", r.node_checksum, r.vuro_checksum)); }
        println!("[PARITY OK] {wid} mode={mode:<4} seed={seed:<5} checksum={} (exact match vs Node)", r.vuro_checksum);
    }
    Ok(())
}
