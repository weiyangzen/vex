//! CLI for `vuro-migrate`: offline TypeScript/strict-JS -> VURO v1 codemod with `--verify` & `--report`.

use std::{env, fs, path::Path, process};
use vuro_ts_migrate::{default_module_path, migrate_and_verify, migrate_ts, MigrationOptions};

fn usage() {
    eprintln!("Usage: vuro-migrate <input.ts|js|mjs> -o <out.vuro> [--module <a::b>] [--report <report.json>] [--verify]");
}

fn write_text(path: &str, content: &str, label: &str) {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() { let _ = fs::create_dir_all(parent); }
    }
    if let Err(e) = fs::write(path, content) {
        eprintln!("error: failed to write {} `{}`: {}", label, path, e);
        process::exit(1);
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
        process::exit(if args.is_empty() { 1 } else { 0 });
    }
    let (mut input, mut output, mut report_path, mut module_path, mut verify) = (None, None, None, None, false);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => { i += 1; output = args.get(i).cloned(); }
            "--report" => { i += 1; report_path = args.get(i).cloned(); }
            "--module" => { i += 1; module_path = args.get(i).cloned(); }
            "--verify" => verify = true,
            f if f.starts_with('-') => { eprintln!("error: unknown option `{}`", f); usage(); process::exit(1); }
            pos => {
                if input.is_none() { input = Some(pos.to_string()); }
                else { eprintln!("error: unexpected positional argument `{}`", pos); process::exit(1); }
            }
        }
        i += 1;
    }
    let (Some(in_path), Some(out_path)) = (input, output) else {
        eprintln!("error: both <input.ts> and -o <out.vuro> are required"); usage(); process::exit(1);
    };
    let ts_src = fs::read_to_string(&in_path).unwrap_or_else(|e| { eprintln!("error: read `{}`: {}", in_path, e); process::exit(1); });
    let opts = MigrationOptions { source_name: in_path.clone(), module_path: module_path.unwrap_or_else(|| default_module_path(&in_path)) };
    let res = if verify { migrate_and_verify(&ts_src, &opts) } else { migrate_ts(&ts_src, &opts) };

    write_text(&out_path, &res.vuro_source, "output");
    if let Some(rp) = &report_path { write_text(rp, &res.report.to_json(), "report"); }

    println!(
        "MIGRATE_OK input={} output={} soa_promotions={} pool_promotions={} effects={} traceability_rows={} unsupported_dynamic={}",
        in_path, out_path, res.report.soa_promotions.len(), res.report.pool_promotions.len(),
        res.report.effect_inferences.len(), res.report.traceability_rows.len(), res.report.unsupported_dynamic_constructs.len(),
    );
    if res.has_unsupported_dynamic() {
        for d in &res.report.unsupported_dynamic_constructs {
            eprintln!("UNSUPPORTED_DYNAMIC [{}] {}:{}:{}: {} -> {}", d.kind, in_path, d.ts_line, d.ts_col, d.snippet, d.remediation);
        }
        process::exit(2);
    }
    if let Some(ver) = &res.verification {
        if !ver.ok {
            eprintln!("VERIFY_FAIL: vuro-frontend reported {} error(s) for `{}`:", ver.error_count, out_path);
            for l in &ver.diagnostics_summary { eprintln!("  {}", l); }
            process::exit(1);
        }
        println!("VERIFY_OK: vuro-frontend passed with 0 errors");
    }
}
