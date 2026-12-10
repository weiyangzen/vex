use std::path::PathBuf;
use std::process::ExitCode;

use vuro_frontend::{
    check_sources, compile_workspace, generate_synthetic_workspace, load_sources_from_paths,
    CompileConfig,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => run_check(&args[1..]),
        Some("bench") => run_bench(&args[1..]),
        Some("diag-sample") => run_diag_sample(),
        _ => {
            eprintln!("Usage:\n  vuro-fe check [--json] [--threads N] <file_or_dir>...\n  vuro-fe bench [--modules N] [--loc N] [--threads N]\n  vuro-fe diag-sample");
            ExitCode::from(2)
        }
    }
}

fn run_check(args: &[String]) -> ExitCode {
    let (mut json_mode, mut config, mut paths, mut i) = (false, CompileConfig::default(), Vec::new(), 0);
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--threads" => { i += 1; if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) { config.threads = v.max(1); } }
            other => paths.push(PathBuf::from(other)),
        }
        i += 1;
    }
    if paths.is_empty() {
        eprintln!("vuro-fe check requires at least one source file or directory");
        return ExitCode::from(2);
    }
    let sources = match load_sources_from_paths(&paths) {
        Ok(s) => s,
        Err(e) => { eprintln!("error: {}", e); return ExitCode::from(2); }
    };
    let out = compile_workspace(sources, &config);
    if json_mode {
        println!("{}", out.diagnostics_json());
    } else {
        for d in &out.diagnostics {
            let sf = &out.program.sources[d.span.file_id as usize];
            let r = sf.resolve_span(d.span);
            eprintln!("{}:{}:{}: {} [{}]: {}", sf.path, r.start_line, r.start_col, d.severity.as_str(), d.code, d.message);
        }
        eprintln!("checked {} module(s), {} LOC across {} thread(s) in {:.2} ms ({} diagnostic(s))", out.stats.module_count, out.stats.total_lines, out.stats.threads_used, out.stats.total_ms, out.diagnostics.len());
    }
    if out.has_errors() { ExitCode::from(1) } else { ExitCode::SUCCESS }
}

fn run_bench(args: &[String]) -> ExitCode {
    let (mut modules, mut target_loc, mut config, mut i) = (100usize, 100_000usize, CompileConfig::default(), 0);
    while i < args.len() {
        match args[i].as_str() {
            "--modules" => { i += 1; if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) { modules = v; } }
            "--loc" => { i += 1; if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) { target_loc = v; } }
            "--threads" => { i += 1; if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) { config.threads = v.max(1); } }
            _ => {}
        }
        i += 1;
    }
    let out = compile_workspace(generate_synthetic_workspace(modules, target_loc), &config);
    if out.has_errors() {
        eprintln!("BENCH ERROR:\n{}", out.diagnostics_json());
        return ExitCode::from(1);
    }
    let loc_per_sec = (out.stats.total_lines as f64) / (out.stats.total_ms / 1000.0);
    println!(
        "BENCH_OK modules={} loc={} bytes={} threads={} waves={} parse_ms={:.2} dag_ms={:.2} env_ms={:.2} check_ms={:.2} total_ms={:.2} loc_per_sec={:.0} structs={} fns={}",
        out.stats.module_count, out.stats.total_lines, out.stats.total_bytes, out.stats.threads_used,
        out.stats.topo_waves, out.stats.parse_ms, out.stats.dag_ms, out.stats.env_ms,
        out.stats.check_ms, out.stats.total_ms, loc_per_sec, out.program.structs.len(), out.program.functions.len()
    );
    ExitCode::SUCCESS
}

fn run_diag_sample() -> ExitCode {
    let out = check_sources(vec![
        ("sample/cycle_a.vuro".into(), "module sample::a;\nimport sample::b;\nstruct A { x: i64 }\n".into()),
        ("sample/cycle_b.vuro".into(), "module sample::b;\nimport sample::a;\nstruct B { y: i64 }\n".into()),
        ("sample/violations.vuro".into(), r#"module sample::violations;
struct Nested { inner: Option<i64> }
struct Pair { left: f64, right: f64 }
struct Node { val: i64 }
struct Other { val: i64 }
fn log_io(v: f64) -> void effect(io) { return; }
fn swap(a: inout f64, b: inout f64) -> void effect(pure) { let tmp: f64 = a; a = b; b = tmp; }
fn bad_all(tbl: Table<Nested>, pool: Pool<Node>, other_h: Handle<Other>, p: inout Pair) -> i64
    effect(pure) pre(123) post(r -> false)
{
    let untyped = 10;
    let imm: i64 = 1i32;
    imm = 2i64;
    log_io(1.0);
    swap(inout p.left, inout p.left);
    let _g: Option<Node> = pool.get(other_h);
    let _f: bool = pool.free(other_h);
    return 0i64;
}
"#.into()),
    ]);
    println!("{}", out.diagnostics_json());
    ExitCode::SUCCESS
}
