//! `vuro-bytes-bench` — `ABBA/BAAB` N=7 throughput benchmark & `VuroHIR` + Lean 4 TV verifier CLI.

use std::path::PathBuf;
use std::process::ExitCode;

use vuro_v13_bytes::bench_corpus::{build_synthetic_mime_http_corpus, run_abba_baab_benchmark};
use vuro_v13_bytes::simd::SimdEngine;
use vuro_v13_bytes::vuro_bridge::{compile_and_verify_vx_kernel, compile_and_verify_vx_source};

fn print_usage() {
    eprintln!(
        "vuro-bytes-bench (Apache-2.0 open core)\n\
         Usage:\n  vuro-bytes-bench [--rounds <N=7>] [--size-mib <M=16>] [--min-speedup <X=3.0>] [--engine auto|swar] [--json]\n  \
         vuro-bytes-bench --verify-vx [path/to/byte_scanner.vuro] [--tv-bin <path/to/vuro_hir_tv>]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut rounds, mut size_mib, mut min_speedup, mut engine) = (7usize, 16usize, 3.0f64, SimdEngine::Auto);
    let (mut json_mode, mut verify_vx, mut vx_path, mut tv_bin) = (false, false, None::<PathBuf>, None::<PathBuf>);

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => { print_usage(); return ExitCode::SUCCESS; }
            "--rounds" => { i += 1; let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else { return ExitCode::from(2); }; rounds = v.max(1); }
            "--size-mib" => { i += 1; let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else { return ExitCode::from(2); }; size_mib = v.max(1); }
            "--min-speedup" => { i += 1; let Some(v) = args.get(i).and_then(|s| s.parse::<f64>().ok()) else { return ExitCode::from(2); }; min_speedup = v; }
            "--engine" => {
                i += 1;
                engine = match args.get(i).map(String::as_str) {
                    Some("auto") => SimdEngine::Auto, Some("swar") => SimdEngine::Swar64,
                    _ => { print_usage(); return ExitCode::from(2); }
                };
            }
            "--json" => json_mode = true,
            "--verify-vx" => {
                verify_vx = true;
                if args.get(i + 1).map_or(false, |n| !n.starts_with("--")) { i += 1; vx_path = Some(PathBuf::from(&args[i])); }
            }
            "--tv-bin" => { i += 1; let Some(p) = args.get(i) else { return ExitCode::from(2); }; tv_bin = Some(PathBuf::from(p)); }
            other => { eprintln!("error: unexpected arg '{other}'"); print_usage(); return ExitCode::from(2); }
        }
        i += 1;
    }

    if verify_vx {
        let res = match vx_path {
            Some(ref p) => std::fs::read_to_string(p)
                .map_err(|e| format!("read {}: {e}", p.display()))
                .and_then(|src| compile_and_verify_vx_source(&p.to_string_lossy(), &src, tv_bin.as_deref())),
            None => compile_and_verify_vx_kernel(tv_bin.as_deref()),
        };
        return match res {
            Ok(v) => {
                println!(
                    "[OK] VuroHIR + C11 + Lean 4 TV verified module={} (soa_tables={}, fused={}, perceus_ops={}, c11_bytes={}, stdout={}, witnesses={})",
                    v.module_name, v.soa_tables, v.fused_pipelines, v.perceus_ops, v.c11_bytes, v.native_stdout, v.witnesses_emitted
                );
                for b in &v.tv_banners { println!("  {b}"); }
                ExitCode::SUCCESS
            }
            Err(e) => { eprintln!("FAIL: {e}"); ExitCode::FAILURE }
        };
    }

    let corpus = build_synthetic_mime_http_corpus(size_mib * 1024 * 1024);
    let rep = match run_abba_baab_benchmark(&corpus, rounds, engine) {
        Ok(r) => r,
        Err(e) => { eprintln!("FAIL: {e}"); return ExitCode::FAILURE; }
    };

    if json_mode {
        println!("{}", rep.to_json());
    } else {
        println!("=== VURO v1.3 ByteCursor & Vectorized MIME/Header Scanner Benchmark (ABBA/BAAB N={}) ===", rep.rounds);
        println!("Corpus: {:.2} MiB ({} bytes) | Engine: {} | Bit-Exact Match: {}",
            (rep.corpus_bytes as f64) / (1024.0 * 1024.0), rep.corpus_bytes, rep.engine_name, rep.bit_exact_match);
        println!("Tokens: parts={} closes={} headers={} folds={} body_bytes={} utf8_cps={} digest=0x{:016x}",
            rep.tokens.part_count, rep.tokens.close_count, rep.tokens.header_count,
            rep.tokens.folded_header_count, rep.tokens.body_bytes, rep.tokens.utf8_codepoints, rep.tokens.token_digest);
        for s in &rep.samples {
            println!("  Round {:02} [{}]: naive={:7.1} MiB/s | vectorized={:8.1} MiB/s | speedup={:.2}x",
                s.round_idx, s.schedule, s.naive_mib_s, s.vectorized_mib_s, s.speedup);
        }
        println!("Median: naive={:.1} MiB/s | vectorized={:.1} MiB/s | speedup={:.2}x (min={:.2}x, max={:.2}x, gate >= {:.2}x)",
            rep.median_naive_mib_s, rep.median_vectorized_mib_s, rep.median_speedup, rep.min_speedup, rep.max_speedup, min_speedup);
    }

    if !rep.bit_exact_match || rep.median_speedup < min_speedup {
        eprintln!("FAIL: median speedup {:.2}x < {:.2}x", rep.median_speedup, min_speedup);
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
