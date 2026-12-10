use std::collections::BTreeSet;

use vuro_diff_fuzz::{
    check_f64_parity, check_int_parity, discover_node, generate_case, generate_suite,
    run_case_structural, run_suite, ProgramFamily, RunnerConfig, RunnerMode, SplitMix64,
    DEFAULT_F64_REL_TOL,
};
use vuro_mlir_backend::Toolchain;

#[test]
fn test_splitmix64_determinism_and_family_coverage() {
    let mut r1 = SplitMix64::new(42);
    let mut r2 = SplitMix64::new(42);
    for _ in 0..32 {
        assert_eq!(r1.next_u64(), r2.next_u64());
    }

    let suite_a = generate_suite(1, 60);
    let suite_b = generate_suite(1, 60);
    assert_eq!(suite_a.len(), 60);
    for (a, b) in suite_a.iter().zip(&suite_b) {
        assert_eq!(a.seed, b.seed);
        assert_eq!(a.family, b.family);
        assert_eq!(a.variant, b.variant);
        assert_eq!(a.ts_source, b.ts_source);
        assert_eq!(a.input_seed, b.input_seed);
    }

    // All 4 families must be evenly represented (15 each across 60 seeds).
    let mut fam_counts = [0usize; 4];
    let mut variants = BTreeSet::new();
    for c in &suite_a {
        match c.family {
            ProgramFamily::ScalarControlFlow => fam_counts[0] += 1,
            ProgramFamily::SoaPipeline => fam_counts[1] += 1,
            ProgramFamily::MultiStepUpdate => fam_counts[2] += 1,
            ProgramFamily::EdgeCases => fam_counts[3] += 1,
        }
        variants.insert(c.variant.clone());
    }
    assert_eq!(fam_counts, [15, 15, 15, 15], "expected balanced 4-family split");

    // Verify all mandatory edge-case categories appear in the 60-seed suite.
    assert!(variants.iter().any(|v| v.starts_with("edge_zero_len_")), "missing zero-len edge case");
    assert!(
        variants.iter().any(|v| v.starts_with("edge_negative_floats_")),
        "missing negative-floats edge case"
    );
    assert!(
        variants.iter().any(|v| v.starts_with("edge_all_filtered_") || v == "edge_impossible_threshold"),
        "missing all-filtered-out edge case"
    );
    assert!(variants.contains("edge_unaligned_simd_tail"), "missing unaligned SIMD tail edge case");
    assert!(
        variants.iter().any(|v| v.starts_with("edge_large_iters_")),
        "missing large-iterations edge case"
    );
}

#[test]
fn test_strict_parity_tolerance_oracle() {
    assert_eq!(check_int_parity(0, 0), (true, 0));
    assert_eq!(check_int_parity(-123456789, -123456789), (true, 0));
    assert_eq!(check_int_parity(42, 43), (false, 1));
    assert_eq!(check_int_parity(-1, 1), (false, 2));

    let (ok0, ae0, re0) = check_f64_parity(0.0, 0.0, DEFAULT_F64_REL_TOL);
    assert!(ok0 && ae0 == 0.0 && re0 == 0.0);

    let (ok_tight, _, re_tight) =
        check_f64_parity(1_000_000.0, 1_000_000.0 + 1e-6, DEFAULT_F64_REL_TOL);
    assert!(ok_tight && re_tight <= DEFAULT_F64_REL_TOL);

    let (ok_bad, _, re_bad) =
        check_f64_parity(1_000_000.0, 1_000_000.0 + 1e-3, DEFAULT_F64_REL_TOL);
    assert!(!ok_bad && re_bad > DEFAULT_F64_REL_TOL);

    let (ok_nan, _, _) = check_f64_parity(f64::NAN, 1.0, DEFAULT_F64_REL_TOL);
    assert!(!ok_nan);
    let (ok_inf, _, _) = check_f64_parity(f64::INFINITY, f64::INFINITY, DEFAULT_F64_REL_TOL);
    assert!(!ok_inf);
}

#[test]
fn test_60_seed_ts_to_vuro_hir_mlir_structural_fuzz() {
    let cases = generate_suite(1, 60);
    let cfg = RunnerConfig {
        mode: RunnerMode::Structural,
        ..RunnerConfig::default()
    };
    let receipt = run_suite(&cases, &cfg).expect("structural suite must succeed");
    assert_eq!(receipt.total_cases, 60);
    assert_eq!(receipt.mismatch_count, 0, "structural failures: {:?}", failing_errors(&receipt));
    assert_eq!(receipt.passed_cases, 60);

    let mut total_soa_promos = 0usize;
    let mut total_mlir_bytes = 0usize;
    for o in &receipt.outcomes {
        assert!(o.structural_ok, "seed {} failed structural check: {:?}", o.seed, o.error);
        assert!(o.mlir_bytes > 100, "seed {} produced unexpectedly tiny MLIR", o.seed);
        total_soa_promos += o.soa_promotions;
        total_mlir_bytes += o.mlir_bytes;
    }
    assert!(total_soa_promos >= 30, "expected >= 30 Table<T> SoA promotions, got {total_soa_promos}");

    let json = receipt.to_json();
    assert!(json.contains("\"schema_version\": \"vuro-diff-fuzz-receipt/v1\""));
    assert!(json.contains("\"total_cases\": 60"));
    assert!(json.contains("\"passed_cases\": 60"));
    assert!(json.contains("\"mismatch_count\": 0"));
    println!(
        "[STRUCTURAL_60] 60/60 verified | soa_promotions={} | total_mlir_bytes={} | wall_ms={:.1}",
        total_soa_promos, total_mlir_bytes, receipt.total_wall_ms
    );
}

#[test]
fn test_single_seed_representative_families_structural() {
    for seed in [1u64, 2, 3, 4, 5, 6, 7, 8, 11, 15, 19, 23] {
        let case = generate_case(seed);
        let info = run_case_structural(&case)
            .unwrap_or_else(|e| panic!("seed {seed} ({}) failed: {e}", case.variant));
        assert!(info.vuro_source.contains("module fuzz::seed_"));
        assert!(info.mlir_bytes > 0);
    }
}

#[test]
fn test_native_v8_vs_vuro_elf_differential_smoke() {
    if Toolchain::discover().is_err() || discover_node().is_none() {
        println!("[SKIP] native V8 vs VURO ELF test requires mlir-opt-20 + clang-20 + node v22");
        return;
    }
    // Exercise 12 seeds spanning all 4 families & boundary edge cases natively.
    let cases = generate_suite(1, 12);
    let cfg = RunnerConfig {
        mode: RunnerMode::Native,
        ..RunnerConfig::default()
    };
    let receipt = run_suite(&cases, &cfg).expect("native 12-seed diff fuzz failed");
    assert_eq!(receipt.total_cases, 12);
    assert_eq!(
        receipt.mismatch_count,
        0,
        "native parity mismatches: {:?}",
        failing_errors(&receipt)
    );
    assert_eq!(receipt.passed_cases, 12);
    assert!(
        receipt.speedup.compute_cases >= 8,
        "expected >= 8 compute cases, got {}",
        receipt.speedup.compute_cases
    );
    assert!(
        receipt.speedup.geomean_speedup > 1.0,
        "expected positive geomean speedup vs V8, got {:.2}x",
        receipt.speedup.geomean_speedup
    );
    println!(
        "[NATIVE_12] 12/12 parity PASS | compute={} | median={:.2}x | geomean={:.2}x",
        receipt.speedup.compute_cases,
        receipt.speedup.median_speedup,
        receipt.speedup.geomean_speedup
    );
}

fn failing_errors(receipt: &vuro_diff_fuzz::FuzzReceipt) -> Vec<(u64, String)> {
    receipt
        .outcomes
        .iter()
        .filter(|o| !o.structural_ok || !o.parity_ok)
        .map(|o| (o.seed, o.error.clone().unwrap_or_default()))
        .collect()
}
