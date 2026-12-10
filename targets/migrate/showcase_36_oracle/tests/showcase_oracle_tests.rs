// SPDX-License-Identifier: Apache-2.0
//! Integration and adversarial oracle tests for `vuro-showcase-36-oracle` (`MIG-008`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use vuro_showcase_36_oracle::runner::{adapt_all_showcase_cases, compute_median_f64, corrupt_digest};
use vuro_showcase_36_oracle::{
    compute_geomean, compute_median, eval_js_subset, run_oracle, schedule_for_index, verify_parity,
    OracleConfig, OracleReport, SlotActor, ALL_DOMAINS, SHOWCASE_CASES, TEST262_CASES,
    TEST262_SCOPE,
};
use vuro_ts_frontend_v2::ast::SourceMode;
use vuro_ts_frontend_v2::parse_source;
use vuro_v14_stdlib::json::parse_json;

fn shared_live_report() -> &'static OracleReport {
    static REPORT: OnceLock<OracleReport> = OnceLock::new();
    REPORT.get_or_init(|| {
        run_oracle(&OracleConfig { rounds: 2, node_bin: "node".into(), inject_divergence: false })
            .expect("live oracle run with node v22 should succeed")
    })
}

#[test]
fn matrix_has_exact_6_domains_by_6_cases_36_unique_ids() {
    assert_eq!(ALL_DOMAINS.len(), 6);
    assert_eq!(SHOWCASE_CASES.len(), 36);
    let mut ids = BTreeSet::new();
    let mut per_domain: BTreeMap<&str, usize> = BTreeMap::new();
    for c in &SHOWCASE_CASES {
        assert!(ids.insert(c.id), "duplicate case id: {}", c.id);
        assert!(c.iters >= 1, "zero iters for {}", c.id);
        *per_domain.entry(c.domain.as_str()).or_insert(0) += 1;
    }
    assert_eq!(per_domain.len(), 6);
    for d in ALL_DOMAINS {
        assert_eq!(per_domain.get(d.as_str()), Some(&6), "domain {} != 6 cases", d.as_str());
    }
}

#[test]
fn all_36_ts_sources_parse_zero_diagnostics_via_ts_frontend_v2() {
    for c in &SHOWCASE_CASES {
        let out = parse_source(c.ts_source, SourceMode::Ts);
        assert!(
            out.diagnostics.is_empty(),
            "case `{}` TS parse diagnostics: {:?}",
            c.id,
            out.diagnostics
        );
    }
}

#[test]
fn all_36_cases_adapt_and_verify_vrb2_wasm32_mvp_simd() {
    let adapted = adapt_all_showcase_cases().expect("all 36 cases must adapt cleanly");
    assert_eq!(adapted.len(), 36);
    let mut sris = BTreeSet::new();
    for meta in &adapted {
        assert!(meta.vrb2_verified);
        assert_eq!(meta.vrb2_target_isa, "wasm32_mvp_simd");
        assert!(meta.vrb2_bytes >= 112);
        assert!(meta.vrb2_sri_sha384.starts_with("sha384-"));
        assert!(
            matches!(meta.partition_tier, "tier_a_pure" | "tier_b_webabi" | "tier_c_dynamic"),
            "unexpected tier: {}",
            meta.partition_tier
        );
        assert!(sris.insert(meta.vrb2_sri_sha384.clone()), "duplicate VRB2 SRI for {}", meta.id);
    }
}

#[test]
fn webabi_standard_corpus_verified_in_oracle() {
    let rep = shared_live_report();
    assert_eq!(rep.webabi_domains, 9);
    assert_eq!(rep.webabi_opcodes, 543);
    assert_eq!(rep.webabi_sha256.len(), 64);
}

#[test]
fn abba_baab_schedule_alternates_and_balances_counts() {
    for idx in 0..36 {
        let (label, slots) = schedule_for_index(idx);
        let vuro_n = slots.iter().filter(|&&a| a == SlotActor::Vuro).count();
        let v8_n = slots.iter().filter(|&&a| a == SlotActor::V8).count();
        assert_eq!((vuro_n, v8_n), (2, 2));
        if idx % 2 == 0 {
            assert_eq!(label, "ABBA");
            assert_eq!(slots, [SlotActor::Vuro, SlotActor::V8, SlotActor::V8, SlotActor::Vuro]);
        } else {
            assert_eq!(label, "BAAB");
            assert_eq!(slots, [SlotActor::V8, SlotActor::Vuro, SlotActor::Vuro, SlotActor::V8]);
        }
    }
}

#[test]
fn stats_median_even_odd_and_geomean_math() {
    assert_eq!(compute_median(&[]), 0.0);
    assert_eq!(compute_median(&[90, 10, 50]), 50.0);
    assert_eq!(compute_median(&[100, 20, 40, 80]), 60.0);
    assert_eq!(compute_median_f64(&[4.0, 1.0, 2.0, 3.0]), 2.5);
    let gm = compute_geomean(&[1.0, 4.0, 16.0]).expect("geomean");
    assert!((gm - 4.0).abs() < 1e-12);
    assert!(compute_geomean(&[]).is_err());
    assert!(compute_geomean(&[1.0, 0.0]).is_err());
    assert!(compute_geomean(&[1.0, -2.0]).is_err());
}

#[test]
fn stats_geomean_preserves_sub_unit_ratios_without_clamping() {
    let gm = compute_geomean(&[0.25, 0.5, 0.5, 1.0]).expect("sub-unit geomean");
    assert!((gm - 0.5).abs() < 1e-12, "ratio must never be clamped >= 1.0");
}

#[test]
fn verify_parity_accepts_equal_and_rejects_one_char_mismatch() {
    assert!(verify_parity("demo", "deadbeef", "deadbeef", "ok:1", "ok:1").is_ok());
    let flipped = corrupt_digest("deadbeef");
    assert_ne!(flipped, "deadbeef");
    let err = verify_parity("demo", "deadbeef", &flipped, "ok:1", "ok:1").unwrap_err();
    assert!(err.contains("parity divergence"));
    assert!(verify_parity("demo", "deadbeef", "deadbeef", "ok:1", "ok:2").is_err());
}

#[test]
fn live_node_showcase_36_of_36_zero_divergences() {
    let rep = shared_live_report();
    assert!(rep.node_version.starts_with('v'), "bad node version: {}", rep.node_version);
    assert_eq!(rep.showcase_total, 36);
    assert_eq!(rep.showcase_matched, 36);
    assert_eq!(rep.showcase_divergences, 0);
    assert_eq!(rep.vrb2_verified_count, 36);
    assert!(rep.geomean_speedup.is_finite() && rep.geomean_speedup > 0.0);
    assert!(rep.min_speedup <= rep.geomean_speedup && rep.geomean_speedup <= rep.max_speedup);
    for (idx, c) in rep.cases.iter().enumerate() {
        assert!(c.matched);
        assert_eq!(c.v8_samples_ns.len(), rep.rounds * 2);
        assert_eq!(c.vuro_samples_ns.len(), rep.rounds * 2);
        assert!(c.v8_median_ns > 0.0);
        assert_eq!(c.schedule, if idx % 2 == 0 { "ABBA" } else { "BAAB" });
    }
}

#[test]
fn live_node_showcase_divergence_guard_fails_closed() {
    let res = run_oracle(&OracleConfig { rounds: 1, node_bin: "node".into(), inject_divergence: true });
    let err = res.expect_err("mutated V8 digest must trigger hard error");
    assert!(err.contains("parity divergence") && err.contains("api_json_canon"), "unexpected err: {err}");
}

#[test]
fn test262_catalog_has_36_unique_cases_across_12_categories() {
    assert_eq!(TEST262_CASES.len(), 36);
    let mut ids = BTreeSet::new();
    let mut cats: BTreeMap<&str, usize> = BTreeMap::new();
    for c in &TEST262_CASES {
        assert!(ids.insert(c.id), "duplicate Test262 id: {}", c.id);
        *cats.entry(c.category).or_insert(0) += 1;
    }
    assert_eq!(cats.len(), 12);
    for (cat, count) in cats {
        assert_eq!(count, 3, "category {cat} != 3 cases");
    }
}

#[test]
fn live_node_test262_static_subset_zero_divergences() {
    let rep = shared_live_report();
    assert_eq!(rep.test262.scope, TEST262_SCOPE);
    assert_eq!(rep.test262.total, 36);
    assert_eq!(rep.test262.matched, 36);
    assert_eq!(rep.test262.divergences, 0);
    for row in &rep.test262.outcomes {
        assert!(row.matched, "{} diverged: {} vs {}", row.id, row.vuro_output, row.node_output);
    }
}

#[test]
fn test262_evaluator_catches_injected_output_mismatch() {
    let got = eval_js_subset(TEST262_CASES[0].body).expect("eval");
    let mutated = corrupt_digest(&got);
    assert!(verify_parity(TEST262_CASES[0].id, &got, &got, &got, &mutated).is_err());
}

#[test]
fn test262_evaluator_enforces_short_circuit_and_utf16_surrogates() {
    let sc = eval_js_subset("let c = 0; const f = () => ++c; return `${0 && f()}:${1 || f()}:${0 ?? f()}:${null ?? f()}:${c}`;").unwrap();
    assert_eq!(sc, "0:1:0:1:1");
    let u16 = eval_js_subset("const s = 'a😀b'; return `${s.length}:${s.charCodeAt(1)}:${s.charCodeAt(2)}`;").unwrap();
    assert_eq!(u16, "4:55357:56832");
}

#[test]
fn test262_evaluator_enforces_switch_fallthrough_and_closure_isolation() {
    let sw = eval_js_subset("let x = 1; switch (2) { case 2: x += 10; case 3: x *= 2; break; default: x = 0; } return String(x);").unwrap();
    assert_eq!(sw, "22");
    let cl = eval_js_subset("const mk = (v) => () => ++v; const a = mk(5), b = mk(20); return `${a()},${b()},${a()}`;").unwrap();
    assert_eq!(cl, "6,21,7");
}

#[test]
fn domain_breakdown_order_and_counts_deterministic() {
    let rep = shared_live_report();
    let got: Vec<&str> = rep.domains.iter().map(|d| d.domain).collect();
    let expected: Vec<&str> = ALL_DOMAINS.iter().map(|d| d.as_str()).collect();
    assert_eq!(got, expected);
    for d in &rep.domains {
        assert_eq!((d.total, d.matched, d.divergences), (6, 6, 0));
        assert!(d.geomean_speedup.is_finite() && d.geomean_speedup > 0.0);
    }
}

#[test]
fn receipt_json_parses_strictly_with_required_schema_and_scope() {
    let raw = shared_live_report().to_json();
    let doc = parse_json(&raw).expect("receipt must be strict RFC 8259 JSON");
    assert_eq!(doc.pointer("/showcase/total").and_then(|v| v.as_i64()), Some(36));
    assert_eq!(doc.pointer("/showcase/matched").and_then(|v| v.as_i64()), Some(36));
    assert_eq!(doc.pointer("/showcase/divergences").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(doc.pointer("/test262/scope").and_then(|v| v.as_str()), Some("static_subset_36_cases_not_full_tc39_50k_suite"));
    assert_eq!(doc.pointer("/test262/total").and_then(|v| v.as_i64()), Some(36));
    assert_eq!(doc.pointer("/test262/divergences").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(doc.pointer("/vrb2_verified_count").and_then(|v| v.as_i64()), Some(36));
    assert!(doc.pointer("/node_version").and_then(|v| v.as_str()).map_or(false, |s| s.starts_with('v')));
}

#[test]
fn source_files_forbid_unsafe_code() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for entry in ["src/lib.rs", "src/main.rs"] {
        let src = fs::read_to_string(manifest_dir.join(entry)).expect("read entry");
        assert!(src.contains("#![forbid(unsafe_code)]"), "missing forbid(unsafe_code) in {entry}");
    }
    for file in fs::read_dir(manifest_dir.join("src")).expect("read src") {
        let path = file.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let src = fs::read_to_string(&path).expect("read rs");
            assert!(!src.contains("unsafe {"), "unexpected unsafe block in {}", path.display());
            assert!(!src.contains("unsafe fn "), "unexpected unsafe fn in {}", path.display());
        }
    }
}
