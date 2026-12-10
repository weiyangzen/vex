//! Integration & unit tests for `vuro-edge-serve` (SHA-256, AST/HIR sensitivity,
//! `.vuro` -> N-API build, duplicate-key & depth-64 JSON guards, live Edge server, and 100-tenant density).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use vuro_c11::{compile_vx_to_c11, C11EmitOptions, TargetKind};
use vuro_hardening::{SeededHasher, VuroStackGuard};

use crate::build_napi::{
    build_napi_addon, compile_faas_handler, locate_repo_paths, BuildNapiConfig,
};
use crate::density::{parse_smaps_rollup_pss_kib, run_density, DensityConfig};
use crate::dynlib::LoadedEdgeHandler;
use crate::edge_server::{run_serve, ServeConfig};
use crate::sha256::sha256_hex;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn test_tmp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vuro_edge_test_{tag}_{}_{}",
        std::process::id(),
        TEST_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

#[test]
fn test_sha256_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn test_parse_smaps_rollup_pss_kib_uses_binary_kib() {
    let sample = "55a1-55a2 r-xp 00000000 00:00 0 [rollup]\nRss: 12000 kB\nPss: 6144 kB\n";
    let kib = parse_smaps_rollup_pss_kib(sample).expect("pss");
    assert_eq!(kib, 6144);
    assert!(((kib as f64) / 1024.0 - 6.0).abs() < 1e-9);
}

#[test]
fn test_vx_ast_hir_sensitivity_w4_and_w3() {
    let paths = locate_repo_paths().expect("repo paths");

    // 1. Mutating drag constant in w4_bodies.vuro must change emitted C11
    let w4_orig = fs::read_to_string(paths.default_vx_dir.join("w4_bodies.vuro")).expect("w4");
    let w4_mut = w4_orig.replace("0.99609375", "0.5");
    assert_ne!(w4_orig, w4_mut);
    let (_, c_orig) = compile_vx_to_c11("w4_orig.vuro", &w4_orig, &C11EmitOptions::default()).expect("c_orig");
    let (_, c_mut) = compile_vx_to_c11("w4_mut.vuro", &w4_mut, &C11EmitOptions::default()).expect("c_mut");
    assert!(c_orig.contains("0.99609375") && !c_mut.contains("0.99609375"));
    assert!(c_mut.contains("0.5"));

    // 2. Mutating cap_depth in w3_json_edge.vuro from 64u64 -> 1u64 must change runtime behavior!
    let w3_orig = fs::read_to_string(paths.default_vx_dir.join("w3_json_edge.vuro")).expect("w3");
    let w3_mut = w3_orig.replace("let cap_depth: u64 = 64u64;", "let cap_depth: u64 = 1u64;");
    let (_, c3_orig) = compile_vx_to_c11("w3.vuro", &w3_orig, &C11EmitOptions { target: TargetKind::Faas, entry_fn: None, emit_main_harness: false }).expect("c3");
    let (_, c3_mut) = compile_vx_to_c11("w3m.vuro", &w3_mut, &C11EmitOptions { target: TargetKind::Faas, entry_fn: None, emit_main_harness: false }).expect("c3m");
    assert_ne!(c3_orig, c3_mut);

    let tmp = test_tmp("sens");
    let mut_vx = tmp.join("w3_depth1.vuro");
    fs::write(&mut_vx, &w3_mut).expect("write mut");
    let compiled = compile_faas_handler(&mut_vx, &tmp.join("so"), None, None).expect("compile mut");
    let loaded = LoadedEdgeHandler::load(&compiled.lib_path).expect("dlopen mut");
    let guard = VuroStackGuard::new(0x1000);
    // Depth-1 JSON succeeds, depth-2 JSON rejected with -15 (JSON_MAX_DEPTH) because .vuro cap_depth was mutated to 1!
    assert!(loaded.invoke_guarded(br#"{"ok":1}"#, 64, 1, 2, &guard, false).is_ok());
    assert_eq!(loaded.invoke_guarded(br#"{"nested":{"x":1}}"#, 64, 1, 2, &guard, false), Err(-15));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_faas_handler_dup_keys_surrogates_and_digest_parity() {
    let paths = locate_repo_paths().expect("repo");
    let tmp = test_tmp("faas");
    let compiled = compile_faas_handler(&paths.default_vx_dir.join("w3_json_edge.vuro"), &tmp, None, None).expect("compile");
    let loaded = LoadedEdgeHandler::load(&compiled.lib_path).expect("load");
    let guard = VuroStackGuard::new(0x1000);

    // Sibling array objects with identical key names must NOT trigger duplicate-key false positive.
    let valid_arr = br#"[{"id":1,"k":"v"},{"id":2,"k":"w"}]"#;
    let d = loaded.invoke_guarded(valid_arr, 64, 7, 9, &guard, false).expect("valid array");
    assert_eq!(d, SeededHasher::hash_bytes_with_seed(valid_arr, 7, 9));

    // Top-level, nested, and unicode-escaped duplicate keys MUST be rejected with -19.
    assert_eq!(loaded.invoke_guarded(br#"{"a":1,"a":2}"#, 64, 0, 0, &guard, false), Err(-19));
    assert_eq!(loaded.invoke_guarded(br#"{"x":[{"k":1,"k":2}]}"#, 64, 0, 0, &guard, false), Err(-19));
    assert_eq!(loaded.invoke_guarded(br#"{"a":1,"\u0061":2}"#, 64, 0, 0, &guard, false), Err(-19));
    // Lone surrogate -> -16, depth 65 -> -15
    assert_eq!(loaded.invoke_guarded(br#"{"s":"\uD800"}"#, 64, 0, 0, &guard, false), Err(-16));
    let deep65 = format!("{}{}", "[".repeat(65), "]".repeat(65));
    assert_eq!(loaded.invoke_guarded(deep65.as_bytes(), 64, 0, 0, &guard, false), Err(-15));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_build_napi_from_vx_and_manifest() {
    let paths = locate_repo_paths().expect("repo");
    let tmp = test_tmp("napi");
    let tv_candidate = paths.repo_root.join("formal/.lake/build/bin/vuro_hir_tv");
    let tv_bin = if tv_candidate.is_file() { Some(tv_candidate) } else { None };
    let manifest = build_napi_addon(&BuildNapiConfig {
        vx_dir: paths.default_vx_dir.clone(),
        out_dir: tmp.clone(),
        tv_bin: tv_bin.clone(),
        compiler: None,
        hardening_lib: None,
    }).expect("build-napi");

    assert!(manifest.addon_path.is_file());
    assert!(manifest.manifest_path.is_file());
    assert!(manifest.retired_handwritten_kernels_c);
    assert_eq!(manifest.modules.len(), 3);
    if tv_bin.is_some() {
        assert!(manifest.lean_tv_passed);
        assert!(manifest.lean_tv_count >= 7, "expected >=7 TV_PASS witnesses, got {}", manifest.lean_tv_count);
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_edge_serve_self_test_and_density_100() {
    let paths = locate_repo_paths().expect("repo");
    let report = run_serve(&ServeConfig {
        handler_vx: paths.default_vx_dir.join("w3_json_edge.vuro"),
        bind: "127.0.0.1:0".to_string(),
        quota_bytes: 65_536,
        timeout_ms: 40,
        max_depth: 64,
        self_test: true,
        compiler: None,
    })
    .expect("serve self-test")
    .expect("report");
    assert!(report.self_test_passed);
    assert_eq!(report.attacks_isolated, "3/3");
    assert_eq!(report.deep_json_status, 422);
    assert_eq!(report.dup_key_status, 422);
    assert_eq!(report.lone_surrogate_status, 422);
    assert_eq!(report.oversize_status, 413);
    assert_eq!(report.spin_dos_status, 408);
    assert_eq!(report.post_attack_recovery_status, 200);

    let dens = run_density(&DensityConfig {
        tenants: 100,
        handler_vx: Some(paths.default_vx_dir.join("w3_json_edge.vuro")),
        compiler: None,
        quota_bytes: 65_536,
    }).expect("density");
    assert!(dens.all_ok);
    assert_eq!(dens.tenants, 100);
    assert_eq!(dens.invocations_ok, 100);
    assert!(dens.pss_mib > 0.0);
}
