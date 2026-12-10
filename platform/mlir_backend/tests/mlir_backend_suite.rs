use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use vuro_frontend::{compile_workspace, generate_synthetic_workspace, CompileConfig};
use vuro_hir::{compile_to_hir_with_config, HirConfig};
use vuro_mlir_backend::{
    compile_sources_to_mlir, compile_workspace_parallel, emit_gpu_mlir, emit_mlir_shard,
    partition_hir_into_shards, verify_mlir_syntax, verify_mlir_with_opt,
    verify_no_unrealized_casts, BuildMode, DriverConfig, EmitOptions, OutputKind, TargetConfig,
    Toolchain,
};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn emit_and_verify_fib_loop_example() {
    let path = manifest_dir().join("examples/fib_loop.vuro");
    let src = fs::read_to_string(&path).expect("missing examples/fib_loop.vuro");
    let (hir, mlir) = compile_sources_to_mlir(
        vec![("examples/fib_loop.vuro".into(), src)],
        &EmitOptions {
            emit_c_main: true,
            ..Default::default()
        },
    )
    .expect("compile_sources_to_mlir failed");

    assert_eq!(hir.functions.len(), 3);
    let rep = verify_mlir_syntax(&mlir)
        .unwrap_or_else(|e| panic!("verify_mlir_syntax failed: {e}\n{mlir}"));
    assert!(rep.func_count >= 4, "expected 3 VURO fns + C @main wrapper");
    for needle in [
        "func.func @examples__fib__fib_iter(",
        "func.func @examples__fib__tri_sum(",
        "func.func @main() -> i32",
        "scf.while",
        "scf.for",
        "memref.alloca()",
        "cf.assert",
    ] {
        assert!(mlir.contains(needle), "missing `{needle}` in fib MLIR:\n{mlir}");
    }
}

#[test]
fn emit_and_verify_w4_kernel_cpu_and_gpu() {
    let path = manifest_dir().join("examples/w4_kernel.vuro");
    let src = fs::read_to_string(&path).expect("missing examples/w4_kernel.vuro");
    let (hir, cpu_mlir) = compile_sources_to_mlir(
        vec![("examples/w4_kernel.vuro".into(), src)],
        &EmitOptions::default(),
    )
    .expect("w4_kernel compile failed");

    let cpu_rep = verify_mlir_syntax(&cpu_mlir)
        .unwrap_or_else(|e| panic!("W4 CPU MLIR verify failed: {e}\n{cpu_mlir}"));
    assert!(cpu_rep.func_count >= 5, "expected integrate_step + step_bodies + 3 fused kernels");
    for needle in [
        "func.func @bench__w4__step_bodies(%arg0: !llvm.ptr {llvm.noalias}, %arg1: f64) -> f64",
        "func.func private @__vuro_fused_bench__w4__integrate_step",
        "{llvm.noalias}",
        "memref<?xf64>",
        "memref<?xi8>",
        "scf.for %i = %c0 to %n step %c1",
        "iter_args(%acc = %acc_init) -> (f64)",
        "arith.select",
        "func.call @vuro_soa_table_col_ptr",
    ] {
        assert!(cpu_mlir.contains(needle), "missing `{needle}` in W4 CPU MLIR:\n{cpu_mlir}");
    }

    let gpu_mlir = emit_gpu_mlir(&hir);
    let gpu_rep = verify_mlir_syntax(&gpu_mlir)
        .unwrap_or_else(|e| panic!("W4 GPU MLIR verify failed: {e}\n{gpu_mlir}"));
    assert!(gpu_rep.gpu_func_count >= 3, "expected >=3 GPU kernels for W4");
    for needle in [
        "gpu.module @vuro_gpu_kernels",
        "gpu.func @__vuro_gpu_bench__w4__integrate_step",
        "gpu.block_id x",
        "gpu.block_dim x",
        "gpu.thread_id x",
        "gpu.return",
    ] {
        assert!(gpu_mlir.contains(needle), "missing `{needle}` in W4 GPU MLIR:\n{gpu_mlir}");
    }
}

#[test]
fn emit_perceus_pool_struct_and_inout_field_cross_module() {
    let m0 = r#"
module util::math;
struct Vec2 { x: f64, y: f64 }
fn nudge(a: inout f64, b: inout f64, d: f64) -> f64 effect(pure) {
    a += d;
    b -= d;
    return a + b;
}
"#;
    let m1 = r#"
module app::main;
import util::math;

struct Node { id: u32, weight: f32, next: Handle<Node> }

fn update_node(n: Node, dw: f32) -> Node effect(pure) {
    let out: Node = Node { id: n.id, weight: n.weight + dw, next: n.next };
    return out;
}

fn use_pool(pool: inout Pool<Node>, h: Handle<Node>) -> f64 effect(pure) {
    let mut v: util::math::Vec2 = util::math::Vec2 { x: 1.0, y: 2.0 };
    let s: f64 = util::math::nudge(inout v.x, inout v.y, 0.5);
    let got: Option<Node> = pool.get(h);
    match got {
        some(node) -> {
            let ok: bool = pool.free(h);
            let _nh: Handle<Node> = pool.alloc(update_node(node, 1.0f32));
            if ok { return s + 1.0; }
            return s;
        },
        none -> { return s; },
    }
}
"#;
    let (_hir, mlir) = compile_sources_to_mlir(
        vec![
            ("util/math.vuro".into(), m0.into()),
            ("app/main.vuro".into(), m1.into()),
        ],
        &EmitOptions::default(),
    )
    .expect("cross-module compile failed");

    verify_mlir_syntax(&mlir).unwrap_or_else(|e| panic!("verify failed: {e}\n{mlir}"));
    for needle in [
        "func.func @util__math__nudge(%arg0: !llvm.ptr {llvm.noalias}, %arg1: !llvm.ptr {llvm.noalias}, %arg2: f64) -> f64",
        "llvm.getelementptr",
        "func.call @vuro_pool_get",
        "func.call @vuro_pool_alloc",
        "func.call @vuro_pool_free",
    ] {
        assert!(mlir.contains(needle), "missing `{needle}` in MLIR:\n{mlir}");
    }
}

#[test]
fn structural_verifier_rejects_malformed_mlir() {
    let unbalanced = "module {\n  func.func @f() {\n    return\n}\n";
    assert!(verify_mlir_syntax(unbalanced).is_err());

    let bad_dialect = "module {\n  func.func @f() {\n    bogus.op\n    return\n  }\n}\n";
    let err = verify_mlir_syntax(bad_dialect).unwrap_err();
    assert!(err.contains("bogus"), "unexpected error: {err}");

    let use_before_def = "module {\n  func.func @f() -> i64 {\n    %y = arith.addi %x, %x : i64\n    %x = arith.constant 1 : i64\n    return %y : i64\n  }\n}\n";
    let err2 = verify_mlir_syntax(use_before_def).unwrap_err();
    assert!(err2.contains("used before definition"), "unexpected error: {err2}");

    let leaked_cast = "module { func.func @f(%a: i64) -> i64 { %b = builtin.unrealized_conversion_cast %a : i64 to i64\n return %b : i64 } }";
    assert!(verify_no_unrealized_casts(leaked_cast).is_err());
}

#[test]
fn target_config_resolve_matrix() {
    for triple in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "riscv64-unknown-linux-gnu",
        "x86_64-pc-windows-gnu",
        "aarch64-apple-darwin",
        "aarch64-apple-ios",
        "aarch64-linux-android",
        "wasm32-wasip2",
    ] {
        let cfg = TargetConfig::resolve(Some(triple), BuildMode::Release)
            .unwrap_or_else(|e| panic!("TargetConfig::resolve({triple}) failed: {e}"));
        assert_eq!(cfg.triple, triple);
    }
    assert!(TargetConfig::resolve(Some("mips-unknown-bogus"), BuildMode::Dev).is_err());
}

#[test]
fn sharded_100k_loc_mlir_emission_structural_check() {
    let sources = generate_synthetic_workspace(24, 24_000);
    let fe = compile_workspace(sources, &CompileConfig::default());
    assert!(!fe.has_errors(), "{}", fe.diagnostics_json());
    let hir = compile_to_hir_with_config(&fe.program, &HirConfig::default());

    let shards = partition_hir_into_shards(&hir, 8);
    assert_eq!(shards.len(), 8);
    let opts = EmitOptions::default();
    let shard0_a = emit_mlir_shard(&hir, &shards[0], &opts);
    let shard0_b = emit_mlir_shard(&hir, &shards[0], &opts);
    assert_eq!(shard0_a, shard0_b, "sharded MLIR output must be byte-deterministic");
    for (i, shard) in shards.iter().enumerate() {
        let mlir = emit_mlir_shard(&hir, shard, &opts);
        verify_mlir_syntax(&mlir)
            .unwrap_or_else(|e| panic!("shard {i} structural verify failed: {e}"));
    }
}

#[test]
fn e2e_native_compile_and_run_fib_loop_dev_and_release() {
    let Ok(_tc) = Toolchain::discover() else {
        eprintln!("[SKIP] mlir-opt-20/mlir-translate-20 not installed on host (expected on macOS)");
        return;
    };
    let path = manifest_dir().join("examples/fib_loop.vuro");
    let src = fs::read_to_string(&path).unwrap();

    for mode in [BuildMode::Dev, BuildMode::Release] {
        let out_bin = env::temp_dir().join(format!(
            "vuro_test_fib_{}_{}",
            mode.as_str(),
            std::process::id()
        ));
        let cfg = DriverConfig::for_executable(out_bin.clone(), mode, None).unwrap();
        let rep = compile_workspace_parallel(
            vec![("examples/fib_loop.vuro".into(), src.clone())],
            &cfg,
        )
        .unwrap_or_else(|e| panic!("fib_loop {mode:?} build failed: {e}"));
        let status = Command::new(&out_bin).status().expect("failed to run fib binary");
        let _ = fs::remove_file(&out_bin);
        assert!(status.success(), "fib_loop {mode:?} exited with {:?}", status.code());
        println!(
            "[E2E fib_loop {}] total_ms={:.2} backend_ms={:.2} link_ms={:.2} bin_bytes={}",
            mode.as_str(),
            rep.total_ms,
            rep.backend_ms,
            rep.link_ms,
            rep.output_bytes
        );
    }
}

#[test]
fn e2e_verify_gpu_mlir_with_mlir_opt_20() {
    let Ok(tc) = Toolchain::discover() else {
        eprintln!("[SKIP] mlir-opt-20 not installed on host");
        return;
    };
    let path = manifest_dir().join("examples/w4_kernel.vuro");
    let src = fs::read_to_string(&path).unwrap();
    let (hir, _) =
        compile_sources_to_mlir(vec![("examples/w4_kernel.vuro".into(), src)], &EmitOptions::default())
            .unwrap();
    let gpu_mlir = emit_gpu_mlir(&hir);
    let verified = verify_mlir_with_opt(&tc, &gpu_mlir, &["--canonicalize", "--cse"])
        .unwrap_or_else(|e| panic!("mlir-opt-20 failed on GPU MLIR:\n{e}\n{gpu_mlir}"));
    assert!(verified.contains("gpu.module @vuro_gpu_kernels"));
    assert!(verified.contains("gpu.func @__vuro_gpu_bench__w4__integrate_step"));
}

#[test]
fn e2e_native_w4_kernel_checksum_parity_and_speedup() {
    let Ok(_tc) = Toolchain::discover() else {
        eprintln!("[SKIP] mlir-opt-20 not installed on host");
        return;
    };
    let vx_path = manifest_dir().join("examples/w4_kernel.vuro");
    let c_path = manifest_dir().join("examples/w4_harness.c");
    let src = fs::read_to_string(&vx_path).unwrap();

    // First verify object-only compilation succeeds (checks OutputKind::ObjectFile).
    let out_obj = env::temp_dir().join(format!("vuro_test_w4_{}.o", std::process::id()));
    let mut obj_cfg =
        DriverConfig::for_executable(out_obj.clone(), BuildMode::Release, None).unwrap();
    obj_cfg.output_kind = OutputKind::ObjectFile;
    let obj_rep = compile_workspace_parallel(
        vec![("examples/w4_kernel.vuro".into(), src.clone())],
        &obj_cfg,
    )
    .unwrap_or_else(|e| panic!("W4 object build failed: {e}"));
    assert!(obj_rep.output_bytes > 0);
    // Verify emitted machine code uses AVX-512 `zmm` registers on x86_64 hosts (`C-MLIR`).
    if cfg!(target_arch = "x86_64") {
        if let Ok(dis) = Command::new("objdump").args(["-d"]).arg(&out_obj).output() {
            if dis.status.success() {
                let asm = String::from_utf8_lossy(&dis.stdout);
                let zmm_count = asm.lines().filter(|l| l.contains("zmm")).count();
                println!("[E2E W4 ASM] zmm_instructions={zmm_count}");
                assert!(zmm_count >= 16, "expected AVX-512 zmm vector codegen, found {zmm_count}");
            }
        }
    }
    let _ = fs::remove_file(&out_obj);

    // Full Release executable linking MLIR-compiled W4 VURO kernel + C harness + runtime_mem + pal.
    let out_bin = env::temp_dir().join(format!("vuro_test_w4_bin_{}", std::process::id()));
    let mut cfg = DriverConfig::for_executable(out_bin.clone(), BuildMode::Release, None).unwrap();
    cfg.extra_c_files = vec![c_path];
    let rep = compile_workspace_parallel(vec![("examples/w4_kernel.vuro".into(), src)], &cfg)
        .unwrap_or_else(|e| panic!("W4 executable build failed: {e}"));

    let run = Command::new(&out_bin)
        .args(["--full", "--seed", "1337", "--runs", "3"])
        .output()
        .expect("failed to run W4 executable");
    let _ = fs::remove_file(&out_bin);
    assert!(
        run.status.success(),
        "W4 executable failed:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    println!(
        "[E2E W4 MLIR] build_ms={:.2} output={}",
        rep.total_ms,
        stdout.trim()
    );

    // Verify exact f64 checksum parity <= 1e-12 vs V8 W4_ecs_soa.mjs (185361692.4556469) & speedup >= 20x.
    let checksum = extract_json_f64(&stdout, "\"checksum\":")
        .unwrap_or_else(|| panic!("missing checksum in W4 output: {stdout}"));
    let elapsed_ms = extract_json_f64(&stdout, "\"elapsed_ms\":")
        .unwrap_or_else(|| panic!("missing elapsed_ms in W4 output: {stdout}"));
    let speedup = extract_json_f64(&stdout, "\"speedup_vs_v8\":")
        .unwrap_or_else(|| panic!("missing speedup_vs_v8 in W4 output: {stdout}"));

    let v8_checksum = 185361692.4556469_f64;
    let abs_diff = (checksum - v8_checksum).abs();
    assert!(
        abs_diff <= 1e-12,
        "W4 f64 checksum mismatch: vuro={checksum:.15} v8={v8_checksum:.15} diff={abs_diff:.3e}"
    );
    assert!(
        speedup >= 20.0,
        "W4 MLIR speedup below 20x target: elapsed={elapsed_ms:.4}ms speedup={speedup:.2}x"
    );
}

fn extract_json_f64(json: &str, key: &str) -> Option<f64> {
    let idx = json.find(key)? + key.len();
    let rest = &json[idx..];
    let end = rest.find([',', '}'])?;
    rest[..end].trim().parse::<f64>().ok()
}
