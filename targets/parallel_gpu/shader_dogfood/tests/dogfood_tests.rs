//! Unit & HIR-Sensitivity Tests for `vuro-shader-dogfood`.
//!
//! Verifies:
//! 1. Both real `.vuro` shaders (`w7_stencil_vsearch.vuro`, `body_step_gpu.vuro`) compile through
//!    `vuro-v12` -> `HirV12Program` -> PTX (`sm_86`) + WGSL + binary SPIR-V 1.3 (`.spv`).
//! 2. Structural SPIR-V 1.3 binary validator catches corruption and verifies entry points,
//!    `LocalSize`, and embedded `OpConstant` payloads.
//! 3. HIR-Sensitivity proofs: mutating `@shader(workgroup = N)`, SAXPY alpha, stencil weights,
//!    predicate thresholds, expressions, and kernel names in `.vuro` source propagates directly
//!    into emitted PTX, WGSL, and SPIR-V binaries (proving single-source-of-truth codegen).

use std::fs;
use std::path::Path;

use vuro_shader_dogfood::{
    compile_vuro_shader, ptx_f32_hex, sha256_hex, validate_spirv_binary, KernelKind,
    SPIRV_MAGIC, SPIRV_VERSION_1_3,
};

fn crate_file(rel: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("failed to read {}: {e}", p.display()))
}

#[test]
fn test_compile_w7_stencil_vsearch_vx_all_three_backends() {
    let src = crate_file("vuro_src/w7_stencil_vsearch.vuro");
    let b = compile_vuro_shader("vuro_src/w7_stencil_vsearch.vuro", &src).expect("compile W7 shader");

    assert_eq!(b.ir.module_name, "gpu::w7_stencil_vsearch");
    assert_eq!(b.ir.kernels.len(), 2);
    assert_eq!(b.ir.kernels[0].name, "w7_fused_stencil_vsearch");
    assert_eq!(b.ir.kernels[0].workgroup_size, 256);
    assert!(b.ir.kernels[0].fast_math_reassoc);
    assert_eq!(b.ir.kernels[1].name, "w7_reduce_blocks");
    assert_eq!(b.ir.kernels[1].workgroup_size, 256);

    // PTX checks: sm_86, version 8.0, shared halo tile, warp shuffle, exact hex constants
    assert!(b.ptx.contains(".version 8.0"));
    assert!(b.ptx.contains(".target sm_86"));
    assert!(b.ptx.contains(".address_size 64"));
    assert!(b.ptx.contains(".visible .entry w7_fused_stencil_vsearch("));
    assert!(b.ptx.contains(".visible .entry w7_reduce_blocks("));
    assert!(b.ptx.contains(".reqntid 256, 1, 1"));
    assert!(b.ptx.contains(".shared .align 16 .f32 smem0[2056];"));
    assert!(b.ptx.contains("shfl.sync.down.b32"));
    assert!(b.ptx.contains("bar.sync 0;"));
    assert!(b.ptx.contains(&ptx_f32_hex(0.625f32)));
    assert!(b.ptx.contains(&ptx_f32_hex(0.25f32)));
    assert!(b.ptx.contains(&ptx_f32_hex(0.5f32)));

    // WGSL checks
    assert!(b.wgsl.contains("@compute @workgroup_size(256, 1, 1)"));
    assert!(b.wgsl.contains("fn w7_fused_stencil_vsearch("));
    assert!(b.wgsl.contains("fn w7_reduce_blocks("));
    assert!(b.wgsl.contains("var<workgroup> smem0: array<f32, 2056>;"));
    assert!(b.wgsl.contains("0.625f"));

    // SPIR-V 1.3 binary validation
    let info = validate_spirv_binary(&b.spv).expect("valid SPIR-V");
    assert_eq!(info.magic, SPIRV_MAGIC);
    assert_eq!(info.version, SPIRV_VERSION_1_3);
    assert_eq!(info.entry_points, vec!["w7_fused_stencil_vsearch", "w7_reduce_blocks"]);
    assert_eq!(info.local_sizes, vec![(256, 1, 1), (256, 1, 1)]);
    assert!(info.f32_constants.contains(&0.625f32));
    assert!(info.f32_constants.contains(&0.25f32));
    assert!(info.f32_constants.contains(&0.5f32));
}

#[test]
fn test_compile_body_step_gpu_vx_all_three_backends() {
    let src = crate_file("vuro_src/body_step_gpu.vuro");
    let b = compile_vuro_shader("vuro_src/body_step_gpu.vuro", &src).expect("compile body_step_gpu");

    assert_eq!(b.ir.module_name, "gpu::body_step_gpu");
    assert_eq!(b.ir.kernels.len(), 1);
    assert!(matches!(b.ir.kernels[0].kind, KernelKind::SoaTableUpdate(_)));

    // PTX Auto-SoA columns & filter predicate
    assert!(b.ptx.contains(".visible .entry body_step_gpu("));
    assert!(b.ptx.contains(".param .u64 param_bodies_x"));
    assert!(b.ptx.contains(".param .u64 param_bodies_y"));
    assert!(b.ptx.contains(".param .u64 param_bodies_vx"));
    assert!(b.ptx.contains(".param .u64 param_bodies_vy"));
    assert!(b.ptx.contains(".param .u64 param_bodies_mass"));
    assert!(b.ptx.contains(".param .f32 param_dt"));
    assert!(b.ptx.contains(".reqntid 256, 1, 1"));
    assert!(b.ptx.contains("setp.gt.f32"));
    assert!(b.ptx.contains("mul.rn.f32"));
    assert!(b.ptx.contains("add.rn.f32"));

    // WGSL Auto-SoA buffers
    assert!(b.wgsl.contains("@compute @workgroup_size(256, 1, 1)"));
    assert!(b.wgsl.contains("bodies_x[idx] += (bodies_vx[idx] * params_body_step_gpu.dt);"));
    assert!(b.wgsl.contains("bodies_y[idx] += (bodies_vy[idx] * params_body_step_gpu.dt);"));

    // SPIR-V binary
    let info = validate_spirv_binary(&b.spv).expect("valid body SPIR-V");
    assert_eq!(info.entry_points, vec!["body_step_gpu"]);
    assert_eq!(info.local_sizes, vec![(256, 1, 1)]);
    assert!(info.f32_constants.contains(&0.0f32));
}

#[test]
fn test_hir_sensitivity_w7_constants_and_workgroup_propagate_to_ptx_wgsl_spv() {
    let base_src = crate_file("vuro_src/w7_stencil_vsearch.vuro");
    let mutated_src = base_src
        .replace("@shader(workgroup = 256)", "@shader(workgroup = 128)")
        .replace("let saxpy_alpha: f32 = 0.625f32;", "let saxpy_alpha: f32 = 0.75f32;")
        .replace("let stencil_left: f32 = 0.25f32;", "let stencil_left: f32 = 0.125f32;")
        .replace("let stencil_center: f32 = 0.5f32;", "let stencil_center: f32 = 0.75f32;")
        .replace("let stencil_right: f32 = 0.25f32;", "let stencil_right: f32 = 0.125f32;")
        .replace("fn w7_fused_stencil_vsearch(", "fn w7_mutated_fused(");

    let b = compile_vuro_shader("mutated_w7.vuro", &mutated_src).expect("compile mutated W7");

    // PTX must reflect mutated kernel name, workgroup=128, alpha=0.75, weights=0.125/0.75/0.125
    assert!(b.ptx.contains(".visible .entry w7_mutated_fused("));
    assert!(b.ptx.contains(".reqntid 128, 1, 1"));
    assert!(!b.ptx.contains(".reqntid 256, 1, 1"));
    assert!(b.ptx.contains(&ptx_f32_hex(0.75f32)));
    assert!(b.ptx.contains(&ptx_f32_hex(0.125f32)));
    assert!(!b.ptx.contains(&ptx_f32_hex(0.625f32)));

    // WGSL must reflect mutations
    assert!(b.wgsl.contains("@compute @workgroup_size(128, 1, 1)"));
    assert!(b.wgsl.contains("fn w7_mutated_fused("));
    assert!(b.wgsl.contains("0.75f"));
    assert!(b.wgsl.contains("0.125f"));

    // SPIR-V binary must reflect mutations
    let info = validate_spirv_binary(&b.spv).expect("valid mutated SPIR-V");
    assert_eq!(info.entry_points[0], "w7_mutated_fused");
    assert_eq!(info.local_sizes, vec![(128, 1, 1), (128, 1, 1)]);
    assert!(info.f32_constants.contains(&0.75f32));
    assert!(info.f32_constants.contains(&0.125f32));
    assert!(!info.f32_constants.contains(&0.625f32));
}

#[test]
fn test_hir_sensitivity_body_predicate_expression_and_workgroup() {
    let base_src = crate_file("vuro_src/body_step_gpu.vuro");
    let mutated_src = base_src
        .replace("@shader(workgroup = 256)", "@shader(workgroup = 64)")
        .replace("b.mass > 0.0f32", "b.mass > 2.5f32")
        .replace("b.x += b.vx * dt;", "b.x += b.vx * dt * 1.5f32;");

    let b = compile_vuro_shader("mutated_body.vuro", &mutated_src).expect("compile mutated body");

    assert!(b.ptx.contains(".reqntid 64, 1, 1"));
    assert!(b.ptx.contains(&ptx_f32_hex(2.5f32)));
    assert!(b.ptx.contains(&ptx_f32_hex(1.5f32)));
    assert!(b.wgsl.contains("@compute @workgroup_size(64, 1, 1)"));
    assert!(b.wgsl.contains("2.5f"));
    assert!(b.wgsl.contains("1.5f"));

    let info = validate_spirv_binary(&b.spv).expect("valid mutated body SPIR-V");
    assert_eq!(info.local_sizes, vec![(64, 1, 1)]);
    assert!(info.f32_constants.contains(&2.5f32));
    assert!(info.f32_constants.contains(&1.5f32));
}

#[test]
fn test_spirv_validator_rejects_corrupt_streams_and_sha256_kat() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(validate_spirv_binary(&[0u8; 12]).is_err());
    let mut bad = vec![0u8; 24];
    bad[0..4].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
    assert!(validate_spirv_binary(&bad).is_err());

    // Tamper a real SPIR-V binary's instruction word count -> must fail
    let src = crate_file("vuro_src/body_step_gpu.vuro");
    let mut spv = compile_vuro_shader("body.vuro", &src).unwrap().spv;
    spv[22] = 0xFF; // corrupt word count of first instruction
    spv[23] = 0xFF;
    assert!(validate_spirv_binary(&spv).is_err());
}
