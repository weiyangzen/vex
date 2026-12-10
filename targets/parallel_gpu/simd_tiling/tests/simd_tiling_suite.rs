//! Integration, Cross-ISA MLIR-20 Lowering, `llvm-mca`, and Native AVX-512 Execution Suite (`GPU-002`).

use std::fs;

use vuro_simd_tiling::{
    analyze_asm_text, analyze_disassembly, build_and_run_c_harness, compile_mlir_to_artifacts,
    compile_vuro_sources_to_vector_mlir, emit_kernel_mlir, emit_kernels_module_mlir,
    format_mlir_vec_type, make_temp_dir, mlir_opt_vector_flags, plan_gemm_tiling, plan_tiling,
    run_llvm_mca, validate_vector_shape, verify_vector_mlir_syntax, ArchProfile, ElemType,
    KernelDesc, KernelKind, LoweringStyle, SimdToolchain, VectorEmitOptions,
};

const VURO_SOA_DEMO_SRC: &str = r#"
module bench::simd;

struct Body {
    active: bool,
    mass: f64,
    vx: f64,
    vy: f64,
    vz: f64,
}

struct VecPair {
    x: f32,
    y: f32,
}

fn ke_reduce(bodies: inout Table<Body>) -> f64
    effect(pure)
{
    let ke: f64 = bodies
        .where(b -> b.active)
        .sum(b -> 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy + b.vz * b.vz));
    return ke;
}

fn saxpy_table(pairs: inout Table<VecPair>, alpha: f32) -> void
    effect(pure)
{
    pairs.update(p -> {
        p.y = alpha * p.x + p.y;
    });
}
"#;

#[test]
fn test_tiling_planner_avx512_neon_sve2() {
    // 1. Zen 5 Ryzen 9 9950X3D2 AVX-512 exact hardware profile
    let z5 = ArchProfile::Avx512.spec();
    assert_eq!(z5.l1d_bytes, 48 * 1024);
    assert_eq!(z5.l2_bytes, 1024 * 1024);
    assert_eq!(z5.l3_bytes, 192 * 1024 * 1024);
    assert_eq!(z5.vec_bits, 512);
    assert_eq!(z5.num_vec_regs, 32);
    assert_eq!(ArchProfile::Avx512.vec_lanes(ElemType::F32), 16);
    assert_eq!(ArchProfile::Avx512.vec_lanes(ElemType::F64), 8);
    assert_eq!(ArchProfile::Avx512.base_register_micro_tile(ElemType::F32), (4, 16));
    assert_eq!(ArchProfile::Avx512.base_register_micro_tile(ElemType::F64), (4, 8));

    // 2. ARM64 NEON profile
    let neon = ArchProfile::Neon.spec();
    assert_eq!(neon.vec_bits, 128);
    assert_eq!(neon.num_vec_regs, 32);
    assert_eq!(ArchProfile::Neon.vec_lanes(ElemType::F32), 4);
    assert_eq!(ArchProfile::Neon.vec_lanes(ElemType::F64), 2);
    assert_eq!(ArchProfile::Neon.base_register_micro_tile(ElemType::F32), (4, 4));

    // 3. ARMv9 SVE2 scalable profile
    let sve = ArchProfile::Sve2.spec();
    assert!(sve.is_scalable);
    assert_eq!(sve.num_vec_regs, 32);
    assert_eq!(ArchProfile::Sve2.vec_lanes(ElemType::F32), 4);
    assert_eq!(ArchProfile::Sve2.vec_lanes(ElemType::F64), 2);
    assert_eq!(ArchProfile::Sve2.base_register_micro_tile(ElemType::F32), (4, 4));

    // 4. Validate TileConfig and GemmTilePlan invariants across all 3 archs x f32/f64
    let kinds = [
        (KernelKind::Saxpy, 2usize),
        (KernelKind::Stencil1D, 3),
        (KernelKind::VectorDotSearch { dim: 64 }, 2),
        (KernelKind::SoaColumnLoop { num_cols: 5, has_reduction: true }, 5),
    ];
    for arch in [ArchProfile::Avx512, ArchProfile::Neon, ArchProfile::Sve2] {
        for elem in [ElemType::F32, ElemType::F64] {
            for (kind, streams) in kinds {
                let cfg = plan_tiling(arch, elem, kind);
                cfg.validate(streams)
                    .unwrap_or_else(|e| panic!("tiling invalid for {arch:?}/{elem:?}/{kind:?}: {e}"));
                assert!(cfg.l1_tile >= cfg.vec_lanes);
                assert!(cfg.l2_tile >= cfg.l1_tile);
                assert!(cfg.l3_tile >= cfg.l2_tile);
            }
            for nr_panels in [1usize, 2] {
                let g = plan_gemm_tiling(arch, elem, 512, 512, 512, nr_panels);
                g.validate()
                    .unwrap_or_else(|e| panic!("GEMM plan invalid for {arch:?}/{elem:?} panels={nr_panels}: {e}"));
                assert_eq!(g.mr, 4);
                assert!(g.live_vec_regs() <= 32);
            }
        }
    }

    // 5. C-MLIR Rule 6: scalable dim strictly trailing 1-D
    assert!(validate_vector_shape(&[4], 4, true).is_ok());
    assert!(validate_vector_shape(&[0], 16, false).is_err());
    assert_eq!(format_mlir_vec_type(&[], 16, false, "f32"), "vector<16xf32>");
    assert_eq!(format_mlir_vec_type(&[4], 4, true, "f32"), "vector<4x[4]xf32>");
    assert!(verify_vector_mlir_syntax("module {\n  func.func @bad() {\n    %x = arith.constant 0.0 : vector<[4]x16xf32>\n    return\n  }\n}\n").is_err());
}

#[test]
fn test_emit_all_kernels_and_local_mlir_verification() {
    let descs = vec![
        KernelDesc::Saxpy { name: "vuro_saxpy_f32".into(), elem: ElemType::F32 },
        KernelDesc::Stencil1D { name: "vuro_stencil1d_f32".into(), elem: ElemType::F32 },
        KernelDesc::Gemm { name: "vuro_gemm_f32".into(), elem: ElemType::F32, hint_m: 512, hint_k: 512, hint_n: 512 },
        KernelDesc::VectorDotSearch { name: "vuro_dot64_f32".into(), elem: ElemType::F32, dim: 64 },
        KernelDesc::SoaKineticEnergyReduce { name: "vuro_soa_ke_f64".into(), elem: ElemType::F64 },
    ];

    for arch in [ArchProfile::Avx512, ArchProfile::Neon, ArchProfile::Sve2] {
        let mut opts = VectorEmitOptions::for_arch(arch);
        opts.style = LoweringStyle::HybridLinalgAndVector;
        let mlir = emit_kernels_module_mlir(&descs, &opts);
        let rep = verify_vector_mlir_syntax(&mlir)
            .unwrap_or_else(|e| panic!("syntax check failed for {arch:?}: {e}\n{mlir}"));
        assert_eq!(rep.func_count, 7, "expected 5 vector + 2 linalg functions for {arch:?}");
        assert!(rep.linalg_ops >= 2, "expected linalg.generic + linalg.matmul ops");
        assert!(rep.vector_fma_ops >= 8, "expected vector.fma ops for {arch:?}");
        assert!(rep.vector_transfer_ops >= 8, "expected vector.transfer_read/write ops");
        assert!(rep.vector_reduction_ops >= 2, "expected vector.reduction <add> ops");
        assert!(rep.scf_for_ops >= 10, "expected tiled + peeled epilogue scf.for loops");
        assert!(mlir.contains("linalg.matmul"), "missing linalg.matmul");
        assert!(mlir.contains("linalg.generic"), "missing linalg.generic");
        if arch == ArchProfile::Sve2 {
            assert!(rep.vector_vscale_ops >= 4, "SVE2 must emit vector.vscale");
            assert!(mlir.contains("vector<[4]xf32>"), "SVE2 must emit scalable vector<[4]xf32>");
            assert!(mlir.contains("vector<[2]xf64>"), "SVE2 must emit scalable vector<[2]xf64>");
        }
        // Also exercise vector.load / vector.store mode explicitly
        let mut load_opts = VectorEmitOptions::for_arch(arch);
        load_opts.use_transfer_ops = false;
        let load_mlir = emit_kernel_mlir(&descs[0], &load_opts);
        verify_vector_mlir_syntax(&load_mlir).expect("vector.load/store SAXPY syntax valid");
        assert!(load_mlir.contains("vector.load") && load_mlir.contains("vector.store"));

        // Verify pass pipeline flags honor C-MLIR Rules 4 & 5
        let flags = mlir_opt_vector_flags(arch);
        let idx_l2l = flags.iter().position(|f| f == "--convert-linalg-to-loops").unwrap();
        let idx_v2s = flags.iter().position(|f| f.starts_with("--convert-vector-to-scf")).unwrap();
        let idx_v2l = flags.iter().position(|f| f.starts_with("--convert-vector-to-llvm")).unwrap();
        let idx_rec = flags.iter().position(|f| f == "--reconcile-unrealized-casts").unwrap();
        assert!(idx_l2l < idx_v2s && idx_v2s < idx_v2l && idx_v2l < idx_rec);
    }
}

#[test]
fn test_hir_fused_column_loop_vector_lowering() {
    for arch in [ArchProfile::Avx512, ArchProfile::Neon, ArchProfile::Sve2] {
        let opts = VectorEmitOptions::for_arch(arch);
        let (_hir, res) = compile_vuro_sources_to_vector_mlir(
            vec![("bench_simd.vuro".into(), VURO_SOA_DEMO_SRC.into())],
            &opts,
        )
        .unwrap_or_else(|e| panic!("VURO -> HIR -> vector MLIR failed for {arch:?}: {e}"));

        assert_eq!(res.kernels.len(), 2, "expected 2 fused SoA loops (ke_reduce + saxpy_table)");
        let ke = res.kernels.iter().find(|k| k.source_fn.contains("ke_reduce")).expect("ke_reduce kernel");
        let sx = res.kernels.iter().find(|k| k.source_fn.contains("saxpy_table")).expect("saxpy_table kernel");
        assert!(ke.has_predicate && ke.has_reduction);
        assert!(ke.fma_ops_emitted >= 2, "ke_reduce should fuse vy^2 + vx^2 and vz^2 into vector.fma");
        assert!(sx.has_update && !sx.has_reduction);
        assert!(sx.fma_ops_emitted >= 1, "saxpy_table should fuse alpha*x + y into vector.fma");

        let rep = verify_vector_mlir_syntax(&res.mlir)
            .unwrap_or_else(|e| panic!("HIR vector MLIR invalid for {arch:?}: {e}\n{}", res.mlir));
        assert!(rep.vector_fma_ops >= 3);
        assert!(rep.vector_reduction_ops >= 1);
    }
}

#[test]
fn test_mlir20_cross_isa_lowering_and_codegen() {
    let Ok(tc) = SimdToolchain::discover() else {
        eprintln!("[SKIP] mlir-opt-20 not present on host; cross-ISA lowering verified on sansha-249");
        return;
    };
    let dir = make_temp_dir("cross_isa").expect("temp dir");

    let descs = vec![
        KernelDesc::Saxpy { name: "vuro_saxpy_f32".into(), elem: ElemType::F32 },
        KernelDesc::VectorDotSearch { name: "vuro_dot64_f32".into(), elem: ElemType::F32, dim: 64 },
        KernelDesc::SoaKineticEnergyReduce { name: "vuro_soa_ke_f64".into(), elem: ElemType::F64 },
    ];

    // 1. ARM64 NEON full MLIR-20 -> LLVM IR -> AArch64 NEON assembly verification
    let neon_mlir = emit_kernels_module_mlir(&descs, &VectorEmitOptions::for_arch(ArchProfile::Neon));
    let neon_art = compile_mlir_to_artifacts(&tc, &neon_mlir, ArchProfile::Neon, &dir, "neon_suite", false)
        .expect("NEON mlir-opt-20 + clang-20 cross-codegen");
    let neon_dis = analyze_asm_text(&neon_art.asm_text);
    println!("[NEON Cross-ISA] fmla_v_count={} samples={:?}", neon_dis.neon_fmla_count, &neon_dis.sample_fma_lines[..neon_dis.sample_fma_lines.len().min(3)]);
    assert!(neon_dis.neon_fmla_count >= 3, "expected NEON `fmla v*` instructions in AArch64 asm");

    // 2. ARMv9 SVE2 full MLIR-20 -> LLVM IR -> AArch64 SVE2 scalable assembly verification
    let sve_mlir = emit_kernels_module_mlir(&descs, &VectorEmitOptions::for_arch(ArchProfile::Sve2));
    let sve_art = compile_mlir_to_artifacts(&tc, &sve_mlir, ArchProfile::Sve2, &dir, "sve2_suite", false)
        .expect("SVE2 mlir-opt-20 + clang-20 cross-codegen");
    let sve_dis = analyze_asm_text(&sve_art.asm_text);
    println!(
        "[SVE2 Cross-ISA] fmla_z_count={} vscale_cnt_insts={} samples={:?}",
        sve_dis.sve_fmla_count, sve_dis.sve_vscale_count, &sve_dis.sample_fma_lines[..sve_dis.sample_fma_lines.len().min(3)]
    );
    assert!(sve_dis.sve_fmla_count >= 2, "expected SVE2 `fmla z*` instructions in AArch64 SVE2 asm");
    assert!(sve_dis.sve_vscale_count >= 1, "expected SVE2 `cntw`/`cntd` vscale instructions");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_sansha249_avx512_disasm_mca_and_native_gflops() {
    let Ok(tc) = SimdToolchain::discover() else {
        eprintln!("[SKIP] mlir-opt-20 not present on host; native AVX-512 bench runs on sansha-249");
        return;
    };
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        eprintln!("[SKIP] native AVX-512 execution requires x86_64 Linux (sansha-249)");
        return;
    }

    let dir = make_temp_dir("avx512_e2e").expect("temp dir");

    // 1. Emit full AVX-512 explicit + linalg kernel suite (including strict 4x16 AND dual-panel 4x32 GEMM)
    let mut opts_hybrid = VectorEmitOptions::for_arch(ArchProfile::Avx512);
    opts_hybrid.style = LoweringStyle::HybridLinalgAndVector;
    let main_descs = vec![
        KernelDesc::Saxpy { name: "vuro_saxpy_f32".into(), elem: ElemType::F32 },
        KernelDesc::Stencil1D { name: "vuro_stencil1d_f32".into(), elem: ElemType::F32 },
        KernelDesc::Gemm { name: "vuro_gemm_f32".into(), elem: ElemType::F32, hint_m: 512, hint_k: 512, hint_n: 512 },
        KernelDesc::VectorDotSearch { name: "vuro_dot64_f32".into(), elem: ElemType::F32, dim: 64 },
        KernelDesc::SoaKineticEnergyReduce { name: "vuro_soa_ke_f64".into(), elem: ElemType::F64 },
    ];
    let main_mlir = emit_kernels_module_mlir(&main_descs, &opts_hybrid);
    let main_art = compile_mlir_to_artifacts(&tc, &main_mlir, ArchProfile::Avx512, &dir, "avx512_kernels", true)
        .expect("compile AVX-512 main MLIR kernels");

    // Strict single-panel 4x16 register micro-tile GEMM
    let mut opts_4x16 = VectorEmitOptions::for_arch(ArchProfile::Avx512);
    opts_4x16.gemm_nr_panels = 1;
    let gemm_4x16_mlir = emit_kernel_mlir(
        &KernelDesc::Gemm { name: "vuro_gemm_4x16_f32".into(), elem: ElemType::F32, hint_m: 512, hint_k: 512, hint_n: 512 },
        &opts_4x16,
    );
    let gemm_4x16_art = compile_mlir_to_artifacts(&tc, &gemm_4x16_mlir, ArchProfile::Avx512, &dir, "avx512_gemm4x16", false)
        .expect("compile AVX-512 4x16 GEMM");

    // Real VURO source -> HIR -> vector MLIR -> native AVX-512 object
    let (_hir, hir_res) = compile_vuro_sources_to_vector_mlir(
        vec![("bench_simd.vuro".into(), VURO_SOA_DEMO_SRC.into())],
        &VectorEmitOptions::for_arch(ArchProfile::Avx512),
    )
    .expect("VURO source -> HIR -> vector MLIR");
    let hir_art = compile_mlir_to_artifacts(&tc, &hir_res.mlir, ArchProfile::Avx512, &dir, "avx512_hir_soa", false)
        .expect("compile HIR-lowered AVX-512 SoA kernels");
    let hir_ke_sym = &hir_res.kernels.iter().find(|k| k.source_fn.contains("ke_reduce")).unwrap().symbol;
    let hir_saxpy_sym = &hir_res.kernels.iter().find(|k| k.source_fn.contains("saxpy_table")).unwrap().symbol;

    // 2. Verify AVX-512 `vfmadd213ps` / `vfmadd231ps` / `vfmadd213pd` / `vfmadd231pd` `zmm` in `objdump -d`
    let main_obj = main_art.obj_path.as_ref().expect("main .o");
    let g416_obj = gemm_4x16_art.obj_path.as_ref().expect("4x16 .o");
    let hir_obj = hir_art.obj_path.as_ref().expect("hir .o");
    assert!(main_art.shared_lib_path.as_ref().map(|p| p.is_file()).unwrap_or(false), "expected libavx512_kernels.so");

    let main_dis = analyze_disassembly(&tc, main_obj).expect("objdump main kernels");
    let g416_dis = analyze_disassembly(&tc, g416_obj).expect("objdump 4x16 GEMM");
    let hir_dis = analyze_disassembly(&tc, hir_obj).expect("objdump HIR SoA kernels");
    println!(
        "[AVX-512 Disasm] main: vfmadd_ps_zmm={} vfmadd_pd_zmm={} total_vfmadd_zmm={} total_zmm={}",
        main_dis.vfmadd_ps_zmm, main_dis.vfmadd_pd_zmm, main_dis.total_vfmadd_zmm, main_dis.total_zmm_insts
    );
    println!(
        "[AVX-512 Disasm] gemm_4x16: vfmadd_ps_zmm={} total_zmm={} | hir_soa: vfmadd_ps_zmm={} vfmadd_pd_zmm={} total_zmm={}",
        g416_dis.vfmadd_ps_zmm, g416_dis.total_zmm_insts, hir_dis.vfmadd_ps_zmm, hir_dis.vfmadd_pd_zmm, hir_dis.total_zmm_insts
    );
    for s in main_dis.sample_fma_lines.iter().take(4) {
        println!("  sample: {s}");
    }
    assert!(main_dis.vfmadd_ps_zmm >= 16, "expected >= 16 f32 AVX-512 zmm FMA instructions");
    assert!(main_dis.vfmadd_pd_zmm >= 4, "expected >= 4 f64 AVX-512 zmm FMA instructions");
    assert!(g416_dis.vfmadd_ps_zmm >= 4, "expected >= 4 f32 zmm FMA instructions in 4x16 GEMM");
    assert!(hir_dis.total_vfmadd_zmm >= 2, "expected AVX-512 zmm FMA instructions in HIR-lowered VURO SoA kernels");

    // 3. Static microarchitectural verification via `llvm-mca -mcpu=znver5` (or znver4 fallback)
    for (label, asm, sym) in [
        ("saxpy_f32", &main_art.asm_text, "vuro_saxpy_f32"),
        ("gemm_4x32_f32", &main_art.asm_text, "vuro_gemm_f32"),
        ("gemm_4x16_f32", &gemm_4x16_art.asm_text, "vuro_gemm_4x16_f32"),
        ("dot64_f32", &main_art.asm_text, "vuro_dot64_f32"),
        ("soa_ke_f64", &main_art.asm_text, "vuro_soa_ke_f64"),
        ("hir_ke_f64", &hir_art.asm_text, hir_ke_sym.as_str()),
    ] {
        let mca = run_llvm_mca(&tc, asm, sym, "znver5")
            .unwrap_or_else(|e| panic!("llvm-mca failed for {label} ({sym}): {e}"));
        println!(
            "[llvm-mca {label}] cpu={} hot_loop={} fmas_in_block={} IPC={:.2} uOps/cyc={:.2}/{} BlockRThroughput={:.2}",
            mca.mcpu, mca.analyzed_hot_loop, mca.fma_insts_in_region,
            mca.ipc, mca.uops_per_cycle, mca.dispatch_width, mca.block_rthroughput
        );
        assert!(mca.fma_insts_in_region >= 1, "{label}: expected FMA instructions in analyzed loop");
        assert!(mca.ipc >= 0.8, "{label}: unexpectedly low llvm-mca IPC {:.2}", mca.ipc);
    }

    // 4. Native execution correctness (incl. unaligned/prime epilogues) + single-core GFLOP/s benchmark
    let harness_c = build_native_bench_c(hir_ke_sym, hir_saxpy_sym);
    let stdout = build_and_run_c_harness(
        &tc,
        &[main_obj.as_path(), g416_obj.as_path(), hir_obj.as_path()],
        &harness_c,
        &dir,
        "vuro_gpu002_bench",
    )
    .expect("native AVX-512 correctness & GFLOP/s benchmark failed");
    println!("{stdout}");
    assert!(stdout.contains("ALL_KERNELS_VERIFIED_OK"), "harness did not report ALL_KERNELS_VERIFIED_OK");

    let _ = fs::remove_dir_all(&dir);
}

fn build_native_bench_c(hir_ke_sym: &str, hir_saxpy_sym: &str) -> String {
    format!(
        r#"#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern void vuro_saxpy_f32(int64_t n, float alpha, const float* x, float* y);
extern void vuro_saxpy_f32_linalg(int64_t n, float alpha, const float* x, float* y);
extern void vuro_stencil1d_f32(int64_t n, float w0, float w1, float w2, const float* in_p, float* out_p);
extern void vuro_gemm_f32(int64_t m, int64_t k, int64_t n, const float* a, const float* b, float* c);
extern void vuro_gemm_f32_linalg(int64_t m, int64_t k, int64_t n, const float* a, const float* b, float* c);
extern void vuro_gemm_4x16_f32(int64_t m, int64_t k, int64_t n, const float* a, const float* b, float* c);
extern void vuro_dot64_f32(int64_t num, const float* q, const float* db, float* scores);
extern double vuro_soa_ke_f64(int64_t n, const uint8_t* act, const double* m, const double* vx, const double* vy, const double* vz);
extern double {hir_ke_sym}(int64_t n, const uint8_t* act, const double* m, const double* vx, const double* vy, const double* vz);
extern void {hir_saxpy_sym}(int64_t n, const float* x, float* y, float alpha);

static double now_sec(void) {{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}}

static void* alloc64(size_t bytes) {{
    size_t sz = ((bytes + 63u) / 64u) * 64u;
    if (sz == 0) sz = 64;
    void* p = aligned_alloc(64, sz);
    if (!p) {{ fprintf(stderr, "OOM\n"); exit(1); }}
    return p;
}}

static double rel_l2_f32(const float* got, const float* ref, int64_t n) {{
    double num = 0.0, den = 0.0;
    for (int64_t i = 0; i < n; i++) {{
        double d = (double)got[i] - (double)ref[i];
        num += d * d;
        den += (double)ref[i] * (double)ref[i];
    }}
    return sqrt(num) / (sqrt(den) + 1e-30);
}}

int main(void) {{
    // 1. SAXPY correctness on odd/unaligned N = 100003 (tests peeled scalar epilogue!)
    {{
        const int64_t N = 100003;
        float alpha = 2.375f;
        float* x = alloc64((size_t)N * sizeof(float));
        float* y1 = alloc64((size_t)N * sizeof(float));
        float* y2 = alloc64((size_t)N * sizeof(float));
        float* y3 = alloc64((size_t)N * sizeof(float));
        float* ref = alloc64((size_t)N * sizeof(float));
        for (int64_t i = 0; i < N; i++) {{
            x[i] = sinf((float)(i % 997) * 0.01f);
            float yi = cosf((float)(i % 733) * 0.02f);
            y1[i] = y2[i] = y3[i] = ref[i] = yi;
            ref[i] = fmaf(alpha, x[i], ref[i]);
        }}
        vuro_saxpy_f32(N, alpha, x, y1);
        vuro_saxpy_f32_linalg(N, alpha, x, y2);
        {hir_saxpy_sym}(N, x, y3, alpha);
        double e1 = rel_l2_f32(y1, ref, N), e2 = rel_l2_f32(y2, ref, N), e3 = rel_l2_f32(y3, ref, N);
        printf("[VERIFY saxpy_odd N=%lld] vec_l2=%.3e linalg_l2=%.3e hir_l2=%.3e\n", (long long)N, e1, e2, e3);
        if (e1 > 1e-5 || e2 > 1e-5 || e3 > 1e-5) return 2;
        free(x); free(y1); free(y2); free(y3); free(ref);
    }}

    // 2. 1D Stencil correctness on odd N = 65539
    {{
        const int64_t N = 65539;
        float w0 = 0.25f, w1 = 0.5f, w2 = 0.25f;
        float* inp = alloc64((size_t)N * sizeof(float));
        float* out = alloc64((size_t)N * sizeof(float));
        float* ref = alloc64((size_t)N * sizeof(float));
        for (int64_t i = 0; i < N; i++) {{ inp[i] = (float)((i * 17) % 251) * 0.125f; out[i] = ref[i] = 0.0f; }}
        for (int64_t i = 1; i < N - 1; i++) ref[i] = w0 * inp[i - 1] + w1 * inp[i] + w2 * inp[i + 1];
        vuro_stencil1d_f32(N, w0, w1, w2, inp, out);
        double err = rel_l2_f32(out, ref, N);
        printf("[VERIFY stencil1d_odd N=%lld] l2=%.3e\n", (long long)N, err);
        if (err > 1e-5) return 3;
        free(inp); free(out); free(ref);
    }}

    // 3. GEMM correctness on prime dimensions 131 x 97 x 149 (stresses M & N peeled epilogues!)
    {{
        const int64_t M = 131, K = 97, N = 149;
        float* A = alloc64((size_t)(M * K) * sizeof(float));
        float* B = alloc64((size_t)(K * N) * sizeof(float));
        float* C1 = alloc64((size_t)(M * N) * sizeof(float));
        float* C2 = alloc64((size_t)(M * N) * sizeof(float));
        float* C3 = alloc64((size_t)(M * N) * sizeof(float));
        float* Ref = alloc64((size_t)(M * N) * sizeof(float));
        for (int64_t i = 0; i < M * K; i++) A[i] = (float)(((i * 31) % 67) - 33) * 0.03125f;
        for (int64_t i = 0; i < K * N; i++) B[i] = (float)(((i * 19) % 59) - 29) * 0.03125f;
        memset(C1, 0, (size_t)(M * N) * sizeof(float));
        memset(C2, 0, (size_t)(M * N) * sizeof(float));
        memset(C3, 0, (size_t)(M * N) * sizeof(float));
        memset(Ref, 0, (size_t)(M * N) * sizeof(float));
        for (int64_t i = 0; i < M; i++)
            for (int64_t k = 0; k < K; k++)
                for (int64_t j = 0; j < N; j++)
                    Ref[i * N + j] += A[i * K + k] * B[k * N + j];
        vuro_gemm_f32(M, K, N, A, B, C1);
        vuro_gemm_4x16_f32(M, K, N, A, B, C2);
        vuro_gemm_f32_linalg(M, K, N, A, B, C3);
        double e1 = rel_l2_f32(C1, Ref, M * N), e2 = rel_l2_f32(C2, Ref, M * N), e3 = rel_l2_f32(C3, Ref, M * N);
        printf("[VERIFY gemm_prime 131x97x149] vec4x32_l2=%.3e vec4x16_l2=%.3e linalg_l2=%.3e\n", e1, e2, e3);
        if (e1 > 1e-5 || e2 > 1e-5 || e3 > 1e-5) return 4;
        free(A); free(B); free(C1); free(C2); free(C3); free(Ref);
    }}

    // 4. 64-dim Vector Dot Search correctness (odd N = 4099) + GFLOP/s benchmark (N = 65536)
    {{
        const int64_t N = 65536, D = 64;
        float* q = alloc64((size_t)D * sizeof(float));
        float* db = alloc64((size_t)(N * D) * sizeof(float));
        float* sc = alloc64((size_t)N * sizeof(float));
        float* ref = alloc64((size_t)N * sizeof(float));
        for (int64_t d = 0; d < D; d++) q[d] = (float)(d + 1) * 0.015625f;
        for (int64_t i = 0; i < N * D; i++) db[i] = (float)(((i * 13) % 97) - 48) * 0.03125f;
        for (int64_t i = 0; i < 4099; i++) {{
            float acc = 0.0f;
            for (int64_t d = 0; d < D; d++) acc += q[d] * db[i * D + d];
            ref[i] = acc;
        }}
        vuro_dot64_f32(4099, q, db, sc);
        double err = rel_l2_f32(sc, ref, 4099);
        if (err > 1e-5) {{ fprintf(stderr, "dot64 err %.3e\n", err); return 5; }}
        vuro_dot64_f32(N, q, db, sc); // warmup
        const int iters = 40;
        double t0 = now_sec();
        for (int r = 0; r < iters; r++) vuro_dot64_f32(N, q, db, sc);
        double dt = (now_sec() - t0) / iters;
        double gflops = (2.0 * (double)N * (double)D) / (dt * 1e9);
        printf("[BENCH dot64_f32 N=%lld D=64] l2=%.3e time_ms=%.4f GFLOP/s=%.2f\n", (long long)N, err, dt * 1e3, gflops);
        free(q); free(db); free(sc); free(ref);
    }}

    // 5. SoA f64 8-wide masked kinetic energy reduction (explicit + HIR-compiled VURO source!)
    {{
        const int64_t N = 1000007;
        uint8_t* act = alloc64((size_t)N);
        double* m = alloc64((size_t)N * sizeof(double));
        double* vx = alloc64((size_t)N * sizeof(double));
        double* vy = alloc64((size_t)N * sizeof(double));
        double* vz = alloc64((size_t)N * sizeof(double));
        double ref = 0.0;
        for (int64_t i = 0; i < N; i++) {{
            act[i] = (uint8_t)((i % 5) != 0);
            m[i] = 1.0 + (double)(i % 17) * 0.125;
            vx[i] = ((double)((i * 7) % 101) - 50.0) * 0.05;
            vy[i] = ((double)((i * 11) % 89) - 44.0) * 0.05;
            vz[i] = ((double)((i * 13) % 79) - 39.0) * 0.05;
            if (act[i]) ref += 0.5 * m[i] * (vx[i]*vx[i] + vy[i]*vy[i] + vz[i]*vz[i]);
        }}
        double got_exp = vuro_soa_ke_f64(N, act, m, vx, vy, vz);
        double got_hir = {hir_ke_sym}(N, act, m, vx, vy, vz);
        double err_exp = fabs(got_exp - ref) / (fabs(ref) + 1e-30);
        double err_hir = fabs(got_hir - ref) / (fabs(ref) + 1e-30);
        if (err_exp > 1e-11 || err_hir > 1e-11) {{
            fprintf(stderr, "soa_ke err exp=%.3e hir=%.3e\n", err_exp, err_hir);
            return 6;
        }}
        const int iters = 30;
        double t0 = now_sec();
        volatile double sink = 0.0;
        for (int r = 0; r < iters; r++) sink += vuro_soa_ke_f64(N, act, m, vx, vy, vz);
        double dt_exp = (now_sec() - t0) / iters;
        double t1 = now_sec();
        for (int r = 0; r < iters; r++) sink += {hir_ke_sym}(N, act, m, vx, vy, vz);
        double dt_hir = (now_sec() - t1) / iters;
        (void)sink;
        double gf_exp = (7.0 * (double)N) / (dt_exp * 1e9);
        double gf_hir = (7.0 * (double)N) / (dt_hir * 1e9);
        printf("[BENCH soa_ke_f64 N=%lld] exp_rel=%.3e exp_ms=%.4f exp_GFLOP/s=%.2f | hir_rel=%.3e hir_ms=%.4f hir_GFLOP/s=%.2f\n",
               (long long)N, err_exp, dt_exp * 1e3, gf_exp, err_hir, dt_hir * 1e3, gf_hir);
        free(act); free(m); free(vx); free(vy); free(vz);
    }}

    // 6. SAXPY L1/L2/L3 streaming GFLOP/s benchmark (N = 262144 in L2/L3 + 1048576)
    {{
        const int64_t N = 262144;
        float* x = alloc64((size_t)N * sizeof(float));
        float* y = alloc64((size_t)N * sizeof(float));
        for (int64_t i = 0; i < N; i++) {{ x[i] = 1.0f; y[i] = 0.5f; }}
        vuro_saxpy_f32(N, 1.0001f, x, y);
        const int iters = 200;
        double t0 = now_sec();
        for (int r = 0; r < iters; r++) vuro_saxpy_f32(N, 1.0001f, x, y);
        double dt = (now_sec() - t0) / iters;
        double gflops = (2.0 * (double)N) / (dt * 1e9);
        printf("[BENCH saxpy_f32 N=%lld] time_ms=%.4f GFLOP/s=%.2f\n", (long long)N, dt * 1e3, gflops);
        free(x); free(y);
    }}

    // 7. GEMM 512x512x512 single-core GFLOP/s benchmark (4x32 dual-panel, 4x16 strict, linalg.matmul)
    {{
        const int64_t M = 512, K = 512, N = 512;
        float* A = alloc64((size_t)(M * K) * sizeof(float));
        float* B = alloc64((size_t)(K * N) * sizeof(float));
        float* C = alloc64((size_t)(M * N) * sizeof(float));
        for (int64_t i = 0; i < M * K; i++) A[i] = (float)((i % 31) - 15) * 0.03125f;
        for (int64_t i = 0; i < K * N; i++) B[i] = (float)((i % 29) - 14) * 0.03125f;
        memset(C, 0, (size_t)(M * N) * sizeof(float));
        vuro_gemm_f32(M, K, N, A, B, C); // warmup
        const int iters = 10;
        double flops = 2.0 * (double)M * (double)K * (double)N;

        double t0 = now_sec();
        for (int r = 0; r < iters; r++) vuro_gemm_f32(M, K, N, A, B, C);
        double dt32 = (now_sec() - t0) / iters;

        double t1 = now_sec();
        for (int r = 0; r < iters; r++) vuro_gemm_4x16_f32(M, K, N, A, B, C);
        double dt16 = (now_sec() - t1) / iters;

        double t2 = now_sec();
        for (int r = 0; r < iters; r++) vuro_gemm_f32_linalg(M, K, N, A, B, C);
        double dt_lin = (now_sec() - t2) / iters;

        printf("[BENCH gemm_512x512x512] vec4x32=%.2f GFLOP/s (%.3fms) | vec4x16=%.2f GFLOP/s (%.3fms) | linalg.matmul=%.2f GFLOP/s (%.3fms)\n",
               flops / (dt32 * 1e9), dt32 * 1e3,
               flops / (dt16 * 1e9), dt16 * 1e3,
               flops / (dt_lin * 1e9), dt_lin * 1e3);
        free(A); free(B); free(C);
    }}

    printf("ALL_KERNELS_VERIFIED_OK\n");
    return 0;
}}
"#
    )
}
