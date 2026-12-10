//! VURO MLIR `linalg` / `vector` Auto-Tiling & AVX-512 / NEON / SVE2 SIMD Micro-Kernel Lowering
//! (`vuro-simd-tiling`, blueprint item `GPU-002`, canon `C-MLIR`).
//!
//! Provides:
//! - [`tiling`]: Cache-aware L1d / L2 / L3 tile & register micro-tile planner for Zen 5 AVX-512
//!   (48 KiB L1d, 1 MiB L2, 192 MiB L3, 512-bit ZMM -> `4x16`), ARM64 NEON (`4x4`), and ARMv9
//!   SVE2 scalable (`vscale` -> `4x[4]`).
//! - [`emit_vector_mlir`]: Textual MLIR 20.1.2 emitter producing upstream `linalg.matmul`,
//!   `linalg.generic`, `vector.load` / `vector.transfer_read`, `vector.fma`,
//!   `vector.store` / `vector.transfer_write`, `vector.reduction <add>`, and peeled scalar
//!   epilogues from both `vuro_hir::HirProgram` and explicit [`KernelDesc`] specs.
//! - [`pipeline`]: Monotonic `mlir-opt-20` -> `mlir-translate-20` -> `clang-20` driver with
//!   `llvm-objdump` SIMD instruction verification and `llvm-mca` static IPC analysis.

pub mod emit_vector_mlir;
pub mod pipeline;
pub mod tiling;

pub use emit_vector_mlir::{
    emit_hir_vector_mlir, emit_kernel_mlir, emit_kernels_module_mlir, EmittedKernelInfo,
    HirVectorEmitResult, KernelDesc, LoweringStyle, VectorEmitOptions,
};
pub use pipeline::{
    analyze_asm_text, analyze_disassembly, build_and_run_c_harness, compile_mlir_to_artifacts,
    make_temp_dir, mlir_opt_vector_flags, run_llvm_mca, verify_lowered_mlir_clean,
    verify_vector_mlir_syntax, CompileArtifacts, DisasmReport, McaReport, SimdToolchain,
    VectorVerifyReport,
};
pub use tiling::{
    format_mlir_vec_type, plan_gemm_tiling, plan_tiling, validate_vector_shape, ArchProfile,
    CacheSpec, ElemType, GemmTilePlan, KernelKind, TileConfig,
};

use vuro_frontend::{compile_workspace, CompileConfig};
use vuro_hir::{compile_to_hir_with_config, HirConfig, HirProgram};

/// End-to-end helper: compiles VURO source modules through `vuro-frontend` -> `vuro-hir` ->
/// `vuro-simd-tiling` and returns `(HirProgram, HirVectorEmitResult)`.
pub fn compile_vuro_sources_to_vector_mlir(
    sources: Vec<(String, String)>,
    opts: &VectorEmitOptions,
) -> Result<(HirProgram, HirVectorEmitResult), String> {
    let fe = compile_workspace(sources, &CompileConfig::default());
    if fe.has_errors() {
        return Err(fe.diagnostics_json());
    }
    let hir = compile_to_hir_with_config(&fe.program, &HirConfig::default());
    let emitted = emit_hir_vector_mlir(&hir, opts)?;
    Ok((hir, emitted))
}
