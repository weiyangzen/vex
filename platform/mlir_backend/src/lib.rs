//! VURO Decoupled Typed Textual MLIR 20.1.2 Backend & Parallel Compilation Driver (`vuro-mlir-backend`).
//!
//! Bridges `vuro-frontend` -> `vuro-hir` -> typed textual MLIR 20.1.2 (`func`, `arith`, `scf`,
//! `memref`, `cf`, `llvm`, `gpu`) -> external `mlir-opt-20` / `mlir-translate-20` / `clang-20` / `lld-20`
//! linking against `libvuro_runtime_mem.a` and `libvuro_pal.a`.

pub mod driver;
pub mod emit_gpu;
pub mod emit_mlir;
pub mod types;
pub mod verify_mlir;

pub use driver::{
    compile_workspace_parallel, mlir_opt_flags, partition_hir_into_shards, verify_mlir_with_opt,
    BuildReport, DriverConfig, RuntimeLibs, Toolchain,
};
pub use emit_gpu::emit_gpu_mlir;
pub use emit_mlir::{emit_mlir, emit_mlir_shard, emit_mlir_with_options, EmitOptions};
pub use types::{mangle_fn_name, mangle_qualified_name, BuildMode, OutputKind, TargetConfig, TargetOs};
pub use verify_mlir::{verify_mlir_syntax, verify_no_unrealized_casts, VerifyReport};

use vuro_frontend::{compile_workspace, CompileConfig};
use vuro_hir::{compile_to_hir_with_config, HirConfig, HirProgram};

/// Convenience helper: compiles VURO source `(path, content)` modules through frontend + HIR
/// and returns `(HirProgram, textual_cpu_mlir)`.
pub fn compile_sources_to_mlir(
    sources: Vec<(String, String)>,
    opts: &EmitOptions,
) -> Result<(HirProgram, String), String> {
    let fe = compile_workspace(sources, &CompileConfig::default());
    if fe.has_errors() {
        return Err(fe.diagnostics_json());
    }
    let hir = compile_to_hir_with_config(&fe.program, &HirConfig::default());
    let mlir = emit_mlir_with_options(&hir, opts);
    Ok((hir, mlir))
}
