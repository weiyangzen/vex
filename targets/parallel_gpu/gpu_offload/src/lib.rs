//! VURO Unified Heterogeneous GPU Offload Backend (`vuro-gpu-offload`).
//!
//! Lowers `effect(pure)` `GpuOffloadEligible` kernels from `vuro_frontend` -> `vuro_hir`
//! into a single target-neutral GPU IR and MLIR 20.1.2 `gpu.module`, then emits:
//! - **NVIDIA CUDA NVVM/PTX (`sm_86`)** via `mlir-opt-20` + `mlir-translate-20` + `llc-20`
//! - **Vulkan SPIR-V (`.spv`, `0x07230203`)** via `mlir-opt-20 --convert-gpu-to-spirv` and standalone pure-Rust builder
//! - **Apple Metal Shading Language (`.metal`)** compute shaders
//! - **Windows DirectX 12 HLSL (`.hlsl`)** `[numthreads(256, 1, 1)]` compute shaders
//! - **NVIDIA CUDA C (`.cu`)** compute kernels

pub mod kernel_ir;
pub mod mlir_gpu;
pub mod shader_emit;

pub use kernel_ir::{
    extract_gpu_module, BufferAccess, GpuBlock, GpuBufferParam, GpuExpr, GpuKernelIr, GpuModuleIr,
    GpuScalarParam, GpuScalarType, GpuStmt, RejectedGpuLoop,
};
pub use mlir_gpu::{
    emit_dual_target_gpu_mlir, emit_gpu_launch_mlir, GpuToolchain, NvvmPtxArtifact,
    SpirvMlirArtifact,
};
pub use shader_emit::{
    emit_cuda_source, emit_dx12_hlsl, emit_metal_msl, emit_spirv_binary, validate_spirv_binary,
    SpirvHeader, SPIRV_MAGIC, SPIRV_VERSION_1_3,
};

use vuro_frontend::{compile_workspace, CompileConfig};
use vuro_hir::{compile_to_hir_with_config, HirConfig, HirProgram};
use vuro_mlir_backend::emit_gpu_mlir;

/// Complete multi-target GPU compilation output generated from a single VURO source module.
#[derive(Debug, Clone)]
pub struct GpuCompileBundle {
    pub module_ir: GpuModuleIr,
    pub platform_gpu_mlir: String,
    pub dual_target_mlir: String,
    pub launch_mlir: String,
    pub spirv_binaries: Vec<(String, Vec<u8>)>,
    pub metal_msl: String,
    pub dx12_hlsl: String,
    pub cuda_src: String,
}

/// Compiles VURO source code through `vuro-frontend` -> `vuro-hir` -> `vuro-gpu-offload`
/// and produces all unified cross-OS GPU artifacts (MLIR GPU, SPIR-V, Metal MSL, DX12 HLSL, CUDA).
pub fn compile_vuro_source_to_gpu_bundle(
    filename: &str,
    source: &str,
) -> Result<(HirProgram, GpuCompileBundle), String> {
    let fe = compile_workspace(
        vec![(filename.to_string(), source.to_string())],
        &CompileConfig::default(),
    );
    if fe.has_errors() {
        return Err(fe.diagnostics_json());
    }
    let hir = compile_to_hir_with_config(&fe.program, &HirConfig::default());
    let bundle = compile_hir_to_gpu_bundle(&hir);
    Ok((hir, bundle))
}

/// Lowers an already-compiled `HirProgram` into all unified cross-OS GPU target artifacts.
pub fn compile_hir_to_gpu_bundle(hir: &HirProgram) -> GpuCompileBundle {
    let module_ir = extract_gpu_module(hir);
    let platform_gpu_mlir = emit_gpu_mlir(hir);
    let dual_target_mlir = emit_dual_target_gpu_mlir(&module_ir);
    let launch_mlir = emit_gpu_launch_mlir(&module_ir);
    let spirv_binaries = module_ir
        .kernels
        .iter()
        .map(|k| (k.symbol.clone(), emit_spirv_binary(k)))
        .collect();
    let metal_msl = emit_metal_msl(&module_ir);
    let dx12_hlsl = emit_dx12_hlsl(&module_ir);
    let cuda_src = emit_cuda_source(&module_ir);
    GpuCompileBundle {
        module_ir,
        platform_gpu_mlir,
        dual_target_mlir,
        launch_mlir,
        spirv_binaries,
        metal_msl,
        dx12_hlsl,
        cuda_src,
    }
}
