use std::path::Path;

use vuro_gpu_offload::{
    compile_vuro_source_to_gpu_bundle, validate_spirv_binary, GpuToolchain, SPIRV_MAGIC,
    SPIRV_VERSION_1_3,
};

const SAXPY_VX: &str = include_str!("../examples/saxpy_kernel.vuro");

#[test]
fn extracts_pure_kernels_and_rejects_impure_io() {
    let (_hir, bundle) =
        compile_vuro_source_to_gpu_bundle("saxpy_kernel.vuro", SAXPY_VX).expect("compile saxpy_kernel.vuro");

    assert_eq!(
        bundle.module_ir.kernels.len(),
        2,
        "expected 2 pure GPU kernels (saxpy + deforestation-fused masked update+sum), got {:?}",
        bundle.module_ir.kernels.iter().map(|k| &k.symbol).collect::<Vec<_>>()
    );
    assert!(
        bundle.module_ir.kernels[1].reduction_kind.is_some(),
        "second kernel must fuse masked update + sum reduction"
    );
    assert_eq!(
        bundle.module_ir.rejected.len(),
        1,
        "expected 1 rejected impure effect(io) loop"
    );
    assert!(
        bundle.module_ir.rejected[0].source_fn.contains("impure_update_rejected"),
        "wrong rejected fn: {:?}",
        bundle.module_ir.rejected[0]
    );

    let saxpy = &bundle.module_ir.kernels[0];
    assert!(saxpy.symbol.contains("saxpy_kernel"));
    assert_eq!(saxpy.block_size, 256);
    assert_eq!(saxpy.buffers.len(), 3, "expected a, b, out column buffers");
    assert_eq!(saxpy.scalars.len(), 1, "expected alpha scalar param");
}

#[test]
fn emits_valid_mlir_gpu_and_launch_ir() {
    let (_hir, bundle) =
        compile_vuro_source_to_gpu_bundle("saxpy_kernel.vuro", SAXPY_VX).expect("compile saxpy_kernel.vuro");

    // Cross-check platform emitter output as well.
    assert!(bundle.platform_gpu_mlir.contains("gpu.module @vuro_gpu_kernels"));
    assert!(bundle.platform_gpu_mlir.contains("gpu.func @"));

    // Dual-target GPU MLIR with SPIR-V target env + entry point ABI.
    assert!(bundle.dual_target_mlir.contains("gpu.container_module"));
    assert!(bundle.dual_target_mlir.contains("spirv.target_env = #spirv.target_env<"));
    assert!(bundle.dual_target_mlir.contains("SPV_KHR_storage_buffer_storage_class"));
    assert!(bundle.dual_target_mlir.contains("spirv.entry_point_abi"));
    assert!(bundle.dual_target_mlir.contains("workgroup_size = [256, 1, 1]"));
    assert!(bundle.dual_target_mlir.contains("gpu.block_id x"));
    assert!(bundle.dual_target_mlir.contains("arith.mulf"));
    assert!(bundle.dual_target_mlir.contains("arith.addf"));
    assert!(bundle.dual_target_mlir.contains("memref.store"));

    // Explicit gpu.launch IR for --gpu-kernel-outlining.
    assert!(bundle.launch_mlir.contains("gpu.launch blocks("));
    assert!(bundle.launch_mlir.contains("gpu.terminator"));
}

#[test]
fn emits_cross_os_shaders_spirv_metal_hlsl_cuda() {
    let (_hir, bundle) =
        compile_vuro_source_to_gpu_bundle("saxpy_kernel.vuro", SAXPY_VX).expect("compile saxpy_kernel.vuro");

    // 1. Standalone SPIR-V 1.3 binaries (magic 0x07230203 + structural framing).
    assert_eq!(bundle.spirv_binaries.len(), 2);
    for (sym, bytes) in &bundle.spirv_binaries {
        let hdr = validate_spirv_binary(bytes)
            .unwrap_or_else(|e| panic!("SPIR-V validation failed for {sym}: {e}"));
        assert_eq!(hdr.magic, SPIRV_MAGIC);
        assert_eq!(hdr.version, SPIRV_VERSION_1_3);
        assert!(hdr.bound > 10, "SPIR-V bound too small: {}", hdr.bound);
        assert!(hdr.instruction_count >= 25, "SPIR-V too few instructions: {}", hdr.instruction_count);
    }

    // 2. Apple Metal Shading Language (.metal).
    assert!(bundle.metal_msl.contains("#include <metal_stdlib>"));
    assert!(bundle.metal_msl.contains("using namespace metal;"));
    assert!(bundle.metal_msl.contains("kernel void "));
    assert!(bundle.metal_msl.contains("[[buffer(0)]]"));
    assert!(bundle.metal_msl.contains("[[thread_position_in_grid]]"));

    // 3. Windows DirectX 12 HLSL (.hlsl).
    assert!(bundle.dx12_hlsl.contains("[numthreads(256, 1, 1)]"));
    assert!(bundle.dx12_hlsl.contains("SV_DispatchThreadID"));
    assert!(bundle.dx12_hlsl.contains("StructuredBuffer<float>"));
    assert!(bundle.dx12_hlsl.contains("RWStructuredBuffer<float>"));
    assert!(bundle.dx12_hlsl.contains("cbuffer VuroParams_0 : register(b0)"));

    // 4. NVIDIA CUDA C (.cu).
    assert!(bundle.cuda_src.contains("extern \"C\" __global__ void __launch_bounds__(256)"));
    assert!(bundle.cuda_src.contains("blockIdx.x"));
}

#[test]
fn real_mlir20_nvvm_ptx_and_spirv_lowering_when_available() {
    let tc = GpuToolchain::detect();
    if !tc.has_mlir_pipeline() {
        eprintln!(
            "[SKIP] mlir-opt-20 / mlir-translate-20 / llc-20 not present on this host (verified on sansha-249)"
        );
        return;
    }

    let (_hir, bundle) =
        compile_vuro_source_to_gpu_bundle("saxpy_kernel.vuro", SAXPY_VX).expect("compile saxpy_kernel.vuro");

    // 1. NVVM -> LLVM NVPTX IR -> llc-20 sm_86 PTX + ptxas CUBIN verification.
    let nvvm = tc
        .lower_to_nvvm_ptx(&bundle.dual_target_mlir, "sm_86")
        .expect("MLIR 20 NVVM->PTX sm_86 lowering");
    assert!(nvvm.ptx_assembly.contains(".target sm_86"));
    assert!(nvvm.ptx_assembly.contains(".visible .entry"));
    assert!(nvvm.ptx_assembly.contains("saxpy_kernel"));
    assert!(!nvvm.nvvm_mlir.contains("unrealized_conversion_cast"));
    if let Some(bin_mlir) = &nvvm.gpu_binary_mlir {
        assert!(bin_mlir.contains("gpu.binary"), "expected gpu.binary in ISA serialization");
    }
    if Path::new("/usr/local/cuda/bin/ptxas").is_file() {
        assert!(nvvm.cubin_bytes.unwrap_or(0) > 0, "expected non-empty sm_86 cubin from ptxas");
    }

    // 2. Explicit gpu.launch -> --gpu-kernel-outlining -> NVVM -> PTX sm_86.
    let outlined = tc
        .lower_to_nvvm_ptx(&bundle.launch_mlir, "sm_86")
        .expect("MLIR 20 gpu-kernel-outlining -> NVVM -> PTX");
    assert!(outlined.ptx_assembly.contains(".target sm_86"));
    assert!(outlined.ptx_assembly.contains(".visible .entry"));

    // 3. MLIR 20 --convert-gpu-to-spirv -> spirv.module -> --serialize-spirv -> --deserialize-spirv.
    let spv = tc
        .lower_to_spirv(&bundle.dual_target_mlir)
        .expect("MLIR 20 convert-gpu-to-spirv + serialize-spirv");
    assert!(spv.spirv_mlir.contains("spirv.module"));
    assert!(spv.roundtrip_mlir.contains("spirv.EntryPoint"));
    let mlir_hdr = validate_spirv_binary(&spv.spv_binary).expect("validate MLIR .spv");
    assert_eq!(mlir_hdr.magic, SPIRV_MAGIC);

    // 4. Verify standalone pure-Rust SPIR-V 1.3 binaries deserialize cleanly in mlir-translate-20!
    for (sym, bytes) in &bundle.spirv_binaries {
        let des = tc
            .verify_spv_binary_with_mlir(bytes)
            .unwrap_or_else(|e| panic!("mlir-translate-20 rejected Rust SPIR-V for {sym}: {e}"));
        assert!(
            des.contains("spirv.module") && des.contains("spirv.EntryPoint"),
            "unexpected deserialized SPIR-V for {sym}: {des}"
        );
    }
}
