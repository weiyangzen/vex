//! CLI driver for VURO Unified Heterogeneous GPU Offload (`vuro-gpu-driver`).
//!
//! Compiles a VURO `.vuro` file through `vuro-frontend` -> `vuro-hir` -> `vuro-gpu-offload`,
//! emits cross-OS shaders (`.mlir`, `.launch.mlir`, `.spv`, `.metal`, `.hlsl`, `.cu`),
//! and when LLVM/MLIR 20.1.2 is installed, runs real NVVM/PTX (`sm_86`) and SPIR-V
//! lowering + roundtrip verification.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use vuro_gpu_offload::{
    compile_vuro_source_to_gpu_bundle, validate_spirv_binary, GpuToolchain, SPIRV_MAGIC,
};

fn main() {
    if let Err(err) = run() {
        eprintln!("vuro-gpu-driver error: {err}");
        process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut input_path: Option<PathBuf> = None;
    let mut out_dir = PathBuf::from("gpu_out");
    let mut sm_arch = String::from("sm_86");
    let mut require_mlir = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => {
                i += 1;
                out_dir = PathBuf::from(args.get(i).ok_or("--out-dir requires a value")?);
            }
            "--sm" => {
                i += 1;
                sm_arch = args.get(i).ok_or("--sm requires a value")?.clone();
            }
            "--require-mlir" => {
                require_mlir = true;
            }
            other if !other.starts_with('-') => {
                input_path = Some(PathBuf::from(other));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    let vx_path = input_path.ok_or("usage: vuro-gpu-driver <input.vuro> [--out-dir DIR] [--sm sm_86] [--require-mlir]")?;
    let source = fs::read_to_string(&vx_path)
        .map_err(|e| format!("failed to read {}: {e}", vx_path.display()))?;
    let filename = vx_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("kernel.vuro");

    let (_hir, bundle) = compile_vuro_source_to_gpu_bundle(filename, &source)?;
    if bundle.module_ir.kernels.is_empty() {
        return Err("no GpuOffloadEligible pure kernels found in input".into());
    }

    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("create out dir {}: {e}", out_dir.display()))?;

    fs::write(out_dir.join("vuro_gpu.mlir"), &bundle.dual_target_mlir)
        .map_err(|e| format!("write vuro_gpu.mlir: {e}"))?;
    fs::write(out_dir.join("vuro_gpu_launch.mlir"), &bundle.launch_mlir)
        .map_err(|e| format!("write vuro_gpu_launch.mlir: {e}"))?;
    fs::write(out_dir.join("vuro_gpu.metal"), &bundle.metal_msl)
        .map_err(|e| format!("write vuro_gpu.metal: {e}"))?;
    fs::write(out_dir.join("vuro_gpu.hlsl"), &bundle.dx12_hlsl)
        .map_err(|e| format!("write vuro_gpu.hlsl: {e}"))?;
    fs::write(out_dir.join("vuro_gpu.cu"), &bundle.cuda_src)
        .map_err(|e| format!("write vuro_gpu.cu: {e}"))?;

    for (sym, bytes) in &bundle.spirv_binaries {
        let hdr = validate_spirv_binary(bytes)?;
        assert_eq!(hdr.magic, SPIRV_MAGIC);
        fs::write(out_dir.join(format!("{sym}.rust.spv")), bytes)
            .map_err(|e| format!("write {sym}.rust.spv: {e}"))?;
    }

    println!(
        "[vuro-gpu-driver] Extracted {} GPU kernel(s), rejected {} impure/dep loop(s)",
        bundle.module_ir.kernels.len(),
        bundle.module_ir.rejected.len()
    );
    for k in &bundle.module_ir.kernels {
        println!(
            "  kernel {} (block_size={}, buffers={}, scalars={})",
            k.symbol,
            k.block_size,
            k.buffers.len(),
            k.scalars.len()
        );
    }

    let tc = GpuToolchain::detect();
    if !tc.has_mlir_pipeline() {
        if require_mlir {
            return Err("MLIR 20 toolchain required (--require-mlir) but not found".into());
        }
        println!("[vuro-gpu-driver] MLIR 20 tools not installed locally; emitted cross-OS IR/shaders only.");
        return Ok(());
    }

    // 1. Real MLIR 20 -> NVVM -> LLVM NVPTX IR -> llc-20 PTX (sm_86) + ptxas verify.
    let nvvm = tc.lower_to_nvvm_ptx(&bundle.dual_target_mlir, &sm_arch)?;
    fs::write(out_dir.join("vuro_gpu.nvvm.mlir"), &nvvm.nvvm_mlir)
        .map_err(|e| format!("write vuro_gpu.nvvm.mlir: {e}"))?;
    fs::write(out_dir.join("vuro_gpu.nvptx.ll"), &nvvm.llvm_ir)
        .map_err(|e| format!("write vuro_gpu.nvptx.ll: {e}"))?;
    fs::write(out_dir.join("vuro_gpu.ptx"), &nvvm.ptx_assembly)
        .map_err(|e| format!("write vuro_gpu.ptx: {e}"))?;

    // 2. Also verify --gpu-kernel-outlining on explicit gpu.launch IR.
    let launch_nvvm = tc.lower_to_nvvm_ptx(&bundle.launch_mlir, &sm_arch)?;
    fs::write(out_dir.join("vuro_gpu_outlined.ptx"), &launch_nvvm.ptx_assembly)
        .map_err(|e| format!("write vuro_gpu_outlined.ptx: {e}"))?;

    // 3. Real MLIR 20 -> spirv.module -> mlir-translate-20 --serialize-spirv -> .spv + deserialize roundtrip.
    let spv = tc.lower_to_spirv(&bundle.dual_target_mlir)?;
    fs::write(out_dir.join("vuro_gpu.spirv.mlir"), &spv.spirv_mlir)
        .map_err(|e| format!("write vuro_gpu.spirv.mlir: {e}"))?;
    fs::write(out_dir.join("vuro_gpu.mlir.spv"), &spv.spv_binary)
        .map_err(|e| format!("write vuro_gpu.mlir.spv: {e}"))?;

    // 4. Verify pure-Rust emitted .spv binaries deserialize cleanly via mlir-translate-20!
    for (sym, bytes) in &bundle.spirv_binaries {
        let des = tc.verify_spv_binary_with_mlir(bytes)?;
        if !des.contains("spirv.module") {
            return Err(format!("mlir-translate-20 deserialize failed for {sym}.rust.spv"));
        }
    }

    println!(
        "[vuro-gpu-driver] MLIR-20 NVVM->PTX ({}) OK: {} bytes PTX, cubin={:?} bytes | outlined PTX={} bytes | MLIR SPIR-V={} bytes (0x07230203) | Rust SPIR-V verified by mlir-translate-20!",
        nvvm.sm_arch,
        nvvm.ptx_assembly.len(),
        nvvm.cubin_bytes,
        launch_nvvm.ptx_assembly.len(),
        spv.spv_binary.len()
    );
    Ok(())
}
