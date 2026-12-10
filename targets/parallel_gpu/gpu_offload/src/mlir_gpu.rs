//! Real MLIR 20.1.2 `gpu` Dialect Emitter & Dual-Target Lowering Driver (`C-MLIR` Rules 7 & 8).
//!
//! Emits target-neutral `gpu.module` / `gpu.func ... kernel` (plus host `gpu.launch` IR for
//! `--gpu-kernel-outlining`) from `GpuModuleIr` / `vuro_hir::HirProgram`, and drives pinned
//! LLVM/MLIR 20.1.2 tools to produce:
//! 1. **CUDA NVVM -> LLVM NVPTX IR -> PTX (`sm_86`)** via `mlir-opt-20`, `mlir-translate-20`, `llc-20`, `ptxas`.
//! 2. **Vulkan SPIR-V (`spirv.module` -> `.spv` binary `0x07230203`)** via `mlir-opt-20`, `mlir-translate-20`.

use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use vuro_hir::{HirBinOp, HirUnaryOp, ReductionKind};

use crate::kernel_ir::{GpuBlock, GpuExpr, GpuKernelIr, GpuModuleIr, GpuScalarType, GpuStmt};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Detected external LLVM/MLIR 20.1.2 and CUDA PTX tool binaries.
#[derive(Debug, Clone, Default)]
pub struct GpuToolchain {
    pub mlir_opt: Option<PathBuf>,
    pub mlir_translate: Option<PathBuf>,
    pub llc: Option<PathBuf>,
    pub ptxas: Option<PathBuf>,
    pub nvcc: Option<PathBuf>,
}

impl GpuToolchain {
    pub fn detect() -> Self {
        Self {
            mlir_opt: find_tool(&[
                "/usr/bin/mlir-opt-20",
                "/usr/lib/llvm-20/bin/mlir-opt",
                "mlir-opt-20",
                "mlir-opt",
            ]),
            mlir_translate: find_tool(&[
                "/usr/bin/mlir-translate-20",
                "/usr/lib/llvm-20/bin/mlir-translate",
                "mlir-translate-20",
                "mlir-translate",
            ]),
            llc: find_tool(&[
                "/usr/bin/llc-20",
                "/usr/lib/llvm-20/bin/llc",
                "llc-20",
                "llc",
            ]),
            ptxas: find_tool(&["/usr/local/cuda/bin/ptxas", "ptxas"]),
            nvcc: find_tool(&["/usr/local/cuda/bin/nvcc", "nvcc"]),
        }
    }

    pub fn has_mlir_pipeline(&self) -> bool {
        self.mlir_opt.is_some() && self.mlir_translate.is_some() && self.llc.is_some()
    }
}

/// Output artifacts of the MLIR 20 -> NVVM -> LLVM NVPTX -> PTX (`sm_86`) pipeline.
#[derive(Debug, Clone)]
pub struct NvvmPtxArtifact {
    pub sm_arch: String,
    pub nvvm_mlir: String,
    pub llvm_ir: String,
    pub ptx_assembly: String,
    pub gpu_binary_mlir: Option<String>,
    pub cubin_bytes: Option<usize>,
}

/// Output artifacts of the MLIR 20 -> `spirv.module` -> `.spv` binary pipeline.
#[derive(Debug, Clone)]
pub struct SpirvMlirArtifact {
    pub spirv_mlir: String,
    pub spv_binary: Vec<u8>,
    pub roundtrip_mlir: String,
}

/// Emits target-neutral MLIR 20.1.2 `gpu.module` annotated for BOTH NVVM/PTX and Vulkan SPIR-V.
pub fn emit_dual_target_gpu_mlir(module: &GpuModuleIr) -> String {
    let mut caps = vec!["Shader"];
    let mut exts = vec!["SPV_KHR_storage_buffer_storage_class"];
    if module.kernels.iter().any(GpuKernelIr::uses_f64) {
        caps.push("Float64");
    }
    if module.kernels.iter().any(GpuKernelIr::uses_i64) {
        caps.push("Int64");
    }
    if module.kernels.iter().any(GpuKernelIr::uses_bool_buffer) {
        caps.push("Int8");
        caps.push("StorageBuffer8BitAccess");
        exts.push("SPV_KHR_8bit_storage");
    }

    let mut out = String::with_capacity(4096);
    writeln!(
        out,
        "// VURO Unified Heterogeneous GPU MLIR 20.1.2 (NVVM/PTX sm_86 + Vulkan SPIR-V)"
    )
    .unwrap();
    writeln!(out, "module attributes {{").unwrap();
    writeln!(out, "  gpu.container_module,").unwrap();
    writeln!(
        out,
        "  spirv.target_env = #spirv.target_env<#spirv.vce<v1.3, [{}], [{}]>, #spirv.resource_limits<max_compute_shared_memory_size = 32768, max_compute_workgroup_invocations = 1024, max_compute_workgroup_size = [1024, 1024, 64]>>",
        caps.join(", "),
        exts.join(", ")
    )
    .unwrap();
    writeln!(out, "}} {{").unwrap();
    writeln!(out, "  gpu.module @{} {{", module.module_name).unwrap();

    if module.kernels.is_empty() {
        writeln!(out, "    // No GpuOffloadEligible pure kernels in module.").unwrap();
    } else {
        for k in &module.kernels {
            emit_gpu_func(&mut out, k);
        }
    }

    writeln!(out, "  }}").unwrap();
    writeln!(out, "}}").unwrap();
    out
}

/// Emits host `func.func` + `gpu.launch` MLIR for real `--gpu-kernel-outlining` lowering (`C-MLIR` Rule 7).
pub fn emit_gpu_launch_mlir(module: &GpuModuleIr) -> String {
    let mut out = String::with_capacity(4096);
    writeln!(out, "// VURO Explicit Parallel gpu.launch MLIR (input to --gpu-kernel-outlining)").unwrap();
    writeln!(out, "module {{").unwrap();

    for k in &module.kernels {
        let mut params = vec!["%n: index".to_string(), "%grid_x: index".to_string()];
        for b in &k.buffers {
            params.push(format!("%{}: memref<?x{}>", b.name, b.elem_ty.mlir_memref_elem()));
        }
        for s in &k.scalars {
            params.push(format!("%{}: {}", s.name, s.ty.mlir_scalar()));
        }
        writeln!(out, "  func.func @launch_{}({}) {{", k.symbol, params.join(", ")).unwrap();
        writeln!(out, "    %c1 = arith.constant 1 : index").unwrap();
        writeln!(out, "    %cblock = arith.constant {} : index", k.block_size).unwrap();
        writeln!(
            out,
            "    gpu.launch blocks(%bid, %by, %bz) in (%gx = %grid_x, %gy = %c1, %gz = %c1) threads(%tid, %ty, %tz) in (%bdim = %cblock, %bdy = %c1, %bdz = %c1) {{"
        )
        .unwrap();
        emit_kernel_body(&mut out, k, "      ", false);
        writeln!(out, "      gpu.terminator").unwrap();
        writeln!(out, "    }}").unwrap();
        writeln!(out, "    return").unwrap();
        writeln!(out, "  }}").unwrap();
    }

    writeln!(out, "}}").unwrap();
    out
}

fn emit_gpu_func(out: &mut String, k: &GpuKernelIr) {
    let mut params = vec!["%n: index".to_string()];
    for b in &k.buffers {
        params.push(format!("%{}: memref<?x{}>", b.name, b.elem_ty.mlir_memref_elem()));
    }
    for s in &k.scalars {
        params.push(format!("%{}: {}", s.name, s.ty.mlir_scalar()));
    }

    writeln!(
        out,
        "    gpu.func @{}({}) kernel attributes {{spirv.entry_point_abi = #spirv.entry_point_abi<workgroup_size = [{}, 1, 1]>}} {{",
        k.symbol,
        params.join(", "),
        k.block_size
    )
    .unwrap();
    emit_kernel_body(out, k, "      ", true);
    writeln!(out, "      gpu.return").unwrap();
    writeln!(out, "    }}").unwrap();
}

fn emit_kernel_body(out: &mut String, k: &GpuKernelIr, ind: &str, emit_ids: bool) {
    if emit_ids {
        writeln!(out, "{ind}%bid = gpu.block_id x").unwrap();
        writeln!(out, "{ind}%bdim = gpu.block_dim x").unwrap();
        writeln!(out, "{ind}%tid = gpu.thread_id x").unwrap();
    }
    writeln!(out, "{ind}%base = arith.muli %bid, %bdim : index").unwrap();
    writeln!(out, "{ind}%idx = arith.addi %base, %tid : index").unwrap();
    writeln!(out, "{ind}%in_bounds = arith.cmpi ult, %idx, %n : index").unwrap();
    if k.uses_bool_buffer() {
        writeln!(out, "{ind}%c0_i8 = arith.constant 0 : i8").unwrap();
    }
    writeln!(out, "{ind}scf.if %in_bounds {{").unwrap();

    let mut next_id = 0u32;
    let body_ind = format!("{ind}  ");
    if let Some(pred) = &k.predicate {
        let cond = emit_block(out, k, pred, &body_ind, &mut next_id);
        if let Some(cond_val) = cond {
            writeln!(out, "{body_ind}scf.if {cond_val} {{").unwrap();
            let inner_ind = format!("{body_ind}  ");
            emit_block(out, k, &k.body, &inner_ind, &mut next_id);
            if let Some(red_blk) = &k.reduction_expr {
                emit_block(out, k, red_blk, &inner_ind, &mut next_id);
            }
            if let (Some(rk), Some(rb)) = (k.reduction_kind, k.reduction_buffer_binding) {
                let rty = k.buffers[rb as usize].elem_ty;
                let zero = if rty.is_float() { "0.0" } else { "0" };
                let mt = rty.mlir_scalar();
                let z = fresh(&mut next_id, "rz");
                let rname = &k.buffers[rb as usize].name;
                let _ = rk;
                writeln!(out, "{body_ind}}} else {{").unwrap();
                writeln!(out, "{inner_ind}{z} = arith.constant {zero} : {mt}").unwrap();
                writeln!(out, "{inner_ind}memref.store {z}, %{rname}[%idx] : memref<?x{mt}>").unwrap();
            }
            writeln!(out, "{body_ind}}}").unwrap();
        }
    } else {
        emit_block(out, k, &k.body, &body_ind, &mut next_id);
        if let Some(red_blk) = &k.reduction_expr {
            emit_block(out, k, red_blk, &body_ind, &mut next_id);
        }
    }
    writeln!(out, "{ind}}}").unwrap();
}

fn emit_block(
    out: &mut String,
    k: &GpuKernelIr,
    blk: &GpuBlock,
    ind: &str,
    next_id: &mut u32,
) -> Option<String> {
    let mut vals: Vec<String> = Vec::with_capacity(blk.exprs.len());
    for expr in &blk.exprs {
        let ssa = match expr {
            GpuExpr::ThreadIdx => {
                let r = fresh(next_id, "gid");
                writeln!(out, "{ind}{r} = arith.index_cast %idx : index to i64").unwrap();
                r
            }
            GpuExpr::ScalarParam(p) => format!("%{}", k.scalars[*p as usize].name),
            GpuExpr::ConstInt { bits, ty } => {
                let r = fresh(next_id, "ci");
                let mt = ty.mlir_scalar();
                match ty {
                    GpuScalarType::I32 | GpuScalarType::U32 => {
                        writeln!(out, "{ind}{r} = arith.constant {} : {mt}", *bits as i32).unwrap();
                    }
                    _ => {
                        writeln!(out, "{ind}{r} = arith.constant {} : {mt}", *bits as i64).unwrap();
                    }
                }
                r
            }
            GpuExpr::ConstFloat { bits, ty } => {
                let r = fresh(next_id, "cf");
                let is_f32 = *ty == GpuScalarType::F32;
                let lit = fmt_mlir_float(*bits, is_f32);
                writeln!(out, "{ind}{r} = arith.constant {lit} : {}", ty.mlir_scalar()).unwrap();
                r
            }
            GpuExpr::ConstBool(b) => {
                let r = fresh(next_id, "cb");
                writeln!(out, "{ind}{r} = arith.constant {b}").unwrap();
                r
            }
            GpuExpr::BufferLoad { binding_index, ty } => {
                let buf = &k.buffers[*binding_index as usize];
                let raw = fresh(next_id, "ld");
                let elem = ty.mlir_memref_elem();
                writeln!(out, "{ind}{raw} = memref.load %{}[%idx] : memref<?x{elem}>", buf.name)
                    .unwrap();
                if *ty == GpuScalarType::Bool {
                    let b = fresh(next_id, "bc");
                    writeln!(out, "{ind}{b} = arith.cmpi ne, {raw}, %c0_i8 : i8").unwrap();
                    b
                } else {
                    raw
                }
            }
            GpuExpr::Binary { op, lhs, rhs, lhs_ty, .. } => {
                let r = fresh(next_id, "bin");
                let inst = fmt_gpu_binary(*op, *lhs_ty, &vals[*lhs], &vals[*rhs]);
                writeln!(out, "{ind}{r} = {inst}").unwrap();
                r
            }
            GpuExpr::Unary { op, operand, ty } => {
                let r = fresh(next_id, "un");
                let xv = &vals[*operand];
                let mt = ty.mlir_scalar();
                match op {
                    HirUnaryOp::Neg if ty.is_float() => {
                        writeln!(out, "{ind}{r} = arith.negf {xv} : {mt}").unwrap();
                    }
                    HirUnaryOp::Neg => {
                        let z = fresh(next_id, "uz");
                        writeln!(out, "{ind}{z} = arith.constant 0 : {mt}").unwrap();
                        writeln!(out, "{ind}{r} = arith.subi {z}, {xv} : {mt}").unwrap();
                    }
                    HirUnaryOp::Not => {
                        let t = fresh(next_id, "ut");
                        writeln!(out, "{ind}{t} = arith.constant true").unwrap();
                        writeln!(out, "{ind}{r} = arith.xori {xv}, {t} : i1").unwrap();
                    }
                    HirUnaryOp::BitNot => {
                        let m = fresh(next_id, "um");
                        writeln!(out, "{ind}{m} = arith.constant -1 : {mt}").unwrap();
                        writeln!(out, "{ind}{r} = arith.xori {xv}, {m} : {mt}").unwrap();
                    }
                }
                r
            }
            GpuExpr::Select { cond, then_val, else_val, ty } => {
                let r = fresh(next_id, "sel");
                writeln!(
                    out,
                    "{ind}{r} = arith.select {}, {}, {} : {}",
                    vals[*cond],
                    vals[*then_val],
                    vals[*else_val],
                    ty.mlir_scalar()
                )
                .unwrap();
                r
            }
        };
        vals.push(ssa);
    }

    for stmt in &blk.stmts {
        match stmt {
            GpuStmt::BufferStore { binding_index, val, elem_ty } => {
                let buf = &k.buffers[*binding_index as usize];
                let vv = &vals[*val];
                if *elem_ty == GpuScalarType::Bool {
                    let ext = fresh(next_id, "b8");
                    writeln!(out, "{ind}{ext} = arith.extui {vv} : i1 to i8").unwrap();
                    writeln!(out, "{ind}memref.store {ext}, %{}[%idx] : memref<?xi8>", buf.name)
                        .unwrap();
                } else {
                    writeln!(
                        out,
                        "{ind}memref.store {vv}, %{}[%idx] : memref<?x{}>",
                        buf.name,
                        elem_ty.mlir_memref_elem()
                    )
                    .unwrap();
                }
            }
            GpuStmt::ReductionStore { val, elem_ty } => {
                if let Some(rb) = k.reduction_buffer_binding {
                    let rname = &k.buffers[rb as usize].name;
                    writeln!(
                        out,
                        "{ind}memref.store {}, %{rname}[%idx] : memref<?x{}>",
                        vals[*val],
                        elem_ty.mlir_scalar()
                    )
                    .unwrap();
                }
            }
            GpuStmt::ReductionStoreZero { elem_ty } => {
                if let Some(rb) = k.reduction_buffer_binding {
                    let rname = &k.buffers[rb as usize].name;
                    let z = fresh(next_id, "rz");
                    let lit = if elem_ty.is_float() { "0.0" } else { "0" };
                    let mt = elem_ty.mlir_scalar();
                    writeln!(out, "{ind}{z} = arith.constant {lit} : {mt}").unwrap();
                    writeln!(out, "{ind}memref.store {z}, %{rname}[%idx] : memref<?x{mt}>").unwrap();
                }
            }
        }
    }

    blk.yield_expr.and_then(|y| vals.get(y).cloned())
}

fn fresh(next: &mut u32, p: &str) -> String {
    let id = *next;
    *next += 1;
    format!("%{p}{id}")
}

fn fmt_mlir_float(bits: u64, is_f32: bool) -> String {
    let v = f64::from_bits(bits);
    let s = if is_f32 {
        let vf = v as f32;
        if !vf.is_finite() {
            return format!("0x{:016X}", (vf as f64).to_bits());
        }
        format!("{vf:?}")
    } else {
        if !v.is_finite() {
            return format!("0x{:016X}", v.to_bits());
        }
        format!("{v:?}")
    };
    if s.contains('.') {
        return s;
    }
    if let Some(pos) = s.find(['e', 'E']) {
        format!("{}.0{}", &s[..pos], &s[pos..])
    } else {
        format!("{s}.0")
    }
}

fn fmt_gpu_binary(op: HirBinOp, lhs_ty: GpuScalarType, lv: &str, rv: &str) -> String {
    let mt = lhs_ty.mlir_scalar();
    if lhs_ty.is_float() {
        return match op {
            HirBinOp::Add => format!("arith.addf {lv}, {rv} : {mt}"),
            HirBinOp::Sub => format!("arith.subf {lv}, {rv} : {mt}"),
            HirBinOp::Mul => format!("arith.mulf {lv}, {rv} : {mt}"),
            HirBinOp::Div => format!("arith.divf {lv}, {rv} : {mt}"),
            HirBinOp::Mod => format!("arith.remf {lv}, {rv} : {mt}"),
            HirBinOp::Eq => format!("arith.cmpf oeq, {lv}, {rv} : {mt}"),
            HirBinOp::Ne => format!("arith.cmpf une, {lv}, {rv} : {mt}"),
            HirBinOp::Lt => format!("arith.cmpf olt, {lv}, {rv} : {mt}"),
            HirBinOp::Le => format!("arith.cmpf ole, {lv}, {rv} : {mt}"),
            HirBinOp::Gt => format!("arith.cmpf ogt, {lv}, {rv} : {mt}"),
            HirBinOp::Ge => format!("arith.cmpf oge, {lv}, {rv} : {mt}"),
            _ => format!("arith.addf {lv}, {rv} : {mt}"),
        };
    }
    if lhs_ty == GpuScalarType::Bool {
        return match op {
            HirBinOp::And | HirBinOp::BitAnd => format!("arith.andi {lv}, {rv} : i1"),
            HirBinOp::Or | HirBinOp::BitOr => format!("arith.ori {lv}, {rv} : i1"),
            HirBinOp::BitXor | HirBinOp::Ne => format!("arith.xori {lv}, {rv} : i1"),
            HirBinOp::Eq => format!("arith.cmpi eq, {lv}, {rv} : i1"),
            _ => format!("arith.andi {lv}, {rv} : i1"),
        };
    }
    let s = lhs_ty.is_signed();
    match op {
        HirBinOp::Add => format!("arith.addi {lv}, {rv} : {mt}"),
        HirBinOp::Sub => format!("arith.subi {lv}, {rv} : {mt}"),
        HirBinOp::Mul => format!("arith.muli {lv}, {rv} : {mt}"),
        HirBinOp::Div => format!("{} {lv}, {rv} : {mt}", if s { "arith.divsi" } else { "arith.divui" }),
        HirBinOp::Mod => format!("{} {lv}, {rv} : {mt}", if s { "arith.remsi" } else { "arith.remui" }),
        HirBinOp::BitAnd | HirBinOp::And => format!("arith.andi {lv}, {rv} : {mt}"),
        HirBinOp::BitOr | HirBinOp::Or => format!("arith.ori {lv}, {rv} : {mt}"),
        HirBinOp::BitXor => format!("arith.xori {lv}, {rv} : {mt}"),
        HirBinOp::Shl => format!("arith.shli {lv}, {rv} : {mt}"),
        HirBinOp::Shr => format!("{} {lv}, {rv} : {mt}", if s { "arith.shrsi" } else { "arith.shrui" }),
        HirBinOp::Eq => format!("arith.cmpi eq, {lv}, {rv} : {mt}"),
        HirBinOp::Ne => format!("arith.cmpi ne, {lv}, {rv} : {mt}"),
        HirBinOp::Lt => format!("arith.cmpi {}, {lv}, {rv} : {mt}", if s { "slt" } else { "ult" }),
        HirBinOp::Le => format!("arith.cmpi {}, {lv}, {rv} : {mt}", if s { "sle" } else { "ule" }),
        HirBinOp::Gt => format!("arith.cmpi {}, {lv}, {rv} : {mt}", if s { "sgt" } else { "ugt" }),
        HirBinOp::Ge => format!("arith.cmpi {}, {lv}, {rv} : {mt}", if s { "sge" } else { "uge" }),
    }
}

impl GpuToolchain {
    /// Drives real MLIR 20.1.2 `gpu` -> NVVM -> LLVM NVPTX IR -> `llc-20` PTX (`sm_86`) -> `ptxas`.
    pub fn lower_to_nvvm_ptx(&self, mlir_src: &str, sm_arch: &str) -> Result<NvvmPtxArtifact, String> {
        let mlir_opt = self.mlir_opt.as_ref().ok_or("mlir-opt-20 not found")?;
        let mlir_translate = self.mlir_translate.as_ref().ok_or("mlir-translate-20 not found")?;
        let llc = self.llc.as_ref().ok_or("llc-20 not found")?;

        let work = make_temp_dir("nvvm")?;
        let in_mlir = work.join("input_gpu.mlir");
        fs::write(&in_mlir, mlir_src).map_err(|e| format!("write input_gpu.mlir: {e}"))?;

        let nvvm_pipeline = "builtin.module(gpu-kernel-outlining,gpu.module(convert-scf-to-cf,convert-gpu-to-nvvm,convert-nvvm-to-llvm,reconcile-unrealized-casts))";
        let nvvm_mlir = run_tool_stdout(
            mlir_opt,
            &[
                "--verify-each",
                &format!("--pass-pipeline={nvvm_pipeline}"),
                in_mlir.to_str().unwrap(),
            ],
        )?;
        if nvvm_mlir.contains("unrealized_conversion_cast") {
            let _ = fs::remove_dir_all(&work);
            return Err("NVVM lowering left unrealized_conversion_cast ops".into());
        }
        if !nvvm_mlir.contains("nvvm.kernel") {
            let _ = fs::remove_dir_all(&work);
            return Err("NVVM lowering produced no nvvm.kernel entries".into());
        }

        // Also run MLIR 20 native `nvvm-attach-target` + `gpu-module-to-binary{format=isa}` (C-MLIR Rule 8).
        let bin_pipeline = format!(
            "builtin.module(gpu-kernel-outlining,gpu.module(convert-scf-to-cf,convert-gpu-to-nvvm,convert-nvvm-to-llvm,reconcile-unrealized-casts),nvvm-attach-target{{chip={sm_arch} O=3}},gpu-module-to-binary{{format=isa}})"
        );
        let gpu_binary_mlir = run_tool_stdout(
            mlir_opt,
            &[&format!("--pass-pipeline={bin_pipeline}"), in_mlir.to_str().unwrap()],
        )
        .ok();

        let standalone_llvm_mlir = extract_first_gpu_module_as_builtin(&nvvm_mlir)?;
        let llvm_mlir_path = work.join("device_llvm.mlir");
        fs::write(&llvm_mlir_path, &standalone_llvm_mlir)
            .map_err(|e| format!("write device_llvm.mlir: {e}"))?;

        let ll_path = work.join("device_nvptx.ll");
        let _ = run_tool_stdout(
            mlir_translate,
            &[
                "--mlir-to-llvmir",
                llvm_mlir_path.to_str().unwrap(),
                "-o",
                ll_path.to_str().unwrap(),
            ],
        )?;
        let llvm_ir = fs::read_to_string(&ll_path).map_err(|e| format!("read .ll: {e}"))?;

        let ptx_path = work.join("device_sm86.ptx");
        let _ = run_tool_stdout(
            llc,
            &[
                "-O3",
                "-march=nvptx64",
                &format!("-mcpu={sm_arch}"),
                ll_path.to_str().unwrap(),
                "-o",
                ptx_path.to_str().unwrap(),
            ],
        )?;
        let ptx_assembly = fs::read_to_string(&ptx_path).map_err(|e| format!("read .ptx: {e}"))?;
        if !ptx_assembly.contains(".visible .entry") || !ptx_assembly.contains(&format!(".target {sm_arch}")) {
            let _ = fs::remove_dir_all(&work);
            return Err(format!("invalid PTX generated for {sm_arch}"));
        }

        let cubin_bytes = if let Some(ptxas) = &self.ptxas {
            let cubin_path = work.join("device_sm86.cubin");
            run_tool_stdout(
                ptxas,
                &[
                    &format!("-arch={sm_arch}"),
                    ptx_path.to_str().unwrap(),
                    "-o",
                    cubin_path.to_str().unwrap(),
                ],
            )?;
            Some(fs::metadata(&cubin_path).map(|m| m.len() as usize).unwrap_or(0))
        } else {
            None
        };

        let _ = fs::remove_dir_all(&work);
        Ok(NvvmPtxArtifact {
            sm_arch: sm_arch.to_string(),
            nvvm_mlir,
            llvm_ir,
            ptx_assembly,
            gpu_binary_mlir,
            cubin_bytes,
        })
    }

    /// Drives real MLIR 20.1.2 `gpu` -> `spirv.module` -> `.spv` binary (`0x07230203`) + roundtrip verify.
    pub fn lower_to_spirv(&self, mlir_src: &str) -> Result<SpirvMlirArtifact, String> {
        let mlir_opt = self.mlir_opt.as_ref().ok_or("mlir-opt-20 not found")?;
        let mlir_translate = self.mlir_translate.as_ref().ok_or("mlir-translate-20 not found")?;

        let work = make_temp_dir("spirv")?;
        let in_mlir = work.join("input_gpu.mlir");
        fs::write(&in_mlir, mlir_src).map_err(|e| format!("write input_gpu.mlir: {e}"))?;

        let spv_pipeline = "builtin.module(convert-gpu-to-spirv,spirv.module(spirv-lower-abi-attrs,spirv-update-vce),reconcile-unrealized-casts)";
        let spirv_mlir = run_tool_stdout(
            mlir_opt,
            &[
                "--verify-each",
                &format!("--pass-pipeline={spv_pipeline}"),
                in_mlir.to_str().unwrap(),
            ],
        )?;
        if spirv_mlir.contains("unrealized_conversion_cast") {
            let _ = fs::remove_dir_all(&work);
            return Err("SPIR-V lowering left unrealized_conversion_cast ops".into());
        }
        let spv_mod_text = extract_braced_op(&spirv_mlir, "spirv.module")?;
        let spv_mod_path = work.join("module.spv.mlir");
        fs::write(&spv_mod_path, format!("{spv_mod_text}\n"))
            .map_err(|e| format!("write module.spv.mlir: {e}"))?;

        let spv_bin_path = work.join("module.spv");
        let _ = run_tool_stdout(
            mlir_translate,
            &[
                "--no-implicit-module",
                "--serialize-spirv",
                spv_mod_path.to_str().unwrap(),
                "-o",
                spv_bin_path.to_str().unwrap(),
            ],
        )?;
        let spv_binary = fs::read(&spv_bin_path).map_err(|e| format!("read module.spv: {e}"))?;
        if spv_binary.len() < 20 {
            let _ = fs::remove_dir_all(&work);
            return Err("serialized SPIR-V binary too small".into());
        }
        let magic = u32::from_le_bytes([spv_binary[0], spv_binary[1], spv_binary[2], spv_binary[3]]);
        if magic != 0x0723_0203 {
            let _ = fs::remove_dir_all(&work);
            return Err(format!("invalid SPIR-V magic 0x{magic:08x}"));
        }

        let roundtrip_mlir = run_tool_stdout(
            mlir_translate,
            &["--deserialize-spirv", spv_bin_path.to_str().unwrap()],
        )?;

        let _ = fs::remove_dir_all(&work);
        Ok(SpirvMlirArtifact { spirv_mlir, spv_binary, roundtrip_mlir })
    }

    /// Validates an arbitrary `.spv` binary by deserializing it via `mlir-translate-20 --deserialize-spirv`.
    pub fn verify_spv_binary_with_mlir(&self, spv_bytes: &[u8]) -> Result<String, String> {
        let mlir_translate = self.mlir_translate.as_ref().ok_or("mlir-translate-20 not found")?;
        let work = make_temp_dir("spv_check")?;
        let spv_path = work.join("check.spv");
        fs::write(&spv_path, spv_bytes).map_err(|e| format!("write check.spv: {e}"))?;
        let res = run_tool_stdout(
            mlir_translate,
            &["--deserialize-spirv", spv_path.to_str().unwrap()],
        );
        let _ = fs::remove_dir_all(&work);
        res
    }
}

fn extract_first_gpu_module_as_builtin(mlir: &str) -> Result<String, String> {
    let raw = extract_braced_op(mlir, "gpu.module ")?;
    let brace = raw.find('{').ok_or("gpu.module missing opening '{'")?;
    Ok(format!("module {}\n", &raw[brace..]))
}

fn extract_braced_op(mlir: &str, prefix: &str) -> Result<String, String> {
    let start = mlir
        .find(prefix)
        .ok_or_else(|| format!("expected `{prefix}` in MLIR output"))?;
    let bytes = mlir.as_bytes();
    let mut depth = 0i32;
    let mut seen_open = false;
    let mut in_str = false;
    let mut escaped = false;
    let mut end = None;
    for (offset, &b) in bytes[start..].iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                depth += 1;
                seen_open = true;
            }
            b'}' => {
                depth -= 1;
                if seen_open && depth == 0 {
                    end = Some(start + offset + 1);
                    break;
                }
            }
            _ => {}
        }
    }
    let end_idx = end.ok_or_else(|| format!("unbalanced braces in `{prefix}`"))?;
    Ok(mlir[start..end_idx].to_string())
}

fn run_tool_stdout(bin: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "{} {:?} failed (code {:?}): {}",
            bin.display(),
            args,
            out.status.code(),
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn find_tool(candidates: &[&str]) -> Option<PathBuf> {
    for c in candidates {
        let p = Path::new(c);
        if p.is_absolute() {
            if p.is_file() {
                return Some(p.to_path_buf());
            }
        } else if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let full = dir.join(c);
                if full.is_file() {
                    return Some(full);
                }
            }
        }
    }
    None
}

fn make_temp_dir(tag: &str) -> Result<PathBuf, String> {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vuro_gpu_{tag}_{}_{seq}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| format!("create temp dir {}: {e}", dir.display()))?;
    Ok(dir)
}

#[allow(dead_code)]
fn _reduction_zero(rk: ReductionKind) -> &'static str {
    match rk {
        ReductionKind::SumF32 | ReductionKind::SumF64 => "0.0",
        _ => "0",
    }
}
