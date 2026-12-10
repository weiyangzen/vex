//! MLIR 20.1.2 `linalg` + `vector` Micro-Kernel Emitter (`GPU-002`, `C-MLIR`).
//!
//! Lowers either `vuro_hir::HirProgram` (SIMD-eligible `FusedColumnLoop` ops with FMA fusion,
//! branchless masking, `vector.reduction <add>`, and peeled scalar epilogues) or explicit
//! [`KernelDesc`] specs (SAXPY, 1D Stencil, cache+register-tiled GEMM, 64-dim Vector Dot Search,
//! SoA `f64` masked reduction) into verified MLIR 20.1.2 using upstream `linalg` & `vector` dialects.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;

use vuro_hir::{
    FusedLoop, HirBinOp, HirFunction, HirOp, HirProgram, HirType, HirUnaryOp, LocalId, OpId,
    ReductionKind, StructLayout, SubExprRegion,
};
use vuro_mlir_backend::mangle_fn_name;
use vuro_mlir_backend::types::{
    emit_unary_inst, fmt_binary_inst, fmt_mlir_float, mlir_col_memref_elem_type, mlir_type,
};

use crate::tiling::{
    plan_gemm_tiling, plan_tiling, ArchProfile, ElemType, GemmTilePlan, KernelKind, TileConfig,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoweringStyle { ExplicitVector, LinalgTiled, HybridLinalgAndVector }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VectorEmitOptions {
    pub arch: ArchProfile,
    pub style: LoweringStyle,
    pub use_transfer_ops: bool,
    pub gemm_nr_panels: usize,
}

impl VectorEmitOptions {
    pub const fn for_arch(arch: ArchProfile) -> Self {
        Self {
            arch,
            style: LoweringStyle::ExplicitVector,
            use_transfer_ops: true,
            gemm_nr_panels: match arch { ArchProfile::Avx512 => 2, ArchProfile::Neon | ArchProfile::Sve2 => 1 },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelDesc {
    Saxpy { name: String, elem: ElemType },
    Stencil1D { name: String, elem: ElemType },
    Gemm { name: String, elem: ElemType, hint_m: usize, hint_k: usize, hint_n: usize },
    VectorDotSearch { name: String, elem: ElemType, dim: usize },
    SoaKineticEnergyReduce { name: String, elem: ElemType },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedKernelInfo {
    pub symbol: String,
    pub source_fn: String,
    pub tile: TileConfig,
    pub has_predicate: bool,
    pub has_update: bool,
    pub has_reduction: bool,
    pub fma_ops_emitted: usize,
}

#[derive(Debug, Clone)]
pub struct HirVectorEmitResult {
    pub mlir: String,
    pub kernels: Vec<EmittedKernelInfo>,
}

pub fn emit_kernel_mlir(desc: &KernelDesc, opts: &VectorEmitOptions) -> String {
    emit_kernels_module_mlir(std::slice::from_ref(desc), opts)
}

pub fn emit_kernels_module_mlir(descs: &[KernelDesc], opts: &VectorEmitOptions) -> String {
    let mut b = MlirBuilder::new();
    writeln!(b.out, "// VURO MLIR 20.1.2 linalg/vector Micro-Kernels (arch={})\nmodule {{", opts.arch.spec().name).unwrap();
    for desc in descs { emit_desc_into(&mut b, desc, opts); }
    writeln!(b.out, "}}").unwrap();
    b.out
}

pub fn emit_hir_vector_mlir(hir: &HirProgram, opts: &VectorEmitOptions) -> Result<HirVectorEmitResult, String> {
    let mut b = MlirBuilder::new();
    let mut kernels = Vec::new();
    writeln!(b.out, "// VURO HIR -> MLIR 20.1.2 vector SoA Kernels (arch={})\nmodule {{", opts.arch.spec().name).unwrap();
    for func in &hir.functions {
        let fn_sym = mangle_fn_name(func);
        for (op_id, fl) in func.fused_loops() {
            if fl.parallel_plan.simd.is_none() || fl.has_cross_row_dep { continue; }
            let sym = format!("vuro_vec_{fn_sym}_op{}", op_id.0);
            kernels.push(emit_hir_fused_loop(&mut b, &sym, func, fl, &hir.struct_layouts, opts)?);
        }
    }
    writeln!(b.out, "}}").unwrap();
    Ok(HirVectorEmitResult { mlir: b.out, kernels })
}

fn emit_desc_into(b: &mut MlirBuilder, desc: &KernelDesc, opts: &VectorEmitOptions) {
    match desc {
        KernelDesc::Saxpy { name, elem } => {
            let tile = plan_tiling(opts.arch, *elem, KernelKind::Saxpy);
            match opts.style {
                LoweringStyle::ExplicitVector => emit_saxpy_vector(b, name, tile, opts.use_transfer_ops),
                LoweringStyle::LinalgTiled => emit_saxpy_linalg(b, name, tile),
                LoweringStyle::HybridLinalgAndVector => {
                    emit_saxpy_vector(b, name, tile, opts.use_transfer_ops);
                    emit_saxpy_linalg(b, &format!("{name}_linalg"), tile);
                }
            }
        }
        KernelDesc::Stencil1D { name, elem } => {
            emit_stencil1d_vector(b, name, plan_tiling(opts.arch, *elem, KernelKind::Stencil1D), opts.use_transfer_ops);
        }
        KernelDesc::Gemm { name, elem, hint_m, hint_k, hint_n } => {
            let plan = plan_gemm_tiling(opts.arch, *elem, *hint_m, *hint_k, *hint_n, opts.gemm_nr_panels);
            match opts.style {
                LoweringStyle::ExplicitVector => emit_gemm_vector(b, name, plan, opts.use_transfer_ops),
                LoweringStyle::LinalgTiled => emit_gemm_linalg(b, name, plan),
                LoweringStyle::HybridLinalgAndVector => {
                    emit_gemm_vector(b, name, plan, opts.use_transfer_ops);
                    emit_gemm_linalg(b, &format!("{name}_linalg"), plan);
                }
            }
        }
        KernelDesc::VectorDotSearch { name, elem, dim } => {
            emit_vector_dot_search(b, name, plan_tiling(opts.arch, *elem, KernelKind::VectorDotSearch { dim: *dim }), *dim, opts.use_transfer_ops);
        }
        KernelDesc::SoaKineticEnergyReduce { name, elem } => {
            let tile = plan_tiling(opts.arch, *elem, KernelKind::SoaColumnLoop { num_cols: 5, has_reduction: true });
            emit_soa_ke_reduce(b, name, tile, opts.use_transfer_ops);
        }
    }
}

struct MlirBuilder { out: String, next_id: u32 }

impl MlirBuilder {
    fn new() -> Self { Self { out: String::with_capacity(8192), next_id: 0 } }
    fn reset_ssa(&mut self) { self.next_id = 0; }
    fn fresh(&mut self, p: &str) -> String { let id = self.next_id; self.next_id += 1; format!("%{p}{id}") }

    fn wrap_memref_1d(&mut self, ptr: &str, len: &str, elem: &str, ind: &str) -> String {
        let dty = "!llvm.struct<(ptr, ptr, i64, array<1 x i64>, array<1 x i64>)>";
        let (c0, c1, du, d1, d2, d3, d4, d5, mr) = (
            self.fresh("z"), self.fresh("o"), self.fresh("du"), self.fresh("d"), self.fresh("d"),
            self.fresh("d"), self.fresh("d"), self.fresh("d"), self.fresh("m"),
        );
        writeln!(
            self.out,
            "{ind}{c0} = arith.constant 0 : i64\n{ind}{c1} = arith.constant 1 : i64\n{ind}{du} = llvm.mlir.undef : {dty}\n\
             {ind}{d1} = llvm.insertvalue {ptr}, {du}[0] : {dty}\n{ind}{d2} = llvm.insertvalue {ptr}, {d1}[1] : {dty}\n\
             {ind}{d3} = llvm.insertvalue {c0}, {d2}[2] : {dty}\n{ind}{d4} = llvm.insertvalue {len}, {d3}[3, 0] : {dty}\n\
             {ind}{d5} = llvm.insertvalue {c1}, {d4}[4, 0] : {dty}\n{ind}{mr} = builtin.unrealized_conversion_cast {d5} : {dty} to memref<?x{elem}>"
        ).unwrap();
        mr
    }

    fn wrap_memref_2d(&mut self, ptr: &str, rows: &str, cols: &str, elem: &str, ind: &str) -> String {
        let dty = "!llvm.struct<(ptr, ptr, i64, array<2 x i64>, array<2 x i64>)>";
        let (c0, c1, du, d1, d2, d3, d4, d5, d6, d7, mr) = (
            self.fresh("z"), self.fresh("o"), self.fresh("du"), self.fresh("d"), self.fresh("d"),
            self.fresh("d"), self.fresh("d"), self.fresh("d"), self.fresh("d"), self.fresh("d"), self.fresh("m"),
        );
        writeln!(
            self.out,
            "{ind}{c0} = arith.constant 0 : i64\n{ind}{c1} = arith.constant 1 : i64\n{ind}{du} = llvm.mlir.undef : {dty}\n\
             {ind}{d1} = llvm.insertvalue {ptr}, {du}[0] : {dty}\n{ind}{d2} = llvm.insertvalue {ptr}, {d1}[1] : {dty}\n\
             {ind}{d3} = llvm.insertvalue {c0}, {d2}[2] : {dty}\n{ind}{d4} = llvm.insertvalue {rows}, {d3}[3, 0] : {dty}\n\
             {ind}{d5} = llvm.insertvalue {cols}, {d4}[3, 1] : {dty}\n{ind}{d6} = llvm.insertvalue {cols}, {d5}[4, 0] : {dty}\n\
             {ind}{d7} = llvm.insertvalue {c1}, {d6}[4, 1] : {dty}\n{ind}{mr} = builtin.unrealized_conversion_cast {d7} : {dty} to memref<?x?x{elem}>"
        ).unwrap();
        mr
    }

    fn vload(&mut self, mem: &str, idxs: &str, mty: &str, vty: &str, pad: &str, transfer: bool, ind: &str) -> String {
        let out = self.fresh("vl");
        if transfer { writeln!(self.out, "{ind}{out} = vector.transfer_read {mem}[{idxs}], {pad} {{in_bounds = [true]}} : {mty}, {vty}").unwrap(); }
        else { writeln!(self.out, "{ind}{out} = vector.load {mem}[{idxs}] : {mty}, {vty}").unwrap(); }
        out
    }

    fn vstore(&mut self, val: &str, mem: &str, idxs: &str, mty: &str, vty: &str, transfer: bool, ind: &str) {
        if transfer { writeln!(self.out, "{ind}vector.transfer_write {val}, {mem}[{idxs}] {{in_bounds = [true]}} : {vty}, {mty}").unwrap(); }
        else { writeln!(self.out, "{ind}vector.store {val}, {mem}[{idxs}] : {mty}, {vty}").unwrap(); }
    }

    fn vec_fma(&mut self, a: &str, b: &str, c: &str, elem: ElemType, vty: &str, ind: &str) -> String {
        let out = self.fresh("vfma");
        if elem.is_float() { writeln!(self.out, "{ind}{out} = vector.fma {a}, {b}, {c} : {vty}").unwrap(); }
        else {
            let m = self.fresh("vmul");
            writeln!(self.out, "{ind}{m} = arith.muli {a}, {b} : {vty}\n{ind}{out} = arith.addi {m}, {c} : {vty}").unwrap();
        }
        out
    }

    fn scalar_fma(&mut self, a: &str, b: &str, c: &str, elem: ElemType, ind: &str) -> String {
        let (out, et) = (self.fresh("sfma"), elem.mlir_name());
        if elem.is_float() { writeln!(self.out, "{ind}{out} = math.fma {a}, {b}, {c} : {et}").unwrap(); }
        else {
            let m = self.fresh("smul");
            writeln!(self.out, "{ind}{m} = arith.muli {a}, {b} : {et}\n{ind}{out} = arith.addi {m}, {c} : {et}").unwrap();
        }
        out
    }

    fn lane_step(&mut self, tile: TileConfig, mult: usize, ind: &str) -> String {
        let c = self.fresh("vlane");
        writeln!(self.out, "{ind}{c} = arith.constant {} : index", tile.vec_lanes * mult).unwrap();
        if tile.scalable {
            let (vs, st) = (self.fresh("vs"), self.fresh("vstep"));
            writeln!(self.out, "{ind}{vs} = vector.vscale\n{ind}{st} = arith.muli {c}, {vs} : index").unwrap();
            st
        } else { c }
    }
}

/// 1A. Cache-tiled explicit `vector` SAXPY (`y[i] = alpha * x[i] + y[i]`) + peeled scalar epilogue.
fn emit_saxpy_vector(b: &mut MlirBuilder, name: &str, tile: TileConfig, tr: bool) {
    b.reset_ssa();
    let (et, vty, mty, u) = (tile.elem.mlir_name(), tile.mlir_vec_type(), format!("memref<?x{}>", tile.elem.mlir_name()), tile.unroll_factor);
    writeln!(b.out, "  func.func @{name}(%n_i64: i64, %alpha: {et}, %px: !llvm.ptr {{llvm.noalias}}, %py: !llvm.ptr {{llvm.noalias}}) {{").unwrap();
    let (mx, my) = (b.wrap_memref_1d("%px", "%n_i64", et, "    "), b.wrap_memref_1d("%py", "%n_i64", et, "    "));
    writeln!(b.out, "    %c0 = arith.constant 0 : index\n    %c1 = arith.constant 1 : index\n    %l1 = arith.constant {} : index\n    %pad = arith.constant {} : {et}\n    %n = arith.index_cast %n_i64 : i64 to index", tile.l1_tile, tile.elem.zero_literal()).unwrap();
    let step = b.lane_step(tile, u, "    ");
    writeln!(b.out, "    %valpha = vector.broadcast %alpha : {et} to {vty}\n    scf.for %it = %c0 to %n step %l1 {{\n      %t_hi = arith.addi %it, %l1 : index\n      %t_end = arith.minsi %t_hi, %n : index\n      %t_len = arith.subi %t_end, %it : index\n      %rem = arith.remui %t_len, {step} : index\n      %v_end = arith.subi %t_end, %rem : index\n      scf.for %i = %it to %v_end step {step} {{").unwrap();
    for k in 0..u {
        let idx = if k == 0 { "%i".into() } else {
            let (off, ii) = (b.fresh("off"), b.fresh("idx"));
            writeln!(b.out, "        {off} = arith.constant {} : index\n        {ii} = arith.addi %i, {off} : index", k * tile.vec_lanes).unwrap();
            ii
        };
        let vx = b.vload(&mx, &idx, &mty, &vty, "%pad", tr, "        ");
        let vy = b.vload(&my, &idx, &mty, &vty, "%pad", tr, "        ");
        let vr = b.vec_fma("%valpha", &vx, &vy, tile.elem, &vty, "        ");
        b.vstore(&vr, &my, &idx, &mty, &vty, tr, "        ");
    }
    writeln!(b.out, "      }}\n      scf.for %i = %v_end to %t_end step %c1 {{\n        %sx = memref.load {mx}[%i] : {mty}\n        %sy = memref.load {my}[%i] : {mty}").unwrap();
    let sr = b.scalar_fma("%alpha", "%sx", "%sy", tile.elem, "        ");
    writeln!(b.out, "        memref.store {sr}, {my}[%i] : {mty}\n      }}\n    }}\n    return\n  }}\n").unwrap();
}

/// 1B. Cache-tiled `linalg.generic` SAXPY lowered via `--convert-linalg-to-loops`.
fn emit_saxpy_linalg(b: &mut MlirBuilder, name: &str, tile: TileConfig) {
    b.reset_ssa();
    let et = tile.elem.mlir_name();
    writeln!(b.out, "  func.func @{name}(%n_i64: i64, %alpha: {et}, %px: !llvm.ptr {{llvm.noalias}}, %py: !llvm.ptr {{llvm.noalias}}) {{").unwrap();
    let (mx, my) = (b.wrap_memref_1d("%px", "%n_i64", et, "    "), b.wrap_memref_1d("%py", "%n_i64", et, "    "));
    writeln!(b.out, "    %c0 = arith.constant 0 : index\n    %t = arith.constant {} : index\n    %n = arith.index_cast %n_i64 : i64 to index\n    scf.for %it = %c0 to %n step %t {{\n      %rem = arith.subi %n, %it : index\n      %sz = arith.minsi %t, %rem : index\n      %sx = memref.subview {mx}[%it] [%sz] [1] : memref<?x{et}> to memref<?x{et}, strided<[1], offset: ?>>\n      %sy = memref.subview {my}[%it] [%sz] [1] : memref<?x{et}> to memref<?x{et}, strided<[1], offset: ?>>\n      linalg.generic {{indexing_maps = [affine_map<(d0) -> (d0)>, affine_map<(d0) -> (d0)>], iterator_types = [\"parallel\"]}} ins(%sx : memref<?x{et}, strided<[1], offset: ?>>) outs(%sy : memref<?x{et}, strided<[1], offset: ?>>) {{\n      ^bb0(%in_x: {et}, %out_y: {et}):", tile.l1_tile).unwrap();
    let r = b.scalar_fma("%alpha", "%in_x", "%out_y", tile.elem, "        ");
    writeln!(b.out, "        linalg.yield {r} : {et}\n      }}\n    }}\n    return\n  }}\n").unwrap();
}

/// 2. Cache-tiled 1D 3-point Stencil with `vector.transfer_read`/`vector.fma` + peeled epilogue.
fn emit_stencil1d_vector(b: &mut MlirBuilder, name: &str, tile: TileConfig, tr: bool) {
    b.reset_ssa();
    let (et, vty, mty) = (tile.elem.mlir_name(), tile.mlir_vec_type(), format!("memref<?x{}>", tile.elem.mlir_name()));
    let mul_op = if tile.elem.is_float() { "arith.mulf" } else { "arith.muli" };
    writeln!(b.out, "  func.func @{name}(%n_i64: i64, %w0: {et}, %w1: {et}, %w2: {et}, %pin: !llvm.ptr {{llvm.noalias}}, %pout: !llvm.ptr {{llvm.noalias}}) {{").unwrap();
    let (min, mout) = (b.wrap_memref_1d("%pin", "%n_i64", et, "    "), b.wrap_memref_1d("%pout", "%n_i64", et, "    "));
    writeln!(b.out, "    %c2_i64 = arith.constant 2 : i64\n    %ok = arith.cmpi sgt, %n_i64, %c2_i64 : i64\n    scf.if %ok {{\n      %c1 = arith.constant 1 : index\n      %l1 = arith.constant {} : index\n      %pad = arith.constant {} : {et}\n      %n = arith.index_cast %n_i64 : i64 to index\n      %ub = arith.subi %n, %c1 : index", tile.l1_tile, tile.elem.zero_literal()).unwrap();
    let step = b.lane_step(tile, 1, "      ");
    writeln!(b.out, "      %vw0 = vector.broadcast %w0 : {et} to {vty}\n      %vw1 = vector.broadcast %w1 : {et} to {vty}\n      %vw2 = vector.broadcast %w2 : {et} to {vty}\n      scf.for %it = %c1 to %ub step %l1 {{\n        %t_hi = arith.addi %it, %l1 : index\n        %t_end = arith.minsi %t_hi, %ub : index\n        %t_len = arith.subi %t_end, %it : index\n        %rem = arith.remui %t_len, {step} : index\n        %v_end = arith.subi %t_end, %rem : index\n        scf.for %i = %it to %v_end step {step} {{\n          %im1 = arith.subi %i, %c1 : index\n          %ip1 = arith.addi %i, %c1 : index").unwrap();
    let vp = b.vload(&min, "%im1", &mty, &vty, "%pad", tr, "          ");
    let vc = b.vload(&min, "%i", &mty, &vty, "%pad", tr, "          ");
    let vn = b.vload(&min, "%ip1", &mty, &vty, "%pad", tr, "          ");
    let t0 = b.fresh("st0");
    writeln!(b.out, "          {t0} = {mul_op} %vw0, {vp} : {vty}").unwrap();
    let t1 = b.vec_fma("%vw1", &vc, &t0, tile.elem, &vty, "          ");
    let t2 = b.vec_fma("%vw2", &vn, &t1, tile.elem, &vty, "          ");
    b.vstore(&t2, &mout, "%i", &mty, &vty, tr, "          ");
    writeln!(b.out, "        }}\n        scf.for %i = %v_end to %t_end step %c1 {{\n          %im1 = arith.subi %i, %c1 : index\n          %ip1 = arith.addi %i, %c1 : index\n          %sp = memref.load {min}[%im1] : {mty}\n          %sc = memref.load {min}[%i] : {mty}\n          %sn = memref.load {min}[%ip1] : {mty}\n          %ss0 = {mul_op} %w0, %sp : {et}").unwrap();
    let st1 = b.scalar_fma("%w1", "%sc", "%ss0", tile.elem, "          ");
    let st2 = b.scalar_fma("%w2", "%sn", &st1, tile.elem, "          ");
    writeln!(b.out, "          memref.store {st2}, {mout}[%i] : {mty}\n        }}\n      }}\n    }}\n    return\n  }}\n").unwrap();
}

/// 3A. 3-level cache-tiled `linalg.matmul` GEMM (`C[M,N] += A[M,K] * B[K,N]`).
fn emit_gemm_linalg(b: &mut MlirBuilder, name: &str, plan: GemmTilePlan) {
    b.reset_ssa();
    let et = plan.base.elem.mlir_name();
    writeln!(b.out, "  func.func @{name}(%m_i64: i64, %k_i64: i64, %n_i64: i64, %pa: !llvm.ptr {{llvm.noalias}}, %pb: !llvm.ptr {{llvm.noalias}}, %pc: !llvm.ptr {{llvm.noalias}}) {{").unwrap();
    let (ma, mb, mc) = (
        b.wrap_memref_2d("%pa", "%m_i64", "%k_i64", et, "    "),
        b.wrap_memref_2d("%pb", "%k_i64", "%n_i64", et, "    "),
        b.wrap_memref_2d("%pc", "%m_i64", "%n_i64", et, "    "),
    );
    writeln!(
        b.out,
        "    %c0 = arith.constant 0 : index\n    %tm = arith.constant {} : index\n    %tk = arith.constant {} : index\n    %tn = arith.constant {} : index\n    %m = arith.index_cast %m_i64 : i64 to index\n    %k = arith.index_cast %k_i64 : i64 to index\n    %n = arith.index_cast %n_i64 : i64 to index\n    scf.for %jc = %c0 to %n step %tn {{\n      %rn = arith.subi %n, %jc : index\n      %sn = arith.minsi %tn, %rn : index\n      scf.for %pc_i = %c0 to %k step %tk {{\n        %rk = arith.subi %k, %pc_i : index\n        %sk = arith.minsi %tk, %rk : index\n        %subB = memref.subview {mb}[%pc_i, %jc] [%sk, %sn] [1, 1] : memref<?x?x{et}> to memref<?x?x{et}, strided<[?, 1], offset: ?>>\n        scf.for %ic = %c0 to %m step %tm {{\n          %rm = arith.subi %m, %ic : index\n          %sm = arith.minsi %tm, %rm : index\n          %subA = memref.subview {ma}[%ic, %pc_i] [%sm, %sk] [1, 1] : memref<?x?x{et}> to memref<?x?x{et}, strided<[?, 1], offset: ?>>\n          %subC = memref.subview {mc}[%ic, %jc] [%sm, %sn] [1, 1] : memref<?x?x{et}> to memref<?x?x{et}, strided<[?, 1], offset: ?>>\n          linalg.matmul ins(%subA, %subB : memref<?x?x{et}, strided<[?, 1], offset: ?>>, memref<?x?x{et}, strided<[?, 1], offset: ?>>) outs(%subC : memref<?x?x{et}, strided<[?, 1], offset: ?>>)\n        }}\n      }}\n    }}\n    return\n  }}\n",
        plan.mc, plan.kc, plan.nc
    ).unwrap();
}

/// 3B. BLIS cache- + register-tiled `vector.fma` GEMM (`4x16`/`4x32`/`4x4`/`4x[4]`) + full M/N epilogues.
fn emit_gemm_vector(b: &mut MlirBuilder, name: &str, plan: GemmTilePlan, tr: bool) {
    b.reset_ssa();
    let (et, vty, mr, nr, panels) = (plan.base.elem.mlir_name(), plan.base.mlir_vec_type(), plan.mr, plan.nr, plan.nr_panels);
    let mty2 = format!("memref<?x?x{et}>");
    writeln!(b.out, "  func.func @{name}(%m_i64: i64, %k_i64: i64, %n_i64: i64, %pa: !llvm.ptr {{llvm.noalias}}, %pb: !llvm.ptr {{llvm.noalias}}, %pc: !llvm.ptr {{llvm.noalias}}) {{").unwrap();
    let (ma, mb, mc) = (
        b.wrap_memref_2d("%pa", "%m_i64", "%k_i64", et, "    "),
        b.wrap_memref_2d("%pb", "%k_i64", "%n_i64", et, "    "),
        b.wrap_memref_2d("%pc", "%m_i64", "%n_i64", et, "    "),
    );
    writeln!(b.out, "    %c0 = arith.constant 0 : index\n    %c1 = arith.constant 1 : index\n    %mr = arith.constant {mr} : index\n    %tm = arith.constant {} : index\n    %tk = arith.constant {} : index\n    %tn = arith.constant {} : index\n    %pad = arith.constant {} : {et}\n    %m = arith.index_cast %m_i64 : i64 to index\n    %k = arith.index_cast %k_i64 : i64 to index\n    %n = arith.index_cast %n_i64 : i64 to index", plan.mc, plan.kc, plan.nc, plan.base.elem.zero_literal()).unwrap();
    let nr_step = b.lane_step(plan.base, 1, "    ");
    let nr_tot = if panels == 1 { nr_step.clone() } else { b.lane_step(plan.base, panels, "    ") };

    writeln!(b.out, "    scf.for %jc = %c0 to %n step %tn {{\n      %jc_hi = arith.addi %jc, %tn : index\n      %jc_end = arith.minsi %jc_hi, %n : index\n      %jn_len = arith.subi %jc_end, %jc : index\n      %jn_rt = arith.remui %jn_len, {nr_tot} : index\n      %jn_ve = arith.subi %jc_end, %jn_rt : index\n      %jn_r1 = arith.remui %jn_len, {nr_step} : index\n      %jn_1e = arith.subi %jc_end, %jn_r1 : index\n      scf.for %pc_i = %c0 to %k step %tk {{\n        %pc_hi = arith.addi %pc_i, %tk : index\n        %pc_end = arith.minsi %pc_hi, %k : index\n        scf.for %ic = %c0 to %m step %tm {{\n          %ic_hi = arith.addi %ic, %tm : index\n          %ic_end = arith.minsi %ic_hi, %m : index\n          %im_len = arith.subi %ic_end, %ic : index\n          %im_rem = arith.remui %im_len, %mr : index\n          %im_ve = arith.subi %ic_end, %im_rem : index\n          scf.for %ir = %ic to %im_ve step %mr {{").unwrap();
    let mut rows = vec!["%ir".to_string()];
    for r in 1..mr {
        let (cr, ri) = (b.fresh("cr"), b.fresh("r"));
        writeln!(b.out, "            {cr} = arith.constant {r} : index\n            {ri} = arith.addi %ir, {cr} : index").unwrap();
        rows.push(ri);
    }
    writeln!(b.out, "            scf.for %jr = %jc to %jn_ve step {nr_tot} {{").unwrap();
    emit_gemm_micro_panel(b, &ma, &mb, &mc, &rows, "%jr", "%pc_i", "%pc_end", plan.base.elem, &mty2, &vty, nr, panels, tr, "              ");
    writeln!(b.out, "            }}").unwrap();
    if panels > 1 {
        writeln!(b.out, "            scf.for %jr = %jn_ve to %jn_1e step {nr_step} {{").unwrap();
        emit_gemm_micro_panel(b, &ma, &mb, &mc, &rows, "%jr", "%pc_i", "%pc_end", plan.base.elem, &mty2, &vty, nr, 1, tr, "              ");
        writeln!(b.out, "            }}").unwrap();
    }
    writeln!(b.out, "            scf.for %jr = %jn_1e to %jc_end step %c1 {{").unwrap();
    for ri in &rows { emit_gemm_scalar_cell(b, &ma, &mb, &mc, ri, "%jr", "%pc_i", "%pc_end", plan.base.elem, &mty2, "              "); }
    writeln!(b.out, "            }}\n          }}\n          scf.for %ir = %im_ve to %ic_end step %c1 {{\n            scf.for %jr = %jc to %jn_1e step {nr_step} {{").unwrap();
    emit_gemm_micro_panel(b, &ma, &mb, &mc, &["%ir".into()], "%jr", "%pc_i", "%pc_end", plan.base.elem, &mty2, &vty, nr, 1, tr, "              ");
    writeln!(b.out, "            }}\n            scf.for %jr = %jn_1e to %jc_end step %c1 {{").unwrap();
    emit_gemm_scalar_cell(b, &ma, &mb, &mc, "%ir", "%jr", "%pc_i", "%pc_end", plan.base.elem, &mty2, "              ");
    writeln!(b.out, "            }}\n          }}\n        }}\n      }}\n    }}\n    return\n  }}\n").unwrap();
}

#[allow(clippy::too_many_arguments)]
fn emit_gemm_micro_panel(
    b: &mut MlirBuilder, ma: &str, mb: &str, mc: &str, rows: &[String], jr: &str, k_lo: &str, k_hi: &str,
    elem: ElemType, mty2: &str, vty: &str, nr: usize, panels: usize, tr: bool, ind: &str,
) {
    let et = elem.mlir_name();
    let mut cols = vec![jr.to_string()];
    for p in 1..panels {
        let (cp, ci) = (b.fresh("cp"), b.fresh("jc"));
        writeln!(b.out, "{ind}{cp} = arith.constant {} : index\n{ind}{ci} = arith.addi {jr}, {cp} : index", p * nr).unwrap();
        cols.push(ci);
    }
    let n_acc = rows.len() * panels;
    let (mut inits, mut ivars) = (Vec::with_capacity(n_acc), Vec::with_capacity(n_acc));
    for ri in rows {
        for ci in &cols {
            inits.push(b.vload(mc, &format!("{ri}, {ci}"), mty2, vty, "%pad", tr, ind));
            ivars.push(b.fresh("ca"));
        }
    }
    let (res_base, k_iv) = (b.fresh("cres"), b.fresh("kk"));
    let lhs = if n_acc == 1 { res_base.clone() } else { format!("{res_base}:{n_acc}") };
    let pairs: Vec<String> = ivars.iter().zip(&inits).map(|(a, i)| format!("{a} = {i}")).collect();
    let rtys = vec![vty; n_acc].join(", ");
    writeln!(b.out, "{ind}{lhs} = scf.for {k_iv} = {k_lo} to {k_hi} step %c1 iter_args({}) -> ({rtys}) {{", pairs.join(", ")).unwrap();
    let sub = format!("{ind}  ");
    let b_vecs: Vec<String> = cols.iter().map(|ci| b.vload(mb, &format!("{k_iv}, {ci}"), mty2, vty, "%pad", tr, &sub)).collect();
    let mut nexts = Vec::with_capacity(n_acc);
    for (r_i, ri) in rows.iter().enumerate() {
        let (a_s, a_v) = (b.fresh("as"), b.fresh("av"));
        writeln!(b.out, "{sub}{a_s} = memref.load {ma}[{ri}, {k_iv}] : {mty2}\n{sub}{a_v} = vector.broadcast {a_s} : {et} to {vty}").unwrap();
        for (p_i, bv) in b_vecs.iter().enumerate() {
            nexts.push(b.vec_fma(&a_v, bv, &ivars[r_i * panels + p_i], elem, vty, &sub));
        }
    }
    writeln!(b.out, "{sub}scf.yield {} : {rtys}\n{ind}}}", nexts.join(", ")).unwrap();
    for (r_i, ri) in rows.iter().enumerate() {
        for (p_i, ci) in cols.iter().enumerate() {
            let v = if n_acc == 1 { res_base.clone() } else { format!("{res_base}#{}", r_i * panels + p_i) };
            b.vstore(&v, mc, &format!("{ri}, {ci}"), mty2, vty, tr, ind);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_gemm_scalar_cell(b: &mut MlirBuilder, ma: &str, mb: &str, mc: &str, r: &str, c: &str, k_lo: &str, k_hi: &str, elem: ElemType, mty2: &str, ind: &str) {
    let et = elem.mlir_name();
    let (c0, acc, res, kk, av, bv) = (b.fresh("cs"), b.fresh("sa"), b.fresh("sr"), b.fresh("kk"), b.fresh("a"), b.fresh("b"));
    writeln!(b.out, "{ind}{c0} = memref.load {mc}[{r}, {c}] : {mty2}\n{ind}{res} = scf.for {kk} = {k_lo} to {k_hi} step %c1 iter_args({acc} = {c0}) -> ({et}) {{\n{ind}  {av} = memref.load {ma}[{r}, {kk}] : {mty2}\n{ind}  {bv} = memref.load {mb}[{kk}, {c}] : {mty2}").unwrap();
    let nxt = b.scalar_fma(&av, &bv, &acc, elem, &format!("{ind}  "));
    writeln!(b.out, "{ind}  scf.yield {nxt} : {et}\n{ind}}}\n{ind}memref.store {res}, {mc}[{r}, {c}] : {mty2}").unwrap();
}

/// 4. Fixed-dimension Vector Dot Search (64-dim AVX-512 holds query in 4 ZMM regs across DB scan).
fn emit_vector_dot_search(b: &mut MlirBuilder, name: &str, tile: TileConfig, dim: usize, tr: bool) {
    b.reset_ssa();
    let (et, vty) = (tile.elem.mlir_name(), tile.mlir_vec_type());
    let (mty1, mty2) = (format!("memref<?x{et}>"), format!("memref<?x?x{et}>"));
    let mul_op = if tile.elem.is_float() { "arith.mulf" } else { "arith.muli" };
    writeln!(b.out, "  func.func @{name}(%num_i64: i64, %pq: !llvm.ptr {{llvm.noalias}}, %pdb: !llvm.ptr {{llvm.noalias}}, %pscores: !llvm.ptr {{llvm.noalias}}) {{\n    %dim_i64 = arith.constant {dim} : i64").unwrap();
    let (mq, mdb, msc) = (
        b.wrap_memref_1d("%pq", "%dim_i64", et, "    "),
        b.wrap_memref_2d("%pdb", "%num_i64", "%dim_i64", et, "    "),
        b.wrap_memref_1d("%pscores", "%num_i64", et, "    "),
    );
    writeln!(b.out, "    %c0 = arith.constant 0 : index\n    %c1 = arith.constant 1 : index\n    %pad = arith.constant {} : {et}\n    %num = arith.index_cast %num_i64 : i64 to index", tile.elem.zero_literal()).unwrap();

    if !tile.scalable && dim % tile.vec_lanes == 0 && (dim / tile.vec_lanes) <= 4 {
        let chunks = dim / tile.vec_lanes;
        let (mut offs, mut q_vecs) = (Vec::with_capacity(chunks), Vec::with_capacity(chunks));
        for c in 0..chunks {
            let co = b.fresh("qo");
            writeln!(b.out, "    {co} = arith.constant {} : index", c * tile.vec_lanes).unwrap();
            let qv = b.vload(&mq, &co, &mty1, &vty, "%pad", tr, "    ");
            offs.push(co); q_vecs.push(qv);
        }
        writeln!(b.out, "    %c4 = arith.constant 4 : index\n    %rrem = arith.remui %num, %c4 : index\n    %r_end = arith.subi %num, %rrem : index\n    scf.for %row = %c0 to %r_end step %c4 {{").unwrap();
        let emit_row = |b: &mut MlirBuilder, ri: &str| {
            let mut acc = String::new();
            for (c, (co, qv)) in offs.iter().zip(&q_vecs).enumerate() {
                let dv = b.vload(&mdb, &format!("{ri}, {co}"), &mty2, &vty, "%pad", tr, "      ");
                if c == 0 { acc = b.fresh("dp"); writeln!(b.out, "      {acc} = {mul_op} {qv}, {dv} : {vty}").unwrap(); }
                else { acc = b.vec_fma(qv, &dv, &acc, tile.elem, &vty, "      "); }
            }
            let sc = b.fresh("sc");
            writeln!(b.out, "      {sc} = vector.reduction <add>, {acc} : {vty} into {et}\n      memref.store {sc}, {msc}[{ri}] : {mty1}").unwrap();
        };
        for r in 0..4 {
            let ri = if r == 0 { "%row".into() } else {
                let (cr, rr) = (b.fresh("cr"), b.fresh("rr"));
                writeln!(b.out, "      {cr} = arith.constant {r} : index\n      {rr} = arith.addi %row, {cr} : index").unwrap();
                rr
            };
            emit_row(b, &ri);
        }
        writeln!(b.out, "    }}\n    scf.for %row = %r_end to %num step %c1 {{").unwrap();
        emit_row(b, "%row");
        writeln!(b.out, "    }}").unwrap();
    } else {
        writeln!(b.out, "    %dim = arith.constant {dim} : index").unwrap();
        let step = b.lane_step(tile, 1, "    ");
        writeln!(b.out, "    %drem = arith.remui %dim, {step} : index\n    %d_end = arith.subi %dim, %drem : index\n    %vz = vector.broadcast %pad : {et} to {vty}\n    scf.for %row = %c0 to %num step %c1 {{\n      %vacc = scf.for %d = %c0 to %d_end step {step} iter_args(%acc = %vz) -> ({vty}) {{").unwrap();
        let qv = b.vload(&mq, "%d", &mty1, &vty, "%pad", tr, "        ");
        let dv = b.vload(&mdb, "%row, %d", &mty2, &vty, "%pad", tr, "        ");
        let nxt = b.vec_fma(&qv, &dv, "%acc", tile.elem, &vty, "        ");
        writeln!(b.out, "        scf.yield {nxt} : {vty}\n      }}\n      %hsum = vector.reduction <add>, %vacc : {vty} into {et}\n      %tot = scf.for %d = %d_end to %dim step %c1 iter_args(%s = %hsum) -> ({et}) {{\n        %sq = memref.load {mq}[%d] : {mty1}\n        %sd = memref.load {mdb}[%row, %d] : {mty2}").unwrap();
        let ns = b.scalar_fma("%sq", "%sd", "%s", tile.elem, "        ");
        writeln!(b.out, "        scf.yield {ns} : {et}\n      }}\n      memref.store %tot, {msc}[%row] : {mty1}\n    }}").unwrap();
    }
    writeln!(b.out, "    return\n  }}\n").unwrap();
}

/// 5. Explicit SoA masked kinetic-energy reduction (`sum_{active} 0.5 * m * (vx^2 + vy^2 + vz^2)`).
fn emit_soa_ke_reduce(b: &mut MlirBuilder, name: &str, tile: TileConfig, tr: bool) {
    b.reset_ssa();
    let (et, vty, v_i8, v_i1, u) = (tile.elem.mlir_name(), tile.mlir_vec_type(), tile.mlir_vec_type_for("i8"), tile.mlir_vec_type_for("i1"), tile.unroll_factor.min(4));
    let mty = format!("memref<?x{et}>");
    writeln!(b.out, "  func.func @{name}(%n_i64: i64, %p_act: !llvm.ptr {{llvm.noalias}}, %p_m: !llvm.ptr {{llvm.noalias}}, %p_vx: !llvm.ptr {{llvm.noalias}}, %p_vy: !llvm.ptr {{llvm.noalias}}, %p_vz: !llvm.ptr {{llvm.noalias}}) -> {et} {{").unwrap();
    let (mact, mm, mvx, mvy, mvz) = (
        b.wrap_memref_1d("%p_act", "%n_i64", "i8", "    "), b.wrap_memref_1d("%p_m", "%n_i64", et, "    "),
        b.wrap_memref_1d("%p_vx", "%n_i64", et, "    "), b.wrap_memref_1d("%p_vy", "%n_i64", et, "    "),
        b.wrap_memref_1d("%p_vz", "%n_i64", et, "    "),
    );
    writeln!(b.out, "    %c0 = arith.constant 0 : index\n    %c1 = arith.constant 1 : index\n    %z = arith.constant 0.0 : {et}\n    %half = arith.constant 0.5 : {et}\n    %z8 = arith.constant 0 : i8\n    %n = arith.index_cast %n_i64 : i64 to index").unwrap();
    let step = b.lane_step(tile, u, "    ");
    writeln!(b.out, "    %rem = arith.remui %n, {step} : index\n    %v_end = arith.subi %n, %rem : index\n    %vz = vector.broadcast %z : {et} to {vty}\n    %vhalf = vector.broadcast %half : {et} to {vty}\n    %vz8 = vector.broadcast %z8 : i8 to {v_i8}").unwrap();
    let accs: Vec<String> = (0..u).map(|k| format!("%acc{k}")).collect();
    let iargs: Vec<String> = accs.iter().map(|a| format!("{a} = %vz")).collect();
    let rtys = vec![vty.as_str(); u].join(", ");
    let lhs = if u == 1 { "%vres".into() } else { format!("%vres:{u}") };
    writeln!(b.out, "    {lhs} = scf.for %i = %c0 to %v_end step {step} iter_args({}) -> ({rtys}) {{", iargs.join(", ")).unwrap();
    let mut nexts = Vec::with_capacity(u);
    for k in 0..u {
        let idx = if k == 0 { "%i".into() } else {
            let (co, ii) = (b.fresh("co"), b.fresh("ix"));
            writeln!(b.out, "      {co} = arith.constant {} : index\n      {ii} = arith.addi %i, {co} : index", k * tile.vec_lanes).unwrap();
            ii
        };
        let va = b.vload(&mact, &idx, "memref<?xi8>", &v_i8, "%z8", tr, "      ");
        let mask = b.fresh("msk");
        writeln!(b.out, "      {mask} = arith.cmpi ne, {va}, %vz8 : {v_i8}").unwrap();
        let vm = b.vload(&mm, &idx, &mty, &vty, "%z", tr, "      ");
        let vx = b.vload(&mvx, &idx, &mty, &vty, "%z", tr, "      ");
        let vy = b.vload(&mvy, &idx, &mty, &vty, "%z", tr, "      ");
        let vz_c = b.vload(&mvz, &idx, &mty, &vty, "%z", tr, "      ");
        let v2 = b.fresh("v2");
        writeln!(b.out, "      {v2} = arith.mulf {vx}, {vx} : {vty}").unwrap();
        let v2y = b.vec_fma(&vy, &vy, &v2, tile.elem, &vty, "      ");
        let v2z = b.vec_fma(&vz_c, &vz_c, &v2y, tile.elem, &vty, "      ");
        let (hm, ke, mke, na) = (b.fresh("hm"), b.fresh("ke"), b.fresh("mke"), b.fresh("na"));
        writeln!(b.out, "      {hm} = arith.mulf %vhalf, {vm} : {vty}\n      {ke} = arith.mulf {hm}, {v2z} : {vty}\n      {mke} = arith.select {mask}, {ke}, %vz : {v_i1}, {vty}\n      {na} = arith.addf {}, {mke} : {vty}", accs[k]).unwrap();
        nexts.push(na);
    }
    writeln!(b.out, "      scf.yield {} : {rtys}\n    }}", nexts.join(", ")).unwrap();
    let mut sum_v = if u == 1 { "%vres".into() } else { "%vres#0".to_string() };
    for k in 1..u {
        let nxt = b.fresh("vsum");
        writeln!(b.out, "    {nxt} = arith.addf {sum_v}, %vres#{k} : {vty}").unwrap();
        sum_v = nxt;
    }
    writeln!(b.out, "    %hsum = vector.reduction <add>, {sum_v} : {vty} into {et}\n    %tot = scf.for %i = %v_end to %n step %c1 iter_args(%s = %hsum) -> ({et}) {{\n      %sa = memref.load {mact}[%i] : memref<?xi8>\n      %cond = arith.cmpi ne, %sa, %z8 : i8\n      %sm = memref.load {mm}[%i] : {mty}\n      %sx = memref.load {mvx}[%i] : {mty}\n      %sy = memref.load {mvy}[%i] : {mty}\n      %sz = memref.load {mvz}[%i] : {mty}\n      %xx = arith.mulf %sx, %sx : {et}").unwrap();
    let xy = b.scalar_fma("%sy", "%sy", "%xx", tile.elem, "      ");
    let xyz = b.scalar_fma("%sz", "%sz", &xy, tile.elem, "      ");
    writeln!(b.out, "      %shm = arith.mulf %half, %sm : {et}\n      %ske = arith.mulf %shm, {xyz} : {et}\n      %sel = arith.select %cond, %ske, %z : {et}\n      %ns = arith.addf %s, %sel : {et}\n      scf.yield %ns : {et}\n    }}\n    return %tot : {et}\n  }}\n").unwrap();
}

// ================================================================================================
// Unified HIR FusedColumnLoop -> MLIR `vector` + Peeled Scalar Epilogue Lowering
// ================================================================================================

fn emit_hir_fused_loop(
    b: &mut MlirBuilder, sym: &str, func: &HirFunction, fl: &FusedLoop, structs: &[StructLayout], opts: &VectorEmitOptions,
) -> Result<EmittedKernelInfo, String> {
    b.reset_ssa();
    let mut cols: Vec<(u32, HirType)> = fl.col_accesses.iter().map(|a| (a.col_idx, a.elem_ty.clone())).collect();
    cols.sort_by_key(|(c, _)| *c);
    cols.dedup_by_key(|(c, _)| *c);
    let outer_ids = collect_fused_outer_refs(fl);
    let tile = plan_tiling(opts.arch, choose_fused_elem_type(fl, &cols), KernelKind::SoaColumnLoop { num_cols: cols.len().max(1), has_reduction: fl.reduction.is_some() });

    let (mut params, mut col_tys, mut outer_args) = (vec!["%n_i64: i64".to_string()], HashMap::new(), HashMap::new());
    for &(c, ref ty) in &cols { params.push(format!("%p_col{c}: !llvm.ptr {{llvm.noalias}}")); col_tys.insert(c, ty.clone()); }
    for (j, &oid) in outer_ids.iter().enumerate() {
        let (oty, arg) = (func.ops[oid.index()].ty.clone(), format!("%outer{j}"));
        params.push(format!("{arg}: {}", mlir_type(&oty, structs)));
        outer_args.insert(oid, (arg, oty));
    }
    let red_info = fl.reduction.as_ref().map(|r| (r, mlir_type(&r.kind.result_type(), structs)));
    let ret_sig = red_info.as_ref().map(|(_, mt)| format!(" -> {mt}")).unwrap_or_default();
    writeln!(b.out, "  func.func @{sym}({}){ret_sig} {{", params.join(", ")).unwrap();

    let mut col_memrefs = HashMap::new();
    for &(c, ref ty) in &cols { col_memrefs.insert(c, b.wrap_memref_1d(&format!("%p_col{c}"), "%n_i64", mlir_col_memref_elem_type(ty), "    ")); }
    writeln!(b.out, "    %c0 = arith.constant 0 : index\n    %c1 = arith.constant 1 : index\n    %n = arith.index_cast %n_i64 : i64 to index").unwrap();
    let step = b.lane_step(tile, 1, "    ");
    writeln!(b.out, "    %rem = arith.remui %n, {step} : index\n    %v_end = arith.subi %n, %rem : index").unwrap();

    let mut outer_vecs = HashMap::new();
    for (&oid, (sarg, oty)) in &outer_args {
        let (smt, vb) = (mlir_type(oty, structs), b.fresh("vout"));
        writeln!(b.out, "    {vb} = vector.broadcast {sarg} : {smt} to {}", tile.mlir_vec_type_for(&smt)).unwrap();
        outer_vecs.insert(oid, vb);
    }
    if cols.iter().any(|(_, t)| *t == HirType::Bool) {
        writeln!(b.out, "    %c0_i8 = arith.constant 0 : i8\n    %vz_i8 = vector.broadcast %c0_i8 : i8 to {}", tile.mlir_vec_type_for("i8")).unwrap();
    }

    let mut fma_count = 0usize;
    let red_vty = red_info.as_ref().map(|(_, mt)| tile.mlir_vec_type_for(mt));
    if let Some((r, mt)) = &red_info {
        let lit = if matches!(r.kind, ReductionKind::SumF32 | ReductionKind::SumF64) { "0.0" } else { "0" };
        let rvty = red_vty.as_ref().unwrap();
        writeln!(b.out, "    %acc_s0 = arith.constant {lit} : {mt}\n    %acc_v0 = vector.broadcast %acc_s0 : {mt} to {rvty}\n    %vacc = scf.for %i = %c0 to %v_end step {step} iter_args(%va = %acc_v0) -> ({rvty}) {{").unwrap();
    } else {
        writeln!(b.out, "    scf.for %i = %c0 to %v_end step {step} {{").unwrap();
    }
    emit_hir_loop_body(b, fl, tile, structs, &col_memrefs, &col_tys, &outer_args, &outer_vecs, opts.use_transfer_ops, true, &red_info, &mut fma_count);
    writeln!(b.out, "    }}").unwrap();

    if let (Some((_, mt)), Some(rvty)) = (&red_info, &red_vty) {
        writeln!(b.out, "    %hsum = vector.reduction <add>, %vacc : {rvty} into {mt}\n    %sres = scf.for %i = %v_end to %n step %c1 iter_args(%sa = %hsum) -> ({mt}) {{").unwrap();
    } else {
        writeln!(b.out, "    scf.for %i = %v_end to %n step %c1 {{").unwrap();
    }
    emit_hir_loop_body(b, fl, tile, structs, &col_memrefs, &col_tys, &outer_args, &outer_vecs, opts.use_transfer_ops, false, &red_info, &mut fma_count);
    writeln!(b.out, "    }}").unwrap();

    if let Some((_, mt)) = &red_info { writeln!(b.out, "    return %sres : {mt}\n  }}\n").unwrap(); }
    else { writeln!(b.out, "    return\n  }}\n").unwrap(); }

    Ok(EmittedKernelInfo {
        symbol: sym.into(), source_fn: func.qualified_name.clone(), tile,
        has_predicate: fl.predicate.is_some(), has_update: fl.update_body.is_some(),
        has_reduction: fl.reduction.is_some(), fma_ops_emitted: fma_count,
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_hir_loop_body(
    b: &mut MlirBuilder, fl: &FusedLoop, tile: TileConfig, structs: &[StructLayout],
    col_memrefs: &HashMap<u32, String>, col_tys: &HashMap<u32, HirType>,
    outer_args: &HashMap<OpId, (String, HirType)>, outer_vecs: &HashMap<OpId, String>,
    transfer: bool, is_vec: bool, red_info: &Option<(&vuro_hir::FusedReduction, String)>, fma_count: &mut usize,
) {
    let mut ctx = HirRegionCtx { b, tile, structs, col_memrefs, col_tys, outer_args, outer_vecs, transfer, is_vec, cache: HashMap::new(), locals: HashMap::new(), fma_count };
    let pred = fl.predicate.as_ref().and_then(|p| ctx.emit_region(p, "      ", None));
    let (acc_var, zero_var) = if is_vec { ("%va", "%acc_v0") } else { ("%sa", "%acc_s0") };
    if let Some(cond) = pred {
        let mut origs = BTreeMap::new();
        for &wc in &fl.write_cols { origs.insert(wc, ctx.load_col(wc, "      ")); }
        let mut deferred = BTreeMap::new();
        if let Some(u) = &fl.update_body { ctx.emit_region(u, "      ", Some(&mut deferred)); }
        for (wc, nv) in deferred {
            let sel = ctx.emit_select(&cond, &nv, &origs[&wc], &col_tys[&wc], "      ");
            ctx.store_col(wc, &sel, "      ");
            ctx.cache.insert(wc, sel);
        }
        if let Some((r, mt)) = red_info {
            let term = ctx.emit_region(&r.expr, "      ", None).unwrap_or_else(|| zero_var.into());
            let masked = ctx.emit_select(&cond, &term, zero_var, &r.kind.result_type(), "      ");
            ctx.emit_red_yield(r.kind, acc_var, &masked, mt, "      ");
        }
    } else {
        if let Some(u) = &fl.update_body { ctx.emit_region(u, "      ", None); }
        if let Some((r, mt)) = red_info {
            let term = ctx.emit_region(&r.expr, "      ", None).unwrap_or_else(|| zero_var.into());
            ctx.emit_red_yield(r.kind, acc_var, &term, mt, "      ");
        }
    }
}

struct HirRegionCtx<'a> {
    b: &'a mut MlirBuilder,
    tile: TileConfig,
    structs: &'a [StructLayout],
    col_memrefs: &'a HashMap<u32, String>,
    col_tys: &'a HashMap<u32, HirType>,
    outer_args: &'a HashMap<OpId, (String, HirType)>,
    outer_vecs: &'a HashMap<OpId, String>,
    transfer: bool,
    is_vec: bool,
    cache: HashMap<u32, String>,
    locals: HashMap<LocalId, String>,
    fma_count: &'a mut usize,
}

impl<'a> HirRegionCtx<'a> {
    fn ty_str(&self, scalar_mt: &str) -> String { if self.is_vec { self.tile.mlir_vec_type_for(scalar_mt) } else { scalar_mt.to_string() } }

    fn emit_select(&mut self, cond: &str, tv: &str, ev: &str, ty: &HirType, ind: &str) -> String {
        let (smt, out) = (mlir_type(ty, self.structs), self.b.fresh("sel"));
        if self.is_vec {
            writeln!(self.b.out, "{ind}{out} = arith.select {cond}, {tv}, {ev} : {}, {}", self.tile.mlir_vec_type_for("i1"), self.tile.mlir_vec_type_for(&smt)).unwrap();
        } else {
            writeln!(self.b.out, "{ind}{out} = arith.select {cond}, {tv}, {ev} : {smt}").unwrap();
        }
        out
    }

    fn emit_red_yield(&mut self, kind: ReductionKind, acc: &str, term: &str, smt: &str, ind: &str) {
        let (op, ty, nxt) = (if matches!(kind, ReductionKind::SumF32 | ReductionKind::SumF64) { "arith.addf" } else { "arith.addi" }, self.ty_str(smt), self.b.fresh("na"));
        writeln!(self.b.out, "{ind}{nxt} = {op} {acc}, {term} : {ty}\n{ind}scf.yield {nxt} : {ty}").unwrap();
    }

    fn load_col(&mut self, c: u32, ind: &str) -> String {
        if let Some(v) = self.cache.get(&c) { return v.clone(); }
        let (mr, ty) = (self.col_memrefs[&c].clone(), self.col_tys[&c].clone());
        let mem_et = mlir_col_memref_elem_type(&ty);
        let raw = if self.is_vec {
            let (mty, vty) = (format!("memref<?x{mem_et}>"), self.tile.mlir_vec_type_for(mem_et));
            let pad = if ty == HirType::Bool { "%c0_i8".into() } else {
                let p = self.b.fresh("pad");
                writeln!(self.b.out, "{ind}{p} = arith.constant {} : {mem_et}", if ty.is_float() { "0.0" } else { "0" }).unwrap();
                p
            };
            self.b.vload(&mr, "%i", &mty, &vty, &pad, self.transfer, ind)
        } else {
            let r = self.b.fresh("cl");
            writeln!(self.b.out, "{ind}{r} = memref.load {mr}[%i] : memref<?x{mem_et}>").unwrap();
            r
        };
        let res = if ty == HirType::Bool {
            let m = self.b.fresh("cb");
            if self.is_vec { writeln!(self.b.out, "{ind}{m} = arith.cmpi ne, {raw}, %vz_i8 : {}", self.tile.mlir_vec_type_for("i8")).unwrap(); }
            else { writeln!(self.b.out, "{ind}{m} = arith.cmpi ne, {raw}, %c0_i8 : i8").unwrap(); }
            m
        } else { raw };
        self.cache.insert(c, res.clone());
        res
    }

    fn store_col(&mut self, c: u32, val: &str, ind: &str) {
        let (mr, ty) = (self.col_memrefs[&c].clone(), self.col_tys[&c].clone());
        let mem_et = mlir_col_memref_elem_type(&ty);
        if self.is_vec {
            let (mty, vty) = (format!("memref<?x{mem_et}>"), self.tile.mlir_vec_type_for(mem_et));
            if ty == HirType::Bool {
                let v8 = self.b.fresh("vb8");
                writeln!(self.b.out, "{ind}{v8} = arith.extui {val} : {} to {vty}", self.tile.mlir_vec_type_for("i1")).unwrap();
                self.b.vstore(&v8, &mr, "%i", &mty, &vty, self.transfer, ind);
            } else { self.b.vstore(val, &mr, "%i", &mty, &vty, self.transfer, ind); }
        } else if ty == HirType::Bool {
            let b8 = self.b.fresh("b8");
            writeln!(self.b.out, "{ind}{b8} = arith.extui {val} : i1 to i8\n{ind}memref.store {b8}, {mr}[%i] : memref<?xi8>").unwrap();
        } else {
            writeln!(self.b.out, "{ind}memref.store {val}, {mr}[%i] : memref<?x{mem_et}>").unwrap();
        }
    }

    fn emit_region(&mut self, region: &SubExprRegion, ind: &str, mut deferred: Option<&mut BTreeMap<u32, String>>) -> Option<String> {
        let fmas = detect_fma_adds(region);
        let mut vals: Vec<Option<String>> = vec![None; region.ops.len()];
        for (idx, node) in region.ops.iter().enumerate() {
            if let Some(&(a_id, b_id, c_id)) = fmas.get(&idx) {
                let (va, vb, vc) = (vals[a_id.index()].clone().unwrap_or_default(), vals[b_id.index()].clone().unwrap_or_default(), vals[c_id.index()].clone().unwrap_or_default());
                let (ty, out) = (self.ty_str(&mlir_type(&node.ty, self.structs)), self.b.fresh("fma"));
                if self.is_vec { writeln!(self.b.out, "{ind}{out} = vector.fma {va}, {vb}, {vc} : {ty}").unwrap(); *self.fma_count += 1; }
                else { writeln!(self.b.out, "{ind}{out} = math.fma {va}, {vb}, {vc} : {ty}").unwrap(); }
                vals[idx] = Some(out);
                continue;
            }
            vals[idx] = match &node.op {
                HirOp::Nop => None,
                HirOp::RowIndex if !self.is_vec => { let r = self.b.fresh("ri"); writeln!(self.b.out, "{ind}{r} = arith.index_cast %i : index to i64").unwrap(); Some(r) }
                HirOp::OuterRef(o) => if self.is_vec { self.outer_vecs.get(o).cloned() } else { self.outer_args.get(o).map(|(s, _)| s.clone()) },
                HirOp::ConstInt { bits, ty } => {
                    let (mt, sc) = (mlir_type(ty, self.structs), self.b.fresh("ci"));
                    let v = if matches!(ty, HirType::I32 | HirType::U32) { (*bits as i32) as i64 } else { *bits as i64 };
                    writeln!(self.b.out, "{ind}{sc} = arith.constant {v} : {mt}").unwrap();
                    Some(self.maybe_bcast(&sc, &mt, ind))
                }
                HirOp::ConstFloat { bits, ty } => {
                    let (f32, sc) = (*ty == HirType::F32, self.b.fresh("cf"));
                    let mt = if f32 { "f32" } else { "f64" };
                    writeln!(self.b.out, "{ind}{sc} = arith.constant {} : {mt}", fmt_mlir_float(*bits, f32)).unwrap();
                    Some(self.maybe_bcast(&sc, mt, ind))
                }
                HirOp::ConstBool(bv) => {
                    let sc = self.b.fresh("cb");
                    writeln!(self.b.out, "{ind}{sc} = arith.constant {bv}").unwrap();
                    Some(self.maybe_bcast(&sc, "i1", ind))
                }
                HirOp::LocalLoad(l) => self.locals.get(l).cloned(),
                HirOp::LocalStore { local, val } => { if let Some(v) = vals[val.index()].clone() { self.locals.insert(*local, v); } None }
                HirOp::ColLoad { col_idx, .. } => Some(self.load_col(*col_idx, ind)),
                HirOp::ColStore { col_idx, val, .. } => {
                    let vv = vals[val.index()].clone().unwrap_or_default();
                    self.cache.insert(*col_idx, vv.clone());
                    if let Some(dw) = deferred.as_deref_mut() { dw.insert(*col_idx, vv); } else { self.store_col(*col_idx, &vv, ind); }
                    None
                }
                HirOp::Binary { op, lhs, rhs } => {
                    let (lv, rv) = (vals[lhs.index()].clone().unwrap_or_default(), vals[rhs.index()].clone().unwrap_or_default());
                    let lty = &region.ops[lhs.index()].ty;
                    let mut inst = fmt_binary_inst(*op, lty, &lv, &rv, self.structs);
                    if self.is_vec {
                        let smt = mlir_type(lty, self.structs);
                        let vty = self.tile.mlir_vec_type_for(&smt);
                        if let Some(pos) = inst.rfind(" : ") { inst.truncate(pos + 3); inst.push_str(&vty); }
                    }
                    let out = self.b.fresh("b");
                    writeln!(self.b.out, "{ind}{out} = {inst}").unwrap();
                    Some(out)
                }
                HirOp::Unary { op, operand } => {
                    let xv = vals[operand.index()].clone().unwrap_or_default();
                    if !self.is_vec {
                        let next = &mut self.b.next_id;
                        Some(emit_unary_inst(&mut self.b.out, *op, &node.ty, &xv, self.structs, ind, |p| { let id = *next; *next += 1; format!("%s{p}{id}") }))
                    } else {
                        let (smt, out) = (mlir_type(&node.ty, self.structs), self.b.fresh("vu"));
                        let vty = self.tile.mlir_vec_type_for(&smt);
                        match op {
                            HirUnaryOp::Neg if node.ty.is_float() => writeln!(self.b.out, "{ind}{out} = arith.negf {xv} : {vty}").unwrap(),
                            HirUnaryOp::Neg => { let z = self.const_bcast("0", &smt, ind); writeln!(self.b.out, "{ind}{out} = arith.subi {z}, {xv} : {vty}").unwrap(); }
                            HirUnaryOp::Not => { let t = self.const_bcast("true", "i1", ind); writeln!(self.b.out, "{ind}{out} = arith.xori {xv}, {t} : {vty}").unwrap(); }
                            HirUnaryOp::BitNot => { let m = self.const_bcast("-1", &smt, ind); writeln!(self.b.out, "{ind}{out} = arith.xori {xv}, {m} : {vty}").unwrap(); }
                        }
                        Some(out)
                    }
                }
                HirOp::Select { cond, then_val, else_val } => Some(self.emit_select(
                    &vals[cond.index()].clone().unwrap_or_default(),
                    &vals[then_val.index()].clone().unwrap_or_default(),
                    &vals[else_val.index()].clone().unwrap_or_default(), &node.ty, ind,
                )),
                _ => None,
            };
        }
        region.yield_val.and_then(|y| vals.get(y.index()).cloned().flatten())
    }

    fn maybe_bcast(&mut self, sc: &str, smt: &str, ind: &str) -> String {
        if !self.is_vec { return sc.to_string(); }
        let vc = self.b.fresh("vc");
        writeln!(self.b.out, "{ind}{vc} = vector.broadcast {sc} : {smt} to {}", self.tile.mlir_vec_type_for(smt)).unwrap();
        vc
    }

    fn const_bcast(&mut self, lit: &str, smt: &str, ind: &str) -> String {
        let sc = self.b.fresh("uc");
        if smt == "i1" { writeln!(self.b.out, "{ind}{sc} = arith.constant {lit}").unwrap(); }
        else { writeln!(self.b.out, "{ind}{sc} = arith.constant {lit} : {smt}").unwrap(); }
        self.maybe_bcast(&sc, smt, ind)
    }
}

fn detect_fma_adds(region: &SubExprRegion) -> HashMap<usize, (OpId, OpId, OpId)> {
    let mut fmas = HashMap::new();
    for (idx, node) in region.ops.iter().enumerate() {
        if !node.ty.is_float() { continue; }
        if let HirOp::Binary { op: HirBinOp::Add, lhs, rhs } = node.op {
            if let Some(HirOp::Binary { op: HirBinOp::Mul, lhs: a, rhs: b }) = region.ops.get(lhs.index()).map(|n| &n.op) { fmas.insert(idx, (*a, *b, rhs)); }
            else if let Some(HirOp::Binary { op: HirBinOp::Mul, lhs: a, rhs: b }) = region.ops.get(rhs.index()).map(|n| &n.op) { fmas.insert(idx, (*a, *b, lhs)); }
        }
    }
    fmas
}

fn choose_fused_elem_type(fl: &FusedLoop, cols: &[(u32, HirType)]) -> ElemType {
    if let Some(e) = fl.reduction.as_ref().and_then(|r| ElemType::from_hir_type(&r.kind.result_type())) { return e; }
    if cols.iter().any(|(_, t)| *t == HirType::F64) { return ElemType::F64; }
    cols.iter().find_map(|(_, t)| ElemType::from_hir_type(t)).unwrap_or(ElemType::F32)
}

fn collect_fused_outer_refs(fl: &FusedLoop) -> Vec<OpId> {
    let mut set = BTreeSet::new();
    for r in [fl.predicate.as_ref(), fl.update_body.as_ref(), fl.reduction.as_ref().map(|x| &x.expr)].into_iter().flatten() {
        for n in &r.ops { if let HirOp::OuterRef(o) = n.op { set.insert(o); } }
    }
    set.into_iter().collect()
}
