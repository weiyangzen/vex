//! Target-neutral MLIR 20.1.2 `gpu.module` / `gpu.func` emitter (`C-MLIR` Rule 7 & 8).
//!
//! Lowers `GpuOffloadEligible` `FusedColumnLoop` kernels from `vuro_hir::HirProgram` into
//! verified `gpu.module @vuro_gpu_kernels { gpu.func @...(...) kernel { ... gpu.return } }`.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

use vuro_hir::{
    FusedLoop, HirFunction, HirOp, HirProgram, HirType, LocalId, OpId, ReductionKind,
    StructLayout, SubExprRegion,
};

use crate::types::{
    emit_unary_inst, fmt_binary_inst, fmt_mlir_float, mangle_fn_name, mlir_col_memref_elem_type,
    mlir_type,
};

/// Emits a valid MLIR 20.1.2 `gpu.module` containing `gpu.func` kernels for every
/// `GpuOffloadEligible` `FusedColumnLoop` in `hir`.
pub fn emit_gpu_mlir(hir: &HirProgram) -> String {
    let mut out = String::with_capacity(2048);
    writeln!(out, "// VURO Target-Neutral GPU MLIR 20.1.2 (dialects: gpu, arith, scf, memref)").unwrap();
    writeln!(out, "module attributes {{gpu.container_module}} {{").unwrap();
    writeln!(out, "  gpu.module @vuro_gpu_kernels {{").unwrap();

    let mut count = 0usize;
    for func in &hir.functions {
        let fn_sym = mangle_fn_name(func);
        for (op_id, fl) in func.fused_loops() {
            let Some(gpu) = &fl.parallel_plan.gpu else { continue; };
            count += 1;
            let ksym = format!("__vuro_gpu_{fn_sym}_op{}", op_id.0);
            emit_gpu_kernel(&mut out, &ksym, gpu.block_size, fl, func, &hir.struct_layouts);
        }
    }
    if count == 0 {
        writeln!(out, "    // No GpuOffloadEligible fused loops found.").unwrap();
    }
    writeln!(out, "  }}\n}}").unwrap();
    out
}

fn emit_gpu_kernel(
    out: &mut String,
    ksym: &str,
    block_size: u32,
    fl: &FusedLoop,
    func: &HirFunction,
    structs: &[StructLayout],
) {
    let mut cols: Vec<(u32, HirType)> = fl.col_accesses.iter().map(|a| (a.col_idx, a.elem_ty.clone())).collect();
    cols.sort_by_key(|(c, _)| *c);
    cols.dedup_by_key(|(c, _)| *c);

    let outer_ids = collect_outer_refs(fl);
    let mut params = vec!["%n: index".to_string()];
    let (mut col_memrefs, mut col_tys, mut outer_args) = (HashMap::new(), HashMap::new(), HashMap::new());
    for &(c, ref ty) in &cols {
        let name = format!("%col{c}");
        params.push(format!("{name}: memref<?x{}>", mlir_col_memref_elem_type(ty)));
        col_memrefs.insert(c, name);
        col_tys.insert(c, ty.clone());
    }
    for (j, &oid) in outer_ids.iter().enumerate() {
        let arg = format!("%outer{j}");
        params.push(format!("{arg}: {}", mlir_type(&func.ops[oid.index()].ty, structs)));
        outer_args.insert(oid, arg);
    }
    let red_info = fl.reduction.as_ref().map(|r| {
        let mt = mlir_type(&r.kind.result_type(), structs);
        params.push(format!("%out_red: memref<?x{mt}>"));
        (r, mt)
    });

    writeln!(out, "    // block_size={block_size} read={:?} write={:?}", fl.read_cols, fl.write_cols).unwrap();
    writeln!(out, "    gpu.func @{ksym}({}) kernel {{", params.join(", ")).unwrap();
    writeln!(out, "      %bid = gpu.block_id x").unwrap();
    writeln!(out, "      %bdim = gpu.block_dim x").unwrap();
    writeln!(out, "      %tid = gpu.thread_id x").unwrap();
    writeln!(out, "      %base = arith.muli %bid, %bdim : index").unwrap();
    writeln!(out, "      %idx = arith.addi %base, %tid : index").unwrap();
    writeln!(out, "      %in_bounds = arith.cmpi ult, %idx, %n : index").unwrap();
    if cols.iter().any(|(_, t)| *t == HirType::Bool) {
        writeln!(out, "      %c0_i8 = arith.constant 0 : i8").unwrap();
    }
    writeln!(out, "      scf.if %in_bounds {{").unwrap();

    let mut ge = GpuEmitter { out, next: 0, structs, col_memrefs, col_tys, outer_args, locals: HashMap::new() };
    let pred = fl.predicate.as_ref().and_then(|p| ge.emit_region(p, "        "));
    match pred {
        Some(cond) => {
            writeln!(ge.out, "        scf.if {cond} {{").unwrap();
            if let Some(u) = &fl.update_body { ge.emit_region(u, "          "); }
            if let Some((r, mt)) = &red_info {
                if let Some(v) = ge.emit_region(&r.expr, "          ") {
                    writeln!(ge.out, "          memref.store {v}, %out_red[%idx] : memref<?x{mt}>").unwrap();
                }
                let lit = match r.kind { ReductionKind::SumF32 | ReductionKind::SumF64 => "0.0", _ => "0" };
                let z = ge.fresh("gz");
                writeln!(ge.out, "        }} else {{").unwrap();
                writeln!(ge.out, "          {z} = arith.constant {lit} : {mt}").unwrap();
                writeln!(ge.out, "          memref.store {z}, %out_red[%idx] : memref<?x{mt}>").unwrap();
                writeln!(ge.out, "        }}").unwrap();
            } else {
                writeln!(ge.out, "        }}").unwrap();
            }
        }
        None => {
            if let Some(u) = &fl.update_body { ge.emit_region(u, "        "); }
            if let Some((r, mt)) = &red_info {
                if let Some(v) = ge.emit_region(&r.expr, "        ") {
                    writeln!(ge.out, "        memref.store {v}, %out_red[%idx] : memref<?x{mt}>").unwrap();
                }
            }
        }
    }
    writeln!(out, "      }}\n      gpu.return\n    }}").unwrap();
}

struct GpuEmitter<'a> {
    out: &'a mut String,
    next: u32,
    structs: &'a [StructLayout],
    col_memrefs: HashMap<u32, String>,
    col_tys: HashMap<u32, HirType>,
    outer_args: HashMap<OpId, String>,
    locals: HashMap<LocalId, String>,
}

impl<'a> GpuEmitter<'a> {
    fn fresh(&mut self, p: &str) -> String {
        let id = self.next;
        self.next += 1;
        format!("%{p}{id}")
    }

    fn emit_region(&mut self, reg: &SubExprRegion, ind: &str) -> Option<String> {
        let mut vals: Vec<Option<String>> = vec![None; reg.ops.len()];
        for (idx, node) in reg.ops.iter().enumerate() {
            vals[idx] = match &node.op {
                HirOp::Nop => None,
                HirOp::RowIndex => {
                    let r = self.fresh("gri");
                    writeln!(self.out, "{ind}{r} = arith.index_cast %idx : index to i64").unwrap();
                    Some(r)
                }
                HirOp::OuterRef(o) => self.outer_args.get(o).cloned(),
                HirOp::ConstInt { bits, ty } => {
                    let c = self.fresh("gc");
                    match ty {
                        HirType::I32 | HirType::U32 => writeln!(self.out, "{ind}{c} = arith.constant {} : i32", *bits as i32).unwrap(),
                        _ => writeln!(self.out, "{ind}{c} = arith.constant {} : i64", *bits as i64).unwrap(),
                    }
                    Some(c)
                }
                HirOp::ConstFloat { bits, ty } => {
                    let c = self.fresh("gcf");
                    let is_f32 = *ty == HirType::F32;
                    writeln!(self.out, "{ind}{c} = arith.constant {} : {}", fmt_mlir_float(*bits, is_f32), if is_f32 { "f32" } else { "f64" }).unwrap();
                    Some(c)
                }
                HirOp::ConstBool(b) => {
                    let c = self.fresh("gcb");
                    writeln!(self.out, "{ind}{c} = arith.constant {b}").unwrap();
                    Some(c)
                }
                HirOp::LocalLoad(l) => self.locals.get(l).cloned(),
                HirOp::LocalStore { local, val } => {
                    if let Some(v) = vals[val.index()].clone() { self.locals.insert(*local, v); }
                    None
                }
                HirOp::ColLoad { col_idx, .. } => {
                    let (mref, ty) = (self.col_memrefs[col_idx].clone(), self.col_tys[col_idx].clone());
                    let elem = mlir_col_memref_elem_type(&ty);
                    let raw = self.fresh("gld");
                    writeln!(self.out, "{ind}{raw} = memref.load {mref}[%idx] : memref<?x{elem}>").unwrap();
                    if ty == HirType::Bool {
                        let b = self.fresh("gb");
                        writeln!(self.out, "{ind}{b} = arith.cmpi ne, {raw}, %c0_i8 : i8").unwrap();
                        Some(b)
                    } else { Some(raw) }
                }
                HirOp::ColStore { col_idx, val, .. } => {
                    let vv = vals[val.index()].clone().unwrap_or_default();
                    let (mref, ty) = (self.col_memrefs[col_idx].clone(), self.col_tys[col_idx].clone());
                    let elem = mlir_col_memref_elem_type(&ty);
                    if ty == HirType::Bool {
                        let b8 = self.fresh("gb8");
                        writeln!(self.out, "{ind}{b8} = arith.extui {vv} : i1 to i8").unwrap();
                        writeln!(self.out, "{ind}memref.store {b8}, {mref}[%idx] : memref<?xi8>").unwrap();
                    } else {
                        writeln!(self.out, "{ind}memref.store {vv}, {mref}[%idx] : memref<?x{elem}>").unwrap();
                    }
                    None
                }
                HirOp::Binary { op, lhs, rhs } => {
                    let (lv, rv) = (vals[lhs.index()].clone().unwrap_or_default(), vals[rhs.index()].clone().unwrap_or_default());
                    let out = self.fresh("gbin");
                    let inst = fmt_binary_inst(*op, &reg.ops[lhs.index()].ty, &lv, &rv, self.structs);
                    writeln!(self.out, "{ind}{out} = {inst}").unwrap();
                    Some(out)
                }
                HirOp::Unary { op, operand } => {
                    let xv = vals[operand.index()].clone().unwrap_or_default();
                    let next = &mut self.next;
                    Some(emit_unary_inst(self.out, *op, &node.ty, &xv, self.structs, ind, |p| {
                        let id = *next; *next += 1; format!("%g{p}{id}")
                    }))
                }
                HirOp::Select { cond, then_val, else_val } => {
                    let (cv, tv, ev) = (vals[cond.index()].clone().unwrap_or_default(), vals[then_val.index()].clone().unwrap_or_default(), vals[else_val.index()].clone().unwrap_or_default());
                    let out = self.fresh("gsel");
                    writeln!(self.out, "{ind}{out} = arith.select {cv}, {tv}, {ev} : {}", mlir_type(&node.ty, self.structs)).unwrap();
                    Some(out)
                }
                _ => None,
            };
        }
        reg.yield_val.and_then(|y| vals.get(y.index()).cloned().flatten())
    }
}

fn collect_outer_refs(fl: &FusedLoop) -> Vec<OpId> {
    let mut set = BTreeSet::new();
    for r in [fl.predicate.as_ref(), fl.update_body.as_ref(), fl.reduction.as_ref().map(|x| &x.expr)].into_iter().flatten() {
        for n in &r.ops { if let HirOp::OuterRef(o) = n.op { set.insert(o); } }
    }
    set.into_iter().collect()
}
