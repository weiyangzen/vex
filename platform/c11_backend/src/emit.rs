//! `VuroHIR v1.2` -> ISO C11 code generator.
//! Lowers 12-width scalars (`f16`, `u8_clamped`), zero-alloc `Result`/`Option` + `?` + uncatchable
//! `!Terminate`, 64-byte Auto-SoA `Table<T>` + fused `FusedTableLoop`, `<stdatomic.h>` `SharedSlice<T>`,
//! lexical `lease` + `BoundsCheckShift`, static CSR reactive graphs, 30-bit Perceus sticky RC, and
//! `@export(napi|napi_batch|web|faas)` wrappers with `O(k^2)` `noalias` pointer overlap checks.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use vuro_v12::{
    AssignOp, BinOp, ExportSpec, ExportTarget, ExternDeclHir, FusedTableLoop, HirV12Expr,
    HirV12Function, HirV12Param, HirV12Program, HirV12Stmt, HirV12Type, PerceusOpKind,
    ReactiveCsrNode, ReductionOp, ScalarType, SoaTableV12, UnaryOp,
};

use crate::runtime_hdr::C11_RUNTIME_PRELUDE;
use crate::{C11EmitOptions, TargetKind};

#[derive(Clone)] struct LocalVar { ty: HirV12Type, is_ptr: bool }
#[derive(Clone)] struct RowCtx { row_var: String, table_var: String, table_is_ptr: bool, idx_var: String }

pub fn emit_c11(hir: &HirV12Program, opts: &C11EmitOptions) -> Result<String, String> {
    C11Emitter::new(hir, opts).emit_program()
}

struct C11Emitter<'a> {
    hir: &'a HirV12Program, opts: &'a C11EmitOptions, out: String,
    soa_by_name: HashMap<String, &'a SoaTableV12>,
    fn_sigs: HashMap<String, (Vec<(bool, HirV12Type)>, HirV12Type)>,
    extern_fns: HashMap<String, (Vec<(bool, HirV12Type)>, HirV12Type)>,
    extern_namespaces: BTreeSet<String>,
    extern_ns_calls: BTreeMap<(String, String), Vec<HirV12Type>>,
    reactives: HashMap<String, &'a ReactiveCsrNode>,
    slices: BTreeMap<String, HirV12Type>, shared_slices: BTreeMap<String, HirV12Type>,
    buffers: BTreeMap<String, HirV12Type>, pools: BTreeMap<String, HirV12Type>,
    options: BTreeMap<String, HirV12Type>, results: BTreeMap<String, (HirV12Type, HirV12Type)>,
    checked_div: BTreeMap<&'static str, ScalarType>, checked_rem: BTreeMap<&'static str, ScalarType>,
    vars: HashMap<String, LocalVar>, cur_ret_ty: HirV12Type, tmp_id: u32, row_ctx: Option<RowCtx>,
}

impl<'a> C11Emitter<'a> {
    fn new(hir: &'a HirV12Program, opts: &'a C11EmitOptions) -> Self {
        let soa_by_name = hir.soa_tables.iter().map(|t| (t.struct_name.clone(), t)).collect();
        let fn_sigs = hir.functions.iter().map(|f| (f.name.clone(), (f.params.iter().map(|p| (p.is_inout, p.ty.clone())).collect(), f.ret_ty.clone()))).collect();
        let (mut extern_fns, mut extern_namespaces) = (HashMap::new(), BTreeSet::new());
        for ext in &hir.externs {
            match ext {
                ExternDeclHir::HostFn { name, params, ret_ty, .. } => {
                    extern_fns.insert(name.clone(), (params.iter().map(|p| (p.is_inout, p.ty.clone())).collect(), ret_ty.clone()));
                }
                ExternDeclHir::WebIdl { alias, .. } | ExternDeclHir::Wit { alias, .. } => { extern_namespaces.insert(alias.clone()); }
            }
        }
        let reactives = hir.reactive_csr.nodes.iter().map(|r| (r.name.clone(), r)).collect();
        Self {
            hir, opts, out: String::with_capacity(8192), soa_by_name, fn_sigs, extern_fns,
            extern_namespaces, extern_ns_calls: BTreeMap::new(), reactives,
            slices: BTreeMap::new(), shared_slices: BTreeMap::new(), buffers: BTreeMap::new(),
            pools: BTreeMap::new(), options: BTreeMap::new(), results: BTreeMap::new(),
            checked_div: BTreeMap::new(), checked_rem: BTreeMap::new(),
            vars: HashMap::new(), cur_ret_ty: HirV12Type::Void, tmp_id: 0, row_ctx: None,
        }
    }

    fn next_tmp(&mut self, prefix: &str) -> String { let id = self.tmp_id; self.tmp_id += 1; format!("_vuro_{prefix}_{id}") }

    fn emit_program(&mut self) -> Result<String, String> {
        self.collect_program_types();
        self.out.push_str(C11_RUNTIME_PRELUDE);
        let _ = writeln!(self.out, "\n/* Module: {} */", self.hir.module_name);
        self.emit_soa_types();
        self.emit_container_structs();
        self.emit_option_result_structs();
        self.emit_container_helpers();
        self.emit_checked_div_rem_helpers();
        self.emit_extern_decls();
        self.emit_reactive_graph();
        self.emit_fn_prototypes();
        for f in &self.hir.functions { self.emit_function(f); }
        self.emit_exports();
        if self.opts.target == TargetKind::Napi { self.emit_napi_glue(); }
        if self.opts.target == TargetKind::Faas { self.emit_faas_glue(); }
        if self.opts.emit_main_harness { self.emit_main_harness(); }
        Ok(std::mem::take(&mut self.out))
    }

    fn register_type(&mut self, ty: &HirV12Type) {
        match ty {
            HirV12Type::Slice(inner) => {
                let k = mangle_type(inner);
                if self.slices.contains_key(&k) { return; }
                self.register_type(inner); self.slices.insert(k, (**inner).clone());
                self.register_type(&HirV12Type::Result { ok: Box::new(HirV12Type::Slice(inner.clone())), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) });
            }
            HirV12Type::SharedSlice(inner) => {
                let k = mangle_type(inner);
                if !self.shared_slices.contains_key(&k) { self.register_type(inner); self.shared_slices.insert(k, (**inner).clone()); }
            }
            HirV12Type::Buffer(inner) => {
                let k = mangle_type(inner);
                if self.buffers.contains_key(&k) { return; }
                self.register_type(inner); self.buffers.insert(k, (**inner).clone());
                self.register_type(&HirV12Type::Slice(inner.clone()));
                self.register_type(&HirV12Type::Result { ok: Box::new(HirV12Type::Scalar(ScalarType::U64)), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) });
            }
            HirV12Type::Pool(inner) => {
                let k = mangle_type(inner);
                if self.pools.contains_key(&k) { return; }
                self.register_type(inner); self.pools.insert(k, (**inner).clone());
                self.register_type(&HirV12Type::Option(inner.clone()));
            }
            HirV12Type::Option(inner) => {
                let k = mangle_type(inner);
                if !self.options.contains_key(&k) { self.register_type(inner); self.options.insert(k, (**inner).clone()); }
            }
            HirV12Type::Result { ok, err } => {
                let k = format!("{}_{}", mangle_type(ok), mangle_type(err));
                if !self.results.contains_key(&k) { self.register_type(ok); self.register_type(err); self.results.insert(k, ((**ok).clone(), (**err).clone())); }
            }
            HirV12Type::Handle(inner) => self.register_type(inner),
            _ => {}
        }
    }

    fn collect_program_types(&mut self) {
        for t in &self.hir.soa_tables { for c in &t.columns { self.register_type(&c.ty); } }
        for ext in &self.hir.externs {
            if let ExternDeclHir::HostFn { params, ret_ty, .. } = ext {
                for p in params { self.register_type(&p.ty); }
                self.register_type(ret_ty);
            }
        }
        for r in &self.hir.reactive_csr.nodes { self.register_type(&r.ty); self.vars.clear(); self.collect_expr_types(&r.expr, Some(&r.ty)); }
        for f in &self.hir.functions {
            self.vars.clear();
            for p in &f.params { self.register_type(&p.ty); self.vars.insert(p.name.clone(), LocalVar { ty: p.ty.clone(), is_ptr: p.is_inout }); }
            self.register_type(&f.ret_ty); self.cur_ret_ty = f.ret_ty.clone();
            for st in &f.body { self.collect_stmt_types(st); }
        }
        self.vars.clear();
    }

    fn collect_stmt_types(&mut self, stmt: &HirV12Stmt) {
        match stmt {
            HirV12Stmt::Let { name, ty, init, .. } => { self.register_type(ty); self.collect_expr_types(init, Some(ty)); self.vars.insert(name.clone(), LocalVar { ty: ty.clone(), is_ptr: false }); }
            HirV12Stmt::Assign { lhs, rhs, .. } => { let lt = self.infer_expr_ty(lhs, None); self.collect_expr_types(lhs, None); self.collect_expr_types(rhs, Some(&lt)); }
            HirV12Stmt::Expr(e) => self.collect_expr_types(e, None),
            HirV12Stmt::BoundsCheckShift { off, count, .. } => { self.collect_expr_types(off, Some(&HirV12Type::Scalar(ScalarType::U64))); self.collect_expr_types(count, Some(&HirV12Type::Scalar(ScalarType::U64))); }
            HirV12Stmt::LeaseScope { target, view_name, body, .. } => {
                let elem = match self.vars.get(target).map(|v| &v.ty) { Some(HirV12Type::Buffer(t) | HirV12Type::Slice(t)) => (**t).clone(), _ => HirV12Type::Scalar(ScalarType::U8) };
                let sty = HirV12Type::Slice(Box::new(elem)); self.register_type(&sty);
                self.vars.insert(view_name.clone(), LocalVar { ty: sty, is_ptr: false });
                for s in body { self.collect_stmt_types(s); }
            }
            HirV12Stmt::If { cond, then_body, else_body } => { self.collect_expr_types(cond, Some(&HirV12Type::Bool)); for s in then_body { self.collect_stmt_types(s); } for s in else_body { self.collect_stmt_types(s); } }
            HirV12Stmt::While { cond, body } => { self.collect_expr_types(cond, Some(&HirV12Type::Bool)); for s in body { self.collect_stmt_types(s); } }
            HirV12Stmt::ForRange { var, start, end, body, .. } => {
                let it = self.infer_expr_ty(start, Some(&HirV12Type::Scalar(ScalarType::I64)));
                self.collect_expr_types(start, Some(&it)); self.collect_expr_types(end, Some(&it));
                self.vars.insert(var.clone(), LocalVar { ty: it, is_ptr: false });
                for s in body { self.collect_stmt_types(s); }
            }
            HirV12Stmt::MatchOption { scrutinee, some_var, some_body, none_body } => {
                let st = self.infer_expr_ty(scrutinee, None); self.collect_expr_types(scrutinee, Some(&st));
                if let HirV12Type::Option(inner) = st { self.vars.insert(some_var.clone(), LocalVar { ty: *inner, is_ptr: false }); }
                for s in some_body { self.collect_stmt_types(s); } for s in none_body { self.collect_stmt_types(s); }
            }
            HirV12Stmt::MatchResult { scrutinee, ok_var, ok_body, err_var, err_body, .. } => {
                let st = self.infer_expr_ty(scrutinee, None); self.collect_expr_types(scrutinee, Some(&st));
                if let HirV12Type::Result { ok, err } = st {
                    self.vars.insert(ok_var.clone(), LocalVar { ty: *ok, is_ptr: false });
                    self.vars.insert(err_var.clone(), LocalVar { ty: *err, is_ptr: false });
                }
                for s in ok_body { self.collect_stmt_types(s); } for s in err_body { self.collect_stmt_types(s); }
            }
            HirV12Stmt::FusedLoopStmt(fl) => self.collect_fused_loop_types(fl),
            HirV12Stmt::Perceus(_) => {}
            HirV12Stmt::Return(v) => { let rt = self.cur_ret_ty.clone(); if let Some(e) = v { self.collect_expr_types(e, Some(&rt)); } }
        }
    }

    fn collect_fused_loop_types(&mut self, fl: &FusedTableLoop) {
        let prev = self.vars.insert(fl.row_var.clone(), LocalVar { ty: HirV12Type::Struct(fl.struct_name.clone()), is_ptr: false });
        if let Some(p) = &fl.predicate { self.collect_expr_types(p, Some(&HirV12Type::Bool)); }
        for s in &fl.update_stmts { self.collect_stmt_types(s); }
        if let Some(m) = &fl.map_expr { self.collect_expr_types(m, None); }
        if let Some(re) = fl.reduction.as_ref().and_then(|r| r.expr.as_ref()) {
            let rv = &fl.reduction.as_ref().unwrap().var;
            let mty = fl.map_expr.as_ref().map(|m| self.infer_expr_ty(m, None)).unwrap_or_else(|| HirV12Type::Struct(fl.struct_name.clone()));
            let pr = self.vars.insert(rv.clone(), LocalVar { ty: mty, is_ptr: false });
            self.collect_expr_types(re, None);
            restore_var(&mut self.vars, rv, pr);
        }
        restore_var(&mut self.vars, &fl.row_var, prev);
    }

    fn collect_expr_types(&mut self, expr: &HirV12Expr, expected: Option<&HirV12Type>) {
        match expr {
            HirV12Expr::SomeVal(e) => self.collect_expr_types(e, match expected { Some(HirV12Type::Option(t)) => Some(t.as_ref()), _ => None }),
            HirV12Expr::OkVal(e) => self.collect_expr_types(e, match expected { Some(HirV12Type::Result { ok, .. }) => Some(ok.as_ref()), _ => None }),
            HirV12Expr::ErrVal(e) => self.collect_expr_types(e, match expected { Some(HirV12Type::Result { err, .. }) => Some(err.as_ref()), _ => None }),
            HirV12Expr::TryPropagate { inner, .. } => {
                let err_ty = match &self.cur_ret_ty { HirV12Type::Result { err, .. } => (**err).clone(), _ => HirV12Type::Scalar(ScalarType::I32) };
                let hint = expected.map(|t| HirV12Type::Result { ok: Box::new(t.clone()), err: Box::new(err_ty) });
                let it = self.infer_expr_ty(inner, hint.as_ref()); self.register_type(&it); self.collect_expr_types(inner, hint.as_ref());
            }
            HirV12Expr::Unary { operand, .. } => self.collect_expr_types(operand, expected),
            HirV12Expr::Binary { op, lhs, rhs, .. } => {
                let hint = match op { BinOp::And | BinOp::Or => Some(&HirV12Type::Bool), BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => None, _ => expected };
                let lt = self.infer_expr_ty(lhs, hint); self.collect_expr_types(lhs, hint); self.collect_expr_types(rhs, Some(&lt));
            }
            HirV12Expr::FieldGet { base, .. } => self.collect_expr_types(base, None),
            HirV12Expr::IndexGet { base, index, .. } => { self.collect_expr_types(base, None); self.collect_expr_types(index, Some(&HirV12Type::Scalar(ScalarType::U64))); }
            HirV12Expr::StructInit { struct_name, fields } => {
                let ft: Vec<(String, HirV12Type)> = self.soa_by_name.get(struct_name).map(|t| t.columns.iter().map(|c| (c.field_name.clone(), c.ty.clone())).collect()).unwrap_or_default();
                for (fnm, fe) in fields { self.collect_expr_types(fe, ft.iter().find(|(n, _)| n == fnm).map(|(_, t)| t)); }
            }
            HirV12Expr::Call { callee, args, .. } => {
                if callee == "div_checked" || callee == "rem_checked" {
                    let ok_h = match expected { Some(HirV12Type::Result { ok, .. }) => Some(ok.as_ref()), _ => None };
                    let sc = args.first().map(|(_, a)| self.infer_expr_ty(a, ok_h)).and_then(|t| if let HirV12Type::Scalar(s) = t { Some(s) } else { None }).unwrap_or(ScalarType::I64);
                    if callee == "div_checked" { self.checked_div.insert(mangle_scalar(sc), sc); } else { self.checked_rem.insert(mangle_scalar(sc), sc); }
                    self.register_type(&HirV12Type::Result { ok: Box::new(HirV12Type::Scalar(sc)), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) });
                    let st = HirV12Type::Scalar(sc); for (_, a) in args { self.collect_expr_types(a, Some(&st)); }
                    return;
                }
                let pt = self.fn_sigs.get(callee).or_else(|| self.extern_fns.get(callee)).map(|(ps, _)| ps.iter().map(|(_, t)| t.clone()).collect::<Vec<_>>());
                for (i, (_, a)) in args.iter().enumerate() { self.collect_expr_types(a, pt.as_ref().and_then(|v| v.get(i))); }
            }
            HirV12Expr::MethodCall { receiver, method, args } => {
                if let HirV12Expr::Var(ns) = receiver.as_ref() {
                    if self.extern_namespaces.contains(ns) {
                        let at: Vec<HirV12Type> = args.iter().map(|(_, a)| self.infer_expr_ty(a, Some(&HirV12Type::Scalar(ScalarType::U64)))).collect();
                        for ((_, a), t) in args.iter().zip(&at) { self.collect_expr_types(a, Some(t)); }
                        self.extern_ns_calls.entry((ns.clone(), method.clone())).or_insert(at);
                        return;
                    }
                }
                self.collect_expr_types(receiver, None); for (_, a) in args { self.collect_expr_types(a, None); }
            }
            HirV12Expr::AtomicOp { args, .. } => { for a in args { self.collect_expr_types(a, None); } }
            HirV12Expr::FusedPipeline(fl) => self.collect_fused_loop_types(fl),
            _ => {}
        }
    }

    fn infer_expr_ty(&self, expr: &HirV12Expr, expected: Option<&HirV12Type>) -> HirV12Type {
        match expr {
            HirV12Expr::IntLit(_) => match expected { Some(HirV12Type::Scalar(s)) if s.is_int() => HirV12Type::Scalar(*s), _ => HirV12Type::Scalar(ScalarType::I64) },
            HirV12Expr::FloatLit(_) => match expected { Some(HirV12Type::Scalar(s)) if s.is_float() => HirV12Type::Scalar(*s), _ => HirV12Type::Scalar(ScalarType::F64) },
            HirV12Expr::BoolLit(_) => HirV12Type::Bool,
            HirV12Expr::StrLit(_) => HirV12Type::Str,
            HirV12Expr::NoneLit => expected.cloned().unwrap_or_else(|| HirV12Type::Option(Box::new(HirV12Type::Scalar(ScalarType::I64)))),
            HirV12Expr::Var(n) => self.vars.get(n).map(|v| v.ty.clone()).or_else(|| self.reactives.get(n).map(|r| r.ty.clone())).unwrap_or_else(|| expected.cloned().unwrap_or(HirV12Type::Scalar(ScalarType::I64))),
            HirV12Expr::SomeVal(e) => HirV12Type::Option(Box::new(self.infer_expr_ty(e, match expected { Some(HirV12Type::Option(t)) => Some(t.as_ref()), _ => None }))),
            HirV12Expr::OkVal(e) => if let Some(rt @ HirV12Type::Result { .. }) = expected { rt.clone() } else { HirV12Type::Result { ok: Box::new(self.infer_expr_ty(e, None)), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) } },
            HirV12Expr::ErrVal(e) => if let Some(rt @ HirV12Type::Result { .. }) = expected { rt.clone() } else { HirV12Type::Result { ok: Box::new(HirV12Type::Scalar(ScalarType::I64)), err: Box::new(self.infer_expr_ty(e, None)) } },
            HirV12Expr::TryPropagate { inner, .. } => {
                let h = expected.map(|t| HirV12Type::Result { ok: Box::new(t.clone()), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) });
                match self.infer_expr_ty(inner, h.as_ref()) { HirV12Type::Result { ok, .. } => *ok, o => o }
            }
            HirV12Expr::Unary { op, operand } => if *op == UnaryOp::Not { HirV12Type::Bool } else { self.infer_expr_ty(operand, expected) },
            HirV12Expr::Binary { op, lhs, rhs, .. } => match op {
                BinOp::Or | BinOp::And | BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => HirV12Type::Bool,
                _ => { let lt = self.infer_expr_ty(lhs, expected); if matches!(lhs.as_ref(), HirV12Expr::IntLit(_) | HirV12Expr::FloatLit(_)) { self.infer_expr_ty(rhs, Some(&lt)) } else { lt } }
            },
            HirV12Expr::FieldGet { base, field } => {
                if let HirV12Type::Struct(sn) = self.infer_expr_ty(base, None) {
                    if let Some(col) = self.soa_by_name.get(&sn).and_then(|t| t.columns.iter().find(|c| &c.field_name == field)) { return col.ty.clone(); }
                }
                expected.cloned().unwrap_or(HirV12Type::Scalar(ScalarType::F64))
            }
            HirV12Expr::IndexGet { base, .. } => match self.infer_expr_ty(base, None) {
                HirV12Type::Slice(t) | HirV12Type::Buffer(t) => *t,
                HirV12Type::SoaTable { struct_name, .. } => HirV12Type::Struct(struct_name),
                _ => expected.cloned().unwrap_or(HirV12Type::Scalar(ScalarType::U8)),
            },
            HirV12Expr::StructInit { struct_name, .. } => HirV12Type::Struct(struct_name.clone()),
            HirV12Expr::Call { callee, args, .. } => {
                if let Some(sc) = cast_intrinsic_scalar(callee) { return HirV12Type::Scalar(sc); }
                match callee.as_str() {
                    "div_checked" | "rem_checked" => {
                        let oh = match expected { Some(HirV12Type::Result { ok, .. }) => Some(ok.as_ref()), _ => None };
                        let t = args.first().map(|(_, a)| self.infer_expr_ty(a, oh)).unwrap_or(HirV12Type::Scalar(ScalarType::I64));
                        HirV12Type::Result { ok: Box::new(t), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) }
                    }
                    "shl_masked" | "shr_masked" | "min_pure" | "max_pure" | "sqrt_pure" | "abs_pure" => {
                        args.first().map(|(_, a)| self.infer_expr_ty(a, expected)).unwrap_or_else(|| expected.cloned().unwrap_or(HirV12Type::Scalar(ScalarType::F64)))
                    }
                    _ => self.fn_sigs.get(callee).or_else(|| self.extern_fns.get(callee)).map(|(_, r)| r.clone()).unwrap_or_else(|| expected.cloned().unwrap_or(HirV12Type::Void)),
                }
            }
            HirV12Expr::MethodCall { receiver, method, .. } => match (self.infer_expr_ty(receiver, None), method.as_str()) {
                (_, "len") => HirV12Type::Scalar(ScalarType::U64),
                (HirV12Type::Slice(t) | HirV12Type::Buffer(t), "subslice") => HirV12Type::Result { ok: Box::new(HirV12Type::Slice(t)), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) },
                (HirV12Type::Buffer(_), "resize" | "grow") => HirV12Type::Result { ok: Box::new(HirV12Type::Scalar(ScalarType::U64)), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) },
                (HirV12Type::SoaTable { struct_name, .. }, "get") => HirV12Type::Struct(struct_name),
                (HirV12Type::Pool(t), "alloc") => HirV12Type::Handle(t),
                (HirV12Type::Pool(t), "get") => HirV12Type::Option(t),
                (HirV12Type::Pool(_), "free") => HirV12Type::Bool,
                _ => HirV12Type::Void,
            },
            HirV12Expr::AtomicOp { receiver, op, .. } => {
                let elem = match self.vars.get(receiver).map(|v| &v.ty) { Some(HirV12Type::SharedSlice(t)) => (**t).clone(), _ => HirV12Type::Scalar(ScalarType::U32) };
                match op.as_str() { "atomic_load" | "atomic_fetch_add" => elem, "cas" => HirV12Type::Bool, "futex_wait" | "futex_wake" => HirV12Type::Scalar(ScalarType::I32), _ => HirV12Type::Void }
            }
            HirV12Expr::FusedPipeline(fl) => match &fl.reduction {
                Some(r) if r.kind == ReductionOp::Count => HirV12Type::Scalar(ScalarType::U64),
                Some(r) => expected.cloned()
                    .or_else(|| fl.map_expr.as_ref().map(|m| self.infer_row_ty(m, &fl.row_var, &fl.struct_name)))
                    .or_else(|| r.expr.as_ref().map(|re| self.infer_row_ty(re, &r.var, &fl.struct_name)))
                    .unwrap_or(HirV12Type::Scalar(ScalarType::F64)),
                None => HirV12Type::Void,
            },
        }
    }

    fn infer_row_ty(&self, expr: &HirV12Expr, rv: &str, sn: &str) -> HirV12Type {
        match expr {
            HirV12Expr::FieldGet { base, field } if matches!(base.as_ref(), HirV12Expr::Var(n) if n == rv) => {
                self.soa_by_name.get(sn).and_then(|t| t.columns.iter().find(|c| &c.field_name == field)).map(|c| c.ty.clone()).unwrap_or(HirV12Type::Scalar(ScalarType::F64))
            }
            HirV12Expr::Binary { op, lhs, rhs, .. } => match op {
                BinOp::Or | BinOp::And | BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => HirV12Type::Bool,
                _ => { let lt = self.infer_row_ty(lhs, rv, sn); if matches!(lhs.as_ref(), HirV12Expr::FloatLit(_) | HirV12Expr::IntLit(_)) { self.infer_row_ty(rhs, rv, sn) } else { lt } }
            },
            HirV12Expr::Unary { operand, .. } => self.infer_row_ty(operand, rv, sn),
            _ => self.infer_expr_ty(expr, None),
        }
    }

    fn emit_soa_types(&mut self) {
        for t in &self.hir.soa_tables {
            let sn = &t.struct_name;
            let _ = writeln!(self.out, "\n/* 64-byte Auto-SoA Table: {sn} (SoA#{}, stride={}) */\ntypedef struct {{", t.id, t.row_stride_aos);
            if t.columns.is_empty() { let _ = writeln!(self.out, "    uint8_t _empty;"); }
            else { for c in &t.columns { let _ = writeln!(self.out, "    {} {};", c_type(&c.ty), c_ident(&c.field_name)); } }
            let _ = writeln!(self.out, "}} vuro_struct_{sn}_t;\ntypedef struct {{\n    size_t len; size_t cap; _Atomic int32_t rc;");
            for c in &t.columns { let _ = writeln!(self.out, "    _Alignas(64) {} *{};", c_type(&c.ty), c_ident(&c.field_name)); }
            let _ = writeln!(self.out, "}} vuro_soa_{sn}_t;\nVURO_INLINE vuro_soa_{sn}_t vuro_soa_{sn}_new(size_t cap) {{\n    size_t c = cap == 0u ? 8u : cap; vuro_soa_{sn}_t t = {{ 0 }}; t.cap = c; atomic_init(&t.rc, 0);");
            for col in &t.columns { let (ct, fnm) = (c_type(&col.ty), c_ident(&col.field_name)); let _ = writeln!(self.out, "    t.{fnm} = ({ct} *)vuro_alloc_aligned(VURO_SOA_ALIGN, c * sizeof({ct}));"); }
            let _ = writeln!(self.out, "    return t;\n}}\nVURO_INLINE void vuro_soa_{sn}_push(vuro_soa_{sn}_t *t, vuro_struct_{sn}_t row) {{\n    if (t->len >= t->cap) {{\n        size_t nc = t->cap == 0u ? 8u : t->cap * 2u;");
            for col in &t.columns {
                let (ct, fnm) = (c_type(&col.ty), c_ident(&col.field_name));
                let _ = writeln!(self.out, "        {ct} *n_{fnm} = ({ct} *)vuro_alloc_aligned(VURO_SOA_ALIGN, nc * sizeof({ct})); if (t->len > 0u && t->{fnm}) {{ memcpy(n_{fnm}, t->{fnm}, t->len * sizeof({ct})); }} free(t->{fnm}); t->{fnm} = n_{fnm};");
            }
            let _ = writeln!(self.out, "        t->cap = nc;\n    }}");
            for col in &t.columns { let fnm = c_ident(&col.field_name); let _ = writeln!(self.out, "    t->{fnm}[t->len] = row.{fnm};"); }
            let _ = writeln!(self.out, "    t->len += 1u;\n}}\nVURO_INLINE vuro_struct_{sn}_t vuro_soa_{sn}_get(const vuro_soa_{sn}_t *t, size_t idx) {{\n    if (idx >= t->len) {{ vuro_trap_oob(); }} vuro_struct_{sn}_t r = {{ 0 }};");
            for col in &t.columns { let fnm = c_ident(&col.field_name); let _ = writeln!(self.out, "    r.{fnm} = t->{fnm}[idx];"); }
            let _ = writeln!(self.out, "    return r;\n}}");
        }
    }

    fn emit_container_structs(&mut self) {
        for (m, i) in &self.slices { let _ = writeln!(self.out, "typedef struct {{ {} *ptr; uint64_t len; }} vuro_slice_{m}_t;", c_type(i)); }
        for (m, i) in &self.shared_slices { let _ = writeln!(self.out, "typedef struct {{ _Atomic {} *ptr; uint64_t len; }} vuro_shared_{m}_t;", c_type(i)); }
        for (m, i) in &self.buffers { let _ = writeln!(self.out, "typedef struct {{ {} *ptr; uint64_t len; uint64_t cap; uint8_t detached; _Atomic int32_t rc; }} vuro_buf_{m}_t;", c_type(i)); }
        for (m, i) in &self.pools { let _ = writeln!(self.out, "typedef struct {{ {} *items; uint32_t *gens; uint8_t *alive; uint64_t len; uint64_t cap; _Atomic int32_t rc; }} vuro_pool_{m}_t;", c_type(i)); }
    }

    fn emit_option_result_structs(&mut self) {
        for (m, i) in &self.options { let _ = writeln!(self.out, "typedef struct {{ uint8_t has_val; {} val; }} vuro_opt_{m}_t;", c_type_field(i)); }
        for (k, (o, e)) in &self.results { let _ = writeln!(self.out, "typedef struct {{ uint8_t tag; union {{ {} ok; {} err; }} u; }} vuro_res_{k}_t;", c_type_field(o), c_type_field(e)); }
    }

    fn emit_container_helpers(&mut self) {
        for (m, inner) in &self.slices {
            let sh = inner.shift_bits();
            let _ = writeln!(self.out, "VURO_INLINE vuro_res_slice_{m}_i32_t vuro_slice_{m}_subslice(vuro_slice_{m}_t s, uint64_t off, uint64_t count) {{ if (!vuro_bounds_check_shift(off, count, s.len << {sh}u, {sh}u)) {{ return (vuro_res_slice_{m}_i32_t){{ .tag = 1u, .u = {{ .err = VURO_ERR_OOB }} }}; }} return (vuro_res_slice_{m}_i32_t){{ .tag = 0u, .u = {{ .ok = {{ s.ptr + (off >> {sh}u), count }} }} }}; }}");
        }
        for (m, inner) in &self.shared_slices {
            let ct = c_type(inner);
            let _ = writeln!(self.out,
                "VURO_INLINE {ct} vuro_shared_{m}_load(vuro_shared_{m}_t s, uint64_t i, memory_order o) {{ if (i >= s.len) vuro_trap_oob(); return atomic_load_explicit(&s.ptr[i], o); }}\n\
                 VURO_INLINE void vuro_shared_{m}_store(vuro_shared_{m}_t s, uint64_t i, {ct} v, memory_order o) {{ if (i >= s.len) vuro_trap_oob(); atomic_store_explicit(&s.ptr[i], v, o); }}\n\
                 VURO_INLINE bool vuro_shared_{m}_cas(vuro_shared_{m}_t s, uint64_t i, {ct} e, {ct} d, memory_order o) {{ if (i >= s.len) vuro_trap_oob(); return atomic_compare_exchange_strong_explicit(&s.ptr[i], &e, d, o, memory_order_acquire); }}\n\
                 VURO_INLINE int32_t vuro_shared_{m}_futex_wait(vuro_shared_{m}_t s, uint64_t i, {ct} e, uint64_t t) {{ (void)t; if (i >= s.len) return -1; return atomic_load_explicit(&s.ptr[i], memory_order_acquire) == e ? 0 : 1; }}\n\
                 VURO_INLINE int32_t vuro_shared_{m}_futex_wake(vuro_shared_{m}_t s, uint64_t i, int32_t c) {{ if (i >= s.len || c <= 0) return 0; atomic_thread_fence(memory_order_release); return c; }}"
            );
            if matches!(inner, HirV12Type::Scalar(s) if s.is_int()) {
                let _ = writeln!(self.out, "VURO_INLINE {ct} vuro_shared_{m}_fetch_add(vuro_shared_{m}_t s, uint64_t i, {ct} d, memory_order o) {{ if (i >= s.len) vuro_trap_oob(); return atomic_fetch_add_explicit(&s.ptr[i], d, o); }}");
            }
        }
        for (m, inner) in &self.buffers {
            let ct = c_type(inner);
            let _ = writeln!(self.out,
                "VURO_INLINE vuro_buf_{m}_t vuro_buf_{m}_new(uint64_t cap) {{ vuro_buf_{m}_t b = {{ 0 }}; b.len = cap; b.cap = cap; atomic_init(&b.rc, 0); if (cap > 0u) b.ptr = ({ct} *)vuro_alloc_aligned(VURO_SOA_ALIGN, (size_t)cap * sizeof({ct})); return b; }}\n\
                 VURO_INLINE void vuro_buf_{m}_detach(vuro_buf_{m}_t *b) {{ free(b->ptr); b->ptr = NULL; b->len = 0u; b->cap = 0u; b->detached = 1u; }}\n\
                 VURO_INLINE vuro_res_u64_i32_t vuro_buf_{m}_resize(vuro_buf_{m}_t *b, uint64_t nl) {{ if (b->detached) return (vuro_res_u64_i32_t){{ .tag = 1u, .u = {{ .err = -1 }} }}; if (nl > b->cap) {{ {ct} *np = ({ct} *)vuro_alloc_aligned(VURO_SOA_ALIGN, (size_t)nl * sizeof({ct})); if (b->ptr && b->len) memcpy(np, b->ptr, (size_t)b->len * sizeof({ct})); free(b->ptr); b->ptr = np; b->cap = nl; }} b->len = nl; return (vuro_res_u64_i32_t){{ .tag = 0u, .u = {{ .ok = nl }} }}; }}\n\
                 VURO_INLINE vuro_res_u64_i32_t vuro_buf_{m}_grow(vuro_buf_{m}_t *b, uint64_t d) {{ return vuro_buf_{m}_resize(b, b->len + d); }}\n\
                 VURO_INLINE vuro_res_slice_{m}_i32_t vuro_buf_{m}_subslice(vuro_buf_{m}_t b, uint64_t off, uint64_t cnt) {{ return vuro_slice_{m}_subslice((vuro_slice_{m}_t){{ b.ptr, b.len }}, off, cnt); }}"
            );
        }
        for (m, inner) in &self.pools {
            let ct = c_type(inner);
            let _ = writeln!(self.out,
                "VURO_INLINE vuro_pool_{m}_t vuro_pool_{m}_new(uint64_t cap) {{ uint64_t c = cap ? cap : 16u; vuro_pool_{m}_t p = {{ 0 }}; p.cap = c; atomic_init(&p.rc, 0); p.items = ({ct} *)vuro_alloc_aligned(VURO_SOA_ALIGN, (size_t)c * sizeof({ct})); p.gens = (uint32_t *)vuro_alloc_aligned(VURO_SOA_ALIGN, (size_t)c * sizeof(uint32_t)); p.alive = (uint8_t *)vuro_alloc_aligned(VURO_SOA_ALIGN, (size_t)c); return p; }}\n\
                 VURO_INLINE vuro_handle_t vuro_pool_{m}_alloc(vuro_pool_{m}_t *p, {ct} val) {{ for (uint64_t i = 0u; i < p->cap; ++i) if (!p->alive[i]) {{ p->alive[i] = 1u; p->gens[i] += 1u; p->items[i] = val; p->len += 1u; return (vuro_handle_t){{ (uint32_t)i, p->gens[i] }}; }} uint64_t oi = p->cap, nc = p->cap ? p->cap * 2u : 16u; {ct} *ni = ({ct} *)vuro_alloc_aligned(VURO_SOA_ALIGN, (size_t)nc * sizeof({ct})); uint32_t *ng = (uint32_t *)vuro_alloc_aligned(VURO_SOA_ALIGN, (size_t)nc * sizeof(uint32_t)); uint8_t *na = (uint8_t *)vuro_alloc_aligned(VURO_SOA_ALIGN, (size_t)nc); if (oi) {{ memcpy(ni, p->items, (size_t)oi * sizeof({ct})); memcpy(ng, p->gens, (size_t)oi * sizeof(uint32_t)); memcpy(na, p->alive, (size_t)oi); }} free(p->items); free(p->gens); free(p->alive); p->items = ni; p->gens = ng; p->alive = na; p->cap = nc; p->alive[oi] = 1u; p->gens[oi] = 1u; p->items[oi] = val; p->len += 1u; return (vuro_handle_t){{ (uint32_t)oi, 1u }}; }}\n\
                 VURO_INLINE vuro_opt_{m}_t vuro_pool_{m}_get(const vuro_pool_{m}_t *p, vuro_handle_t h) {{ if ((uint64_t)h.idx < p->cap && p->alive[h.idx] && p->gens[h.idx] == h.gen) return (vuro_opt_{m}_t){{ .has_val = 1u, .val = p->items[h.idx] }}; return (vuro_opt_{m}_t){{ .has_val = 0u }}; }}\n\
                 VURO_INLINE bool vuro_pool_{m}_free(vuro_pool_{m}_t *p, vuro_handle_t h) {{ if ((uint64_t)h.idx < p->cap && p->alive[h.idx] && p->gens[h.idx] == h.gen) {{ p->alive[h.idx] = 0u; p->gens[h.idx] += 1u; p->len -= 1u; return true; }} return false; }}"
            );
        }
    }

    fn emit_checked_div_rem_helpers(&mut self) {
        let emit_op = |out: &mut String, sc: ScalarType, rem: bool| {
            let (m, ct, op, sym) = (mangle_scalar(sc), c_scalar_type(sc), if rem { "rem" } else { "div" }, if rem { "%" } else { "/" });
            let guard = match sc { ScalarType::I8 => " || (a == INT8_MIN && b == -1)", ScalarType::I16 => " || (a == INT16_MIN && b == -1)", ScalarType::I32 => " || (a == INT32_MIN && b == -1)", ScalarType::I64 => " || (a == INT64_MIN && b == -1)", _ => "" };
            let _ = writeln!(out, "VURO_INLINE vuro_res_{m}_i32_t vuro_{op}_checked_{m}({ct} a, {ct} b) {{ if (b == ({ct})0{guard}) return (vuro_res_{m}_i32_t){{ .tag = 1u, .u = {{ .err = VURO_ERR_DIV0 }} }}; return (vuro_res_{m}_i32_t){{ .tag = 0u, .u = {{ .ok = ({ct})(a {sym} b) }} }}; }}");
        };
        for &sc in self.checked_div.values() { emit_op(&mut self.out, sc, false); }
        for &sc in self.checked_rem.values() { emit_op(&mut self.out, sc, true); }
    }

    fn emit_extern_decls(&mut self) {
        for ext in &self.hir.externs {
            if let ExternDeclHir::HostFn { name, params, ret_ty, .. } = ext {
                if is_builtin_host_fn(name, &self.soa_by_name) { continue; }
                let (rt, ps) = (c_type(ret_ty), format_c_params(params));
                if self.opts.emit_main_harness {
                    let _ = writeln!(self.out, "VURO_INLINE {rt} {name}({ps}) {{");
                    for p in params { let _ = writeln!(self.out, "    (void){};", c_ident(&p.name)); }
                    if *ret_ty != HirV12Type::Void { let _ = writeln!(self.out, "    return {};", c_zero_val(ret_ty)); }
                    self.out.push_str("}\n");
                } else { let _ = writeln!(self.out, "extern {rt} {name}({ps});"); }
            }
        }
        for ((ns, method), arg_tys) in &self.extern_ns_calls {
            let ps = if arg_tys.is_empty() { "void".into() } else { arg_tys.iter().enumerate().map(|(i, t)| format!("{} _a{i}", c_type(t))).collect::<Vec<_>>().join(", ") };
            if self.opts.emit_main_harness {
                let _ = writeln!(self.out, "VURO_INLINE void vuro_ext_{ns}_{method}({ps}) {{");
                for i in 0..arg_tys.len() { let _ = writeln!(self.out, "    (void)_a{i};"); }
                self.out.push_str("}\n");
            } else { let _ = writeln!(self.out, "extern void vuro_ext_{ns}_{method}({ps});"); }
        }
    }

    fn emit_reactive_graph(&mut self) {
        let g = &self.hir.reactive_csr;
        if g.nodes.is_empty() { return; }
        let (n, words) = (g.nodes.len(), g.dirty_bitset_words.max(1));
        let rows: Vec<String> = g.csr_row_offsets.iter().map(|v| format!("{v}u")).collect();
        let cols: Vec<String> = if g.csr_col_targets.is_empty() { vec!["0u".into()] } else { g.csr_col_targets.iter().map(|v| format!("{v}u")).collect() };
        let topo: Vec<String> = g.topo_order.iter().map(|v| format!("{v}u")).collect();
        let _ = writeln!(self.out, "\n/* Static CSR Reactive Graph (nodes={n}, words={words}) */\n#define VURO_REACTIVE_NODES {n}u\n#define VURO_REACTIVE_WORDS {words}u");
        let _ = writeln!(self.out, "static const uint32_t vuro_csr_row_offsets[{}] = {{ {} }};", rows.len(), rows.join(", "));
        let _ = writeln!(self.out, "static const uint32_t vuro_csr_col_targets[{}] = {{ {} }};", cols.len(), cols.join(", "));
        let _ = writeln!(self.out, "static const uint32_t vuro_csr_topo[{n}] = {{ {} }};", topo.join(", "));
        let _ = writeln!(self.out, "static uint64_t vuro_reactive_dirty[{words}] = {{ 0ULL }};\nstatic bool vuro_reactive_initialized = false;");
        for node in &g.nodes { let _ = writeln!(self.out, "static {} vuro_rx_{};", c_type(&node.ty), c_ident(&node.name)); }
        let _ = writeln!(self.out,
            "VURO_INLINE void vuro_reactive_propagate(uint32_t dn) {{ if (dn >= VURO_REACTIVE_NODES) return; vuro_reactive_dirty[dn / 64u] |= (1ULL << (dn % 64u)); for (uint32_t t = 0u; t < VURO_REACTIVE_NODES; ++t) {{ uint32_t u = vuro_csr_topo[t]; if (vuro_reactive_dirty[u / 64u] & (1ULL << (u % 64u))) {{ for (uint32_t k = vuro_csr_row_offsets[u]; k < vuro_csr_row_offsets[u + 1u]; ++k) {{ uint32_t v = vuro_csr_col_targets[k]; vuro_reactive_dirty[v / 64u] |= (1ULL << (v % 64u)); }} }} }} }}"
        );
        self.vars.clear();
        let _ = writeln!(self.out, "VURO_INLINE void vuro_reactive_eval(void) {{ for (uint32_t t = 0u; t < VURO_REACTIVE_NODES; ++t) {{ uint32_t u = vuro_csr_topo[t]; uint64_t m = 1ULL << (u % 64u); if ((vuro_reactive_dirty[u / 64u] & m) == 0ULL) continue; vuro_reactive_dirty[u / 64u] &= ~m; switch (u) {{");
        for node in &g.nodes {
            if !node.is_signal {
                let mut pre = String::new(); let rhs = self.emit_expr(&node.expr, Some(&node.ty), &mut pre, 1);
                let _ = writeln!(self.out, "    case {}u: {{ {}vuro_rx_{} = {}; break; }}", node.id, pre, c_ident(&node.name), rhs);
            }
        }
        let _ = writeln!(self.out, "    default: break;\n}} }} }}\nVURO_INLINE void vuro_reactive_init(void) {{ if (vuro_reactive_initialized) return; vuro_reactive_initialized = true;");
        for node in &g.nodes {
            if node.is_signal {
                let mut pre = String::new(); let rhs = self.emit_expr(&node.expr, Some(&node.ty), &mut pre, 1);
                let _ = writeln!(self.out, "    {}vuro_rx_{} = {};", pre, c_ident(&node.name), rhs);
            } else { let _ = writeln!(self.out, "    vuro_reactive_dirty[{}u / 64u] |= (1ULL << ({}u % 64u));", node.id, node.id); }
        }
        let _ = writeln!(self.out, "    vuro_reactive_eval();\n}}");
    }

    fn emit_fn_prototypes(&mut self) {
        self.out.push('\n');
        for f in &self.hir.functions { let _ = writeln!(self.out, "VURO_STATIC {} vuro_fn_{}({});", c_type(&f.ret_ty), f.name, format_c_params(&f.params)); }
    }

    fn emit_function(&mut self, f: &HirV12Function) {
        self.vars.clear(); self.cur_ret_ty = f.ret_ty.clone(); self.row_ctx = None;
        for p in &f.params { self.vars.insert(p.name.clone(), LocalVar { ty: p.ty.clone(), is_ptr: p.is_inout }); }
        let _ = writeln!(self.out, "\n/* fn {} effect({:?}) no_fma={} fused={} perceus_ops={} */", f.name, f.effect, f.no_fma, f.fused_loops.len(), f.perceus_plan.ops.len());
        let _ = writeln!(self.out, "VURO_STATIC {} vuro_fn_{}({}) {{", c_type(&f.ret_ty), f.name, format_c_params(&f.params));
        for p in &f.params { let _ = writeln!(self.out, "    (void){};", c_ident(&p.name)); }
        if !self.hir.reactive_csr.nodes.is_empty() { let _ = writeln!(self.out, "    vuro_reactive_init();"); }
        let mut body = String::new();
        for st in &f.body { self.emit_stmt(st, &mut body, 1); }
        self.out.push_str(&body); self.out.push_str("}\n");
    }

    fn emit_stmt(&mut self, stmt: &HirV12Stmt, buf: &mut String, ind: usize) {
        let pad = "    ".repeat(ind);
        match stmt {
            HirV12Stmt::Let { name, ty, init, .. } => {
                let mut pre = String::new(); let rhs = self.emit_expr(init, Some(ty), &mut pre, ind); buf.push_str(&pre);
                let cn = c_ident(name); let _ = writeln!(buf, "{pad}{} {cn} = {rhs}; (void){cn};", c_type(ty));
                self.vars.insert(name.clone(), LocalVar { ty: ty.clone(), is_ptr: false });
            }
            HirV12Stmt::Assign { lhs, op, rhs } => {
                if let HirV12Expr::Var(rn) = lhs {
                    if let Some(node) = self.reactives.get(rn).copied() {
                        let mut pre = String::new(); let rv = self.emit_expr(rhs, Some(&node.ty), &mut pre, ind); buf.push_str(&pre);
                        let _ = writeln!(buf, "{pad}vuro_rx_{} {} {rv}; vuro_reactive_propagate({}u); vuro_reactive_eval();", c_ident(&node.name), assign_op_str(*op), node.id);
                        return;
                    }
                }
                let lt = self.infer_expr_ty(lhs, None); let mut pre = String::new();
                if let HirV12Expr::IndexGet { base, index, .. } = lhs {
                    let b = self.emit_expr(base, None, &mut pre, ind);
                    let idx = self.emit_expr(index, Some(&HirV12Type::Scalar(ScalarType::U64)), &mut pre, ind);
                    let rv = self.emit_expr(rhs, Some(&lt), &mut pre, ind); buf.push_str(&pre);
                    let _ = writeln!(buf, "{pad}if ((uint64_t)({idx}) >= ({b}).len) vuro_trap_oob(); ({b}).ptr[{idx}] {} {rv};", assign_op_str(*op));
                    return;
                }
                let lv = self.emit_lvalue(lhs, &mut pre, ind); let rv = self.emit_expr(rhs, Some(&lt), &mut pre, ind); buf.push_str(&pre);
                if lt == HirV12Type::Scalar(ScalarType::F16) && *op != AssignOp::Assign {
                    let bop = match op { AssignOp::AddAssign => "+", AssignOp::SubAssign => "-", AssignOp::MulAssign => "*", _ => "/" };
                    let _ = writeln!(buf, "{pad}{lv} = vuro_f32_to_f16(vuro_f16_to_f32({lv}) {bop} vuro_f16_to_f32({rv}));");
                } else { let _ = writeln!(buf, "{pad}{lv} {} {rv};", assign_op_str(*op)); }
            }
            HirV12Stmt::Expr(e) => { let mut pre = String::new(); let ev = self.emit_expr(e, None, &mut pre, ind); buf.push_str(&pre); if !ev.is_empty() { let _ = writeln!(buf, "{pad}(void)({ev});"); } }
            HirV12Stmt::BoundsCheckShift { base, off, count, elem_shift } => {
                let mut pre = String::new();
                let ov = self.emit_expr(off, Some(&HirV12Type::Scalar(ScalarType::U64)), &mut pre, ind);
                let cv = self.emit_expr(count, Some(&HirV12Type::Scalar(ScalarType::U64)), &mut pre, ind); buf.push_str(&pre);
                let (len_expr, sh) = match self.vars.get(base) {
                    Some(LocalVar { ty: HirV12Type::Slice(_) | HirV12Type::Buffer(_), is_ptr }) => (format!("({}{}len << {elem_shift}u)", c_ident(base), if *is_ptr { "->" } else { "." }), *elem_shift),
                    Some(LocalVar { ty: HirV12Type::SoaTable { .. }, is_ptr }) => (format!("(uint64_t){}{}len", c_ident(base), if *is_ptr { "->" } else { "." }), 0u32),
                    _ => return,
                };
                let fail = if matches!(self.cur_ret_ty, HirV12Type::Result { .. }) { format!("return ({}){{ .tag = 1u, .u = {{ .err = VURO_ERR_OOB }} }};", c_type(&self.cur_ret_ty)) } else { "vuro_trap_oob();".into() };
                let _ = writeln!(buf, "{pad}if (!vuro_bounds_check_shift((uint64_t)({ov}), (uint64_t)({cv}), (uint64_t)({len_expr}), {sh}u)) {{ {fail} }}");
            }
            HirV12Stmt::LeaseScope { target, view_name, body, .. } => {
                let (elem, is_ptr) = match self.vars.get(target) { Some(LocalVar { ty: HirV12Type::Buffer(t) | HirV12Type::Slice(t), is_ptr }) => ((**t).clone(), *is_ptr), _ => (HirV12Type::Scalar(ScalarType::U8), false) };
                let sty = HirV12Type::Slice(Box::new(elem)); let (tn, vn, acc) = (c_ident(target), c_ident(view_name), if is_ptr { "->" } else { "." });
                let _ = writeln!(buf, "{pad}{{ {} {vn} = {{ {tn}{acc}ptr, {tn}{acc}len }}; (void){vn};", c_type(&sty));
                let prev = self.vars.insert(view_name.clone(), LocalVar { ty: sty, is_ptr: false });
                for s in body { self.emit_stmt(s, buf, ind + 1); }
                restore_var(&mut self.vars, view_name, prev);
                let _ = writeln!(buf, "{pad}}}");
            }
            HirV12Stmt::If { cond, then_body, else_body } => {
                let mut pre = String::new(); let cv = self.emit_expr(cond, Some(&HirV12Type::Bool), &mut pre, ind); buf.push_str(&pre);
                let _ = writeln!(buf, "{pad}if ({cv}) {{"); for s in then_body { self.emit_stmt(s, buf, ind + 1); }
                if else_body.is_empty() { let _ = writeln!(buf, "{pad}}}"); }
                else { let _ = writeln!(buf, "{pad}}} else {{"); for s in else_body { self.emit_stmt(s, buf, ind + 1); } let _ = writeln!(buf, "{pad}}}"); }
            }
            HirV12Stmt::While { cond, body } => {
                let _ = writeln!(buf, "{pad}for (;;) {{");
                let mut pre = String::new(); let cv = self.emit_expr(cond, Some(&HirV12Type::Bool), &mut pre, ind + 1); buf.push_str(&pre);
                let _ = writeln!(buf, "{pad}    if (!({cv})) break;");
                for s in body { self.emit_stmt(s, buf, ind + 1); }
                let _ = writeln!(buf, "{pad}}}");
            }
            HirV12Stmt::ForRange { var, start, end, body, .. } => {
                let it = self.infer_expr_ty(start, Some(&HirV12Type::Scalar(ScalarType::I64)));
                let mut pre = String::new(); let sv = self.emit_expr(start, Some(&it), &mut pre, ind); let ev = self.emit_expr(end, Some(&it), &mut pre, ind); buf.push_str(&pre);
                let (et, vn, ct) = (self.next_tmp("end"), c_ident(var), c_type(&it));
                let _ = writeln!(buf, "{pad}{ct} {et} = {ev};\n{pad}for ({ct} {vn} = {sv}; {vn} < {et}; ++{vn}) {{ (void){vn};");
                let prev = self.vars.insert(var.clone(), LocalVar { ty: it, is_ptr: false });
                for s in body { self.emit_stmt(s, buf, ind + 1); }
                restore_var(&mut self.vars, var, prev);
                let _ = writeln!(buf, "{pad}}}");
            }
            HirV12Stmt::MatchOption { scrutinee, some_var, some_body, none_body } => {
                let sty = self.infer_expr_ty(scrutinee, None); let mut pre = String::new(); let sv = self.emit_expr(scrutinee, Some(&sty), &mut pre, ind); buf.push_str(&pre);
                let mt = self.next_tmp("opt"); let ity = match sty { HirV12Type::Option(ref t) => (**t).clone(), _ => HirV12Type::Scalar(ScalarType::I64) };
                let _ = writeln!(buf, "{pad}{} {mt} = {sv};\n{pad}if ({mt}.has_val) {{", c_type(&sty));
                if ity != HirV12Type::Void { let svn = c_ident(some_var); let _ = writeln!(buf, "{pad}    {} {svn} = {mt}.val; (void){svn};", c_type(&ity)); }
                let prev = self.vars.insert(some_var.clone(), LocalVar { ty: ity, is_ptr: false });
                for s in some_body { self.emit_stmt(s, buf, ind + 1); }
                restore_var(&mut self.vars, some_var, prev);
                let _ = writeln!(buf, "{pad}}} else {{"); for s in none_body { self.emit_stmt(s, buf, ind + 1); } let _ = writeln!(buf, "{pad}}}");
            }
            HirV12Stmt::MatchResult { scrutinee, ok_var, ok_body, err_var, err_body, .. } => {
                let sty = self.infer_expr_ty(scrutinee, None); let mut pre = String::new(); let sv = self.emit_expr(scrutinee, Some(&sty), &mut pre, ind); buf.push_str(&pre);
                let mt = self.next_tmp("res");
                let term = if matches!(self.cur_ret_ty, HirV12Type::Result { .. }) { format!("return ({}){{ .tag = 2u }};", c_type(&self.cur_ret_ty)) } else { "vuro_propagate_terminate();".into() };
                let (ok_ty, err_ty) = match sty { HirV12Type::Result { ref ok, ref err } => ((**ok).clone(), (**err).clone()), _ => (HirV12Type::Scalar(ScalarType::I64), HirV12Type::Scalar(ScalarType::I32)) };
                let _ = writeln!(buf, "{pad}{} {mt} = {sv};\n{pad}if ({mt}.tag == 2u) {{ {term} }} else if ({mt}.tag == 0u) {{", c_type(&sty));
                if ok_ty != HirV12Type::Void { let ov = c_ident(ok_var); let _ = writeln!(buf, "{pad}    {} {ov} = {mt}.u.ok; (void){ov};", c_type(&ok_ty)); }
                let po = self.vars.insert(ok_var.clone(), LocalVar { ty: ok_ty, is_ptr: false });
                for s in ok_body { self.emit_stmt(s, buf, ind + 1); }
                restore_var(&mut self.vars, ok_var, po);
                let _ = writeln!(buf, "{pad}}} else {{");
                if err_ty != HirV12Type::Void { let ev = c_ident(err_var); let _ = writeln!(buf, "{pad}    {} {ev} = {mt}.u.err; (void){ev};", c_type(&err_ty)); }
                let pe = self.vars.insert(err_var.clone(), LocalVar { ty: err_ty, is_ptr: false });
                for s in err_body { self.emit_stmt(s, buf, ind + 1); }
                restore_var(&mut self.vars, err_var, pe);
                let _ = writeln!(buf, "{pad}}}");
            }
            HirV12Stmt::FusedLoopStmt(fl) => { let _ = self.emit_fused_loop(fl, None, buf, ind); }
            HirV12Stmt::Perceus(rec) => {
                if let Some(lv) = self.vars.get(&rec.target) {
                    if matches!(lv.ty, HirV12Type::SoaTable { .. } | HirV12Type::Buffer(_) | HirV12Type::Pool(_)) {
                        let rc = format!("&{}{}rc", c_ident(&rec.target), if lv.is_ptr { "->" } else { "." });
                        let fnm = match rec.kind {
                            PerceusOpKind::DupLocal => "vuro_rc_dup_local", PerceusOpKind::DropLocal => "(void)vuro_rc_drop_local",
                            PerceusOpKind::DropReuseLocal => "(void)vuro_rc_drop_reuse_local", PerceusOpKind::PromoteAtomic => "vuro_rc_promote_atomic",
                            PerceusOpKind::DupAtomic => "vuro_rc_dup_atomic", PerceusOpKind::DropAtomic => "(void)vuro_rc_drop_atomic",
                            PerceusOpKind::DropReuseAtomic => "(void)vuro_rc_drop_reuse_atomic",
                        };
                        let _ = writeln!(buf, "{pad}{fnm}({rc});");
                    }
                }
            }
            HirV12Stmt::Return(opt) => if let Some(e) = opt {
                let rt = self.cur_ret_ty.clone(); let mut pre = String::new(); let rv = self.emit_expr(e, Some(&rt), &mut pre, ind); buf.push_str(&pre);
                let _ = writeln!(buf, "{pad}return {rv};");
            } else { let _ = writeln!(buf, "{pad}return;"); },
        }
    }

    fn emit_fused_loop(&mut self, fl: &FusedTableLoop, expected: Option<&HirV12Type>, buf: &mut String, ind: usize) -> String {
        let pad = "    ".repeat(ind);
        let t_is_ptr = self.vars.get(&fl.table_name).map_or(false, |v| v.is_ptr);
        let (tn, acc, idx) = (c_ident(&fl.table_name), if t_is_ptr { "->" } else { "." }, self.next_tmp("i"));
        let acc_var = fl.reduction.as_ref().map(|_| self.next_tmp("pipe"));
        let red_ty = match &fl.reduction {
            Some(r) if r.kind == ReductionOp::Count => HirV12Type::Scalar(ScalarType::U64),
            Some(_) => expected.cloned().unwrap_or_else(|| self.infer_expr_ty(&HirV12Expr::FusedPipeline(Box::new(fl.clone())), None)),
            None => HirV12Type::Void,
        };
        if let Some(ref av) = acc_var { let _ = writeln!(buf, "{pad}{} {av} = {};", c_type(&red_ty), c_zero_val(&red_ty)); }
        let _ = writeln!(buf, "{pad}/* FusedTableLoop: {} (SoA#{} {}, stages={}, temp_elided={}) */\n{pad}for (size_t {idx} = 0u; {idx} < {tn}{acc}len; ++{idx}) {{", fl.table_name, fl.soa_table_id, fl.struct_name, fl.stages_fused, fl.temp_allocs_eliminated);
        let saved = self.row_ctx.replace(RowCtx { row_var: fl.row_var.clone(), table_var: tn, table_is_ptr: t_is_ptr, idx_var: idx });
        let prev_rv = self.vars.insert(fl.row_var.clone(), LocalVar { ty: HirV12Type::Struct(fl.struct_name.clone()), is_ptr: false });
        if let Some(pred) = &fl.predicate { let mut pre = String::new(); let pv = self.emit_expr(pred, Some(&HirV12Type::Bool), &mut pre, ind + 1); buf.push_str(&pre); let _ = writeln!(buf, "{pad}    if (!({pv})) continue;"); }
        for st in &fl.update_stmts { self.emit_stmt(st, buf, ind + 1); }
        if let Some(red) = &fl.reduction {
            let av = acc_var.as_ref().unwrap();
            match red.kind {
                ReductionOp::Count => { let _ = writeln!(buf, "{pad}    {av} += 1ULL;"); }
                ReductionOp::Sum => if let Some(me) = &fl.map_expr {
                    let mty = self.infer_row_ty(me, &fl.row_var, &fl.struct_name);
                    let mut pre = String::new(); let mv = self.emit_expr(me, Some(&mty), &mut pre, ind + 1); buf.push_str(&pre);
                    let vn = c_ident(&red.var); let _ = writeln!(buf, "{pad}    {} {vn} = {mv};", c_type(&mty));
                    let pm = self.vars.insert(red.var.clone(), LocalVar { ty: mty, is_ptr: false });
                    let add_v = if let Some(re) = &red.expr { let mut rp = String::new(); let v = self.emit_expr(re, Some(&red_ty), &mut rp, ind + 1); buf.push_str(&rp); v } else { vn };
                    restore_var(&mut self.vars, &red.var, pm);
                    emit_acc_add(buf, &pad, av, &add_v, &red_ty);
                } else if let Some(re) = &red.expr {
                    self.row_ctx.as_mut().unwrap().row_var = red.var.clone();
                    let pr = self.vars.insert(red.var.clone(), LocalVar { ty: HirV12Type::Struct(fl.struct_name.clone()), is_ptr: false });
                    let mut rp = String::new(); let rv = self.emit_expr(re, Some(&red_ty), &mut rp, ind + 1); buf.push_str(&rp);
                    restore_var(&mut self.vars, &red.var, pr);
                    emit_acc_add(buf, &pad, av, &rv, &red_ty);
                }
            }
        }
        restore_var(&mut self.vars, &fl.row_var, prev_rv);
        self.row_ctx = saved;
        let _ = writeln!(buf, "{pad}}}");
        acc_var.unwrap_or_default()
    }

    fn emit_lvalue(&mut self, expr: &HirV12Expr, pre: &mut String, ind: usize) -> String {
        match expr {
            HirV12Expr::Var(n) => { let cn = c_ident(n); if self.vars.get(n).map_or(false, |v| v.is_ptr) { format!("(*{cn})") } else { cn } }
            HirV12Expr::FieldGet { base, field } => {
                if let (Some(rc), HirV12Expr::Var(bn)) = (&self.row_ctx, base.as_ref()) {
                    if bn == &rc.row_var { return format!("{}{}{}[{}]", rc.table_var, if rc.table_is_ptr { "->" } else { "." }, c_ident(field), rc.idx_var); }
                }
                if let HirV12Expr::Var(bn) = base.as_ref() { if self.vars.get(bn).map_or(false, |v| v.is_ptr) { return format!("{}->{}", c_ident(bn), c_ident(field)); } }
                format!("{}.{}", self.emit_lvalue(base, pre, ind), c_ident(field))
            }
            _ => self.emit_expr(expr, None, pre, ind),
        }
    }

    fn emit_expr(&mut self, expr: &HirV12Expr, expected: Option<&HirV12Type>, pre: &mut String, ind: usize) -> String {
        let pad = "    ".repeat(ind);
        match expr {
            HirV12Expr::IntLit(v) => format_int_lit(*v, expected),
            HirV12Expr::FloatLit(v) => format_float_lit(*v, expected),
            HirV12Expr::BoolLit(b) => if *b { "true".into() } else { "false".into() },
            HirV12Expr::StrLit(s) => format!("((vuro_str_t){{ {}, {}ULL }})", c_escape_str(s), s.len()),
            HirV12Expr::NoneLit => format!("(({}){{ .has_val = 0u }})", c_type(&expected.cloned().unwrap_or_else(|| HirV12Type::Option(Box::new(HirV12Type::Scalar(ScalarType::I64)))))),
            HirV12Expr::Var(n) => {
                if let Some(lv) = self.vars.get(n) { let cn = c_ident(n); return if lv.is_ptr { format!("(*{cn})") } else { cn }; }
                if let Some(r) = self.reactives.get(n) { return format!("vuro_rx_{}", c_ident(&r.name)); }
                c_ident(n)
            }
            HirV12Expr::SomeVal(e) => {
                let ih = match expected { Some(HirV12Type::Option(t)) => Some(t.as_ref()), _ => None };
                let iv = self.emit_expr(e, ih, pre, ind);
                let ity = ih.cloned().unwrap_or_else(|| self.infer_expr_ty(e, None));
                format!("(({}){{ .has_val = 1u, .val = ({iv}) }})", c_type(&HirV12Type::Option(Box::new(ity))))
            }
            HirV12Expr::OkVal(e) => {
                let (ot, rt) = match expected { Some(r @ HirV12Type::Result { ok, .. }) => ((**ok).clone(), r.clone()), _ => { let o = self.infer_expr_ty(e, None); (o.clone(), HirV12Type::Result { ok: Box::new(o), err: Box::new(HirV12Type::Scalar(ScalarType::I32)) }) } };
                if ot == HirV12Type::Void { format!("(({}){{ .tag = 0u }})", c_type(&rt)) }
                else { let iv = self.emit_expr(e, Some(&ot), pre, ind); format!("(({}){{ .tag = 0u, .u = {{ .ok = ({iv}) }} }})", c_type(&rt)) }
            }
            HirV12Expr::ErrVal(e) => {
                let (et, rt) = match expected { Some(r @ HirV12Type::Result { err, .. }) => ((**err).clone(), r.clone()), _ => { let er = self.infer_expr_ty(e, None); (er.clone(), HirV12Type::Result { ok: Box::new(HirV12Type::Scalar(ScalarType::I64)), err: Box::new(er) }) } };
                if et == HirV12Type::Void { format!("(({}){{ .tag = 1u }})", c_type(&rt)) }
                else { let iv = self.emit_expr(e, Some(&et), pre, ind); format!("(({}){{ .tag = 1u, .u = {{ .err = ({iv}) }} }})", c_type(&rt)) }
            }
            HirV12Expr::TryPropagate { inner, .. } => {
                let err_ty = match &self.cur_ret_ty { HirV12Type::Result { err, .. } => (**err).clone(), _ => HirV12Type::Scalar(ScalarType::I32) };
                let rh = expected.map(|t| HirV12Type::Result { ok: Box::new(t.clone()), err: Box::new(err_ty) });
                let irt = self.infer_expr_ty(inner, rh.as_ref()); let iv = self.emit_expr(inner, Some(&irt), pre, ind);
                let (tmp, rtmp, crt) = (self.next_tmp("try"), self.next_tmp("ret"), c_type(&self.cur_ret_ty));
                let _ = writeln!(pre, "{pad}{} {tmp} = {iv};\n{pad}if ({tmp}.tag != 0u) {{ {crt} {rtmp} = {{ 0 }}; {rtmp}.tag = {tmp}.tag; if ({tmp}.tag == 1u) {{ {rtmp}.u.err = {tmp}.u.err; }} return {rtmp}; }}", c_type(&irt));
                format!("{tmp}.u.ok")
            }
            HirV12Expr::Unary { op, operand } => {
                if *op == UnaryOp::Neg {
                    if let HirV12Expr::IntLit(v) = operand.as_ref() { return format_neg_int_lit(*v, expected); }
                    if let HirV12Expr::FloatLit(v) = operand.as_ref() { return format_float_lit(-*v, expected); }
                }
                let ot = self.infer_expr_ty(operand, expected); let ov = self.emit_expr(operand, Some(&ot), pre, ind);
                match op {
                    UnaryOp::Neg if ot == HirV12Type::Scalar(ScalarType::F16) => format!("vuro_f32_to_f16(-vuro_f16_to_f32({ov}))"),
                    UnaryOp::Neg => format!("(({})(-({ov})))", c_type(&ot)),
                    UnaryOp::Not => format!("(!({ov}))"),
                    UnaryOp::BitNot => format!("(({})(~({ov})))", c_type(&ot)),
                }
            }
            HirV12Expr::Binary { op, lhs, rhs, .. } => {
                let (is_cmp, is_log) = (matches!(op, BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge), matches!(op, BinOp::And | BinOp::Or));
                let op_ty = if is_log { HirV12Type::Bool }
                    else if is_cmp { let lt = self.infer_expr_ty(lhs, None); if matches!(lhs.as_ref(), HirV12Expr::IntLit(_) | HirV12Expr::FloatLit(_)) { self.infer_expr_ty(rhs, Some(&lt)) } else { lt } }
                    else { self.infer_expr_ty(expr, expected) };
                let (lv, rv) = (self.emit_expr(lhs, Some(&op_ty), pre, ind), self.emit_expr(rhs, Some(&op_ty), pre, ind));
                if op_ty == HirV12Type::Scalar(ScalarType::F16) {
                    if is_cmp { format!("(vuro_f16_to_f32({lv}) {} vuro_f16_to_f32({rv}))", op.as_str()) }
                    else { format!("vuro_f32_to_f16(vuro_f16_to_f32({lv}) {} vuro_f16_to_f32({rv}))", op.as_str()) }
                } else if is_cmp || is_log { format!("(({lv}) {} ({rv}))", op.as_str()) }
                else { format!("(({})(({lv}) {} ({rv})))", c_type(&op_ty), op.as_str()) }
            }
            HirV12Expr::FieldGet { base, field } => {
                if let (Some(rc), HirV12Expr::Var(bn)) = (&self.row_ctx, base.as_ref()) {
                    if bn == &rc.row_var { return format!("{}{}{}[{}]", rc.table_var, if rc.table_is_ptr { "->" } else { "." }, c_ident(field), rc.idx_var); }
                }
                if let HirV12Expr::Var(bn) = base.as_ref() { if self.vars.get(bn).map_or(false, |v| v.is_ptr) { return format!("{}->{}", c_ident(bn), c_ident(field)); } }
                format!("({}).{}", self.emit_expr(base, None, pre, ind), c_ident(field))
            }
            HirV12Expr::IndexGet { base, index, .. } => {
                let bt = self.infer_expr_ty(base, None); let iv = self.emit_expr(index, Some(&HirV12Type::Scalar(ScalarType::U64)), pre, ind);
                if let HirV12Type::SoaTable { struct_name, .. } = bt { return format!("vuro_soa_{struct_name}_get({}, (size_t)({iv}))", self.emit_addr_of(base, pre, ind)); }
                let bv = self.emit_expr(base, None, pre, ind); let it = self.next_tmp("idx");
                let _ = writeln!(pre, "{pad}uint64_t {it} = (uint64_t)({iv}); if ({it} >= ({bv}).len) vuro_trap_oob();");
                format!("({bv}).ptr[{it}]")
            }
            HirV12Expr::StructInit { struct_name, fields } => {
                let ft: Vec<(String, HirV12Type)> = self.soa_by_name.get(struct_name).map(|t| t.columns.iter().map(|c| (c.field_name.clone(), c.ty.clone())).collect()).unwrap_or_default();
                let parts: Vec<String> = fields.iter().map(|(fnm, fe)| format!(".{} = {}", c_ident(fnm), self.emit_expr(fe, ft.iter().find(|(n, _)| n == fnm).map(|(_, t)| t), pre, ind))).collect();
                format!("((vuro_struct_{struct_name}_t){{ {} }})", if parts.is_empty() { "0".into() } else { parts.join(", ") })
            }
            HirV12Expr::Call { callee, args, .. } => self.emit_call(callee, args, expected, pre, ind),
            HirV12Expr::MethodCall { receiver, method, args } => self.emit_method_call(receiver, method, args, pre, ind),
            HirV12Expr::AtomicOp { receiver, op, args } => self.emit_atomic_op(receiver, op, args, pre, ind),
            HirV12Expr::FusedPipeline(fl) => self.emit_fused_loop(fl, expected, pre, ind),
        }
    }

    fn emit_addr_of(&mut self, expr: &HirV12Expr, pre: &mut String, ind: usize) -> String {
        if let HirV12Expr::Var(n) = expr { let cn = c_ident(n); return if self.vars.get(n).map_or(false, |v| v.is_ptr) { cn } else { format!("&{cn}") }; }
        format!("&({})", self.emit_expr(expr, None, pre, ind))
    }

    fn emit_call(&mut self, callee: &str, args: &[(bool, HirV12Expr)], expected: Option<&HirV12Type>, pre: &mut String, ind: usize) -> String {
        if let Some(dst_sc) = cast_intrinsic_scalar(callee) {
            let st = self.infer_expr_ty(&args[0].1, None); let av = self.emit_expr(&args[0].1, Some(&st), pre, ind);
            let is_f16 = st == HirV12Type::Scalar(ScalarType::F16);
            let as_f64 = if is_f16 { format!("(double)vuro_f16_to_f32({av})") } else { format!("(double)({av})") };
            let as_f32 = if is_f16 { format!("vuro_f16_to_f32({av})") } else { format!("(float)({av})") };
            return match callee {
                "to_u8_clamp" | "to_u8_clamped" => format!("vuro_u8_clamp({as_f64})"),
                "to_i32_wrap" => if matches!(st, HirV12Type::Scalar(s) if s.is_int()) { format!("((int32_t)(uint32_t)({av}))") } else { format!("vuro_to_i32_wrap({as_f64})") },
                "to_u32_wrap" => if matches!(st, HirV12Type::Scalar(s) if s.is_int()) { format!("((uint32_t)({av}))") } else { format!("vuro_to_u32_wrap({as_f64})") },
                "to_f16" => format!("vuro_f32_to_f16({as_f32})"),
                _ if is_f16 => format!("(({})vuro_f16_to_f32({av}))", c_scalar_type(dst_sc)),
                _ => format!("(({})({av}))", c_scalar_type(dst_sc)),
            };
        }
        match callee {
            "div_checked" | "rem_checked" => {
                let oh = match expected { Some(HirV12Type::Result { ok, .. }) => Some(ok.as_ref()), _ => None };
                let sc = match self.infer_expr_ty(&args[0].1, oh) { HirV12Type::Scalar(s) => s, _ => ScalarType::I64 };
                let (a0, a1) = (self.emit_expr(&args[0].1, Some(&HirV12Type::Scalar(sc)), pre, ind), self.emit_expr(&args[1].1, Some(&HirV12Type::Scalar(sc)), pre, ind));
                return format!("vuro_{}_checked_{}({a0}, {a1})", if callee == "rem_checked" { "rem" } else { "div" }, mangle_scalar(sc));
            }
            "shl_masked" | "shr_masked" => {
                let sc = match self.infer_expr_ty(&args[0].1, expected) { HirV12Type::Scalar(s) => s, _ => ScalarType::U64 };
                let (a0, a1) = (self.emit_expr(&args[0].1, Some(&HirV12Type::Scalar(sc)), pre, ind), self.emit_expr(&args[1].1, Some(&HirV12Type::Scalar(sc)), pre, ind));
                return format!("vuro_{}_{}({a0}, {a1})", if callee == "shl_masked" { "shl" } else { "shr" }, mangle_scalar(sc));
            }
            "sqrt_pure" => {
                let at = self.infer_expr_ty(&args[0].1, expected); let a0 = self.emit_expr(&args[0].1, Some(&at), pre, ind);
                return match at { HirV12Type::Scalar(ScalarType::F32) => format!("sqrtf({a0})"), HirV12Type::Scalar(ScalarType::F16) => format!("vuro_f32_to_f16(sqrtf(vuro_f16_to_f32({a0})))"), _ => format!("sqrt((double)({a0}))") };
            }
            "abs_pure" => {
                let at = self.infer_expr_ty(&args[0].1, expected); let a0 = self.emit_expr(&args[0].1, Some(&at), pre, ind);
                return match at {
                    HirV12Type::Scalar(ScalarType::F32) => format!("fabsf({a0})"), HirV12Type::Scalar(ScalarType::F64) => format!("fabs({a0})"),
                    HirV12Type::Scalar(ScalarType::F16) => format!("vuro_f32_to_f16(fabsf(vuro_f16_to_f32({a0})))"),
                    HirV12Type::Scalar(s) if !s.is_signed() => format!("({a0})"), _ => format!("(({a0}) < 0 ? -({a0}) : ({a0}))"),
                };
            }
            "min_pure" | "max_pure" => {
                let at = self.infer_expr_ty(&args[0].1, expected); let (a0, a1) = (self.emit_expr(&args[0].1, Some(&at), pre, ind), self.emit_expr(&args[1].1, Some(&at), pre, ind));
                let (t0, t1, cmp) = (self.next_tmp("m0"), self.next_tmp("m1"), if callee == "min_pure" { "<" } else { ">" });
                let _ = writeln!(pre, "{}{} {t0} = {a0}, {t1} = {a1};", "    ".repeat(ind), c_type(&at));
                return format!("({t0} {cmp} {t1} ? {t0} : {t1})");
            }
            _ => {}
        }
        if let Some(sn) = callee.strip_prefix("vuro_table_new_") {
            if self.soa_by_name.contains_key(sn) {
                let cap = args.first().map(|(_, a)| self.emit_expr(a, Some(&HirV12Type::Scalar(ScalarType::U64)), pre, ind)).unwrap_or_else(|| "8ULL".into());
                return format!("vuro_soa_{sn}_new((size_t)({cap}))");
            }
        }
        if let Some(m) = callee.strip_prefix("vuro_pool_new_") {
            let cap = args.first().map(|(_, a)| self.emit_expr(a, Some(&HirV12Type::Scalar(ScalarType::U64)), pre, ind)).unwrap_or_else(|| "16ULL".into());
            let key = if self.soa_by_name.contains_key(m) { format!("st_{m}") } else { m.into() };
            return format!("vuro_pool_{key}_new((uint64_t)({cap}))");
        }
        if let Some(m) = callee.strip_prefix("vuro_buf_new_") {
            let cap = args.first().map(|(_, a)| self.emit_expr(a, Some(&HirV12Type::Scalar(ScalarType::U64)), pre, ind)).unwrap_or_else(|| "16ULL".into());
            return format!("vuro_buf_{m}_new((uint64_t)({cap}))");
        }
        let is_user = self.fn_sigs.contains_key(callee);
        let sp = self.fn_sigs.get(callee).or_else(|| self.extern_fns.get(callee)).map(|(ps, _)| ps.clone());
        let cargs: Vec<String> = args.iter().enumerate().map(|(i, (io, a))| if *io { self.emit_addr_of(a, pre, ind) } else { self.emit_expr(a, sp.as_ref().and_then(|ps| ps.get(i)).map(|(_, t)| t), pre, ind) }).collect();
        format!("{}({})", if is_user { format!("vuro_fn_{callee}") } else { callee.into() }, cargs.join(", "))
    }

    fn emit_method_call(&mut self, receiver: &HirV12Expr, method: &str, args: &[(bool, HirV12Expr)], pre: &mut String, ind: usize) -> String {
        let pad = "    ".repeat(ind);
        if let HirV12Expr::Var(rn) = receiver {
            if let Some(node) = self.reactives.get(rn).copied() {
                if node.is_signal && method == "set" && !args.is_empty() {
                    let v = self.emit_expr(&args[0].1, Some(&node.ty), pre, ind);
                    let _ = writeln!(pre, "{pad}vuro_rx_{} = {v}; vuro_reactive_propagate({}u); vuro_reactive_eval();", c_ident(&node.name), node.id);
                    return String::new();
                }
            }
            if self.extern_namespaces.contains(rn) {
                let cargs: Vec<String> = args.iter().map(|(_, a)| self.emit_expr(a, Some(&HirV12Type::Scalar(ScalarType::U64)), pre, ind)).collect();
                let _ = writeln!(pre, "{pad}vuro_ext_{rn}_{method}({});", cargs.join(", "));
                return String::new();
            }
        }
        let u64t = HirV12Type::Scalar(ScalarType::U64);
        match (self.infer_expr_ty(receiver, None), method) {
            (HirV12Type::Slice(_) | HirV12Type::Buffer(_) | HirV12Type::SharedSlice(_) | HirV12Type::SoaTable { .. } | HirV12Type::Pool(_), "len") => {
                if let HirV12Expr::Var(n) = receiver { format!("((uint64_t){}{}len)", c_ident(n), if self.vars.get(n).map_or(false, |v| v.is_ptr) { "->" } else { "." }) }
                else { format!("((uint64_t)({}).len)", self.emit_expr(receiver, None, pre, ind)) }
            }
            (HirV12Type::Slice(i), "subslice") => format!("vuro_slice_{}_subslice({}, {}, {})", mangle_type(&i), self.emit_expr(receiver, None, pre, ind), self.emit_expr(&args[0].1, Some(&u64t), pre, ind), self.emit_expr(&args[1].1, Some(&u64t), pre, ind)),
            (HirV12Type::Buffer(i), "subslice") => format!("vuro_buf_{}_subslice({}, {}, {})", mangle_type(&i), self.emit_expr(receiver, None, pre, ind), self.emit_expr(&args[0].1, Some(&u64t), pre, ind), self.emit_expr(&args[1].1, Some(&u64t), pre, ind)),
            (HirV12Type::Buffer(i), "detach") => { let rp = self.emit_addr_of(receiver, pre, ind); let _ = writeln!(pre, "{pad}vuro_buf_{}_detach({rp});", mangle_type(&i)); String::new() }
            (HirV12Type::Buffer(i), "resize" | "grow") => format!("vuro_buf_{}_{method}({}, {})", mangle_type(&i), self.emit_addr_of(receiver, pre, ind), self.emit_expr(&args[0].1, Some(&u64t), pre, ind)),
            (HirV12Type::SoaTable { struct_name, .. }, "push") => { let (rp, a0) = (self.emit_addr_of(receiver, pre, ind), self.emit_expr(&args[0].1, Some(&HirV12Type::Struct(struct_name.clone())), pre, ind)); let _ = writeln!(pre, "{pad}vuro_soa_{struct_name}_push({rp}, {a0});"); String::new() }
            (HirV12Type::SoaTable { struct_name, .. }, "get") => format!("vuro_soa_{struct_name}_get({}, (size_t)({}))", self.emit_addr_of(receiver, pre, ind), self.emit_expr(&args[0].1, Some(&u64t), pre, ind)),
            (HirV12Type::Pool(i), "alloc") => format!("vuro_pool_{}_alloc({}, {})", mangle_type(&i), self.emit_addr_of(receiver, pre, ind), self.emit_expr(&args[0].1, Some(&i), pre, ind)),
            (HirV12Type::Pool(i), "get") => format!("vuro_pool_{}_get({}, {})", mangle_type(&i), self.emit_addr_of(receiver, pre, ind), self.emit_expr(&args[0].1, Some(&HirV12Type::Handle(i.clone())), pre, ind)),
            (HirV12Type::Pool(i), "free") => format!("vuro_pool_{}_free({}, {})", mangle_type(&i), self.emit_addr_of(receiver, pre, ind), self.emit_expr(&args[0].1, Some(&HirV12Type::Handle(i.clone())), pre, ind)),
            _ => String::new(),
        }
    }

    fn emit_atomic_op(&mut self, receiver: &str, op: &str, args: &[HirV12Expr], pre: &mut String, ind: usize) -> String {
        let elem = match self.vars.get(receiver).map(|v| &v.ty) { Some(HirV12Type::SharedSlice(t)) => (**t).clone(), _ => HirV12Type::Scalar(ScalarType::U32) };
        let (m, rn, pad) = (mangle_type(&elem), c_ident(receiver), "    ".repeat(ind));
        let idx = args.first().map(|a| self.emit_expr(a, Some(&HirV12Type::Scalar(ScalarType::U64)), pre, ind)).unwrap_or_else(|| "0ULL".into());
        let ord = |this: &mut Self, p: &mut String, i: usize, f: &str| args.get(i).map(|a| format!("{f}({})", this.emit_expr(a, Some(&HirV12Type::Scalar(ScalarType::U8)), p, ind))).unwrap_or_else(|| "memory_order_seq_cst".into());
        match op {
            "atomic_load" => format!("vuro_shared_{m}_load({rn}, {idx}, {})", ord(self, pre, 1, "vuro_load_order")),
            "atomic_store" => { let (v, o) = (self.emit_expr(&args[1], Some(&elem), pre, ind), ord(self, pre, 2, "vuro_store_order")); let _ = writeln!(pre, "{pad}vuro_shared_{m}_store({rn}, {idx}, {v}, {o});"); String::new() }
            "cas" => format!("vuro_shared_{m}_cas({rn}, {idx}, {}, {}, {})", self.emit_expr(&args[1], Some(&elem), pre, ind), self.emit_expr(&args[2], Some(&elem), pre, ind), ord(self, pre, 3, "vuro_store_order")),
            "futex_wait" => format!("vuro_shared_{m}_futex_wait({rn}, {idx}, {}, {})", self.emit_expr(&args[1], Some(&elem), pre, ind), args.get(2).map(|a| self.emit_expr(a, Some(&HirV12Type::Scalar(ScalarType::U64)), pre, ind)).unwrap_or_else(|| "0ULL".into())),
            "futex_wake" => format!("vuro_shared_{m}_futex_wake({rn}, {idx}, {})", args.get(1).map(|a| self.emit_expr(a, Some(&HirV12Type::Scalar(ScalarType::I32)), pre, ind)).unwrap_or_else(|| "1".into())),
            _ => "0".into(),
        }
    }

    fn emit_exports(&mut self) {
        if self.hir.exports.is_empty() { return; }
        self.out.push_str("\n/* Exported C ABI wrappers with O(k^2) noalias guards */\n");
        for exp in &self.hir.exports {
            let Some(f) = self.hir.find_function(&exp.fn_name) else { continue; };
            let mut params: Vec<String> = f.params.iter().map(|p| format!("{} {}{}", c_type(&p.ty), if p.is_inout { "*" } else { "" }, c_ident(&p.name))).collect();
            let out_ty = export_out_ty(&f.ret_ty);
            if let Some(ref ot) = out_ty { params.push(format!("{} *vuro_out", c_type(ot))); }
            let ps = if params.is_empty() { "void".into() } else { params.join(", ") };
            let _ = writeln!(self.out, "/* @export({}) batch={} max_depth={:?} noalias_pairs={} */\nextern int32_t vuro_export_{}({ps});\nint32_t vuro_export_{}({ps}) {{", exp.target.as_str(), exp.is_batch, exp.max_depth, exp.noalias_pairs.len(), f.name, f.name);
            for pair in &exp.noalias_pairs {
                if let (Some(pa), Some(pb)) = (f.params.iter().find(|p| p.name == pair.param_a), f.params.iter().find(|p| p.name == pair.param_b)) {
                    for (p1, b1) in self.param_backing_ranges(pa) {
                        for (p2, b2) in self.param_backing_ranges(pb) {
                            let _ = writeln!(self.out, "    if (vuro_ranges_overlap({p1}, {b1}, {p2}, {b2})) return VURO_ERR_ALIAS;");
                        }
                    }
                }
            }
            let cargs: Vec<String> = f.params.iter().map(|p| c_ident(&p.name)).collect();
            match &f.ret_ty {
                HirV12Type::Void => { let _ = writeln!(self.out, "    vuro_fn_{}({}); return 0;", f.name, cargs.join(", ")); }
                HirV12Type::Result { ok, err } => {
                    let eret = if matches!(**err, HirV12Type::Scalar(s) if s.is_int()) { "(_r.u.err ? (int32_t)_r.u.err : -1)" } else { "-1" };
                    let _ = writeln!(self.out, "    {} _r = vuro_fn_{}({});\n    if (_r.tag == 2u) return VURO_ERR_TERMINATE;\n    if (_r.tag != 0u) return {eret};", c_type(&f.ret_ty), f.name, cargs.join(", "));
                    if **ok != HirV12Type::Void { self.out.push_str("    if (vuro_out) *vuro_out = _r.u.ok;\n"); }
                    self.out.push_str("    return 0;\n");
                }
                _ => { let _ = writeln!(self.out, "    {} _r = vuro_fn_{}({});\n    if (vuro_out) *vuro_out = _r;\n    return 0;", c_type(&f.ret_ty), f.name, cargs.join(", ")); }
            }
            self.out.push_str("}\n");
        }
    }

    fn param_backing_ranges(&self, p: &HirV12Param) -> Vec<(String, String)> {
        let (cn, acc) = (c_ident(&p.name), if p.is_inout { "->" } else { "." });
        match &p.ty {
            HirV12Type::Slice(i) | HirV12Type::Buffer(i) => vec![(format!("{cn}{acc}ptr"), format!("(size_t){cn}{acc}len * sizeof({})", c_type(i)))],
            HirV12Type::SoaTable { struct_name, .. } => self.soa_by_name.get(struct_name).map(|t| t.columns.iter().map(|c| (format!("{cn}{acc}{}", c_ident(&c.field_name)), format!("{cn}{acc}len * sizeof({})", c_type(&c.ty)))).collect()).unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    fn emit_napi_glue(&mut self) {
        let exps: Vec<&ExportSpec> = self.hir.exports.iter().filter(|e| matches!(e.target, ExportTarget::Napi { .. })).collect();
        let _ = writeln!(self.out, "\n/* N-API v8 export metadata + guarded <node_api.h> registration */\ntypedef struct {{ const char *name; uint8_t is_batch; uint32_t max_depth; uint32_t noalias_pairs; }} vuro_napi_meta_t;\nVURO_STATIC const vuro_napi_meta_t vuro_napi_export_meta[{}] = {{", exps.len().max(1));
        if exps.is_empty() { self.out.push_str("    { NULL, 0u, 0u, 0u }\n"); }
        else { for e in &exps { let _ = writeln!(self.out, "    {{ \"{}\", {}u, {}u, {}u }},", e.fn_name, e.is_batch as u8, e.max_depth.unwrap_or(0), e.noalias_pairs.len()); } }
        self.out.push_str("};\n#ifdef VURO_ENABLE_NAPI\n#include <node_api.h>\n");
        for e in &exps {
            let Some(f) = self.hir.find_function(&e.fn_name) else { continue; };
            let _ = writeln!(self.out, "static napi_value vuro_napi_wrap_{}(napi_env env, napi_callback_info info) {{\n    size_t argc = {}u; napi_value argv[{}];\n    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok) return NULL;", f.name, f.params.len(), f.params.len().max(1));
            let mut cargs = Vec::new();
            for (i, p) in f.params.iter().enumerate() {
                let ct = c_type(&p.ty);
                let _ = writeln!(self.out, "    {ct} _p{i} = {};", c_zero_val(&p.ty));
                if matches!(p.ty, HirV12Type::Scalar(_)) { let _ = writeln!(self.out, "    if (argc > {i}u) {{ double _d = 0.0; napi_get_value_double(env, argv[{i}], &_d); _p{i} = ({ct})_d; }}"); }
                cargs.push(if p.is_inout { format!("&_p{i}") } else { format!("_p{i}") });
            }
            let out_ty = export_out_ty(&f.ret_ty);
            if let Some(ref ot) = out_ty { let _ = writeln!(self.out, "    {} _out = {};", c_type(ot), c_zero_val(ot)); cargs.push("&_out".into()); }
            let _ = writeln!(self.out, "    int32_t _st = vuro_export_{}({});\n    if (_st == VURO_ERR_ALIAS) {{ napi_throw_error(env, \"VURO_NOALIAS\", \"mutable buffer alias\"); return NULL; }}\n    if (_st != 0) {{ napi_throw_error(env, \"VURO_ERR\", \"vuro export error\"); return NULL; }}", f.name, cargs.join(", "));
            if matches!(out_ty, Some(HirV12Type::Scalar(_))) { self.out.push_str("    napi_value _nv = NULL; napi_create_double(env, (double)_out, &_nv); return _nv;\n}\n"); }
            else { self.out.push_str("    napi_value _nv = NULL; napi_get_undefined(env, &_nv); return _nv;\n}\n"); }
        }
        self.out.push_str("napi_value napi_register_module_v1(napi_env env, napi_value exports) {\n    (void)vuro_napi_export_meta;\n");
        for e in &exps { let _ = writeln!(self.out, "    {{ napi_value _fn = NULL; if (napi_create_function(env, \"{0}\", NAPI_AUTO_LENGTH, vuro_napi_wrap_{0}, NULL, &_fn) == napi_ok) napi_set_named_property(env, exports, \"{0}\", _fn); }}", e.fn_name); }
        self.out.push_str("    return exports;\n}\n#endif /* VURO_ENABLE_NAPI */\n");
    }

    fn emit_faas_glue(&mut self) {
        let target_fn = self.hir.exports.iter().find(|e| e.target == ExportTarget::Faas).and_then(|e| self.hir.find_function(&e.fn_name)).or_else(|| self.hir.functions.first());
        self.out.push_str("\nextern int32_t vuro_faas_invoke(const char *req_json, char *resp_buf, size_t resp_cap);\nint32_t vuro_faas_invoke(const char *req_json, char *resp_buf, size_t resp_cap) {\n    (void)req_json; if (!resp_buf || !resp_cap) return -1;\n");
        if !self.hir.reactive_csr.nodes.is_empty() { self.out.push_str("    vuro_reactive_init();\n"); }
        if let Some(f) = target_fn {
            let mut cargs = Vec::new();
            for (i, p) in f.params.iter().enumerate() {
                let ct = c_type(&p.ty);
                match &p.ty {
                    HirV12Type::Scalar(sc) => {
                        let def = if sc.is_float() { "1.0" } else { "0.0" };
                        let rhs = if *sc == ScalarType::F16 { format!("vuro_f32_to_f16((float)vuro_faas_json_num(req_json, \"{}\", {def}))", p.name) } else { format!("({ct})vuro_faas_json_num(req_json, \"{}\", {def})", p.name) };
                        let _ = writeln!(self.out, "    {ct} _p{i} = {rhs};");
                    }
                    HirV12Type::SoaTable { struct_name, .. } => { let _ = writeln!(self.out, "    {ct} _p{i} = vuro_soa_{struct_name}_new(4u);"); }
                    HirV12Type::Buffer(in_) => { let _ = writeln!(self.out, "    {ct} _p{i} = vuro_buf_{}_new(64u);", mangle_type(in_)); }
                    HirV12Type::SharedSlice(in_) => { let _ = writeln!(self.out, "    _Atomic {} _sb{i}[4] = {{ 0 }}; {ct} _p{i} = {{ _sb{i}, 4ULL }};", c_type(in_)); }
                    _ => { let _ = writeln!(self.out, "    {ct} _p{i} = {};", c_zero_val(&p.ty)); }
                }
                cargs.push(if p.is_inout { format!("&_p{i}") } else { format!("_p{i}") });
            }
            if self.hir.exports.iter().any(|e| e.fn_name == f.name) {
                let ot = export_out_ty(&f.ret_ty);
                if let Some(ref o) = ot { let _ = writeln!(self.out, "    {} _out = {};", c_type(o), c_zero_val(o)); cargs.push("&_out".into()); }
                let _ = writeln!(self.out, "    int32_t _st = vuro_export_{}({});\n    if (_st == VURO_ERR_TERMINATE) {{ snprintf(resp_buf, resp_cap, \"{{\\\"ok\\\":false,\\\"terminated\\\":true}}\"); return _st; }}\n    if (_st != 0) {{ snprintf(resp_buf, resp_cap, \"{{\\\"ok\\\":false,\\\"fn\\\":\\\"{}\\\",\\\"error\\\":%\" PRId32 \"}}\", _st); return _st; }}", f.name, cargs.join(", "), f.name);
                if matches!(ot, Some(HirV12Type::Scalar(_))) { let _ = writeln!(self.out, "    snprintf(resp_buf, resp_cap, \"{{\\\"ok\\\":true,\\\"fn\\\":\\\"{}\\\",\\\"value\\\":%.6f}}\", (double)_out); return 0;", f.name); }
                else { let _ = writeln!(self.out, "    snprintf(resp_buf, resp_cap, \"{{\\\"ok\\\":true,\\\"fn\\\":\\\"{}\\\"}}\"); return 0;", f.name); }
            } else { let _ = writeln!(self.out, "    (void)vuro_fn_{}({}); snprintf(resp_buf, resp_cap, \"{{\\\"ok\\\":true,\\\"fn\\\":\\\"{}\\\"}}\"); return 0;", f.name, cargs.join(", "), f.name); }
        } else { self.out.push_str("    snprintf(resp_buf, resp_cap, \"{\\\"ok\\\":true}\"); return 0;\n"); }
        self.out.push_str("}\n");
    }

    fn emit_main_harness(&mut self) {
        let entry = self.opts.entry_fn.as_deref().and_then(|n| self.hir.find_function(n))
            .or_else(|| self.hir.find_function("main")).or_else(|| self.hir.functions.iter().find(|f| f.params.is_empty()));
        self.out.push_str("\nint main(void) {\n");
        if !self.hir.reactive_csr.nodes.is_empty() { self.out.push_str("    vuro_reactive_init();\n"); }
        if let Some(f) = entry.filter(|f| f.params.is_empty()) {
            let is_main = f.name == "main" && self.opts.entry_fn.is_none();
            match &f.ret_ty {
                HirV12Type::Void => { let _ = writeln!(self.out, "    vuro_fn_{}(); return 0;", f.name); }
                HirV12Type::Scalar(sc) if is_main && sc.is_int() => { let _ = writeln!(self.out, "    return (int)vuro_fn_{}();", f.name); }
                HirV12Type::Scalar(sc) => {
                    let _ = writeln!(self.out, "    {} _v = vuro_fn_{}();", c_type(&f.ret_ty), f.name);
                    if sc.is_float() { let _ = writeln!(self.out, "    printf(\"%.6f\\n\", {}); return 0;", if *sc == ScalarType::F16 { "(double)vuro_f16_to_f32(_v)" } else { "(double)_v" }); }
                    else if sc.is_signed() { self.out.push_str("    printf(\"%\" PRId64 \"\\n\", (int64_t)_v); return 0;\n"); }
                    else { self.out.push_str("    printf(\"%\" PRIu64 \"\\n\", (uint64_t)_v); return 0;\n"); }
                }
                HirV12Type::Bool => { let _ = writeln!(self.out, "    printf(\"%s\\n\", vuro_fn_{}() ? \"true\" : \"false\"); return 0;", f.name); }
                HirV12Type::Result { ok, .. } => {
                    let _ = writeln!(self.out, "    {} _r = vuro_fn_{}();\n    if (_r.tag == 2u) vuro_propagate_terminate();\n    if (_r.tag != 0u) {{ printf(\"err\\n\"); return 1; }}", c_type(&f.ret_ty), f.name);
                    if let HirV12Type::Scalar(sc) = ok.as_ref() {
                        if sc.is_float() { self.out.push_str("    printf(\"ok(%.6f)\\n\", (double)_r.u.ok); return 0;\n"); }
                        else { self.out.push_str("    printf(\"ok(%\" PRId64 \")\\n\", (int64_t)_r.u.ok); return 0;\n"); }
                    } else { self.out.push_str("    printf(\"ok\\n\"); return 0;\n"); }
                }
                _ => { let _ = writeln!(self.out, "    (void)vuro_fn_{}(); return 0;", f.name); }
            }
        } else { let _ = writeln!(self.out, "    printf(\"vuro module {} loaded\\n\"); return 0;", self.hir.module_name); }
        self.out.push_str("}\n");
    }
}

fn restore_var(vars: &mut HashMap<String, LocalVar>, name: &str, prev: Option<LocalVar>) {
    if let Some(p) = prev { vars.insert(name.to_string(), p); } else { vars.remove(name); }
}

fn export_out_ty(ret: &HirV12Type) -> Option<HirV12Type> {
    match ret {
        HirV12Type::Void => None,
        HirV12Type::Result { ok, .. } if **ok == HirV12Type::Void => None,
        HirV12Type::Result { ok, .. } => Some((**ok).clone()),
        other => Some(other.clone()),
    }
}

fn emit_acc_add(buf: &mut String, pad: &str, acc: &str, val: &str, ty: &HirV12Type) {
    if *ty == HirV12Type::Scalar(ScalarType::F16) { let _ = writeln!(buf, "{pad}    {acc} = vuro_f32_to_f16(vuro_f16_to_f32({acc}) + vuro_f16_to_f32({val}));"); }
    else { let _ = writeln!(buf, "{pad}    {acc} += ({val});"); }
}

fn is_builtin_host_fn(name: &str, soa: &HashMap<String, &SoaTableV12>) -> bool {
    matches!(name, "vuro_print_f64" | "vuro_print_f32" | "vuro_print_i64" | "vuro_print_u64" | "vuro_print_i32" | "vuro_print_u32" | "vuro_print_str")
        || name.strip_prefix("vuro_table_new_").map_or(false, |sn| soa.contains_key(sn))
        || name.starts_with("vuro_pool_new_") || name.starts_with("vuro_buf_new_")
}

fn cast_intrinsic_scalar(name: &str) -> Option<ScalarType> {
    Some(match name {
        "to_u8" => ScalarType::U8, "to_i8" => ScalarType::I8, "to_u16" => ScalarType::U16, "to_i16" => ScalarType::I16,
        "to_u32" | "to_u32_wrap" => ScalarType::U32, "to_i32" | "to_i32_wrap" => ScalarType::I32,
        "to_u64" => ScalarType::U64, "to_i64" => ScalarType::I64, "to_f16" => ScalarType::F16,
        "to_f32" => ScalarType::F32, "to_f64" => ScalarType::F64, "to_u8_clamp" | "to_u8_clamped" => ScalarType::U8Clamped,
        _ => return None,
    })
}

fn format_c_params(params: &[HirV12Param]) -> String {
    if params.is_empty() { return "void".into(); }
    params.iter().map(|p| format!("{} {}{}", c_type(&p.ty), if p.is_inout { "*" } else { "" }, c_ident(&p.name))).collect::<Vec<_>>().join(", ")
}

fn mangle_scalar(s: ScalarType) -> &'static str {
    match s {
        ScalarType::U8 => "u8", ScalarType::I8 => "i8", ScalarType::U16 => "u16", ScalarType::I16 => "i16",
        ScalarType::U32 => "u32", ScalarType::I32 => "i32", ScalarType::U64 => "u64", ScalarType::I64 => "i64",
        ScalarType::F16 => "f16", ScalarType::F32 => "f32", ScalarType::F64 => "f64", ScalarType::U8Clamped => "u8c",
    }
}

fn mangle_type(ty: &HirV12Type) -> String {
    match ty {
        HirV12Type::Scalar(s) => mangle_scalar(*s).into(), HirV12Type::Bool => "bool".into(), HirV12Type::Str => "str".into(),
        HirV12Type::Void => "void".into(), HirV12Type::Arena => "arena".into(), HirV12Type::Struct(n) => format!("st_{n}"),
        HirV12Type::SoaTable { struct_name, .. } => format!("soa_{struct_name}"), HirV12Type::Pool(t) => format!("pool_{}", mangle_type(t)),
        HirV12Type::Handle(_) => "handle".into(), HirV12Type::Slice(t) => format!("slice_{}", mangle_type(t)),
        HirV12Type::SharedSlice(t) => format!("shared_{}", mangle_type(t)), HirV12Type::Buffer(t) => format!("buf_{}", mangle_type(t)),
        HirV12Type::Option(t) => format!("opt_{}", mangle_type(t)), HirV12Type::Result { ok, err } => format!("res_{}_{}", mangle_type(ok), mangle_type(err)),
        HirV12Type::ReuseToken => "reuse".into(),
    }
}

fn c_scalar_type(s: ScalarType) -> &'static str { if s == ScalarType::F16 { "vuro_f16_t" } else { s.c11_type() } }

fn c_type(ty: &HirV12Type) -> String {
    match ty {
        HirV12Type::Scalar(s) => c_scalar_type(*s).into(), HirV12Type::Bool => "bool".into(), HirV12Type::Str => "vuro_str_t".into(),
        HirV12Type::Void => "void".into(), HirV12Type::Arena => "vuro_arena_t".into(), HirV12Type::Struct(n) => format!("vuro_struct_{n}_t"),
        HirV12Type::SoaTable { struct_name, .. } => format!("vuro_soa_{struct_name}_t"), HirV12Type::Pool(t) => format!("vuro_pool_{}_t", mangle_type(t)),
        HirV12Type::Handle(_) => "vuro_handle_t".into(), HirV12Type::Slice(t) => format!("vuro_slice_{}_t", mangle_type(t)),
        HirV12Type::SharedSlice(t) => format!("vuro_shared_{}_t", mangle_type(t)), HirV12Type::Buffer(t) => format!("vuro_buf_{}_t", mangle_type(t)),
        HirV12Type::Option(t) => format!("vuro_opt_{}_t", mangle_type(t)), HirV12Type::Result { ok, err } => format!("vuro_res_{}_{}_t", mangle_type(ok), mangle_type(err)),
        HirV12Type::ReuseToken => "bool".into(),
    }
}

fn c_type_field(ty: &HirV12Type) -> String { if *ty == HirV12Type::Void { "uint8_t".into() } else { c_type(ty) } }

fn c_zero_val(ty: &HirV12Type) -> String {
    match ty {
        HirV12Type::Scalar(ScalarType::F64) => "0.0".into(), HirV12Type::Scalar(ScalarType::F32) => "0.0f".into(),
        HirV12Type::Scalar(ScalarType::F16) => "(vuro_f16_t)0u".into(), HirV12Type::Scalar(s) => format!("({})0", c_scalar_type(*s)),
        HirV12Type::Bool | HirV12Type::ReuseToken => "false".into(), HirV12Type::Void => String::new(),
        other => format!("(({}){{ 0 }})", c_type(other)),
    }
}

fn assign_op_str(op: AssignOp) -> &'static str {
    match op { AssignOp::Assign => "=", AssignOp::AddAssign => "+=", AssignOp::SubAssign => "-=", AssignOp::MulAssign => "*=", AssignOp::DivAssign => "/=" }
}

fn format_int_lit(v: u64, expected: Option<&HirV12Type>) -> String {
    match expected {
        Some(HirV12Type::Scalar(ScalarType::U64)) => format!("{v}ULL"),
        Some(HirV12Type::Scalar(ScalarType::I64)) => format!("((int64_t){v}ULL)"),
        Some(HirV12Type::Scalar(s)) if s.is_int() => format!("(({}){v}ULL)", c_scalar_type(*s)),
        _ => format!("((int64_t){v}ULL)"),
    }
}

fn format_neg_int_lit(v: u64, expected: Option<&HirV12Type>) -> String {
    if v == 0x8000_0000_0000_0000u64 { return "INT64_MIN".into(); }
    match expected {
        Some(HirV12Type::Scalar(ScalarType::I8)) => format!("((int8_t)-{v})"),
        Some(HirV12Type::Scalar(ScalarType::I16)) => format!("((int16_t)-{v})"),
        Some(HirV12Type::Scalar(ScalarType::I32)) => format!("((int32_t)-{v}LL)"),
        Some(HirV12Type::Scalar(ScalarType::I64)) => format!("((int64_t)-{v}LL)"),
        Some(HirV12Type::Scalar(s)) => format!("(({})(-(int64_t){v}LL))", c_scalar_type(*s)),
        _ => format!("((int64_t)-{v}LL)"),
    }
}

fn format_float_lit(v: f64, expected: Option<&HirV12Type>) -> String {
    let mut s = format!("{v:?}");
    if !s.contains('.') && !s.contains('e') && !s.contains('E') { s.push_str(".0"); }
    match expected { Some(HirV12Type::Scalar(ScalarType::F16)) => format!("vuro_f32_to_f16({s}f)"), Some(HirV12Type::Scalar(ScalarType::F32)) => format!("{s}f"), _ => s }
}

fn c_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2); out.push('"');
    for ch in s.chars() { match ch { '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"), '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"), c => out.push(c) } }
    out.push('"'); out
}

fn c_ident(name: &str) -> String {
    match name {
        "auto" | "break" | "case" | "char" | "const" | "continue" | "default" | "do" | "double" | "else"
        | "enum" | "extern" | "float" | "for" | "goto" | "if" | "inline" | "int" | "long" | "register"
        | "restrict" | "return" | "short" | "signed" | "sizeof" | "static" | "struct" | "switch"
        | "typedef" | "union" | "unsigned" | "void" | "volatile" | "while" | "bool" => format!("vuro_v_{name}"),
        other => other.into(),
    }
}
