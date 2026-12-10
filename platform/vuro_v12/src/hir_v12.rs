//! `VuroHIR v1.2` — Backend-ready semantic IR and 5 optimization/lowering passes:
//! 1. Pass 1: Auto-SoA 64-byte columnar layout + overflow-free `BoundsCheckShift`
//! 2. Pass 2: Deforestation single-pass `FusedTableLoop` fusion
//! 3. Pass 3: Unified 30-bit Perceus sticky (`RC_STICKY = -0x4000_0000`) FBIP reuse insertion
//! 4. Pass 4: Static reactive CSR adjacency table + `u64` dirty-bitset lowering
//! 5. Pass 5: `@export(napi|web|faas)` (with O(k^2) `noalias` pairs), `@shader`, `extern`, and safepoint metadata

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use vuro_frontend::Effect;
use vuro_hir::SOA_COL_ALIGN as VURO_SOA_COL_ALIGN;

use crate::ast::*;
use crate::checker::{CheckedModule, Ty};

pub const SOA_COL_ALIGN: u32 = VURO_SOA_COL_ALIGN;
/// Unified 30-bit Perceus sticky guard band (`-1_073_741_824`): `rc <= RC_STICKY` is immortal sticky.
pub const RC_STICKY: i32 = -0x4000_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HirV12Type {
    Scalar(ScalarType), Bool, Str, Void, Arena, Struct(String),
    SoaTable { struct_name: String, soa_id: u32 },
    Pool(Box<HirV12Type>), Handle(Box<HirV12Type>), Slice(Box<HirV12Type>), SharedSlice(Box<HirV12Type>),
    Buffer(Box<HirV12Type>), Option(Box<HirV12Type>), Result { ok: Box<HirV12Type>, err: Box<HirV12Type> }, ReuseToken,
}

impl HirV12Type {
    pub fn byte_width(&self) -> u32 {
        match self {
            Self::Scalar(s) => s.byte_width(), Self::Bool => 1, Self::Handle(_) => 8, Self::Void => 0,
            Self::Str | Self::Slice(_) | Self::SharedSlice(_) | Self::Buffer(_) => 16, _ => 8,
        }
    }
    pub fn shift_bits(&self) -> u32 { match self.byte_width() { 1 => 0, 2 => 1, 4 => 2, 8 => 3, _ => 0 } }
    pub fn is_scalar_copy(&self) -> bool { matches!(self, Self::Scalar(_) | Self::Bool | Self::Void | Self::Handle(_) | Self::ReuseToken) }
    pub fn is_buffer_like(&self) -> bool { matches!(self, Self::Slice(_) | Self::Buffer(_) | Self::SoaTable { .. }) }
    pub fn display(&self) -> String {
        match self {
            Self::Scalar(s) => s.as_str().into(), Self::Bool => "bool".into(), Self::Str => "str".into(),
            Self::Void => "void".into(), Self::Arena => "Arena".into(), Self::Struct(n) => n.clone(),
            Self::SoaTable { struct_name, soa_id } => format!("SoaTable<{struct_name}>#{soa_id}"),
            Self::Pool(t) => format!("Pool<{}>", t.display()), Self::Handle(t) => format!("Handle<{}>", t.display()),
            Self::Slice(t) => format!("Slice<{}>", t.display()), Self::SharedSlice(t) => format!("SharedSlice<{}>", t.display()),
            Self::Buffer(t) => format!("Buffer<{}>", t.display()), Self::Option(t) => format!("Option<{}>", t.display()),
            Self::Result { ok, err } => format!("Result<{}, {}>", ok.display(), err.display()), Self::ReuseToken => "ReuseToken".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoaColumnV12 { pub field_name: String, pub col_idx: u32, pub ty: HirV12Type, pub byte_width: u32, pub shift_bits: u32, pub align: u32 }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoaTableV12 { pub id: u32, pub struct_name: String, pub col_align: u32, pub row_stride_aos: u32, pub columns: Vec<SoaColumnV12>, pub order_preserving: bool }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerceusOpKind { DupLocal, DropLocal, DropReuseLocal, PromoteAtomic, DupAtomic, DropAtomic, DropReuseAtomic }
impl PerceusOpKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DupLocal => "dup_local", Self::DropLocal => "drop_local", Self::DropReuseLocal => "drop_reuse_local",
            Self::PromoteAtomic => "promote_atomic", Self::DupAtomic => "dup_atomic",
            Self::DropAtomic => "drop_atomic", Self::DropReuseAtomic => "drop_reuse_atomic",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerceusOpRecord { pub target: String, pub kind: PerceusOpKind, pub requires_acquire_fence: bool, pub sticky_guard: i32 }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerceusPlan { pub sticky_threshold: i32, pub ops: Vec<PerceusOpRecord>, pub reuse_only_when_unique: bool, pub elided_scalar_rc: u32 }
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum ReductionOp { Sum, Count }
#[derive(Debug, Clone)] pub struct FusedReductionV12 { pub kind: ReductionOp, pub var: String, pub expr: Option<HirV12Expr> }

#[derive(Debug, Clone)]
pub struct FusedTableLoop {
    pub table_name: String, pub struct_name: String, pub soa_table_id: u32, pub row_var: String,
    pub predicate: Option<HirV12Expr>, pub update_stmts: Vec<HirV12Stmt>, pub map_expr: Option<HirV12Expr>,
    pub reduction: Option<FusedReductionV12>, pub read_cols: Vec<String>, pub write_cols: Vec<String>,
    pub stages_fused: u32, pub temp_allocs_eliminated: u32, pub single_pass: bool,
    pub preserves_order: bool, pub pure_effect: bool, pub fast_math_reassoc: bool,
}

#[derive(Debug, Clone)]
pub enum HirV12Expr {
    IntLit(u64), FloatLit(f64), BoolLit(bool), StrLit(String), NoneLit, Var(String),
    SomeVal(Box<HirV12Expr>), OkVal(Box<HirV12Expr>), ErrVal(Box<HirV12Expr>),
    TryPropagate { inner: Box<HirV12Expr>, propagate_terminate: bool },
    Unary { op: UnaryOp, operand: Box<HirV12Expr> },
    Binary { op: BinOp, lhs: Box<HirV12Expr>, rhs: Box<HirV12Expr>, no_fma: bool },
    FieldGet { base: Box<HirV12Expr>, field: String },
    IndexGet { base: Box<HirV12Expr>, index: Box<HirV12Expr>, elem_shift: u32 },
    StructInit { struct_name: String, fields: Vec<(String, HirV12Expr)> },
    Call { callee: String, args: Vec<(bool, HirV12Expr)>, zero_errno_math: bool },
    MethodCall { receiver: Box<HirV12Expr>, method: String, args: Vec<(bool, HirV12Expr)> },
    AtomicOp { receiver: String, op: String, args: Vec<HirV12Expr> },
    FusedPipeline(Box<FusedTableLoop>),
}

#[derive(Debug, Clone)]
pub enum HirV12Stmt {
    Let { name: String, is_mut: bool, ty: HirV12Type, init: HirV12Expr },
    Assign { lhs: HirV12Expr, op: AssignOp, rhs: HirV12Expr },
    Expr(HirV12Expr),
    /// Overflow-free subtraction/shift bounds guard: `off <= len && count <= (len - off) >> elem_shift`.
    BoundsCheckShift { base: String, off: HirV12Expr, count: HirV12Expr, elem_shift: u32 },
    LeaseScope { target: String, view_name: String, elem_shift: u32, body: Vec<HirV12Stmt> },
    If { cond: HirV12Expr, then_body: Vec<HirV12Stmt>, else_body: Vec<HirV12Stmt> },
    While { cond: HirV12Expr, body: Vec<HirV12Stmt> },
    ForRange { var: String, start: HirV12Expr, end: HirV12Expr, body: Vec<HirV12Stmt>, safepoint_elided: bool },
    MatchOption { scrutinee: HirV12Expr, some_var: String, some_body: Vec<HirV12Stmt>, none_body: Vec<HirV12Stmt> },
    MatchResult { scrutinee: HirV12Expr, ok_var: String, ok_body: Vec<HirV12Stmt>, err_var: String, err_body: Vec<HirV12Stmt>, propagate_terminate: bool },
    FusedLoopStmt(Box<FusedTableLoop>),
    Perceus(PerceusOpRecord),
    Return(Option<HirV12Expr>),
}

#[derive(Debug, Clone)] pub struct HirV12Param { pub name: String, pub is_inout: bool, pub ty: HirV12Type }

#[derive(Debug, Clone)]
pub struct HirV12Function {
    pub name: String, pub params: Vec<HirV12Param>, pub ret_ty: HirV12Type, pub effect: Effect,
    pub noalloc: bool, pub no_fma: bool, pub fast_math_reassoc: bool, pub max_depth: Option<u32>,
    pub safepoints_elided: bool, pub bounds_checks_lowered: u32, pub body: Vec<HirV12Stmt>,
    pub fused_loops: Vec<FusedTableLoop>, pub perceus_plan: PerceusPlan,
}

#[derive(Debug, Clone)]
pub struct ReactiveCsrNode { pub id: u32, pub name: String, pub is_signal: bool, pub ty: HirV12Type, pub topo_rank: u32, pub deps: Vec<u32>, pub expr: HirV12Expr }

#[derive(Debug, Clone, Default)]
pub struct ReactiveCsrGraph {
    pub nodes: Vec<ReactiveCsrNode>, pub topo_order: Vec<u32>, pub csr_row_offsets: Vec<u32>,
    pub csr_col_targets: Vec<u32>, pub dirty_bitset_words: u32,
}

impl ReactiveCsrGraph {
    pub fn propagate_dirty_bitset(&self, dirty_node_id: u32) -> Vec<u64> {
        let mut bits = vec![0u64; self.dirty_bitset_words as usize];
        if (dirty_node_id as usize) >= self.nodes.len() { return bits; }
        set_bit(&mut bits, dirty_node_id as usize);
        for &u in &self.topo_order {
            if get_bit(&bits, u as usize) {
                let (s, e) = (self.csr_row_offsets[u as usize] as usize, self.csr_row_offsets[u as usize + 1] as usize);
                for &v in &self.csr_col_targets[s..e] { set_bit(&mut bits, v as usize); }
            }
        }
        bits
    }
    pub fn is_dirty(bits: &[u64], node_id: u32) -> bool { get_bit(bits, node_id as usize) }
}

#[inline] fn set_bit(w: &mut [u64], i: usize) { if let Some(x) = w.get_mut(i / 64) { *x |= 1u64 << (i % 64); } }
#[inline] fn get_bit(w: &[u64], i: usize) -> bool { w.get(i / 64).map_or(false, |x| (x & (1u64 << (i % 64))) != 0) }

#[derive(Debug, Clone, PartialEq, Eq)] pub struct NoAliasPair { pub param_a: String, pub param_b: String }
#[derive(Debug, Clone)]
pub struct ExportSpec {
    pub fn_name: String, pub target: ExportTarget, pub is_batch: bool, pub max_depth: Option<u32>,
    pub noalias_pairs: Vec<NoAliasPair>, pub effect: Effect, pub safepoints_elided: bool,
}
#[derive(Debug, Clone)]
pub struct ShaderKernelSpec { pub fn_name: String, pub workgroup_size: u32, pub fast_math_reassoc: bool, pub read_buffers: Vec<String>, pub write_buffers: Vec<String> }

#[derive(Debug, Clone)]
pub enum ExternDeclHir {
    HostFn { name: String, params: Vec<HirV12Param>, ret_ty: HirV12Type, effect: Effect },
    WebIdl { path: String, alias: String },
    Wit { path: String, alias: String },
}

#[derive(Debug, Clone, Default)]
pub struct HirV12Stats {
    pub soa_tables: u32, pub soa_columns: u32, pub fused_pipelines: u32, pub temp_allocs_eliminated: u32,
    pub bounds_checks_shift: u32, pub perceus_ops_inserted: u32, pub reactive_nodes: u32,
    pub exports: u32, pub shaders: u32, pub externs: u32,
}

#[derive(Debug, Clone)]
pub struct HirV12Program {
    pub module_name: String, pub soa_tables: Vec<SoaTableV12>, pub functions: Vec<HirV12Function>,
    pub reactive_csr: ReactiveCsrGraph, pub exports: Vec<ExportSpec>, pub shaders: Vec<ShaderKernelSpec>,
    pub externs: Vec<ExternDeclHir>, pub stats: HirV12Stats,
}

pub fn lower_and_optimize(ast: &ModuleAst, checked: &CheckedModule) -> HirV12Program {
    let mut lowerer = Lowerer::new();
    lowerer.pass1_auto_soa(checked);
    let functions = lowerer.pass2_and_3_lower_functions(ast, checked);
    let reactive_csr = lowerer.pass4_reactive_csr(ast, checked);
    let (exports, shaders, externs) = lowerer.pass5_boundaries(ast, &functions);

    let mut stats = HirV12Stats {
        soa_tables: lowerer.soa_tables.len() as u32,
        soa_columns: lowerer.soa_tables.iter().map(|t| t.columns.len() as u32).sum(),
        reactive_nodes: reactive_csr.nodes.len() as u32,
        exports: exports.len() as u32, shaders: shaders.len() as u32, externs: externs.len() as u32,
        ..HirV12Stats::default()
    };
    for f in &functions {
        stats.fused_pipelines += f.fused_loops.len() as u32;
        stats.temp_allocs_eliminated += f.fused_loops.iter().map(|l| l.temp_allocs_eliminated).sum::<u32>();
        stats.bounds_checks_shift += f.bounds_checks_lowered;
        stats.perceus_ops_inserted += f.perceus_plan.ops.len() as u32;
    }
    HirV12Program { module_name: ast.module_name(), soa_tables: lowerer.soa_tables, functions, reactive_csr, exports, shaders, externs, stats }
}

/// Executable verifier for unified 30-bit Perceus sticky RC transitions (`RC_STICKY = -0x4000_0000`).
pub fn simulate_perceus_30bit(initial_rc: i32, ops: &[PerceusOpKind]) -> (i32, bool, u32) {
    let (mut rc, mut alive, mut reuses) = (initial_rc, true, 0u32);
    for &op in ops {
        if !alive { break; }
        match op {
            PerceusOpKind::DupLocal if rc > RC_STICKY && rc >= 0 => rc = if rc == i32::MAX { RC_STICKY } else { rc + 1 },
            PerceusOpKind::DropLocal if rc > RC_STICKY => if rc == 0 { alive = false; } else if rc > 0 { rc -= 1; },
            PerceusOpKind::DropReuseLocal => if rc == 0 { reuses += 1; } else if rc > 0 { rc -= 1; },
            PerceusOpKind::PromoteAtomic if rc >= 0 => { let p = -(rc.saturating_add(1)); rc = if p <= RC_STICKY { RC_STICKY } else { p }; }
            PerceusOpKind::DupAtomic if rc > RC_STICKY && rc < 0 => { let n = rc - 1; rc = if n <= RC_STICKY { RC_STICKY } else { n }; }
            PerceusOpKind::DropAtomic if rc > RC_STICKY => if rc == -1 { alive = false; rc = 0; } else if rc < -1 { rc += 1; },
            PerceusOpKind::DropReuseAtomic => if rc == -1 { reuses += 1; rc = 0; } else if rc < -1 && rc > RC_STICKY { rc += 1; },
            _ => {}
        }
    }
    (rc, alive, reuses)
}

impl HirV12Program {
    pub fn find_function(&self, name: &str) -> Option<&HirV12Function> { self.functions.iter().find(|f| f.name == name) }

    pub fn format_dump(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "=== VuroHIR v1.2 Program: {} ===", self.module_name);
        let s = &self.stats;
        let _ = writeln!(out, "stats: soa_tables={} soa_cols={} fused_loops={} temp_allocs_elided={} bounds_shift={} perceus_ops={} reactive_nodes={} exports={} shaders={} externs={}",
            s.soa_tables, s.soa_columns, s.fused_pipelines, s.temp_allocs_eliminated, s.bounds_checks_shift, s.perceus_ops_inserted, s.reactive_nodes, s.exports, s.shaders, s.externs);
        for t in &self.soa_tables {
            let widths: Vec<u32> = t.columns.iter().map(|c| c.byte_width).collect();
            let _ = writeln!(out, "  soa#{} struct={} align={} stride={} widths={widths:?}", t.id, t.struct_name, t.col_align, t.row_stride_aos);
        }
        for ext in &self.externs {
            match ext {
                ExternDeclHir::HostFn { name, effect, ret_ty, .. } => { let _ = writeln!(out, "  extern host fn {name} -> {} effect({effect:?})", ret_ty.display()); }
                ExternDeclHir::WebIdl { path, alias } => { let _ = writeln!(out, "  extern webidl \"{path}\" as {alias}"); }
                ExternDeclHir::Wit { path, alias } => { let _ = writeln!(out, "  extern wit \"{path}\" as {alias}"); }
            }
        }
        if !self.reactive_csr.nodes.is_empty() {
            let r = &self.reactive_csr;
            let _ = writeln!(out, "  reactive_csr: nodes={} topo={:?} row_offsets={:?} col_targets={:?} dirty_words={}", r.nodes.len(), r.topo_order, r.csr_row_offsets, r.csr_col_targets, r.dirty_bitset_words);
        }
        for e in &self.exports {
            let _ = writeln!(out, "  @export({}) fn {} batch={} max_depth={:?} noalias_pairs={} safepoints_elided={}", e.target.as_str(), e.fn_name, e.is_batch, e.max_depth, e.noalias_pairs.len(), e.safepoints_elided);
        }
        for sh in &self.shaders {
            let _ = writeln!(out, "  @shader(workgroup={}) fn {} fast_math={} read={:?} write={:?}", sh.workgroup_size, sh.fn_name, sh.fast_math_reassoc, sh.read_buffers, sh.write_buffers);
        }
        for f in &self.functions {
            let _ = writeln!(out, "  fn {} -> {} effect({:?}) no_fma={} safepoints_elided={} fused={} bounds_shift={} perceus_ops={} (RC_STICKY={})",
                f.name, f.ret_ty.display(), f.effect, f.no_fma, f.safepoints_elided, f.fused_loops.len(), f.bounds_checks_lowered, f.perceus_plan.ops.len(), f.perceus_plan.sticky_threshold);
        }
        out
    }
}

struct Lowerer { soa_tables: Vec<SoaTableV12>, struct_to_soa: HashMap<String, u32> }

impl Lowerer {
    fn new() -> Self { Self { soa_tables: Vec::new(), struct_to_soa: HashMap::new() } }

    fn lower_type(&self, ty: &Ty) -> HirV12Type {
        match ty {
            Ty::Scalar(s) => HirV12Type::Scalar(*s), Ty::Bool => HirV12Type::Bool, Ty::Str => HirV12Type::Str,
            Ty::Void | Ty::ExternNamespace(_) | Ty::Unknown => HirV12Type::Void, Ty::Arena => HirV12Type::Arena,
            Ty::Struct(n) => HirV12Type::Struct(n.clone()),
            Ty::Table(inner) => {
                let sn = match inner.as_ref() { Ty::Struct(n) => n.clone(), o => o.display() };
                HirV12Type::SoaTable { soa_id: self.struct_to_soa.get(&sn).copied().unwrap_or(0), struct_name: sn }
            }
            Ty::Pool(t) => HirV12Type::Pool(Box::new(self.lower_type(t))),
            Ty::Handle(t) => HirV12Type::Handle(Box::new(self.lower_type(t))),
            Ty::Slice(t) => HirV12Type::Slice(Box::new(self.lower_type(t))),
            Ty::SharedSlice(t) => HirV12Type::SharedSlice(Box::new(self.lower_type(t))),
            Ty::Buffer(t) => HirV12Type::Buffer(Box::new(self.lower_type(t))),
            Ty::Option(t) => HirV12Type::Option(Box::new(self.lower_type(t))),
            Ty::Result { ok, err } => HirV12Type::Result { ok: Box::new(self.lower_type(ok)), err: Box::new(self.lower_type(err)) },
            Ty::IntUnknown => HirV12Type::Scalar(ScalarType::I64), Ty::FloatUnknown => HirV12Type::Scalar(ScalarType::F64),
        }
    }

    fn lower_type_expr(&self, te: &TypeExpr) -> HirV12Type {
        match &te.kind {
            TypeExprKind::Scalar(s) => HirV12Type::Scalar(*s), TypeExprKind::Bool => HirV12Type::Bool,
            TypeExprKind::Str => HirV12Type::Str, TypeExprKind::Void => HirV12Type::Void, TypeExprKind::Arena => HirV12Type::Arena,
            TypeExprKind::Named(p) => HirV12Type::Struct(p.last().cloned().unwrap_or_default()),
            TypeExprKind::Table(t) => {
                let sn = match &t.kind { TypeExprKind::Named(p) => p.last().cloned().unwrap_or_default(), _ => "Row".into() };
                HirV12Type::SoaTable { soa_id: self.struct_to_soa.get(&sn).copied().unwrap_or(0), struct_name: sn }
            }
            TypeExprKind::Pool(t) => HirV12Type::Pool(Box::new(self.lower_type_expr(t))),
            TypeExprKind::Handle(t) => HirV12Type::Handle(Box::new(self.lower_type_expr(t))),
            TypeExprKind::Slice(t) => HirV12Type::Slice(Box::new(self.lower_type_expr(t))),
            TypeExprKind::SharedSlice(t) => HirV12Type::SharedSlice(Box::new(self.lower_type_expr(t))),
            TypeExprKind::Buffer(t) => HirV12Type::Buffer(Box::new(self.lower_type_expr(t))),
            TypeExprKind::Option(t) => HirV12Type::Option(Box::new(self.lower_type_expr(t))),
            TypeExprKind::Result(o, e) => HirV12Type::Result { ok: Box::new(self.lower_type_expr(o)), err: Box::new(self.lower_type_expr(e)) },
        }
    }

    fn pass1_auto_soa(&mut self, checked: &CheckedModule) {
        for info in &checked.structs {
            if !info.is_flat { continue; }
            let id = self.soa_tables.len() as u32;
            let (mut cols, mut stride) = (Vec::with_capacity(info.fields.len()), 0u32);
            for (ci, (fnm, fty)) in info.fields.iter().enumerate() {
                let ty = self.lower_type(fty);
                let bw = ty.byte_width().max(1);
                stride += ((bw - (stride % bw)) % bw) + bw;
                cols.push(SoaColumnV12 { field_name: fnm.clone(), col_idx: ci as u32, shift_bits: ty.shift_bits(), ty, byte_width: bw, align: SOA_COL_ALIGN });
            }
            self.struct_to_soa.insert(info.name.clone(), id);
            self.soa_tables.push(SoaTableV12 { id, struct_name: info.name.clone(), col_align: SOA_COL_ALIGN, row_stride_aos: stride, columns: cols, order_preserving: true });
        }
    }

    fn pass2_and_3_lower_functions(&self, ast: &ModuleAst, checked: &CheckedModule) -> Vec<HirV12Function> {
        let mut out = Vec::with_capacity(ast.functions.len());
        for f in &ast.functions {
            let fast_math_reassoc = f.attrs.iter().any(|a| matches!(a, FnAttr::FastMathReassoc { .. }));
            let max_depth = f.attrs.iter().find_map(|a| if let FnAttr::MaxDepth { depth, .. } = *a { Some(depth) } else { None });
            let has_export = f.attrs.iter().any(|a| matches!(a, FnAttr::Export { .. }));

            let (mut var_types, mut params) = (HashMap::new(), Vec::with_capacity(f.params.len()));
            if let Some(sig) = checked.fn_sigs.get(&f.name) {
                for (pn, io, pt) in &sig.params {
                    let ht = self.lower_type(pt);
                    var_types.insert(pn.clone(), ht.clone());
                    params.push(HirV12Param { name: pn.clone(), is_inout: *io, ty: ht });
                }
            }
            let ret_ty = checked.fn_sigs.get(&f.name).map(|s| self.lower_type(&s.ret)).unwrap_or_else(|| self.lower_type_expr(&f.ret_type));
            let safepoints_elided = f.effect.kind == Effect::Pure && !block_has_while(&f.body);
            let no_fma = !fast_math_reassoc;

            let mut ctx = FnLowerCtx { lowerer: self, var_types, effect: f.effect.kind, no_fma, fast_math_reassoc, safepoints_elided, bounds_checks_lowered: 0, fused_loops: Vec::new() };
            let mut body = ctx.lower_block(&f.body);

            // Pass 3: Unified 30-bit Perceus sticky FBIP reuse insertion (`DropReuseLocal` vs `DropReuseAtomic`)
            let (mut pops, mut elided) = (Vec::new(), 0u32);
            let has_shared = params.iter().any(|p| matches!(p.ty, HirV12Type::SharedSlice(_)));
            let mk = |t: &str, k: PerceusOpKind, acq: bool| PerceusOpRecord { target: t.into(), kind: k, requires_acquire_fence: acq, sticky_guard: RC_STICKY };
            for p in &params {
                if p.ty.is_scalar_copy() { elided += 1; }
                else if matches!(p.ty, HirV12Type::SoaTable { .. } | HirV12Type::Buffer(_) | HirV12Type::Pool(_)) {
                    pops.push(mk(&p.name, PerceusOpKind::DupLocal, false));
                    pops.push(mk(&p.name, PerceusOpKind::DropLocal, false));
                    if p.is_inout {
                        pops.push(mk(&p.name, PerceusOpKind::DropReuseLocal, false));
                        if has_shared || has_export {
                            pops.push(mk(&p.name, PerceusOpKind::PromoteAtomic, false));
                            pops.push(mk(&p.name, PerceusOpKind::DupAtomic, false));
                            pops.push(mk(&p.name, PerceusOpKind::DropAtomic, true));
                        }
                    }
                }
            }
            for (vn, vt) in &ctx.var_types {
                if params.iter().any(|p| &p.name == vn) { continue; }
                if vt.is_scalar_copy() { elided += 1; }
                else if matches!(vt, HirV12Type::Struct(_) | HirV12Type::SoaTable { .. } | HirV12Type::Pool(_)) {
                    pops.push(mk(vn, PerceusOpKind::DropReuseLocal, false));
                }
            }
            if !pops.is_empty() {
                let pos = if matches!(body.last(), Some(HirV12Stmt::Return(_))) { body.len() - 1 } else { body.len() };
                for (i, rec) in pops.iter().cloned().enumerate() { body.insert(pos + i, HirV12Stmt::Perceus(rec)); }
            }
            out.push(HirV12Function {
                name: f.name.clone(), params, ret_ty, effect: f.effect.kind, noalloc: f.effect.noalloc, no_fma,
                fast_math_reassoc, max_depth, safepoints_elided, bounds_checks_lowered: ctx.bounds_checks_lowered,
                body, fused_loops: ctx.fused_loops,
                perceus_plan: PerceusPlan { sticky_threshold: RC_STICKY, ops: pops, reuse_only_when_unique: true, elided_scalar_rc: elided },
            });
        }
        out
    }

    fn pass4_reactive_csr(&self, ast: &ModuleAst, checked: &CheckedModule) -> ReactiveCsrGraph {
        let n = checked.reactives.len();
        if n == 0 || checked.reactive_topo_order.len() != n { return ReactiveCsrGraph::default(); }
        let mut orig_to_rank = vec![0u32; n];
        for (rank, &oi) in checked.reactive_topo_order.iter().enumerate() { orig_to_rank[oi] = rank as u32; }
        let (mut nodes, mut fwd) = (Vec::with_capacity(n), vec![Vec::<u32>::new(); n]);
        let mut ctx = FnLowerCtx { lowerer: self, var_types: HashMap::new(), effect: Effect::Pure, no_fma: true, fast_math_reassoc: false, safepoints_elided: true, bounds_checks_lowered: 0, fused_loops: Vec::new() };
        for (rank, &oi) in checked.reactive_topo_order.iter().enumerate() {
            let (info, decl) = (&checked.reactives[oi], &ast.reactives[oi]);
            let mut dep_ranks: Vec<u32> = info.deps.iter().map(|&d| orig_to_rank[d]).collect();
            dep_ranks.sort_unstable(); dep_ranks.dedup();
            for &dr in &dep_ranks { fwd[dr as usize].push(rank as u32); }
            let expr = ctx.lower_expr(&decl.expr, None);
            nodes.push(ReactiveCsrNode { id: rank as u32, name: info.name.clone(), is_signal: info.is_signal, ty: self.lower_type(&info.ty), topo_rank: rank as u32, deps: dep_ranks, expr });
        }
        let (mut row_offsets, mut col_targets) = (Vec::with_capacity(n + 1), Vec::new());
        row_offsets.push(0);
        for adj in &mut fwd { adj.sort_unstable(); adj.dedup(); col_targets.extend_from_slice(adj); row_offsets.push(col_targets.len() as u32); }
        ReactiveCsrGraph { nodes, topo_order: (0..n as u32).collect(), csr_row_offsets: row_offsets, csr_col_targets: col_targets, dirty_bitset_words: ((n as u32) + 63) / 64 }
    }

    fn pass5_boundaries(&self, ast: &ModuleAst, functions: &[HirV12Function]) -> (Vec<ExportSpec>, Vec<ShaderKernelSpec>, Vec<ExternDeclHir>) {
        let (mut exports, mut shaders, mut externs) = (Vec::new(), Vec::new(), Vec::new());
        for ext in &ast.externs {
            match ext {
                ExternDecl::HostFn { name, params, ret_type, effect, .. } => externs.push(ExternDeclHir::HostFn {
                    name: name.clone(),
                    params: params.iter().map(|p| HirV12Param { name: p.name.clone(), is_inout: p.is_inout, ty: self.lower_type_expr(&p.ty) }).collect(),
                    ret_ty: self.lower_type_expr(ret_type), effect: effect.kind,
                }),
                ExternDecl::WebIdl { path, alias, .. } => externs.push(ExternDeclHir::WebIdl { path: path.clone(), alias: alias.clone() }),
                ExternDecl::Wit { path, alias, .. } => externs.push(ExternDeclHir::Wit { path: path.clone(), alias: alias.clone() }),
            }
        }
        for (af, hf) in ast.functions.iter().zip(functions.iter()) {
            for attr in &af.attrs {
                match *attr {
                    FnAttr::Export { target, .. } => {
                        let bufs: Vec<&HirV12Param> = hf.params.iter().filter(|p| p.ty.is_buffer_like()).collect();
                        let mut pairs = Vec::new();
                        for i in 0..bufs.len() {
                            for j in (i + 1)..bufs.len() {
                                if bufs[i].is_inout || bufs[j].is_inout { pairs.push(NoAliasPair { param_a: bufs[i].name.clone(), param_b: bufs[j].name.clone() }); }
                            }
                        }
                        exports.push(ExportSpec { fn_name: hf.name.clone(), target, is_batch: matches!(target, ExportTarget::Napi { batch: true }), max_depth: hf.max_depth, noalias_pairs: pairs, effect: hf.effect, safepoints_elided: hf.safepoints_elided });
                    }
                    FnAttr::Shader { workgroup, .. } => {
                        let (mut rb, mut wb) = (Vec::new(), Vec::new());
                        for p in &hf.params {
                            if p.ty.is_buffer_like() || matches!(p.ty, HirV12Type::SharedSlice(_)) {
                                if p.is_inout { wb.push(p.name.clone()); } else { rb.push(p.name.clone()); }
                            }
                        }
                        shaders.push(ShaderKernelSpec { fn_name: hf.name.clone(), workgroup_size: workgroup, fast_math_reassoc: hf.fast_math_reassoc, read_buffers: rb, write_buffers: wb });
                    }
                    _ => {}
                }
            }
        }
        (exports, shaders, externs)
    }
}

struct FnLowerCtx<'a> {
    lowerer: &'a Lowerer, var_types: HashMap<String, HirV12Type>, effect: Effect, no_fma: bool,
    fast_math_reassoc: bool, safepoints_elided: bool, bounds_checks_lowered: u32, fused_loops: Vec<FusedTableLoop>,
}

impl<'a> FnLowerCtx<'a> {
    fn elem_shift_of(&self, name: &str) -> u32 {
        match self.var_types.get(name) { Some(HirV12Type::Slice(t) | HirV12Type::Buffer(t) | HirV12Type::SharedSlice(t)) => t.shift_bits(), _ => 0 }
    }

    fn lower_block(&mut self, block: &Block) -> Vec<HirV12Stmt> {
        let mut out = Vec::with_capacity(block.stmts.len());
        for st in &block.stmts { self.lower_stmt(st, &mut out); }
        out
    }

    fn lower_stmt(&mut self, stmt: &Stmt, out: &mut Vec<HirV12Stmt>) {
        match stmt {
            Stmt::Let { is_mut, name, ty, init, .. } => {
                let ht = self.lowerer.lower_type_expr(ty);
                self.var_types.insert(name.clone(), ht.clone());
                let li = self.lower_expr(init, Some(out));
                out.push(HirV12Stmt::Let { name: name.clone(), is_mut: *is_mut, ty: ht, init: li });
            }
            Stmt::Assign { lhs, op, rhs, .. } => {
                let (ll, lr) = (self.lower_expr(lhs, Some(out)), self.lower_expr(rhs, Some(out)));
                out.push(HirV12Stmt::Assign { lhs: ll, op: *op, rhs: lr });
            }
            Stmt::Expr { expr, .. } => match self.lower_expr(expr, Some(out)) {
                HirV12Expr::FusedPipeline(fl) => out.push(HirV12Stmt::FusedLoopStmt(fl)),
                other => out.push(HirV12Stmt::Expr(other)),
            },
            Stmt::If { cond, then_block, else_branch, .. } => {
                let lc = self.lower_expr(cond, Some(out));
                let tb = self.lower_block(then_block);
                let mut eb = Vec::new();
                if let Some(b) = else_branch { match b { ElseBranch::Block(blk) => eb = self.lower_block(blk), ElseBranch::ElseIf(s) => self.lower_stmt(s, &mut eb) } }
                out.push(HirV12Stmt::If { cond: lc, then_body: tb, else_body: eb });
            }
            Stmt::While { cond, body, .. } => {
                let lc = self.lower_expr(cond, Some(out));
                let lb = self.lower_block(body);
                out.push(HirV12Stmt::While { cond: lc, body: lb });
            }
            Stmt::For { var, start, end, body, .. } => {
                let (ls, le) = (self.lower_expr(start, Some(out)), self.lower_expr(end, Some(out)));
                self.var_types.insert(var.clone(), HirV12Type::Scalar(ScalarType::I64));
                let lb = self.lower_block(body);
                out.push(HirV12Stmt::ForRange { var: var.clone(), start: ls, end: le, body: lb, safepoint_elided: self.safepoints_elided });
            }
            Stmt::Lease { target, view_name, body, .. } => {
                let tname = if let ExprKind::Ident(n) = &target.kind { n.clone() } else { "buf".into() };
                let elem = match self.var_types.get(&tname).cloned() { Some(HirV12Type::Buffer(t) | HirV12Type::Slice(t)) => *t, _ => HirV12Type::Scalar(ScalarType::U8) };
                let elem_shift = elem.shift_bits();
                self.var_types.insert(view_name.clone(), HirV12Type::Slice(Box::new(elem)));
                let lb = self.lower_block(body);
                out.push(HirV12Stmt::LeaseScope { target: tname, view_name: view_name.clone(), elem_shift, body: lb });
            }
            Stmt::Match { scrutinee, arms, .. } => {
                let ls = self.lower_expr(scrutinee, Some(out));
                match arms {
                    MatchArms::Option { some_var, some_body, none_body } => out.push(HirV12Stmt::MatchOption {
                        scrutinee: ls, some_var: some_var.clone(), some_body: self.lower_block(some_body), none_body: self.lower_block(none_body),
                    }),
                    MatchArms::Result { ok_var, ok_body, err_var, err_body } => out.push(HirV12Stmt::MatchResult {
                        scrutinee: ls, ok_var: ok_var.clone(), ok_body: self.lower_block(ok_body), err_var: err_var.clone(), err_body: self.lower_block(err_body), propagate_terminate: true,
                    }),
                    MatchArms::IllegalTerminate { .. } => {}
                }
            }
            Stmt::Return { value, .. } => { let v = value.as_ref().map(|e| self.lower_expr(e, Some(out))); out.push(HirV12Stmt::Return(v)); }
        }
    }

    fn lower_expr(&mut self, expr: &Expr, mut out: Option<&mut Vec<HirV12Stmt>>) -> HirV12Expr {
        match &expr.kind {
            ExprKind::IntLit { value, .. } => HirV12Expr::IntLit(*value),
            ExprKind::FloatLit { value, .. } => HirV12Expr::FloatLit(*value),
            ExprKind::BoolLit(b) => HirV12Expr::BoolLit(*b),
            ExprKind::StrLit(s) => HirV12Expr::StrLit(s.clone()),
            ExprKind::NoneLit => HirV12Expr::NoneLit,
            ExprKind::Ident(n) => HirV12Expr::Var(n.clone()),
            ExprKind::Path(p) => HirV12Expr::Var(p.join("::")),
            ExprKind::SomeExpr(e) => HirV12Expr::SomeVal(Box::new(self.lower_expr(e, out))),
            ExprKind::OkExpr(e) => HirV12Expr::OkVal(Box::new(self.lower_expr(e, out))),
            ExprKind::ErrExpr(e) => HirV12Expr::ErrVal(Box::new(self.lower_expr(e, out))),
            ExprKind::Try(e) => HirV12Expr::TryPropagate { inner: Box::new(self.lower_expr(e, out)), propagate_terminate: true },
            ExprKind::Unary { op, operand } => HirV12Expr::Unary { op: *op, operand: Box::new(self.lower_expr(operand, out)) },
            ExprKind::Binary { op, lhs, rhs } => {
                let l = self.lower_expr(lhs, out.as_deref_mut());
                let r = self.lower_expr(rhs, out);
                HirV12Expr::Binary { op: *op, lhs: Box::new(l), rhs: Box::new(r), no_fma: self.no_fma }
            }
            ExprKind::Field { base, field } => HirV12Expr::FieldGet { base: Box::new(self.lower_expr(base, out)), field: field.clone() },
            ExprKind::Index { base, index } => {
                let bname = if let ExprKind::Ident(n) = &base.kind { n.clone() } else { "slice".into() };
                let shift = self.elem_shift_of(&bname);
                let lidx = self.lower_expr(index, out.as_deref_mut());
                if let Some(ref mut stmts) = out {
                    self.bounds_checks_lowered += 1;
                    stmts.push(HirV12Stmt::BoundsCheckShift { base: bname, off: lidx.clone(), count: HirV12Expr::IntLit(1), elem_shift: shift });
                }
                HirV12Expr::IndexGet { base: Box::new(self.lower_expr(base, out)), index: Box::new(lidx), elem_shift: shift }
            }
            ExprKind::StructLit { path, fields } => HirV12Expr::StructInit {
                struct_name: path.last().cloned().unwrap_or_default(),
                fields: fields.iter().map(|(k, v)| (k.clone(), self.lower_expr(v, out.as_deref_mut()))).collect(),
            },
            ExprKind::Call { callee, args } => {
                let cname = match &callee.kind { ExprKind::Ident(n) => n.clone(), ExprKind::Path(p) => p.join("::"), _ => "call".into() };
                let zero_errno_math = matches!(cname.as_str(), "sqrt_pure" | "abs_pure" | "min_pure" | "max_pure");
                let largs = args.iter().map(|a| (a.is_inout, self.lower_expr(&a.expr, out.as_deref_mut()))).collect();
                HirV12Expr::Call { callee: cname, args: largs, zero_errno_math }
            }
            ExprKind::MethodCall { receiver, method, args } => {
                let rname = if let ExprKind::Ident(n) = &receiver.kind { n.clone() } else { String::new() };
                if matches!(method.as_str(), "atomic_load" | "atomic_store" | "cas" | "futex_wait" | "futex_wake") {
                    let largs = args.iter().map(|a| self.lower_expr(&a.expr, out.as_deref_mut())).collect();
                    return HirV12Expr::AtomicOp { receiver: rname, op: method.clone(), args: largs };
                }
                if method == "subslice" && args.len() >= 2 {
                    let shift = self.elem_shift_of(&rname);
                    let loff = self.lower_expr(&args[0].expr, out.as_deref_mut());
                    let lcnt = self.lower_expr(&args[1].expr, out.as_deref_mut());
                    if let Some(ref mut stmts) = out {
                        self.bounds_checks_lowered += 1;
                        stmts.push(HirV12Stmt::BoundsCheckShift { base: rname, off: loff.clone(), count: lcnt.clone(), elem_shift: shift });
                    }
                    return HirV12Expr::MethodCall { receiver: Box::new(self.lower_expr(receiver, out)), method: method.clone(), args: vec![(false, loff), (false, lcnt)] };
                }
                let lrec = self.lower_expr(receiver, out.as_deref_mut());
                let largs = args.iter().map(|a| (a.is_inout, self.lower_expr(&a.expr, out.as_deref_mut()))).collect();
                HirV12Expr::MethodCall { receiver: Box::new(lrec), method: method.clone(), args: largs }
            }
            ExprKind::Pipeline { base, stages } => {
                let fused = self.fuse_pipeline(base, stages);
                self.fused_loops.push(fused.clone());
                HirV12Expr::FusedPipeline(Box::new(fused))
            }
        }
    }

    fn fuse_pipeline(&mut self, base: &Expr, stages: &[PipelineStage]) -> FusedTableLoop {
        let table_name = if let ExprKind::Ident(n) = &base.kind { n.clone() } else { "table".into() };
        let (struct_name, soa_table_id) = match self.var_types.get(&table_name) {
            Some(HirV12Type::SoaTable { struct_name, soa_id }) => (struct_name.clone(), *soa_id),
            _ => (self.lowerer.soa_tables.first().map(|t| t.struct_name.clone()).unwrap_or_else(|| "Row".into()), 0),
        };
        let (mut row_var, mut predicate, mut update_stmts, mut map_expr, mut reduction) = ("b".to_string(), None, Vec::new(), None, None);
        let (mut rset, mut wset) = (HashSet::new(), HashSet::new());
        for st in stages {
            match st {
                PipelineStage::Where { var, pred, .. } => {
                    row_var = var.clone(); collect_row_fields_expr(pred, var, &mut rset);
                    let lp = self.lower_expr(pred, None);
                    predicate = Some(match predicate { None => lp, Some(prev) => HirV12Expr::Binary { op: BinOp::And, lhs: Box::new(prev), rhs: Box::new(lp), no_fma: self.no_fma } });
                }
                PipelineStage::Update { var, body, .. } => {
                    row_var = var.clone();
                    for s in &body.stmts { collect_row_fields_stmt(s, var, &mut rset, &mut wset); }
                    update_stmts = self.lower_block(body);
                }
                PipelineStage::Map { var, expr, .. } => { row_var = var.clone(); collect_row_fields_expr(expr, var, &mut rset); map_expr = Some(self.lower_expr(expr, None)); }
                PipelineStage::Sum { var, expr, .. } => {
                    collect_row_fields_expr(expr, var, &mut rset);
                    reduction = Some(FusedReductionV12 { kind: ReductionOp::Sum, var: var.clone(), expr: Some(self.lower_expr(expr, None)) });
                }
                PipelineStage::Count { .. } => { reduction = Some(FusedReductionV12 { kind: ReductionOp::Count, var: row_var.clone(), expr: None }); }
            }
        }
        let mut read_cols: Vec<String> = rset.into_iter().collect(); read_cols.sort();
        let mut write_cols: Vec<String> = wset.into_iter().collect(); write_cols.sort();
        let stages_fused = stages.len() as u32;
        FusedTableLoop {
            table_name, struct_name, soa_table_id, row_var, predicate, update_stmts, map_expr, reduction,
            read_cols, write_cols, stages_fused, temp_allocs_eliminated: stages_fused.saturating_sub(1),
            single_pass: true, preserves_order: true, pure_effect: self.effect == Effect::Pure, fast_math_reassoc: self.fast_math_reassoc,
        }
    }
}

fn block_has_while(block: &Block) -> bool {
    block.stmts.iter().any(|st| match st {
        Stmt::While { .. } => true,
        Stmt::If { then_block, else_branch, .. } => block_has_while(then_block) || matches!(else_branch, Some(ElseBranch::Block(b)) if block_has_while(b)),
        Stmt::For { body, .. } | Stmt::Lease { body, .. } => block_has_while(body),
        _ => false,
    })
}

fn collect_row_fields_expr(expr: &Expr, rv: &str, reads: &mut HashSet<String>) {
    match &expr.kind {
        ExprKind::Field { base, field } => if matches!(&base.kind, ExprKind::Ident(n) if n == rv) { reads.insert(field.clone()); } else { collect_row_fields_expr(base, rv, reads); },
        ExprKind::Unary { operand, .. } | ExprKind::SomeExpr(operand) | ExprKind::OkExpr(operand) | ExprKind::ErrExpr(operand) | ExprKind::Try(operand) => collect_row_fields_expr(operand, rv, reads),
        ExprKind::Binary { lhs, rhs, .. } => { collect_row_fields_expr(lhs, rv, reads); collect_row_fields_expr(rhs, rv, reads); }
        ExprKind::Call { args, .. } => { for a in args { collect_row_fields_expr(&a.expr, rv, reads); } }
        ExprKind::MethodCall { receiver, args, .. } => { collect_row_fields_expr(receiver, rv, reads); for a in args { collect_row_fields_expr(&a.expr, rv, reads); } }
        _ => {}
    }
}

fn collect_row_fields_stmt(stmt: &Stmt, rv: &str, reads: &mut HashSet<String>, writes: &mut HashSet<String>) {
    match stmt {
        Stmt::Assign { lhs, op, rhs, .. } => {
            if let ExprKind::Field { base, field } = &lhs.kind {
                if matches!(&base.kind, ExprKind::Ident(n) if n == rv) { writes.insert(field.clone()); if *op != AssignOp::Assign { reads.insert(field.clone()); } }
            }
            collect_row_fields_expr(rhs, rv, reads);
        }
        Stmt::Let { init, .. } => collect_row_fields_expr(init, rv, reads),
        Stmt::If { cond, then_block, else_branch, .. } => {
            collect_row_fields_expr(cond, rv, reads);
            for s in &then_block.stmts { collect_row_fields_stmt(s, rv, reads, writes); }
            if let Some(ElseBranch::Block(b)) = else_branch { for s in &b.stmts { collect_row_fields_stmt(s, rv, reads, writes); } }
        }
        _ => {}
    }
}
