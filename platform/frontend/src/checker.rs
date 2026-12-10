use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::ast::*;
use crate::diag::{
    Confidence, Counterexample, CounterexampleBinding, CounterexampleKind, Diagnostic, FixHint,
};
use crate::intern::{
    ExprId, FnId, InternPool, LocalId, ModuleId, PrimType, StructId, SymId, TypeId, TypeKind,
    TypePool,
};
use crate::span::Span;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode { Let, Inout }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnershipMode { Borrow, Own }

#[derive(Debug, Clone)]
pub struct TypedField { pub name: SymId, pub ty: TypeId, pub offset: u32, pub span: Span }

#[derive(Debug, Clone)]
pub struct StructInfo {
    pub id: StructId,
    pub module_id: ModuleId,
    pub name: SymId,
    pub span: Span,
    pub fields: Vec<TypedField>,
    pub size: u32,
    pub align: u32,
    pub is_flat: bool,
}

impl StructInfo {
    pub fn find_field(&self, name: SymId) -> Option<&TypedField> {
        self.fields.iter().find(|f| f.name == name)
    }
}

#[derive(Debug, Clone)]
pub struct TypedParam {
    pub name: SymId,
    pub is_inout: bool,
    pub access: AccessMode,
    pub ownership: OwnershipMode,
    pub ty: TypeId,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FnSig {
    pub id: FnId,
    pub module_id: ModuleId,
    pub name: SymId,
    pub params: Vec<TypedParam>,
    pub ret_type: TypeId,
    pub effect: Effect,
    pub effect_span: Span,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ModuleExports {
    pub module_id: ModuleId,
    pub path: Vec<SymId>,
    pub structs: HashMap<SymId, StructId>,
    pub functions: HashMap<SymId, FnId>,
}

/// Shared immutable symbol/type environment built after topological DAG resolution.
pub struct WorkspaceEnv {
    pub interner: Arc<InternPool>,
    pub types: TypePool,
    pub module_by_path: HashMap<Vec<SymId>, ModuleId>,
    pub exports: Vec<ModuleExports>,
    pub structs: Vec<StructInfo>,
    pub struct_names: Vec<String>,
    pub functions: Vec<FnSig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinMethod { PoolAlloc, PoolGet, PoolFree, PoolLen, TablePush, TableLen, TableGet, SliceLen }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution { None, Local(LocalId), Fn(FnId), Struct(StructId), Builtin(BuiltinMethod) }

#[derive(Debug, Clone)]
pub struct LocalInfo {
    pub id: LocalId,
    pub name: SymId,
    pub ty: TypeId,
    pub is_mut: bool,
    pub is_inout: bool,
    pub is_update_row: bool,
    pub decl_span: Span,
}

#[derive(Debug, Clone)]
pub struct TypedFnInfo {
    pub fn_id: FnId,
    pub locals: Vec<LocalInfo>,
    pub callees: Vec<FnId>,
    pub pipeline_count: u32,
}

#[derive(Debug, Clone)]
pub struct TypedModule {
    pub id: ModuleId,
    pub file_id: u32,
    pub path: Vec<SymId>,
    pub imports: Vec<ModuleId>,
    pub ast: ModuleAst,
    pub expr_types: Vec<TypeId>,
    pub expr_resolutions: Vec<Resolution>,
    pub fn_bodies: Vec<TypedFnInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Projection { Field(SymId), Index }

#[derive(Debug, Clone)]
struct PlacePath { root: LocalId, root_name: SymId, projections: Vec<Projection>, span: Span }

impl PlacePath {
    fn overlaps(&self, other: &PlacePath) -> bool {
        if self.root != other.root { return false; }
        for (a, b) in self.projections.iter().zip(other.projections.iter()) {
            match (a, b) {
                (Projection::Field(fa), Projection::Field(fb)) if fa != fb => return false,
                (Projection::Field(_), Projection::Field(_)) => continue,
                (Projection::Index, _) | (_, Projection::Index) => return true,
            }
        }
        true
    }

    fn format(&self, interner: &InternPool) -> String {
        let mut s = interner.resolve(self.root_name).to_string();
        for p in &self.projections {
            match p {
                Projection::Field(f) => { s.push('.'); s.push_str(interner.resolve(*f)); }
                Projection::Index => s.push_str("[*]"),
            }
        }
        s
    }
}

struct ResolveCtx<'a> {
    cur: ModuleId,
    imports: &'a [ModuleId],
    by_path: &'a HashMap<Vec<SymId>, ModuleId>,
    exports: &'a [ModuleExports],
    types: &'a TypePool,
    interner: &'a InternPool,
}

impl<'a> ResolveCtx<'a> {
    fn resolve_struct(&self, path: &ModulePath) -> Option<StructId> {
        if path.segments.len() == 1 {
            let n = path.segments[0];
            if let Some(&id) = self.exports[self.cur.0 as usize].structs.get(&n) { return Some(id); }
            for &imp in self.imports {
                if let Some(&id) = self.exports[imp.0 as usize].structs.get(&n) { return Some(id); }
            }
            None
        } else {
            let &mid = self.by_path.get(&path.segments[..path.segments.len() - 1])?;
            if mid == self.cur || self.imports.contains(&mid) {
                self.exports[mid.0 as usize].structs.get(path.segments.last()?).copied()
            } else { None }
        }
    }

    fn resolve_fn(&self, path: &ModulePath) -> Option<FnId> {
        if path.segments.len() == 1 {
            let n = path.segments[0];
            if let Some(&id) = self.exports[self.cur.0 as usize].functions.get(&n) { return Some(id); }
            for &imp in self.imports {
                if let Some(&id) = self.exports[imp.0 as usize].functions.get(&n) { return Some(id); }
            }
            None
        } else {
            let &mid = self.by_path.get(&path.segments[..path.segments.len() - 1])?;
            if mid == self.cur || self.imports.contains(&mid) {
                self.exports[mid.0 as usize].functions.get(path.segments.last()?).copied()
            } else { None }
        }
    }

    fn resolve_type(&self, te: &TypeExpr, diags: &mut Vec<Diagnostic>) -> TypeId {
        match &te.kind {
            TypeExprKind::Prim(p) => p.to_type_id(),
            TypeExprKind::Arena => TypeId::ARENA,
            TypeExprKind::Table(i) => self.types.intern(TypeKind::Table(self.resolve_type(i, diags))),
            TypeExprKind::Pool(i) => self.types.intern(TypeKind::Pool(self.resolve_type(i, diags))),
            TypeExprKind::Handle(i) => self.types.intern(TypeKind::Handle(self.resolve_type(i, diags))),
            TypeExprKind::Slice(i) => self.types.intern(TypeKind::Slice(self.resolve_type(i, diags))),
            TypeExprKind::Option(i) => self.types.intern(TypeKind::Option(self.resolve_type(i, diags))),
            TypeExprKind::Named(p) => match self.resolve_struct(p) {
                Some(sid) => self.types.intern(TypeKind::Struct(sid)),
                None => {
                    diags.push(Diagnostic::err("VURO3003", p.span, format!("unknown type `{}`", self.interner.format_path(&p.segments)), "vuro_spec_v1#types"));
                    TypeId::ERROR
                }
            },
        }
    }
}

/// Build `WorkspaceEnv`: deterministic StructId/FnId allocation, type resolution, C-ABI layouts, and Table flatness.
pub fn build_workspace_env(
    interner: Arc<InternPool>,
    modules: &[ModuleAst],
    module_imports: &[Vec<ModuleId>],
    module_by_path: HashMap<Vec<SymId>, ModuleId>,
) -> (WorkspaceEnv, Vec<Diagnostic>) {
    let types = TypePool::new();
    let mut diags = Vec::new();
    let mut exports = Vec::with_capacity(modules.len());
    let mut structs = Vec::new();
    let mut struct_names = Vec::new();
    let mut functions = Vec::new();

    for (m_idx, ast) in modules.iter().enumerate() {
        let mid = ModuleId(m_idx as u32);
        let mut s_map = HashMap::with_capacity(ast.structs.len());
        for sd in &ast.structs {
            if s_map.contains_key(&sd.name) {
                diags.push(Diagnostic::err("VURO3005", sd.name_span, format!("duplicate struct `{}`", interner.resolve(sd.name)), "vuro_spec_v1#types"));
                continue;
            }
            let sid = StructId(structs.len() as u32);
            s_map.insert(sd.name, sid);
            struct_names.push(interner.resolve(sd.name).to_string());
            structs.push(StructInfo { id: sid, module_id: mid, name: sd.name, span: sd.span, fields: Vec::new(), size: 0, align: 1, is_flat: true });
        }
        let mut f_map = HashMap::with_capacity(ast.functions.len());
        for fd in &ast.functions {
            if f_map.contains_key(&fd.name) {
                diags.push(Diagnostic::err("VURO3005", fd.name_span, format!("duplicate function `{}`", interner.resolve(fd.name)), "vuro_spec_v1#functions"));
                continue;
            }
            let fid = FnId(functions.len() as u32);
            f_map.insert(fd.name, fid);
            functions.push(FnSig { id: fid, module_id: mid, name: fd.name, params: Vec::new(), ret_type: TypeId::VOID, effect: fd.effect, effect_span: fd.effect_span, span: fd.span });
        }
        exports.push(ModuleExports { module_id: mid, path: ast.module_path.segments.clone(), structs: s_map, functions: f_map });
    }

    for (m_idx, ast) in modules.iter().enumerate() {
        let rctx = ResolveCtx { cur: ModuleId(m_idx as u32), imports: &module_imports[m_idx], by_path: &module_by_path, exports: &exports, types: &types, interner: &interner };
        for sd in &ast.structs {
            let Some(&sid) = exports[m_idx].structs.get(&sd.name) else { continue; };
            let mut seen = HashSet::new();
            let mut fields = Vec::with_capacity(sd.fields.len());
            for f in &sd.fields {
                if !seen.insert(f.name) {
                    diags.push(Diagnostic::err("VURO3005", f.name_span, format!("duplicate field `{}` in `{}`", interner.resolve(f.name), interner.resolve(sd.name)), "vuro_spec_v1#types"));
                    continue;
                }
                fields.push(TypedField { name: f.name, ty: rctx.resolve_type(&f.ty, &mut diags), offset: 0, span: f.span });
            }
            structs[sid.0 as usize].fields = fields;
        }
        for fd in &ast.functions {
            let Some(&fid) = exports[m_idx].functions.get(&fd.name) else { continue; };
            let params: Vec<TypedParam> = fd.params.iter().map(|p| {
                let ty = rctx.resolve_type(&p.ty, &mut diags);
                let access = if p.is_inout { AccessMode::Inout } else { AccessMode::Let };
                let ownership = if p.is_inout { OwnershipMode::Borrow }
                    else if ty.is_prim() || matches!(types.get(ty), TypeKind::Handle(_)) { OwnershipMode::Own }
                    else { OwnershipMode::Borrow };
                TypedParam { name: p.name, is_inout: p.is_inout, access, ownership, ty, span: p.span }
            }).collect();
            functions[fid.0 as usize].params = params;
            functions[fid.0 as usize].ret_type = rctx.resolve_type(&fd.ret_type, &mut diags);
        }
    }

    let mut state = vec![0u8; structs.len()];
    for i in 0..structs.len() {
        compute_struct_layout(i, &mut structs, &types, &interner, &mut state, &mut diags);
    }
    for (m_idx, ast) in modules.iter().enumerate() {
        for sd in &ast.structs {
            if let Some(&sid) = exports[m_idx].structs.get(&sd.name) {
                for f in &structs[sid.0 as usize].fields {
                    check_table_flatness(f.ty, f.span, &types, &structs, &struct_names, &mut diags);
                }
            }
        }
        for fd in &ast.functions {
            if let Some(&fid) = exports[m_idx].functions.get(&fd.name) {
                for p in &functions[fid.0 as usize].params {
                    check_table_flatness(p.ty, p.span, &types, &structs, &struct_names, &mut diags);
                }
                check_table_flatness(functions[fid.0 as usize].ret_type, fd.ret_type.span, &types, &structs, &struct_names, &mut diags);
            }
        }
    }

    (WorkspaceEnv { interner, types, module_by_path, exports, structs, struct_names, functions }, diags)
}

fn compute_struct_layout(idx: usize, structs: &mut [StructInfo], types: &TypePool, interner: &InternPool, state: &mut [u8], diags: &mut Vec<Diagnostic>) {
    if state[idx] == 2 { return; }
    if state[idx] == 1 {
        let s = &structs[idx];
        diags.push(
            Diagnostic::err("VURO3005", s.span, format!("struct `{}` recursively contains itself by value; use `Pool<T>`/`Handle<T>`", interner.resolve(s.name)), "vuro_spec_v1#types")
                .with_fix(FixHint::note("Replace recursive field with `Handle<T>` stored in a `Pool<T>`.", Confidence::Placeholders, Some("struct Node { val: i64, next: Handle<Node> }"))),
        );
        return;
    }
    state[idx] = 1;
    let ftys: Vec<TypeId> = structs[idx].fields.iter().map(|f| f.ty).collect();
    let (mut offset, mut max_align, mut is_flat) = (0u32, 1u32, true);
    let mut offsets = Vec::with_capacity(ftys.len());

    for fty in ftys {
        let (fsz, fal, flat) = match types.get(fty) {
            TypeKind::Prim(p) => { let (s, a) = p.size_align(); (s, a, p != PrimType::Void) }
            TypeKind::Handle(_) => (8, 8, true),
            TypeKind::Slice(_) | TypeKind::Arena => (16, 8, false),
            TypeKind::Table(_) | TypeKind::TableView(_) | TypeKind::Stream(_) | TypeKind::Pool(_) => (24, 8, false),
            TypeKind::Option(inner) => {
                let (s, a) = ty_layout(inner, structs, types, interner, state, diags);
                (align_up(a + s, a), a, false)
            }
            TypeKind::Struct(sid) => {
                compute_struct_layout(sid.0 as usize, structs, types, interner, state, diags);
                (structs[sid.0 as usize].size, structs[sid.0 as usize].align, false)
            }
            TypeKind::Error => (0, 1, false),
        };
        if !flat { is_flat = false; }
        let al = fal.max(1);
        offset = align_up(offset, al);
        offsets.push(offset);
        offset = offset.saturating_add(fsz);
        max_align = max_align.max(al);
    }
    for (f, off) in structs[idx].fields.iter_mut().zip(offsets) { f.offset = off; }
    structs[idx].size = align_up(offset, max_align);
    structs[idx].align = max_align;
    structs[idx].is_flat = is_flat;
    state[idx] = 2;
}

fn ty_layout(ty: TypeId, structs: &mut [StructInfo], types: &TypePool, interner: &InternPool, state: &mut [u8], diags: &mut Vec<Diagnostic>) -> (u32, u32) {
    match types.get(ty) {
        TypeKind::Prim(p) => p.size_align(),
        TypeKind::Handle(_) => (8, 8),
        TypeKind::Slice(_) | TypeKind::Arena => (16, 8),
        TypeKind::Table(_) | TypeKind::TableView(_) | TypeKind::Stream(_) | TypeKind::Pool(_) => (24, 8),
        TypeKind::Struct(sid) => {
            compute_struct_layout(sid.0 as usize, structs, types, interner, state, diags);
            (structs[sid.0 as usize].size, structs[sid.0 as usize].align)
        }
        TypeKind::Option(inner) => {
            let (s, a) = ty_layout(inner, structs, types, interner, state, diags);
            (align_up(a + s, a), a)
        }
        TypeKind::Error => (0, 1),
    }
}

#[inline] fn align_up(val: u32, align: u32) -> u32 { let a = align.max(1); (val + a - 1) & !(a - 1) }

fn check_table_flatness(ty: TypeId, span: Span, types: &TypePool, structs: &[StructInfo], snames: &[String], diags: &mut Vec<Diagnostic>) {
    match types.get(ty) {
        TypeKind::Table(inner) => match types.get(inner) {
            TypeKind::Struct(sid) if !structs[sid.0 as usize].is_flat => {
                diags.push(
                    Diagnostic::err("VURO7001", span, format!("`Table<{}>` requires a flat struct of primitives or `Handle<T>` fields", snames[sid.0 as usize]), "vuro_spec_v1#types")
                        .with_fix(FixHint::note("Keep only primitive and `Handle<T>` fields in structs stored inside `Table<T>`.", Confidence::Placeholders, Some("struct Body { x: f64, y: f64, mass: f64 }"))),
                );
            }
            TypeKind::Struct(_) | TypeKind::Error => {}
            _ => diags.push(Diagnostic::err("VURO7001", span, format!("`Table<{}>` element type must be a flat value `struct`", types.format_type(inner, snames)), "vuro_spec_v1#types")),
        },
        TypeKind::Pool(i) | TypeKind::Handle(i) | TypeKind::Slice(i) | TypeKind::Option(i) => {
            check_table_flatness(i, span, types, structs, snames, diags);
        }
        _ => {}
    }
}

#[derive(Debug, Clone, Copy)]
enum EffectCtx {
    FnBody { fn_name: SymId, eff: Effect, span: Span },
    Pipeline { stage: &'static str, update_row: Option<(LocalId, u32)> },
    Contract { is_pre: bool },
}

/// Check all functions, contracts, MVS exclusivity, effects, and `Table`/`Pool` ops for one module in parallel.
pub fn check_module(env: &WorkspaceEnv, module_id: ModuleId, imports: Vec<ModuleId>, ast: ModuleAst) -> (TypedModule, Vec<Diagnostic>) {
    let mut c = ModuleChecker {
        env, module_id, imports: &imports,
        expr_types: vec![TypeId::ERROR; ast.expr_count as usize],
        expr_resolutions: vec![Resolution::None; ast.expr_count as usize],
        diags: Vec::new(),
    };
    let mut fn_bodies = Vec::with_capacity(ast.functions.len());
    for fd in &ast.functions {
        if let Some(&fid) = env.exports[module_id.0 as usize].functions.get(&fd.name) {
            fn_bodies.push(c.check_fn(fid, fd));
        }
    }
    let ModuleChecker { expr_types, expr_resolutions, diags, .. } = c;
    (TypedModule { id: module_id, file_id: ast.file_id, path: ast.module_path.segments.clone(), imports, ast, expr_types, expr_resolutions, fn_bodies }, diags)
}

struct ModuleChecker<'a> {
    env: &'a WorkspaceEnv,
    module_id: ModuleId,
    imports: &'a [ModuleId],
    expr_types: Vec<TypeId>,
    expr_resolutions: Vec<Resolution>,
    diags: Vec<Diagnostic>,
}

struct FnState {
    fn_id: FnId,
    ret_type: TypeId,
    locals: Vec<LocalInfo>,
    bindings: Vec<(SymId, LocalId)>,
    marks: Vec<usize>,
    eff_stack: Vec<EffectCtx>,
    callees: Vec<FnId>,
    pipeline_count: u32,
}

impl FnState {
    #[inline] fn push_scope(&mut self) { self.marks.push(self.bindings.len()); }
    #[inline] fn pop_scope(&mut self) { if let Some(m) = self.marks.pop() { self.bindings.truncate(m); } }
    #[inline] fn lookup(&self, name: SymId) -> Option<LocalId> {
        self.bindings.iter().rev().find(|&&(s, _)| s == name).map(|&(_, id)| id)
    }
    #[inline] fn declare(&mut self, name: SymId, ty: TypeId, is_mut: bool, is_inout: bool, is_update_row: bool, decl_span: Span) -> LocalId {
        let id = LocalId(self.locals.len() as u32);
        self.locals.push(LocalInfo { id, name, ty, is_mut, is_inout, is_update_row, decl_span });
        self.bindings.push((name, id));
        id
    }
    fn update_guard(&self) -> Option<(LocalId, u32)> {
        self.eff_stack.iter().rev().find_map(|c| match c {
            EffectCtx::Pipeline { update_row: Some(g), .. } => Some(*g),
            _ => None,
        })
    }
}

impl<'a> ModuleChecker<'a> {
    fn rctx(&self) -> ResolveCtx<'a> {
        ResolveCtx { cur: self.module_id, imports: self.imports, by_path: &self.env.module_by_path, exports: &self.env.exports, types: &self.env.types, interner: &self.env.interner }
    }
    #[inline] fn sym(&self, s: SymId) -> &'a str { self.env.interner.resolve(s) }
    #[inline] fn fmt_ty(&self, ty: TypeId) -> String { self.env.types.format_type(ty, &self.env.struct_names) }
    fn err(&mut self, code: &'static str, span: Span, msg: impl Into<String>, spec: &'static str) {
        self.diags.push(Diagnostic::err(code, span, msg, spec));
    }

    fn check_fn(&mut self, fn_id: FnId, fd: &FnDecl) -> TypedFnInfo {
        let sig = &self.env.functions[fn_id.0 as usize];
        let mut fs = FnState {
            fn_id, ret_type: sig.ret_type,
            locals: Vec::with_capacity(sig.params.len() + 8),
            bindings: Vec::with_capacity(sig.params.len() + 8),
            marks: vec![0],
            eff_stack: vec![EffectCtx::FnBody { fn_name: fd.name, eff: sig.effect, span: sig.effect_span }],
            callees: Vec::new(), pipeline_count: 0,
        };
        for p in &sig.params {
            if fs.lookup(p.name).is_some() {
                self.err("VURO3005", p.span, format!("duplicate parameter `{}`", self.sym(p.name)), "vuro_spec_v1#functions");
            } else {
                fs.declare(p.name, p.ty, false, p.is_inout, false, p.span);
            }
        }
        for pre in &fd.pre_clauses {
            fs.eff_stack.push(EffectCtx::Contract { is_pre: true });
            let ty = self.check_expr(&mut fs, &pre.expr, Some(TypeId::BOOL));
            fs.eff_stack.pop();
            if ty != TypeId::BOOL && ty != TypeId::ERROR {
                self.err("VURO6002", pre.expr.span, format!("`pre(...)` must evaluate to `bool`, found `{}`", self.fmt_ty(ty)), "vuro_spec_v1#functions");
            } else if matches!(pre.expr.kind, ExprKind::BoolLit(false)) {
                self.diags.push(
                    Diagnostic::err("VURO6003", pre.span, format!("`pre(false)` on `{}` is statically unsatisfiable", self.sym(fd.name)), "vuro_spec_v1#functions")
                        .with_counterexample(Counterexample { kind: CounterexampleKind::Precondition, violated_contract: "false".into(), inputs: Vec::new(), trace: vec![format!("enter {}", self.sym(fd.name))], observed: "precondition statically false".into() }),
                );
            }
        }
        for post in &fd.post_clauses {
            fs.push_scope();
            fs.declare(post.ret_bind, sig.ret_type, false, false, false, post.ret_bind_span);
            fs.eff_stack.push(EffectCtx::Contract { is_pre: false });
            let ty = self.check_expr(&mut fs, &post.expr, Some(TypeId::BOOL));
            fs.eff_stack.pop();
            fs.pop_scope();
            if ty != TypeId::BOOL && ty != TypeId::ERROR {
                self.err("VURO6002", post.expr.span, format!("`post(...)` must evaluate to `bool`, found `{}`", self.fmt_ty(ty)), "vuro_spec_v1#functions");
            } else if matches!(post.expr.kind, ExprKind::BoolLit(false)) {
                self.diags.push(
                    Diagnostic::err("VURO6003", post.span, format!("`post({} -> false)` on `{}` is statically violated", self.sym(post.ret_bind), self.sym(fd.name)), "vuro_spec_v1#functions")
                        .with_counterexample(Counterexample { kind: CounterexampleKind::Postcondition, violated_contract: "false".into(), inputs: vec![CounterexampleBinding::new(self.sym(post.ret_bind), self.fmt_ty(sig.ret_type), "<any>")], trace: vec![format!("exit {}", self.sym(fd.name))], observed: "postcondition statically false".into() }),
                );
            }
        }

        self.check_block(&mut fs, &fd.body);
        if sig.ret_type != TypeId::VOID && sig.ret_type != TypeId::ERROR && !block_returns(&fd.body) {
            self.err("VURO3004", fd.name_span, format!("function `{}` returns `{}` but not all paths return a value", self.sym(fd.name), self.fmt_ty(sig.ret_type)), "vuro_spec_v1#statements");
        }
        fs.callees.sort_unstable();
        fs.callees.dedup();
        TypedFnInfo { fn_id: fs.fn_id, locals: fs.locals, callees: fs.callees, pipeline_count: fs.pipeline_count }
    }

    fn check_block(&mut self, fs: &mut FnState, block: &Block) {
        fs.push_scope();
        for s in &block.stmts { self.check_stmt(fs, s); }
        fs.pop_scope();
    }

    fn check_stmt(&mut self, fs: &mut FnState, stmt: &Stmt) {
        match stmt {
            Stmt::Let { is_mut, name, name_span, ty, init, .. } => {
                let dty = self.rctx().resolve_type(ty, &mut self.diags);
                check_table_flatness(dty, ty.span, &self.env.types, &self.env.structs, &self.env.struct_names, &mut self.diags);
                let ity = self.check_expr(fs, init, Some(dty));
                self.expect_ty(ity, dty, init.span, "let initializer");
                if fs.lookup(*name).is_some() {
                    self.err("VURO3005", *name_span, format!("cannot shadow existing binding `{}`", self.sym(*name)), "vuro_spec_v1#statements");
                } else {
                    fs.declare(*name, dty, *is_mut, false, false, *name_span);
                }
            }
            Stmt::Assign { target, op, value, span } => {
                let tty = self.check_expr(fs, target, None);
                if let Some((place, is_mut)) = self.extract_place(fs, target) {
                    if !is_mut {
                        let r = &fs.locals[place.root.0 as usize];
                        self.diags.push(
                            Diagnostic::err("VURO4002", target.span, format!("cannot assign to immutable binding `{}`", place.format(&self.env.interner)), "vuro_spec_v1#statements")
                                .with_fix(FixHint::note(format!("Declare `{}` as `let mut` or `inout`.", self.sym(r.name)), Confidence::MaybeIncorrect, Some("let mut x: f64 = 0.0;")))
                                .with_related(r.decl_span, "binding declared immutable here"),
                        );
                    }
                    self.check_update_write_isolation(fs, &place, target.span);
                } else {
                    self.err("VURO4002", target.span, "assignment target must be a mutable place", "vuro_spec_v1#statements");
                }
                let vty = self.check_expr(fs, value, Some(tty));
                if *op != AssignOp::Eq && tty != TypeId::ERROR && !tty.is_numeric() {
                    self.err("VURO3006", *span, format!("compound assignment requires numeric type, found `{}`", self.fmt_ty(tty)), "vuro_spec_v1#statements");
                }
                self.expect_ty(vty, tty, value.span, "assignment value");
            }
            Stmt::ExprStmt { expr, .. } => { let _ = self.check_expr(fs, expr, None); }
            Stmt::If { cond, then_block, else_branch, .. } => {
                let cty = self.check_expr(fs, cond, Some(TypeId::BOOL));
                if cty != TypeId::BOOL && cty != TypeId::ERROR {
                    self.err("VURO3002", cond.span, format!("`if` condition must be `bool`, found `{}`", self.fmt_ty(cty)), "vuro_spec_v1#statements");
                }
                self.check_block(fs, then_block);
                if let Some(eb) = else_branch {
                    match eb { ElseBranch::ElseIf(n) => self.check_stmt(fs, n), ElseBranch::ElseBlock(b) => self.check_block(fs, b) }
                }
            }
            Stmt::While { cond, body, .. } => {
                let cty = self.check_expr(fs, cond, Some(TypeId::BOOL));
                if cty != TypeId::BOOL && cty != TypeId::ERROR {
                    self.err("VURO3002", cond.span, format!("`while` condition must be `bool`, found `{}`", self.fmt_ty(cty)), "vuro_spec_v1#statements");
                }
                self.check_block(fs, body);
            }
            Stmt::For { var, var_span, start, end, body, .. } => {
                let (sty, ety) = self.check_pair(fs, start, end, None);
                if sty != TypeId::ERROR && !sty.is_int() {
                    self.err("VURO3001", start.span, format!("`for` range start must be integer, found `{}`", self.fmt_ty(sty)), "vuro_spec_v1#statements");
                }
                self.expect_ty(ety, sty, end.span, "`for` range end");
                fs.push_scope();
                fs.declare(*var, if sty.is_int() { sty } else { TypeId::I64 }, false, false, false, *var_span);
                for s in &body.stmts { self.check_stmt(fs, s); }
                fs.pop_scope();
            }
            Stmt::MatchOption { scrutinee, some_var, some_var_span, some_block, none_block, .. } => {
                let sty = self.check_expr(fs, scrutinee, None);
                let inner = match self.env.types.get(sty) {
                    TypeKind::Option(t) => t,
                    TypeKind::Error => TypeId::ERROR,
                    _ => {
                        self.err("VURO3001", scrutinee.span, format!("`match` scrutinee must be `Option<T>`, found `{}`", self.fmt_ty(sty)), "vuro_spec_v1#statements");
                        TypeId::ERROR
                    }
                };
                fs.push_scope();
                fs.declare(*some_var, inner, false, false, false, *some_var_span);
                for s in &some_block.stmts { self.check_stmt(fs, s); }
                fs.pop_scope();
                self.check_block(fs, none_block);
            }
            Stmt::Return { value, span } => match value {
                Some(e) => { let t = self.check_expr(fs, e, Some(fs.ret_type)); self.expect_ty(t, fs.ret_type, e.span, "return value"); }
                None if fs.ret_type != TypeId::VOID && fs.ret_type != TypeId::ERROR => {
                    self.err("VURO3001", *span, format!("missing return value; expected `{}`", self.fmt_ty(fs.ret_type)), "vuro_spec_v1#statements");
                }
                None => {}
            },
        }
    }

    fn check_expr(&mut self, fs: &mut FnState, expr: &Expr, expected: Option<TypeId>) -> TypeId {
        let ty = match &expr.kind {
            ExprKind::IntLit { suffix, .. } => suffix.map(|s| s.to_type_id()).unwrap_or_else(|| expected.filter(|e| e.is_int()).unwrap_or(TypeId::I64)),
            ExprKind::FloatLit { suffix, .. } => suffix.map(|s| s.to_type_id()).unwrap_or_else(|| expected.filter(|e| e.is_float()).unwrap_or(TypeId::F64)),
            ExprKind::BoolLit(_) => TypeId::BOOL,
            ExprKind::StrLit(_) => TypeId::STR,
            ExprKind::Some(inner) => {
                let exp = expected.and_then(|e| match self.env.types.get(e) { TypeKind::Option(t) => Some(t), _ => None });
                let t = self.check_expr(fs, inner, exp);
                if t == TypeId::ERROR { TypeId::ERROR } else { self.env.types.intern(TypeKind::Option(t)) }
            }
            ExprKind::None => match expected {
                Some(e) if matches!(self.env.types.get(e), TypeKind::Option(_)) => e,
                _ => { self.err("VURO3001", expr.span, "cannot infer type for `none` without `Option<T>` annotation", "vuro_spec_v1#types"); TypeId::ERROR }
            },
            ExprKind::Path(p) => {
                if p.segments.len() == 1 {
                    if let Some(lid) = fs.lookup(p.segments[0]) {
                        self.expr_resolutions[expr.id.0 as usize] = Resolution::Local(lid);
                        fs.locals[lid.0 as usize].ty
                    } else if let Some(fid) = self.rctx().resolve_fn(p) {
                        self.expr_resolutions[expr.id.0 as usize] = Resolution::Fn(fid);
                        self.env.functions[fid.0 as usize].ret_type
                    } else {
                        self.err("VURO3003", p.span, format!("unresolved symbol `{}`", self.env.interner.format_path(&p.segments)), "vuro_spec_v1#types");
                        TypeId::ERROR
                    }
                } else if let Some(fid) = self.rctx().resolve_fn(p) {
                    self.expr_resolutions[expr.id.0 as usize] = Resolution::Fn(fid);
                    self.env.functions[fid.0 as usize].ret_type
                } else {
                    self.err("VURO3003", p.span, format!("unresolved qualified symbol `{}`", self.env.interner.format_path(&p.segments)), "vuro_spec_v1#modules");
                    TypeId::ERROR
                }
            }
            ExprKind::StructLit { path, fields } => self.check_struct_lit(fs, expr.id, path, fields, expr.span),
            ExprKind::Unary { op, operand } => {
                let oty = self.check_expr(fs, operand, if *op == UnaryOp::Not { Some(TypeId::BOOL) } else { expected });
                if oty == TypeId::ERROR { TypeId::ERROR } else {
                    match op {
                        UnaryOp::Not => { if oty != TypeId::BOOL { self.err("VURO3006", expr.span, format!("`!` requires `bool`, found `{}`", self.fmt_ty(oty)), "vuro_spec_v1#types"); } TypeId::BOOL }
                        UnaryOp::Neg => { if !oty.is_signed_int() && !oty.is_float() { self.err("VURO3006", expr.span, format!("unary `-` requires signed int/float, found `{}`", self.fmt_ty(oty)), "vuro_spec_v1#types"); } oty }
                        UnaryOp::BitNot => { if !oty.is_int() { self.err("VURO3006", expr.span, format!("`~` requires integer, found `{}`", self.fmt_ty(oty)), "vuro_spec_v1#types"); } oty }
                    }
                }
            }
            ExprKind::Binary { op, lhs, rhs } => self.check_binary(fs, *op, lhs, rhs, expr.span, expected),
            ExprKind::Field { base, field, field_span } => self.check_field(fs, base, *field, *field_span),
            ExprKind::Index { base, index } => {
                let bty = self.check_expr(fs, base, None);
                let ity = self.check_expr(fs, index, Some(TypeId::U64));
                if ity != TypeId::ERROR && !ity.is_int() {
                    self.err("VURO3001", index.span, format!("index must be integer, found `{}`", self.fmt_ty(ity)), "vuro_spec_v1#types");
                }
                match self.env.types.get(bty) {
                    TypeKind::Slice(e) | TypeKind::Table(e) => e,
                    TypeKind::Error => TypeId::ERROR,
                    _ => { self.err("VURO3006", expr.span, format!("type `{}` does not support indexing", self.fmt_ty(bty)), "vuro_spec_v1#types"); TypeId::ERROR }
                }
            }
            ExprKind::Call { callee, args } => self.check_call(fs, expr.id, callee, args, expr.span),
            ExprKind::MethodCall { receiver, method, method_span, args } => self.check_method_call(fs, expr.id, receiver, *method, *method_span, args, expr.span),
            ExprKind::Pipeline { receiver, stage } => { fs.pipeline_count += 1; self.check_pipeline(fs, receiver, stage, expr.span) }
            ExprKind::Error => TypeId::ERROR,
        };
        self.expr_types[expr.id.0 as usize] = ty;
        ty
    }

    fn check_struct_lit(&mut self, fs: &mut FnState, eid: ExprId, path: &ModulePath, fields: &[(SymId, Span, Expr)], span: Span) -> TypeId {
        let Some(sid) = self.rctx().resolve_struct(path) else {
            self.err("VURO3003", path.span, format!("unknown struct `{}`", self.env.interner.format_path(&path.segments)), "vuro_spec_v1#types");
            for (_, _, v) in fields { let _ = self.check_expr(fs, v, None); }
            return TypeId::ERROR;
        };
        self.expr_resolutions[eid.0 as usize] = Resolution::Struct(sid);
        let sinfo = &self.env.structs[sid.0 as usize];
        let mut seen = HashSet::with_capacity(fields.len());
        for (fname, fspan, fval) in fields {
            if !seen.insert(*fname) {
                self.err("VURO3005", *fspan, format!("duplicate field `{}` in `{}`", self.sym(*fname), self.sym(sinfo.name)), "vuro_spec_v1#types");
            }
            if let Some(tf) = sinfo.find_field(*fname) {
                let vt = self.check_expr(fs, fval, Some(tf.ty));
                self.expect_ty(vt, tf.ty, fval.span, "struct field initializer");
            } else {
                let _ = self.check_expr(fs, fval, None);
                self.err("VURO3003", *fspan, format!("struct `{}` has no field `{}`", self.sym(sinfo.name), self.sym(*fname)), "vuro_spec_v1#types");
            }
        }
        for req in &sinfo.fields {
            if !seen.contains(&req.name) {
                self.err("VURO3005", span, format!("missing field `{}` in struct literal `{}`", self.sym(req.name), self.sym(sinfo.name)), "vuro_spec_v1#types");
            }
        }
        self.env.types.intern(TypeKind::Struct(sid))
    }

    fn check_field(&mut self, fs: &mut FnState, base: &Expr, field: SymId, field_span: Span) -> TypeId {
        let bty = self.check_expr(fs, base, None);
        match self.env.types.get(bty) {
            TypeKind::Struct(sid) => {
                let sinfo = &self.env.structs[sid.0 as usize];
                if let Some(tf) = sinfo.find_field(field) { tf.ty } else {
                    let avail: Vec<&str> = sinfo.fields.iter().map(|f| self.sym(f.name)).collect();
                    self.diags.push(
                        Diagnostic::err("VURO3003", field_span, format!("struct `{}` has no field `{}`", self.sym(sinfo.name), self.sym(field)), "vuro_spec_v1#types")
                            .with_fix(FixHint::note(format!("Available fields on `{}`: {}", self.sym(sinfo.name), avail.join(", ")), Confidence::Placeholders, None)),
                    );
                    TypeId::ERROR
                }
            }
            TypeKind::Error => TypeId::ERROR,
            _ => {
                self.err("VURO3003", field_span, format!("cannot access field `{}` on non-struct `{}`", self.sym(field), self.fmt_ty(bty)), "vuro_spec_v1#types");
                TypeId::ERROR
            }
        }
    }

    fn check_binary(&mut self, fs: &mut FnState, op: BinOp, lhs: &Expr, rhs: &Expr, span: Span, expected: Option<TypeId>) -> TypeId {
        match op {
            BinOp::Or | BinOp::And => {
                let lt = self.check_expr(fs, lhs, Some(TypeId::BOOL));
                let rt = self.check_expr(fs, rhs, Some(TypeId::BOOL));
                self.expect_ty(lt, TypeId::BOOL, lhs.span, "logical operand");
                self.expect_ty(rt, TypeId::BOOL, rhs.span, "logical operand");
                TypeId::BOOL
            }
            BinOp::Eq | BinOp::Ne => {
                let (lt, rt) = self.check_pair(fs, lhs, rhs, None);
                self.expect_ty(rt, lt, rhs.span, "equality comparison");
                TypeId::BOOL
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let (lt, rt) = self.check_pair(fs, lhs, rhs, None);
                if lt != TypeId::ERROR && !lt.is_numeric() {
                    self.err("VURO3006", span, format!("relational operator requires numeric operands, found `{}`", self.fmt_ty(lt)), "vuro_spec_v1#types");
                } else { self.expect_ty(rt, lt, rhs.span, "relational comparison"); }
                TypeId::BOOL
            }
            BinOp::BitOr | BinOp::BitXor | BinOp::BitAnd | BinOp::Shl | BinOp::Shr | BinOp::Mod => {
                let (lt, rt) = self.check_pair(fs, lhs, rhs, expected);
                if lt != TypeId::ERROR && !lt.is_int() {
                    self.err("VURO3006", span, format!("integer operator requires integers, found `{}`", self.fmt_ty(lt)), "vuro_spec_v1#types");
                    return TypeId::ERROR;
                }
                self.expect_ty(rt, lt, rhs.span, "integer operator");
                lt
            }
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                let (lt, rt) = self.check_pair(fs, lhs, rhs, expected);
                if lt != TypeId::ERROR && !lt.is_numeric() {
                    self.err("VURO3006", span, format!("arithmetic requires numeric operands, found `{}`", self.fmt_ty(lt)), "vuro_spec_v1#types");
                    return TypeId::ERROR;
                }
                self.expect_ty(rt, lt, rhs.span, "arithmetic operator");
                lt
            }
        }
    }

    fn check_pair(&mut self, fs: &mut FnState, lhs: &Expr, rhs: &Expr, expected: Option<TypeId>) -> (TypeId, TypeId) {
        if is_untyped_num(lhs) && !is_untyped_num(rhs) {
            let rt = self.check_expr(fs, rhs, expected);
            (self.check_expr(fs, lhs, Some(rt)), rt)
        } else {
            let lt = self.check_expr(fs, lhs, expected);
            (lt, self.check_expr(fs, rhs, Some(lt)))
        }
    }

    fn check_call(&mut self, fs: &mut FnState, eid: ExprId, callee: &Expr, args: &[CallArg], span: Span) -> TypeId {
        let fid = match &callee.kind { ExprKind::Path(p) => self.rctx().resolve_fn(p), _ => None };
        let Some(fid) = fid else {
            let _ = self.check_expr(fs, callee, None);
            for a in args { let _ = self.check_expr(fs, &a.expr, None); }
            self.err("VURO3003", callee.span, "callee is not a known function", "vuro_spec_v1#functions");
            return TypeId::ERROR;
        };
        self.expr_resolutions[callee.id.0 as usize] = Resolution::Fn(fid);
        self.expr_resolutions[eid.0 as usize] = Resolution::Fn(fid);
        fs.callees.push(fid);
        let sig = &self.env.functions[fid.0 as usize];
        self.check_effect_call(fs, sig, span);

        if args.len() != sig.params.len() {
            self.err("VURO3004", span, format!("function `{}` expects {} arg(s), found {}", self.sym(sig.name), sig.params.len(), args.len()), "vuro_spec_v1#functions");
        }
        let mut accesses: Vec<(usize, AccessMode, PlacePath)> = Vec::new();
        for (idx, arg) in args.iter().enumerate() {
            let param = sig.params.get(idx);
            let aty = self.check_expr(fs, &arg.expr, param.map(|p| p.ty));
            let Some(p) = param else { continue; };
            self.expect_ty(aty, p.ty, arg.expr.span, "function argument");
            if p.is_inout && !arg.is_inout {
                self.diags.push(
                    Diagnostic::err("VURO4003", arg.span, format!("parameter `{}` of `{}` requires call-site `inout`", self.sym(p.name), self.sym(sig.name)), "vuro_spec_v1#functions")
                        .with_fix(FixHint::edit("Prefix argument with `inout`.", Confidence::MachineApplicable, arg.span.file_id, arg.span.start, arg.span.start, "inout ", Some("step_bodies(inout bodies, dt)"))),
                );
            } else if !p.is_inout && arg.is_inout {
                self.err("VURO4003", arg.span, format!("parameter `{}` of `{}` is immutable; remove `inout`", self.sym(p.name), self.sym(sig.name)), "vuro_spec_v1#functions");
            }
            if p.is_inout || arg.is_inout {
                match self.extract_place(fs, &arg.expr) {
                    Some((place, is_mut)) => {
                        if !is_mut {
                            let r = &fs.locals[place.root.0 as usize];
                            self.diags.push(
                                Diagnostic::err("VURO4002", arg.expr.span, format!("cannot pass immutable `{}` as `inout`", place.format(&self.env.interner)), "vuro_spec_v1#functions")
                                    .with_related(r.decl_span, "binding declared immutable here"),
                            );
                        }
                        self.check_update_write_isolation(fs, &place, arg.expr.span);
                        accesses.push((idx, AccessMode::Inout, place));
                    }
                    None => self.err("VURO4004", arg.expr.span, "`inout` argument must be a mutable place", "vuro_spec_v1#functions"),
                }
            } else {
                let mut reads = Vec::new();
                self.collect_read_places(fs, &arg.expr, &mut reads);
                for pl in reads { accesses.push((idx, AccessMode::Let, pl)); }
            }
        }
        self.check_exclusivity(self.sym(sig.name), &accesses, span);
        sig.ret_type
    }

    fn check_method_call(&mut self, fs: &mut FnState, eid: ExprId, recv: &Expr, method: SymId, mspan: Span, args: &[CallArg], span: Span) -> TypeId {
        let rty = self.check_expr(fs, recv, None);
        let mname = self.sym(method);
        let check_arity = |this: &mut Self, label: &str, want: usize| {
            if args.len() != want {
                this.err("VURO3004", span, format!("`{}` expects {} arg(s), found {}", label, want, args.len()), "vuro_spec_v1#pool");
            }
        };
        match (self.env.types.get(rty), mname) {
            (TypeKind::Pool(elem), "alloc") => {
                self.expr_resolutions[eid.0 as usize] = Resolution::Builtin(BuiltinMethod::PoolAlloc);
                self.require_mut_container(fs, recv, "Pool<T>", "alloc", span);
                check_arity(self, "Pool::alloc", 1);
                if let Some(a0) = args.first() {
                    let at = self.check_expr(fs, &a0.expr, Some(elem));
                    self.expect_ty(at, elem, a0.expr.span, "Pool::alloc value");
                    self.check_recv_exclusivity(fs, recv, args, "Pool::alloc", span);
                }
                self.env.types.intern(TypeKind::Handle(elem))
            }
            (TypeKind::Pool(elem), "get") => {
                self.expr_resolutions[eid.0 as usize] = Resolution::Builtin(BuiltinMethod::PoolGet);
                check_arity(self, "Pool::get", 1);
                let exp_h = self.env.types.intern(TypeKind::Handle(elem));
                if let Some(a0) = args.first() {
                    let at = self.check_expr(fs, &a0.expr, Some(exp_h));
                    self.check_handle_ty(at, exp_h, a0.expr.span, "Pool::get");
                }
                self.env.types.intern(TypeKind::Option(elem))
            }
            (TypeKind::Pool(elem), "free") => {
                self.expr_resolutions[eid.0 as usize] = Resolution::Builtin(BuiltinMethod::PoolFree);
                self.require_mut_container(fs, recv, "Pool<T>", "free", span);
                check_arity(self, "Pool::free", 1);
                let exp_h = self.env.types.intern(TypeKind::Handle(elem));
                if let Some(a0) = args.first() {
                    let at = self.check_expr(fs, &a0.expr, Some(exp_h));
                    self.check_handle_ty(at, exp_h, a0.expr.span, "Pool::free");
                    self.check_recv_exclusivity(fs, recv, args, "Pool::free", span);
                }
                TypeId::BOOL
            }
            (TypeKind::Pool(_), "len") => { self.expr_resolutions[eid.0 as usize] = Resolution::Builtin(BuiltinMethod::PoolLen); check_arity(self, "Pool::len", 0); TypeId::U64 }
            (TypeKind::Table(elem), "push") => {
                self.expr_resolutions[eid.0 as usize] = Resolution::Builtin(BuiltinMethod::TablePush);
                self.require_mut_container(fs, recv, "Table<T>", "push", span);
                check_arity(self, "Table::push", 1);
                if let Some(a0) = args.first() {
                    let at = self.check_expr(fs, &a0.expr, Some(elem));
                    self.expect_ty(at, elem, a0.expr.span, "Table::push row");
                    self.check_recv_exclusivity(fs, recv, args, "Table::push", span);
                }
                TypeId::VOID
            }
            (TypeKind::Table(_), "len") => { self.expr_resolutions[eid.0 as usize] = Resolution::Builtin(BuiltinMethod::TableLen); check_arity(self, "Table::len", 0); TypeId::U64 }
            (TypeKind::Table(elem), "get") => {
                self.expr_resolutions[eid.0 as usize] = Resolution::Builtin(BuiltinMethod::TableGet);
                check_arity(self, "Table::get", 1);
                if let Some(a0) = args.first() {
                    let at = self.check_expr(fs, &a0.expr, Some(TypeId::U64));
                    if at != TypeId::ERROR && !at.is_int() { self.expect_ty(at, TypeId::U64, a0.expr.span, "Table::get index"); }
                }
                self.env.types.intern(TypeKind::Option(elem))
            }
            (TypeKind::Slice(_), "len") => { self.expr_resolutions[eid.0 as usize] = Resolution::Builtin(BuiltinMethod::SliceLen); check_arity(self, "Slice::len", 0); TypeId::U64 }
            (TypeKind::Error, _) => { for a in args { let _ = self.check_expr(fs, &a.expr, None); } TypeId::ERROR }
            _ => {
                for a in args { let _ = self.check_expr(fs, &a.expr, None); }
                self.err("VURO3003", mspan, format!("unknown method `{}` on `{}`", mname, self.fmt_ty(rty)), "vuro_spec_v1#types");
                TypeId::ERROR
            }
        }
    }

    fn check_pipeline(&mut self, fs: &mut FnState, recv: &Expr, stage: &PipelineStage, span: Span) -> TypeId {
        let rty = self.check_expr(fs, recv, None);
        let rk = self.env.types.get(rty);
        let expect_row = |this: &mut Self, allow_stream: bool, name: &str| -> Option<TypeId> {
            match rk {
                TypeKind::Table(t) | TypeKind::TableView(t) => Some(t),
                TypeKind::Stream(t) if allow_stream => Some(t),
                TypeKind::Error => Some(TypeId::ERROR),
                _ => {
                    this.err("VURO3006", span, format!("`.{}` requires `Table<T>`/`TableView<T>`, found `{}`", name, this.fmt_ty(rty)), "vuro_spec_v1#pipelines");
                    None
                }
            }
        };

        match stage {
            PipelineStage::Where { bind, bind_span, pred } => {
                let Some(row) = expect_row(self, false, "where") else { return TypeId::ERROR; };
                fs.push_scope();
                fs.declare(*bind, row, false, false, false, *bind_span);
                fs.eff_stack.push(EffectCtx::Pipeline { stage: "where", update_row: None });
                let pt = self.check_expr(fs, pred, Some(TypeId::BOOL));
                fs.eff_stack.pop();
                fs.pop_scope();
                if pt != TypeId::BOOL && pt != TypeId::ERROR {
                    self.err("VURO3002", pred.span, format!("`.where` predicate must be `bool`, found `{}`", self.fmt_ty(pt)), "vuro_spec_v1#pipelines");
                }
                self.env.types.intern(TypeKind::TableView(row))
            }
            PipelineStage::Update { bind, bind_span, body } => {
                let Some(row) = expect_row(self, false, "update") else { return TypeId::ERROR; };
                self.require_mut_container(fs, pipeline_root(recv), "Table<T>", "update", span);
                fs.push_scope();
                let rid = fs.declare(*bind, row, true, false, true, *bind_span);
                fs.eff_stack.push(EffectCtx::Pipeline { stage: "update", update_row: Some((rid, rid.0 + 1)) });
                for s in &body.stmts { self.check_stmt(fs, s); }
                fs.eff_stack.pop();
                fs.pop_scope();
                TypeId::VOID
            }
            PipelineStage::Map { bind, bind_span, expr } => {
                let Some(elem) = expect_row(self, true, "map") else { return TypeId::ERROR; };
                fs.push_scope();
                fs.declare(*bind, elem, false, false, false, *bind_span);
                fs.eff_stack.push(EffectCtx::Pipeline { stage: "map", update_row: None });
                let ot = self.check_expr(fs, expr, None);
                fs.eff_stack.pop();
                fs.pop_scope();
                if ot == TypeId::ERROR { TypeId::ERROR } else { self.env.types.intern(TypeKind::Stream(ot)) }
            }
            PipelineStage::Sum { bind, bind_span, expr } => {
                let Some(elem) = expect_row(self, true, "sum") else { return TypeId::ERROR; };
                fs.push_scope();
                fs.declare(*bind, elem, false, false, false, *bind_span);
                fs.eff_stack.push(EffectCtx::Pipeline { stage: "sum", update_row: None });
                let vt = self.check_expr(fs, expr, None);
                fs.eff_stack.pop();
                fs.pop_scope();
                if vt != TypeId::ERROR && !vt.is_numeric() {
                    self.err("VURO3006", expr.span, format!("`.sum` requires numeric type, found `{}`", self.fmt_ty(vt)), "vuro_spec_v1#pipelines");
                    return TypeId::ERROR;
                }
                vt
            }
            PipelineStage::Count => {
                if expect_row(self, true, "count").is_some() { TypeId::U64 } else { TypeId::ERROR }
            }
        }
    }

    fn check_effect_call(&mut self, fs: &FnState, callee: &FnSig, call_span: Span) {
        let cname = self.sym(callee.name);
        match *fs.eff_stack.last().unwrap() {
            EffectCtx::FnBody { fn_name, eff, span } if !Effect::le(callee.effect, eff) => {
                let caller = self.sym(fn_name);
                self.diags.push(
                    Diagnostic::err("VURO5001", call_span, format!("effect({}) function `{}` cannot call effect({}) function `{}`", eff.as_str(), caller, callee.effect.as_str(), cname), "vuro_spec_v1#effects")
                        .with_fix(FixHint::edit(format!("Change caller effect to `effect({})` or remove the call.", callee.effect.as_str()), Confidence::MaybeIncorrect, span.file_id, span.start, span.end, format!("effect({})", callee.effect.as_str()), None))
                        .with_counterexample(Counterexample::effect_violation("caller", caller, eff.meta(), cname, callee.effect.meta()))
                        .with_related(callee.effect_span, format!("callee declared `effect({})` here", callee.effect.as_str())),
                );
            }
            EffectCtx::Pipeline { stage, .. } if callee.effect != Effect::Pure => {
                self.diags.push(
                    Diagnostic::err("VURO5002", call_span, format!("`.{}` pipeline closure must be `effect(pure)` and cannot call `{}`", stage, cname), "vuro_spec_v1#pipelines")
                        .with_counterexample(Counterexample::effect_violation("pipeline_stage", &format!(".{}", stage), Effect::Pure.meta(), cname, callee.effect.meta()))
                        .with_related(callee.effect_span, format!("callee declared `effect({})` here", callee.effect.as_str())),
                );
            }
            EffectCtx::Contract { is_pre } if callee.effect != Effect::Pure => {
                let kind = if is_pre { "pre" } else { "post" };
                self.diags.push(
                    Diagnostic::err("VURO6001", call_span, format!("`{}(...)` contract must be `effect(pure)` and cannot call `{}`", kind, cname), "vuro_spec_v1#functions")
                        .with_counterexample(Counterexample::effect_violation("contract", kind, Effect::Pure.meta(), cname, callee.effect.meta())),
                );
            }
            _ => {}
        }
    }

    fn check_update_write_isolation(&mut self, fs: &FnState, place: &PlacePath, span: Span) {
        if let Some((row_local, min_local)) = fs.update_guard() {
            if place.root != row_local && place.root.0 < min_local {
                let rname = self.sym(fs.locals[row_local.0 as usize].name);
                self.err("VURO5003", span, format!("`.update` closure cannot mutate outer binding `{}`; writes must stay within row `{}`", place.format(&self.env.interner), rname), "vuro_spec_v1#pipelines");
            }
        }
    }

    fn check_exclusivity(&mut self, callee: &str, accesses: &[(usize, AccessMode, PlacePath)], call_span: Span) {
        let mut reported = HashSet::new();
        for i in 0..accesses.len() {
            for j in (i + 1)..accesses.len() {
                let ((ai, mi, pi), (aj, mj, pj)) = (&accesses[i], &accesses[j]);
                if ai != aj && (*mi == AccessMode::Inout || *mj == AccessMode::Inout) && pi.overlaps(pj) && reported.insert((*ai, *aj)) {
                    let (ls, rs) = (pi.format(&self.env.interner), pj.format(&self.env.interner));
                    let (m1, m2) = (if *mi == AccessMode::Inout { "inout" } else { "let" }, if *mj == AccessMode::Inout { "inout" } else { "let" });
                    self.diags.push(
                        Diagnostic::err("VURO4001", pj.span, format!("overlapping MVS access in `{}`: arg {} ({} `{}`) aliases arg {} ({} `{}`)", callee, ai, m1, ls, aj, m2, rs), "vuro_spec_v1#functions")
                            .with_fix(FixHint::note("Use disjoint sibling fields, copy a scalar to a local before the call, or model aliased entities via `Pool<T>`/`Handle<T>`.", Confidence::Placeholders, Some("let v: f64 = x.field; f(inout x, v);")))
                            .with_counterexample(Counterexample {
                                kind: CounterexampleKind::MvsAliasing,
                                violated_contract: format!("MVS.disjoint({} {}, {} {})", m1, ls, m2, rs),
                                inputs: vec![CounterexampleBinding::new(format!("arg{}", ai), m1, ls.clone()), CounterexampleBinding::new(format!("arg{}", aj), m2, rs.clone())],
                                trace: vec![format!("call {} with overlapping places `{}` and `{}`", callee, ls, rs)],
                                observed: format!("root `{}` accessed concurrently with `inout`", self.sym(pi.root_name)),
                            })
                            .with_related(pi.span, format!("conflicting {} borrow of `{}` here", m1, ls))
                            .with_related(call_span, "overlapping call expression"),
                    );
                }
            }
        }
    }

    fn check_recv_exclusivity(&mut self, fs: &FnState, recv: &Expr, args: &[CallArg], name: &str, span: Span) {
        if let Some((rp, _)) = self.extract_place(fs, recv) {
            let mut acc = vec![(0usize, AccessMode::Inout, rp)];
            for (i, a) in args.iter().enumerate() {
                let mut reads = Vec::new();
                self.collect_read_places(fs, &a.expr, &mut reads);
                for pl in reads { acc.push((i + 1, AccessMode::Let, pl)); }
            }
            self.check_exclusivity(name, &acc, span);
        }
    }

    fn require_mut_container(&mut self, fs: &FnState, expr: &Expr, kind: &str, op: &str, span: Span) {
        match self.extract_place(fs, expr) {
            Some((pl, true)) => self.check_update_write_isolation(fs, &pl, span),
            Some((pl, false)) => {
                let r = &fs.locals[pl.root.0 as usize];
                self.diags.push(
                    Diagnostic::err("VURO7002", span, format!("cannot call mutating `{}` on immutable {} `{}`", op, kind, pl.format(&self.env.interner)), "vuro_spec_v1#pool")
                        .with_fix(FixHint::note(format!("Mark `{}` as `inout {}` or `let mut`.", self.sym(r.name), kind), Confidence::MaybeIncorrect, None))
                        .with_related(r.decl_span, "immutable binding declared here"),
                );
            }
            None => self.err("VURO7002", span, format!("mutating `{}` requires a mutable {} binding", op, kind), "vuro_spec_v1#pool"),
        }
    }

    fn check_handle_ty(&mut self, actual: TypeId, expected: TypeId, span: Span, op: &str) {
        if actual != TypeId::ERROR && expected != TypeId::ERROR && actual != expected {
            self.err("VURO7003", span, format!("`{}` handle mismatch: expected `{}`, found `{}`", op, self.fmt_ty(expected), self.fmt_ty(actual)), "vuro_spec_v1#pool");
        }
    }

    fn extract_place(&self, fs: &FnState, expr: &Expr) -> Option<(PlacePath, bool)> {
        match &expr.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => {
                let lid = fs.lookup(p.segments[0])?;
                let l = &fs.locals[lid.0 as usize];
                Some((PlacePath { root: lid, root_name: l.name, projections: Vec::new(), span: expr.span }, l.is_mut || l.is_inout || l.is_update_row))
            }
            ExprKind::Field { base, field, .. } => {
                let (mut pl, m) = self.extract_place(fs, base)?;
                pl.projections.push(Projection::Field(*field));
                pl.span = expr.span;
                Some((pl, m))
            }
            ExprKind::Index { base, .. } => {
                let (mut pl, m) = self.extract_place(fs, base)?;
                pl.projections.push(Projection::Index);
                pl.span = expr.span;
                Some((pl, m))
            }
            _ => None,
        }
    }

    fn collect_read_places(&self, fs: &FnState, expr: &Expr, out: &mut Vec<PlacePath>) {
        if let Some((pl, _)) = self.extract_place(fs, expr) {
            out.push(pl);
            if let ExprKind::Index { index, .. } = &expr.kind { self.collect_read_places(fs, index, out); }
            return;
        }
        match &expr.kind {
            ExprKind::Some(e) | ExprKind::Unary { operand: e, .. } | ExprKind::Field { base: e, .. } | ExprKind::Pipeline { receiver: e, .. } => self.collect_read_places(fs, e, out),
            ExprKind::Binary { lhs, rhs, .. } | ExprKind::Index { base: lhs, index: rhs } => { self.collect_read_places(fs, lhs, out); self.collect_read_places(fs, rhs, out); }
            ExprKind::StructLit { fields, .. } => { for (_, _, e) in fields { self.collect_read_places(fs, e, out); } }
            ExprKind::Call { args, .. } => { for a in args { self.collect_read_places(fs, &a.expr, out); } }
            ExprKind::MethodCall { receiver, args, .. } => { self.collect_read_places(fs, receiver, out); for a in args { self.collect_read_places(fs, &a.expr, out); } }
            _ => {}
        }
    }

    fn expect_ty(&mut self, actual: TypeId, expected: TypeId, span: Span, ctx: &str) {
        if actual != TypeId::ERROR && expected != TypeId::ERROR && actual != expected {
            self.err("VURO3001", span, format!("type mismatch in {}: expected `{}`, found `{}` (implicit casts are forbidden)", ctx, self.fmt_ty(expected), self.fmt_ty(actual)), "vuro_spec_v1#types");
        }
    }
}

fn is_untyped_num(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::IntLit { suffix: None, .. } | ExprKind::FloatLit { suffix: None, .. } => true,
        ExprKind::Unary { op: UnaryOp::Neg, operand } => is_untyped_num(operand),
        _ => false,
    }
}

fn pipeline_root(mut e: &Expr) -> &Expr {
    while let ExprKind::Pipeline { receiver, .. } = &e.kind { e = receiver; }
    e
}

fn block_returns(b: &Block) -> bool {
    b.stmts.iter().any(stmt_returns)
}

fn stmt_returns(s: &Stmt) -> bool {
    match s {
        Stmt::Return { .. } => true,
        Stmt::If { then_block, else_branch: Some(eb), .. } => {
            block_returns(then_block) && match eb { ElseBranch::ElseBlock(b) => block_returns(b), ElseBranch::ElseIf(n) => stmt_returns(n) }
        }
        Stmt::MatchOption { some_block, none_block, .. } => block_returns(some_block) && block_returns(none_block),
        _ => false,
    }
}
