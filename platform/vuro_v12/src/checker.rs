//! Static type, effect, MVS exclusivity, `SharedSlice`, lexical `lease`,
//! `Result`/`?`/`!Terminate`, `@shader`, and acyclic reactive DAG checker for VURO v1.1–v1.2.

use std::collections::{HashMap, HashSet};
use vuro_frontend::{
    Confidence, Counterexample, CounterexampleBinding, CounterexampleKind, Diagnostic, Effect, FixHint, Span,
};
use crate::ast::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ty {
    Scalar(ScalarType), Bool, Str, Void, Arena, Struct(String),
    Table(Box<Ty>), Pool(Box<Ty>), Handle(Box<Ty>), Slice(Box<Ty>), SharedSlice(Box<Ty>),
    Buffer(Box<Ty>), Option(Box<Ty>), Result { ok: Box<Ty>, err: Box<Ty> },
    ExternNamespace(String), IntUnknown, FloatUnknown, Unknown,
}

impl Ty {
    pub fn display(&self) -> String {
        match self {
            Self::Scalar(s) => s.as_str().to_string(), Self::Bool => "bool".into(), Self::Str => "str".into(),
            Self::Void => "void".into(), Self::Arena => "Arena".into(), Self::Struct(n) => n.clone(),
            Self::Table(t) => format!("Table<{}>", t.display()), Self::Pool(t) => format!("Pool<{}>", t.display()),
            Self::Handle(t) => format!("Handle<{}>", t.display()), Self::Slice(t) => format!("Slice<{}>", t.display()),
            Self::SharedSlice(t) => format!("SharedSlice<{}>", t.display()), Self::Buffer(t) => format!("Buffer<{}>", t.display()),
            Self::Option(t) => format!("Option<{}>", t.display()),
            Self::Result { ok, err } => format!("Result<{}, {}>", ok.display(), err.display()),
            Self::ExternNamespace(a) => format!("extern::{a}"), Self::IntUnknown => "{int}".into(),
            Self::FloatUnknown => "{float}".into(), Self::Unknown => "{unknown}".into(),
        }
    }
    pub fn is_numeric(&self) -> bool { matches!(self, Self::Scalar(_) | Self::IntUnknown | Self::FloatUnknown) }
    pub fn is_int(&self) -> bool { matches!(self, Self::IntUnknown) || matches!(self, Self::Scalar(s) if s.is_int()) }
    pub fn is_flat_field(&self) -> bool { matches!(self, Self::Scalar(_) | Self::Bool | Self::Handle(_)) }
}

#[derive(Debug, Clone)] pub struct StructInfo { pub name: String, pub fields: Vec<(String, Ty)>, pub is_flat: bool }
#[derive(Debug, Clone)] pub struct FnSig { pub name: String, pub params: Vec<(String, bool, Ty)>, pub ret: Ty, pub effect: Effect, pub noalloc: bool, pub is_extern: bool }
#[derive(Debug, Clone)] pub struct ReactiveInfo { pub idx: usize, pub name: String, pub is_signal: bool, pub ty: Ty, pub deps: Vec<usize>, pub span: Span }

#[derive(Debug, Clone)]
pub struct CheckedModule {
    pub module_name: String, pub structs: Vec<StructInfo>, pub fn_sigs: HashMap<String, FnSig>,
    pub extern_namespaces: HashSet<String>, pub reactives: Vec<ReactiveInfo>,
    pub reactive_topo_order: Vec<usize>, pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone)] struct VarInfo { ty: Ty, is_mut: bool, is_signal: bool, is_derived: bool }
#[derive(Debug, Clone)] struct ActiveLease { root_name: String, span: Span }

pub fn check_module(ast: &ModuleAst) -> CheckedModule {
    let mut c = Checker::new(ast);
    c.check_reactives(ast);
    for f in &ast.functions { c.check_fn(f); }
    CheckedModule {
        module_name: ast.module_name(), structs: c.struct_list, fn_sigs: c.fn_sigs,
        extern_namespaces: c.extern_namespaces, reactives: c.reactives,
        reactive_topo_order: c.reactive_topo_order, diagnostics: c.diags,
    }
}

struct Checker {
    structs: HashMap<String, StructInfo>, struct_list: Vec<StructInfo>, fn_sigs: HashMap<String, FnSig>,
    extern_namespaces: HashSet<String>, reactives: Vec<ReactiveInfo>, reactive_index: HashMap<String, usize>,
    reactive_topo_order: Vec<usize>, scopes: Vec<HashMap<String, VarInfo>>, active_leases: Vec<ActiveLease>,
    cur_fn_name: String, cur_fn_effect: Effect, cur_fn_ret: Ty, diags: Vec<Diagnostic>,
}

impl Checker {
    fn new(ast: &ModuleAst) -> Self {
        let mut c = Self {
            structs: HashMap::new(), struct_list: Vec::new(), fn_sigs: HashMap::new(),
            extern_namespaces: HashSet::new(), reactives: Vec::new(), reactive_index: HashMap::new(),
            reactive_topo_order: Vec::new(), scopes: Vec::new(), active_leases: Vec::new(),
            cur_fn_name: String::new(), cur_fn_effect: Effect::Pure, cur_fn_ret: Ty::Void, diags: Vec::new(),
        };
        for s in &ast.structs { c.structs.insert(s.name.clone(), StructInfo { name: s.name.clone(), fields: Vec::new(), is_flat: true }); }
        for s in &ast.structs {
            let mut fields = Vec::with_capacity(s.fields.len());
            let mut is_flat = true;
            for f in &s.fields {
                let ty = c.resolve_type(&f.ty);
                if !ty.is_flat_field() { is_flat = false; }
                fields.push((f.name.clone(), ty));
            }
            let info = StructInfo { name: s.name.clone(), fields, is_flat };
            c.structs.insert(s.name.clone(), info.clone());
            c.struct_list.push(info);
        }
        for ext in &ast.externs {
            match ext {
                ExternDecl::HostFn { name, params, ret_type, effect, .. } => {
                    let ps = params.iter().map(|p| (p.name.clone(), p.is_inout, c.resolve_type(&p.ty))).collect();
                    let ret = c.resolve_type(ret_type);
                    c.fn_sigs.insert(name.clone(), FnSig { name: name.clone(), params: ps, ret, effect: effect.kind, noalloc: effect.noalloc, is_extern: true });
                }
                ExternDecl::WebIdl { alias, .. } | ExternDecl::Wit { alias, .. } => { c.extern_namespaces.insert(alias.clone()); }
            }
        }
        for (idx, r) in ast.reactives.iter().enumerate() {
            let ty = c.resolve_type(&r.ty);
            c.reactive_index.insert(r.name.clone(), idx);
            c.reactives.push(ReactiveInfo { idx, name: r.name.clone(), is_signal: r.is_signal, ty, deps: Vec::new(), span: r.span });
        }
        for f in &ast.functions {
            let mut ps = Vec::with_capacity(f.params.len());
            for p in &f.params {
                let ty = c.resolve_type(&p.ty);
                if p.is_inout && matches!(ty, Ty::SharedSlice(_)) {
                    c.emit_vuro4101(p.span, format!("parameter '{}' cannot be 'inout SharedSlice<T>'", p.name), "Remove 'inout' and mutate SharedSlice<T> via .atomic_store/.cas.");
                }
                ps.push((p.name.clone(), p.is_inout, ty));
            }
            let ret = c.resolve_type(&f.ret_type);
            c.fn_sigs.insert(f.name.clone(), FnSig { name: f.name.clone(), params: ps, ret, effect: f.effect.kind, noalloc: f.effect.noalloc, is_extern: false });
        }
        c
    }

    fn bind_local(&mut self, name: String, ty: Ty, is_mut: bool) {
        if let Some(sc) = self.scopes.last_mut() {
            sc.insert(name, VarInfo { ty, is_mut, is_signal: false, is_derived: false });
        }
    }

    fn with_bound_block(&mut self, name: String, ty: Ty, is_mut: bool, block: &Block) {
        self.scopes.push(HashMap::new());
        self.bind_local(name, ty, is_mut);
        for st in &block.stmts { self.check_stmt(st); }
        self.scopes.pop();
    }

    fn resolve_type(&mut self, te: &TypeExpr) -> Ty {
        match &te.kind {
            TypeExprKind::Scalar(s) => Ty::Scalar(*s), TypeExprKind::Bool => Ty::Bool, TypeExprKind::Str => Ty::Str,
            TypeExprKind::Void => Ty::Void, TypeExprKind::Arena => Ty::Arena,
            TypeExprKind::Table(inner) => {
                let it = self.resolve_type(inner);
                if let Ty::Struct(ref n) = it {
                    if self.structs.get(n).map_or(false, |s| !s.is_flat) {
                        self.diags.push(Diagnostic::err("VURO7001", te.span, format!("Table<{n}> requires flat struct of scalars/bool/Handle"), "vuro_spec_v1#pipelines"));
                    }
                }
                Ty::Table(Box::new(it))
            }
            TypeExprKind::Pool(t) => Ty::Pool(Box::new(self.resolve_type(t))),
            TypeExprKind::Handle(t) => Ty::Handle(Box::new(self.resolve_type(t))),
            TypeExprKind::Slice(t) => Ty::Slice(Box::new(self.resolve_type(t))),
            TypeExprKind::SharedSlice(t) => Ty::SharedSlice(Box::new(self.resolve_type(t))),
            TypeExprKind::Buffer(t) => Ty::Buffer(Box::new(self.resolve_type(t))),
            TypeExprKind::Option(t) => Ty::Option(Box::new(self.resolve_type(t))),
            TypeExprKind::Result(o, e) => Ty::Result { ok: Box::new(self.resolve_type(o)), err: Box::new(self.resolve_type(e)) },
            TypeExprKind::Named(segs) => {
                let n = segs.last().cloned().unwrap_or_default();
                if self.structs.contains_key(&n) { Ty::Struct(n) } else {
                    self.diags.push(Diagnostic::err("VURO3003", te.span, format!("unknown type '{}'", segs.join("::")), "vuro_spec_v1#types"));
                    Ty::Unknown
                }
            }
        }
    }

    fn push_global_scope(&mut self) {
        let mut g = HashMap::new();
        for r in &self.reactives {
            g.insert(r.name.clone(), VarInfo { ty: r.ty.clone(), is_mut: r.is_signal, is_signal: r.is_signal, is_derived: !r.is_signal });
        }
        for ns in &self.extern_namespaces {
            g.insert(ns.clone(), VarInfo { ty: Ty::ExternNamespace(ns.clone()), is_mut: false, is_signal: false, is_derived: false });
        }
        self.scopes.push(g);
    }

    fn lookup_var(&self, name: &str) -> Option<&VarInfo> {
        self.scopes.iter().rev().find_map(|sc| sc.get(name))
    }

    fn check_reactives(&mut self, ast: &ModuleAst) {
        if ast.reactives.is_empty() { return; }
        self.cur_fn_name = "<reactive_graph>".into(); self.cur_fn_effect = Effect::Pure; self.cur_fn_ret = Ty::Void;
        self.scopes.clear(); self.push_global_scope();
        for (idx, r) in ast.reactives.iter().enumerate() {
            let mut names = Vec::new();
            collect_expr_idents(&r.expr, &mut names);
            let mut deps = Vec::new();
            for dn in names {
                if let Some(&di) = self.reactive_index.get(&dn) { if !deps.contains(&di) { deps.push(di); } }
            }
            self.reactives[idx].deps = deps;
            let expected = self.reactives[idx].ty.clone();
            let actual = self.check_expr(&r.expr, Some(&expected));
            self.check_assignable(&expected, &actual, r.expr.span, "reactive initializer");
        }
        self.scopes.clear();

        let n = self.reactives.len();
        let (mut indeg, mut fwd) = (vec![0usize; n], vec![Vec::<usize>::new(); n]);
        for r in &self.reactives { for &d in &r.deps { fwd[d].push(r.idx); indeg[r.idx] += 1; } }
        let mut queue: Vec<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
        let (mut topo, mut head) = (Vec::with_capacity(n), 0usize);
        while head < queue.len() {
            let u = queue[head]; head += 1; topo.push(u);
            for &v in &fwd[u] { indeg[v] -= 1; if indeg[v] == 0 { queue.push(v); } }
        }
        if topo.len() < n {
            let (mut color, mut stack, mut cyc) = (vec![0u8; n], Vec::new(), Vec::new());
            for s in 0..n { if color[s] == 0 && self.find_reactive_cycle(s, &mut color, &mut stack, &mut cyc) { break; } }
            let span = self.reactives[cyc.first().copied().unwrap_or(0)].span;
            let trace: Vec<String> = cyc.windows(2).map(|w| format!("{} -> {}", self.reactives[w[0]].name, self.reactives[w[1]].name)).collect();
            let cstr = cyc.iter().map(|&i| self.reactives[i].name.as_str()).collect::<Vec<_>>().join(" -> ");
            self.diags.push(Diagnostic::err("VURO6101", span, format!("cyclic signal/derived reactive graph: {cstr}"), "vuro_spec_v1#v1_2_reactive")
                .with_fix(FixHint::note("Break the reactive cycle so derived declarations form a DAG.", Confidence::MaybeIncorrect, Some("signal a: i32 = 1i32; derived b: i32 = a + 1i32;")))
                .with_counterexample(Counterexample {
                    kind: CounterexampleKind::ModuleCycle, violated_contract: "ReactiveDAG.acyclic".into(),
                    inputs: vec![CounterexampleBinding::new("cycle", "ReactiveGraph", cstr.clone())],
                    trace, observed: format!("resolved {}/{n} nodes; cycle {cstr}", topo.len()),
                }));
        } else {
            self.reactive_topo_order = topo;
        }
    }

    fn find_reactive_cycle(&self, u: usize, color: &mut [u8], stack: &mut Vec<usize>, out: &mut Vec<usize>) -> bool {
        color[u] = 1; stack.push(u);
        for &d in &self.reactives[u].deps {
            if color[d] == 1 {
                if let Some(p) = stack.iter().position(|&x| x == d) { out.extend_from_slice(&stack[p..]); out.push(d); }
                return true;
            }
            if color[d] == 0 && self.find_reactive_cycle(d, color, stack, out) { return true; }
        }
        stack.pop(); color[u] = 2; false
    }

    fn check_fn(&mut self, f: &FnDecl) {
        self.cur_fn_name = f.name.clone();
        self.cur_fn_effect = f.effect.kind;
        self.cur_fn_ret = self.fn_sigs.get(&f.name).map(|s| s.ret.clone()).unwrap_or(Ty::Void);
        self.active_leases.clear(); self.scopes.clear(); self.push_global_scope();

        for attr in &f.attrs {
            match *attr {
                FnAttr::Shader { workgroup, span } => {
                    if f.effect.kind != Effect::Pure {
                        self.emit_vuro5101(span, format!("@shader fn '{}' MUST be effect(pure), found {:?}", f.name, f.effect.kind), "Declare shader as `effect(pure)`.", "Shader.effect == Pure");
                    }
                    if workgroup == 0 || workgroup > 1024 || !workgroup.is_power_of_two() {
                        self.emit_vuro5101(span, format!("@shader workgroup {workgroup} must be power-of-2 in 1..=1024"), "Use a power-of-2 workgroup in 1..=1024 (e.g. 64, 128, 256).", "workgroup in {2^k} <= 1024");
                    }
                }
                FnAttr::MaxDepth { depth: 0, span } => {
                    self.emit_vuro5101(span, "@max_depth(N) requires N >= 1".into(), "Use N >= 1.", "max_depth >= 1");
                }
                _ => {}
            }
        }

        self.scopes.push(HashMap::new());
        if let Some(sig) = self.fn_sigs.get(&f.name).cloned() {
            for (n, io, t) in sig.params { self.bind_local(n, t, io); }
        }
        let saved = self.cur_fn_effect; self.cur_fn_effect = Effect::Pure;
        for pre in &f.pre_clauses {
            let t = self.check_expr(&pre.expr, Some(&Ty::Bool));
            if t != Ty::Bool && t != Ty::Unknown { self.diags.push(Diagnostic::err("VURO6002", pre.span, format!("precondition must be bool, found {}", t.display()), "vuro_spec_v1#functions")); }
        }
        for post in &f.post_clauses {
            self.scopes.push(HashMap::new());
            self.bind_local(post.bind.clone(), self.cur_fn_ret.clone(), false);
            let t = self.check_expr(&post.expr, Some(&Ty::Bool));
            self.scopes.pop();
            if t != Ty::Bool && t != Ty::Unknown { self.diags.push(Diagnostic::err("VURO6002", post.span, format!("postcondition must be bool, found {}", t.display()), "vuro_spec_v1#functions")); }
        }
        self.cur_fn_effect = saved;
        self.check_block(&f.body);
        self.scopes.clear();
    }

    fn check_block(&mut self, block: &Block) {
        self.scopes.push(HashMap::new());
        for st in &block.stmts { self.check_stmt(st); }
        self.scopes.pop();
    }

    fn check_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let { is_mut, name, ty, init, .. } => {
                let res = self.resolve_type(ty);
                let it = self.check_expr(init, Some(&res));
                self.check_assignable(&res, &it, init.span, "let initializer");
                self.bind_local(name.clone(), res, *is_mut);
            }
            Stmt::Assign { lhs, rhs, span, .. } => {
                if let ExprKind::Index { base, .. } = &lhs.kind {
                    if matches!(self.check_expr(base, None), Ty::SharedSlice(_)) {
                        self.emit_vuro4101(*span, "non-atomic indexed write on SharedSlice<T> is forbidden".into(), "Use shared.atomic_store(idx, val) or shared.cas(...).");
                        let _ = self.check_expr(rhs, None);
                        return;
                    }
                }
                if let Some(root) = expr_root_ident(lhs) {
                    if matches!(lhs.kind, ExprKind::Ident(_)) && self.is_leased(root) {
                        self.emit_vuro4102(*span, format!("cannot reassign leased buffer '{root}' inside lease scope"), "Reassign outside lease(...).");
                    }
                    if let Some(info) = self.lookup_var(root).cloned() {
                        if info.is_derived { self.diags.push(Diagnostic::err("VURO4002", *span, format!("cannot assign to derived reactive '{root}'"), "vuro_spec_v1#v1_2_reactive")); }
                        else if info.is_signal && self.cur_fn_effect == Effect::Pure {
                            self.emit_vuro5101(*span, format!("effect(pure) fn '{}' cannot mutate global signal '{root}'", self.cur_fn_name), "Move signal update into effect(io) or effect(async).", "PureFramePreservation");
                        } else if !info.is_mut {
                            self.diags.push(Diagnostic::err("VURO4002", *span, format!("cannot assign to immutable binding '{root}'"), "vuro_spec_v1#statements"));
                        }
                    }
                }
                let lt = self.check_expr(lhs, None);
                let rt = self.check_expr(rhs, Some(&lt));
                self.check_assignable(&lt, &rt, rhs.span, "assignment");
            }
            Stmt::Expr { expr, .. } => { let _ = self.check_expr(expr, None); }
            Stmt::If { cond, then_block, else_branch, .. } => {
                let c = self.check_expr(cond, Some(&Ty::Bool));
                if c != Ty::Bool && c != Ty::Unknown { self.diags.push(Diagnostic::err("VURO3002", cond.span, format!("if condition must be bool, found {}", c.display()), "vuro_spec_v1#statements")); }
                self.check_block(then_block);
                if let Some(eb) = else_branch { match eb { ElseBranch::Block(b) => self.check_block(b), ElseBranch::ElseIf(s) => self.check_stmt(s) } }
            }
            Stmt::While { cond, body, .. } => {
                let c = self.check_expr(cond, Some(&Ty::Bool));
                if c != Ty::Bool && c != Ty::Unknown { self.diags.push(Diagnostic::err("VURO3002", cond.span, format!("while condition must be bool, found {}", c.display()), "vuro_spec_v1#statements")); }
                self.check_block(body);
            }
            Stmt::For { var, start, end, body, span } => {
                let st = self.check_expr(start, None);
                let en = self.check_expr(end, if st != Ty::IntUnknown { Some(&st) } else { None });
                let iv = self.unify_numeric(&st, &en, *span, "for range");
                if !iv.is_int() && iv != Ty::Unknown { self.diags.push(Diagnostic::err("VURO3001", *span, format!("for range must be integer, found {}", iv.display()), "vuro_spec_v1#statements")); }
                let concrete = if iv == Ty::IntUnknown { Ty::Scalar(ScalarType::I64) } else { iv };
                self.with_bound_block(var.clone(), concrete, false, body);
            }
            Stmt::Lease { target, view_name, body, span } => {
                let elem = match self.check_expr(target, None) {
                    Ty::Buffer(t) | Ty::Slice(t) => *t,
                    Ty::SharedSlice(_) => { self.emit_vuro4101(target.span, "cannot lease SharedSlice<T> non-atomically".into(), "Use SharedSlice atomic methods."); return; }
                    Ty::Unknown => Ty::Unknown,
                    other => { self.diags.push(Diagnostic::err("VURO3001", target.span, format!("lease requires Buffer<T>/Slice<T>, found {}", other.display()), "vuro_spec_v1#v1_2_memory")); return; }
                };
                let root = expr_root_ident(target).unwrap_or("").to_string();
                let root_mut = self.lookup_var(&root).map_or(false, |v| v.is_mut);
                if !root.is_empty() && self.is_leased(&root) {
                    self.emit_vuro4102(*span, format!("buffer '{root}' is already leased in enclosing scope"), "Avoid overlapping leases.");
                }
                let pushed = !root.is_empty();
                if pushed { self.active_leases.push(ActiveLease { root_name: root, span: *span }); }
                self.with_bound_block(view_name.clone(), Ty::Slice(Box::new(elem)), root_mut, body);
                if pushed { self.active_leases.pop(); }
            }
            Stmt::Match { scrutinee, arms, span } => {
                let sty = self.check_expr(scrutinee, None);
                match arms {
                    MatchArms::IllegalTerminate { term_span } => self.emit_vuro5102(*term_span, "!Terminate is uncatchable and cannot be matched or swallowed".into(), "Remove !Terminate match arm."),
                    MatchArms::Option { some_var, some_body, none_body } => {
                        let inner = match sty {
                            Ty::Option(t) => *t, Ty::Unknown => Ty::Unknown,
                            o => { self.diags.push(Diagnostic::err("VURO3001", *span, format!("match some/none requires Option<T>, found {}", o.display()), "vuro_spec_v1#statements")); Ty::Unknown }
                        };
                        self.with_bound_block(some_var.clone(), inner, false, some_body);
                        self.check_block(none_body);
                    }
                    MatchArms::Result { ok_var, ok_body, err_var, err_body } => {
                        let (ot, et) = match sty {
                            Ty::Result { ok, err } => (*ok, *err), Ty::Unknown => (Ty::Unknown, Ty::Unknown),
                            o => { self.diags.push(Diagnostic::err("VURO3001", *span, format!("match ok/err requires Result<T, E>, found {}", o.display()), "vuro_spec_v1#v1_2_result")); (Ty::Unknown, Ty::Unknown) }
                        };
                        self.with_bound_block(ok_var.clone(), ot, false, ok_body);
                        self.with_bound_block(err_var.clone(), et, false, err_body);
                    }
                }
            }
            Stmt::Return { value, span } => {
                let expected = self.cur_fn_ret.clone();
                match value {
                    None if expected != Ty::Void && expected != Ty::Unknown => self.diags.push(Diagnostic::err("VURO3001", *span, format!("expected return value of type {}", expected.display()), "vuro_spec_v1#statements")),
                    Some(e) => { let a = self.check_expr(e, Some(&expected)); self.check_assignable(&expected, &a, e.span, "return value"); }
                    _ => {}
                }
            }
        }
    }

    fn check_expr(&mut self, expr: &Expr, expected: Option<&Ty>) -> Ty {
        match &expr.kind {
            ExprKind::IntLit { suffix: Some(s), .. } | ExprKind::FloatLit { suffix: Some(s), .. } => Ty::Scalar(ScalarType::from_suffix(*s)),
            ExprKind::IntLit { suffix: None, .. } => match expected { Some(Ty::Scalar(s)) if s.is_int() => Ty::Scalar(*s), _ => Ty::IntUnknown },
            ExprKind::FloatLit { suffix: None, .. } => match expected { Some(Ty::Scalar(s)) if s.is_float() => Ty::Scalar(*s), _ => Ty::FloatUnknown },
            ExprKind::BoolLit(_) => Ty::Bool, ExprKind::StrLit(_) => Ty::Str,
            ExprKind::NoneLit => match expected { Some(Ty::Option(t)) => Ty::Option(t.clone()), _ => Ty::Option(Box::new(Ty::Unknown)) },
            ExprKind::SomeExpr(e) => Ty::Option(Box::new(self.check_expr(e, match expected { Some(Ty::Option(t)) => Some(t.as_ref()), _ => None }))),
            ExprKind::OkExpr(e) => {
                let (eo, ee) = match expected { Some(Ty::Result { ok, err }) => (Some(ok.as_ref()), err.as_ref().clone()), _ => (None, Ty::Unknown) };
                Ty::Result { ok: Box::new(self.check_expr(e, eo)), err: Box::new(ee) }
            }
            ExprKind::ErrExpr(e) => {
                let (eo, ee) = match expected { Some(Ty::Result { ok, err }) => (ok.as_ref().clone(), Some(err.as_ref())), _ => (Ty::Unknown, None) };
                Ty::Result { ok: Box::new(eo), err: Box::new(self.check_expr(e, ee)) }
            }
            ExprKind::Try(inner) => {
                let (ok_ty, ie) = match self.check_expr(inner, None) {
                    Ty::Result { ok, err } => (*ok, *err), Ty::Unknown => (Ty::Unknown, Ty::Unknown),
                    o => { self.emit_vuro5102(expr.span, format!("'?' requires Result<T, E>, found {}", o.display()), "Apply '?' only to Result<T, E>."); return Ty::Unknown; }
                };
                match self.cur_fn_ret.clone() {
                    Ty::Result { err: fe, .. } => {
                        if ie != Ty::Unknown && *fe != Ty::Unknown && ie != *fe {
                            self.emit_vuro5102(expr.span, format!("'?' error type '{}' does not match function error type '{}'", ie.display(), fe.display()), "Align Result error types.");
                        }
                    }
                    o => self.emit_vuro5102(expr.span, format!("'?' only valid in functions returning Result<_, E>, found {}", o.display()), "Return Result<T, E> or handle via match."),
                }
                ok_ty
            }
            ExprKind::Ident(n) => self.lookup_var(n).map(|v| v.ty.clone()).unwrap_or_else(|| {
                if !self.fn_sigs.contains_key(n) { self.diags.push(Diagnostic::err("VURO3003", expr.span, format!("unknown identifier '{n}'"), "vuro_spec_v1#types")); }
                Ty::Unknown
            }),
            ExprKind::Path(_) => Ty::Unknown,
            ExprKind::StructLit { path, fields } => {
                let sn = path.last().cloned().unwrap_or_default();
                let Some(info) = self.structs.get(&sn).cloned() else {
                    self.diags.push(Diagnostic::err("VURO3003", expr.span, format!("unknown struct '{sn}'"), "vuro_spec_v1#types"));
                    return Ty::Unknown;
                };
                for (fnm, fe) in fields {
                    if let Some((_, ft)) = info.fields.iter().find(|(n, _)| n == fnm) {
                        let a = self.check_expr(fe, Some(ft)); self.check_assignable(ft, &a, fe.span, "struct field init");
                    } else { self.diags.push(Diagnostic::err("VURO3003", fe.span, format!("unknown field '{fnm}' on '{sn}'"), "vuro_spec_v1#types")); }
                }
                Ty::Struct(sn)
            }
            ExprKind::Unary { op, operand } => {
                let ot = self.check_expr(operand, expected);
                if *op == UnaryOp::Not {
                    if ot != Ty::Bool && ot != Ty::Unknown { self.diags.push(Diagnostic::err("VURO3001", expr.span, format!("'!' requires bool, found {}", ot.display()), "vuro_spec_v1#types")); }
                    Ty::Bool
                } else { ot }
            }
            ExprKind::Binary { op, lhs, rhs } => {
                let hint = match op { BinOp::And | BinOp::Or => Some(&Ty::Bool), BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => None, _ => expected };
                let lt = self.check_expr(lhs, hint);
                let rt = self.check_expr(rhs, if !matches!(lt, Ty::IntUnknown | Ty::FloatUnknown | Ty::Unknown) { Some(&lt) } else { hint });
                match op {
                    BinOp::And | BinOp::Or => {
                        if lt != Ty::Bool && lt != Ty::Unknown { self.diags.push(Diagnostic::err("VURO3002", lhs.span, "logical operand must be bool", "vuro_spec_v1#types")); }
                        if rt != Ty::Bool && rt != Ty::Unknown { self.diags.push(Diagnostic::err("VURO3002", rhs.span, "logical operand must be bool", "vuro_spec_v1#types")); }
                        Ty::Bool
                    }
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => { let _ = self.unify_numeric(&lt, &rt, expr.span, op.as_str()); Ty::Bool }
                    _ => self.unify_numeric(&lt, &rt, expr.span, op.as_str()),
                }
            }
            ExprKind::Field { base, field } => match self.check_expr(base, None) {
                Ty::Struct(sn) => self.structs.get(&sn).and_then(|s| s.fields.iter().find(|(n, _)| n == field)).map(|(_, t)| t.clone()).unwrap_or_else(|| {
                    self.diags.push(Diagnostic::err("VURO3003", expr.span, format!("unknown field '{field}' on '{sn}'"), "vuro_spec_v1#types")); Ty::Unknown
                }),
                Ty::Unknown => Ty::Unknown,
                o => { self.diags.push(Diagnostic::err("VURO3003", expr.span, format!("no field '{field}' on {}", o.display()), "vuro_spec_v1#types")); Ty::Unknown }
            },
            ExprKind::Index { base, index } => {
                let bt = self.check_expr(base, None);
                let it = self.check_expr(index, Some(&Ty::Scalar(ScalarType::U64)));
                if !it.is_int() && it != Ty::Unknown { self.diags.push(Diagnostic::err("VURO3001", index.span, "index must be integer", "vuro_spec_v1#types")); }
                match bt {
                    Ty::SharedSlice(_) => { self.emit_vuro4101(expr.span, "non-atomic indexing on SharedSlice<T> is forbidden".into(), "Use shared.atomic_load(idx)."); Ty::Unknown }
                    Ty::Slice(t) | Ty::Buffer(t) | Ty::Table(t) => *t,
                    Ty::Unknown => Ty::Unknown,
                    o => { self.diags.push(Diagnostic::err("VURO3001", expr.span, format!("cannot index {}", o.display()), "vuro_spec_v1#types")); Ty::Unknown }
                }
            }
            ExprKind::Call { callee, args } => self.check_call(callee, args, expr.span),
            ExprKind::MethodCall { receiver, method, args } => self.check_method_call(receiver, method, args, expr.span),
            ExprKind::Pipeline { base, stages } => self.check_pipeline(base, stages, expr.span),
        }
    }

    fn check_call(&mut self, callee: &Expr, args: &[CallArg], span: Span) -> Ty {
        let name = match &callee.kind { ExprKind::Ident(n) => n.as_str(), ExprKind::Path(p) => p.last().map(String::as_str).unwrap_or(""), _ => "" };
        if name == "catch_terminate" {
            self.emit_vuro5102(span, "cannot catch ambient !Terminate effect".into(), "Remove catch_terminate.");
            return Ty::Unknown;
        }
        if name == "memory_grow" && !self.active_leases.is_empty() {
            let leased = self.active_leases.last().unwrap().root_name.clone();
            self.emit_vuro4102(span, format!("cannot call memory_grow while '{leased}' is leased"), "Move memory_grow outside lease(...).");
        }
        self.check_call_arg_aliasing(args, span);
        if let Some(ty) = self.try_check_intrinsic(name, args, span) { return ty; }

        let Some(sig) = self.fn_sigs.get(name).cloned() else {
            for a in args { let _ = self.check_expr(&a.expr, None); }
            self.diags.push(Diagnostic::err("VURO3003", span, format!("unknown function '{name}'"), "vuro_spec_v1#functions"));
            return Ty::Unknown;
        };
        if !effect_le(sig.effect, self.cur_fn_effect) {
            if self.cur_fn_effect == Effect::Pure {
                self.emit_vuro5101(span, format!("effect(pure) fn '{}' cannot call effect({:?}) fn '{name}'", self.cur_fn_name, sig.effect), "Raise caller effect or call pure functions only.", &format!("Effect.le {:?} Pure", sig.effect));
            } else {
                self.diags.push(Diagnostic::err("VURO5001", span, format!("effect({:?}) fn '{}' cannot call effect({:?}) '{name}'", self.cur_fn_effect, self.cur_fn_name, sig.effect), "vuro_spec_v1#effects"));
            }
        }
        if args.len() != sig.params.len() {
            self.diags.push(Diagnostic::err("VURO3001", span, format!("'{name}' expects {} args, found {}", sig.params.len(), args.len()), "vuro_spec_v1#functions"));
        }
        for (i, a) in args.iter().enumerate() {
            let exp = sig.params.get(i).map(|(_, _, t)| t);
            if sig.params.get(i).map_or(false, |(_, io, _)| *io) && !a.is_inout {
                self.diags.push(Diagnostic::err("VURO4003", a.span, format!("arg {} to '{name}' requires call-site 'inout'", i + 1), "vuro_spec_v1#functions"));
            }
            let act = self.check_expr(&a.expr, exp);
            if a.is_inout && matches!(act, Ty::SharedSlice(_)) {
                self.emit_vuro4101(a.span, "cannot pass SharedSlice<T> as inout".into(), "Pass SharedSlice<T> by value.");
            }
            if let Some(e) = exp { self.check_assignable(e, &act, a.span, "call argument"); }
        }
        sig.ret
    }

    fn try_check_intrinsic(&mut self, name: &str, args: &[CallArg], span: Span) -> Option<Ty> {
        let cast = match name {
            "to_u8" => Some(ScalarType::U8), "to_i8" => Some(ScalarType::I8), "to_u16" => Some(ScalarType::U16),
            "to_i16" => Some(ScalarType::I16), "to_u32" | "to_u32_wrap" => Some(ScalarType::U32),
            "to_i32" | "to_i32_wrap" => Some(ScalarType::I32), "to_u64" => Some(ScalarType::U64),
            "to_i64" => Some(ScalarType::I64), "to_f16" => Some(ScalarType::F16), "to_f32" => Some(ScalarType::F32),
            "to_f64" => Some(ScalarType::F64), "to_u8_clamp" | "to_u8_clamped" => Some(ScalarType::U8Clamped),
            _ => None,
        };
        if let Some(sc) = cast {
            if args.len() != 1 { self.diags.push(Diagnostic::err("VURO3001", span, format!("'{name}' expects 1 arg"), "vuro_spec_v1#v1_2_scalars")); }
            else {
                let at = self.check_expr(&args[0].expr, None);
                if !at.is_numeric() && at != Ty::Bool && at != Ty::Unknown { self.diags.push(Diagnostic::err("VURO3001", args[0].span, format!("'{name}' requires numeric arg"), "vuro_spec_v1#v1_2_scalars")); }
            }
            return Some(Ty::Scalar(sc));
        }
        match name {
            "div_checked" | "rem_checked" => {
                if args.len() != 2 { self.diags.push(Diagnostic::err("VURO3001", span, format!("'{name}' expects 2 args"), "vuro_spec_v1#v1_2_scalars")); return Some(Ty::Result { ok: Box::new(Ty::Unknown), err: Box::new(Ty::Scalar(ScalarType::I32)) }); }
                let lt = self.check_expr(&args[0].expr, None);
                let rt = self.check_expr(&args[1].expr, if lt != Ty::IntUnknown { Some(&lt) } else { None });
                Some(Ty::Result { ok: Box::new(self.unify_numeric(&lt, &rt, span, name)), err: Box::new(Ty::Scalar(ScalarType::I32)) })
            }
            "shl_masked" | "shr_masked" | "min_pure" | "max_pure" => {
                if args.len() != 2 { self.diags.push(Diagnostic::err("VURO3001", span, format!("'{name}' expects 2 args"), "vuro_spec_v1#v1_2_scalars")); return Some(Ty::Unknown); }
                let lt = self.check_expr(&args[0].expr, None);
                let rt = self.check_expr(&args[1].expr, Some(&lt));
                Some(self.unify_numeric(&lt, &rt, span, name))
            }
            "sqrt_pure" | "abs_pure" => {
                if args.len() != 1 { self.diags.push(Diagnostic::err("VURO3001", span, format!("'{name}' expects 1 arg"), "vuro_spec_v1#v1_2_scalars")); return Some(Ty::Unknown); }
                Some(self.check_expr(&args[0].expr, None))
            }
            _ => None,
        }
    }

    fn check_call_arg_aliasing(&mut self, args: &[CallArg], span: Span) {
        let mut roots: Vec<(&str, bool, Span)> = Vec::new();
        for a in args {
            if let Some(r) = expr_root_ident(&a.expr) {
                if a.is_inout && self.is_leased(r) {
                    self.emit_vuro4102(a.span, format!("cannot pass leased buffer '{r}' as inout inside lease scope"), "Exit lease(...) before mutable call.");
                }
                roots.push((r, a.is_inout, a.span));
            }
        }
        for (i, (r1, io1, sp1)) in roots.iter().enumerate() {
            for (r2, io2, _) in roots.iter().skip(i + 1) {
                if r1 == r2 && (*io1 || *io2) {
                    self.diags.push(Diagnostic::err("VURO4001", span, format!("MVS exclusivity violation: overlapping inout alias on '{r1}'"), "vuro_spec_v1#functions")
                        .with_related(*sp1, "conflicting argument")
                        .with_counterexample(Counterexample {
                            kind: CounterexampleKind::MvsAliasing, violated_contract: "MVS.exclusive_inout".into(),
                            inputs: vec![CounterexampleBinding::new("binding", "Place", *r1)],
                            trace: vec![format!("overlapping access to '{r1}'")], observed: "simultaneous mutable alias".into(),
                        }));
                }
            }
        }
    }

    fn check_method_call(&mut self, receiver: &Expr, method: &str, args: &[CallArg], span: Span) -> Ty {
        if matches!(&receiver.kind, ExprKind::Ident(n) if n == "memory") && method == "grow" {
            for a in args { let _ = self.check_expr(&a.expr, None); }
            if let Some(l) = self.active_leases.last() {
                let rn = l.root_name.clone();
                self.emit_vuro4102(span, format!("cannot call memory.grow() while '{rn}' is leased"), "Move memory.grow() outside lease(...).");
            }
            return Ty::Scalar(ScalarType::I32);
        }
        if let ExprKind::Ident(root) = &receiver.kind {
            if let Some(v) = self.lookup_var(root).cloned() {
                if v.is_signal && method == "set" {
                    if self.cur_fn_effect == Effect::Pure {
                        self.emit_vuro5101(span, format!("effect(pure) fn '{}' cannot mutate signal '{root}'", self.cur_fn_name), "Move signal.set() into effect(io)/effect(async).", "PureFramePreservation");
                    }
                    if let Some(a) = args.first() { let at = self.check_expr(&a.expr, Some(&v.ty)); self.check_assignable(&v.ty, &at, a.span, "signal.set"); }
                    return Ty::Void;
                }
            }
        }
        let rty = self.check_expr(receiver, None);
        if matches!(method, "detach" | "resize" | "grow" | "memory_grow") {
            if let Some(root) = expr_root_ident(receiver) {
                if self.is_leased(root) {
                    self.emit_vuro4102(span, format!("cannot call '{root}.{method}(...)' inside active lease({root})"), "Move detach/resize/grow outside lease(...).");
                }
            }
            for a in args { let _ = self.check_expr(&a.expr, None); }
            return if method == "detach" { Ty::Void } else { Ty::Result { ok: Box::new(Ty::Scalar(ScalarType::U64)), err: Box::new(Ty::Scalar(ScalarType::I32)) } };
        }
        match rty {
            Ty::ExternNamespace(ns) => {
                for a in args { let _ = self.check_expr(&a.expr, None); }
                if self.cur_fn_effect == Effect::Pure {
                    self.emit_vuro5101(span, format!("effect(pure) fn '{}' cannot call host interface '{ns}.{method}'", self.cur_fn_name), "Declare caller as effect(io)/effect(async).", "Effect.le Io Pure");
                }
                Ty::Void
            }
            Ty::SharedSlice(elem) => match method {
                "len" => Ty::Scalar(ScalarType::U64),
                "atomic_load" => {
                    if let Some(a) = args.first() { let _ = self.check_expr(&a.expr, Some(&Ty::Scalar(ScalarType::U64))); }
                    if let Some(a) = args.get(1) { let _ = self.check_expr(&a.expr, Some(&Ty::Scalar(ScalarType::U8))); }
                    *elem
                }
                "atomic_store" => {
                    if let Some(a) = args.first() { let _ = self.check_expr(&a.expr, Some(&Ty::Scalar(ScalarType::U64))); }
                    if let Some(v) = args.get(1) { let vt = self.check_expr(&v.expr, Some(&elem)); self.check_assignable(&elem, &vt, v.span, "atomic_store"); }
                    if let Some(a) = args.get(2) { let _ = self.check_expr(&a.expr, Some(&Ty::Scalar(ScalarType::U8))); }
                    Ty::Void
                }
                "cas" => {
                    if let Some(a) = args.first() { let _ = self.check_expr(&a.expr, Some(&Ty::Scalar(ScalarType::U64))); }
                    for k in [1usize, 2] { if let Some(a) = args.get(k) { let t = self.check_expr(&a.expr, Some(&elem)); self.check_assignable(&elem, &t, a.span, "cas"); } }
                    if let Some(a) = args.get(3) { let _ = self.check_expr(&a.expr, Some(&Ty::Scalar(ScalarType::U8))); }
                    Ty::Bool
                }
                "futex_wait" | "futex_wake" => { for a in args { let _ = self.check_expr(&a.expr, Some(&Ty::Scalar(ScalarType::U64))); } Ty::Scalar(ScalarType::I32) }
                other => {
                    for a in args { let _ = self.check_expr(&a.expr, None); }
                    self.emit_vuro4101(span, format!("method '.{other}' forbidden on SharedSlice<T>"), "Use atomic_load/atomic_store/cas/futex_wait/futex_wake/len.");
                    Ty::Unknown
                }
            },
            Ty::Slice(elem) | Ty::Buffer(elem) => match method {
                "len" => Ty::Scalar(ScalarType::U64),
                "subslice" => {
                    for a in args {
                        let t = self.check_expr(&a.expr, Some(&Ty::Scalar(ScalarType::U64)));
                        if !t.is_int() && t != Ty::Unknown { self.diags.push(Diagnostic::err("VURO3001", a.span, "subslice bounds must be integers", "vuro_spec_v1#v1_2_memory")); }
                    }
                    Ty::Result { ok: Box::new(Ty::Slice(elem)), err: Box::new(Ty::Scalar(ScalarType::I32)) }
                }
                _ => { for a in args { let _ = self.check_expr(&a.expr, None); } Ty::Unknown }
            },
            Ty::Table(elem) => match method {
                "len" => Ty::Scalar(ScalarType::U64),
                "push" => { if let Some(a) = args.first() { let t = self.check_expr(&a.expr, Some(&elem)); self.check_assignable(&elem, &t, a.span, "Table.push"); } Ty::Void }
                "get" => { if let Some(a) = args.first() { let _ = self.check_expr(&a.expr, Some(&Ty::Scalar(ScalarType::U64))); } *elem }
                _ => { for a in args { let _ = self.check_expr(&a.expr, None); } Ty::Unknown }
            },
            Ty::Pool(elem) => match method {
                "alloc" => { if let Some(a) = args.first() { let t = self.check_expr(&a.expr, Some(&elem)); self.check_assignable(&elem, &t, a.span, "Pool.alloc"); } Ty::Handle(elem) }
                "get" => { if let Some(a) = args.first() { let h = Ty::Handle(elem.clone()); let t = self.check_expr(&a.expr, Some(&h)); self.check_assignable(&h, &t, a.span, "Pool.get"); } Ty::Option(elem) }
                "free" => { if let Some(a) = args.first() { let h = Ty::Handle(elem); let t = self.check_expr(&a.expr, Some(&h)); self.check_assignable(&h, &t, a.span, "Pool.free"); } Ty::Bool }
                "len" => Ty::Scalar(ScalarType::U64),
                _ => { for a in args { let _ = self.check_expr(&a.expr, None); } Ty::Unknown }
            },
            _ => { for a in args { let _ = self.check_expr(&a.expr, None); } Ty::Unknown }
        }
    }

    fn check_pipeline(&mut self, base: &Expr, stages: &[PipelineStage], span: Span) -> Ty {
        let mut cur = match self.check_expr(base, None) {
            Ty::Table(t) => *t, Ty::Unknown => Ty::Unknown,
            o => { self.diags.push(Diagnostic::err("VURO3001", span, format!("pipeline requires Table<T>, found {}", o.display()), "vuro_spec_v1#pipelines")); Ty::Unknown }
        };
        let mut out = Ty::Table(Box::new(cur.clone()));
        let saved = self.cur_fn_effect; self.cur_fn_effect = Effect::Pure;
        for st in stages {
            match st {
                PipelineStage::Where { var, pred, span: sp } => {
                    self.scopes.push(HashMap::new()); self.bind_local(var.clone(), cur.clone(), false);
                    let pt = self.check_expr(pred, Some(&Ty::Bool)); self.scopes.pop();
                    if pt != Ty::Bool && pt != Ty::Unknown { self.diags.push(Diagnostic::err("VURO3002", *sp, format!(".where predicate must be bool, found {}", pt.display()), "vuro_spec_v1#pipelines")); }
                }
                PipelineStage::Update { var, body, .. } => { self.with_bound_block(var.clone(), cur.clone(), true, body); out = Ty::Void; }
                PipelineStage::Map { var, expr, .. } => {
                    self.scopes.push(HashMap::new()); self.bind_local(var.clone(), cur.clone(), false);
                    cur = self.check_expr(expr, None); self.scopes.pop();
                    out = Ty::Table(Box::new(cur.clone()));
                }
                PipelineStage::Sum { var, expr, .. } => {
                    self.scopes.push(HashMap::new()); self.bind_local(var.clone(), cur.clone(), false);
                    out = self.check_expr(expr, None); self.scopes.pop();
                }
                PipelineStage::Count { .. } => { out = Ty::Scalar(ScalarType::U64); }
            }
        }
        self.cur_fn_effect = saved;
        out
    }

    fn unify_numeric(&mut self, a: &Ty, b: &Ty, span: Span, op: &str) -> Ty {
        match (a, b) {
            (Ty::Unknown, x) | (x, Ty::Unknown) => x.clone(),
            (Ty::Scalar(s1), Ty::Scalar(s2)) if s1 == s2 => Ty::Scalar(*s1),
            (Ty::Scalar(s1), Ty::Scalar(s2)) => { self.emit_vuro3101(span, *s1, *s2, op); Ty::Scalar(*s1) }
            (Ty::Scalar(s), Ty::IntUnknown) | (Ty::IntUnknown, Ty::Scalar(s)) => {
                if !s.is_int() { self.emit_vuro3101_msg(span, &format!("cannot implicitly coerce integer to {}", s.as_str()), s.as_str()); }
                Ty::Scalar(*s)
            }
            (Ty::Scalar(s), Ty::FloatUnknown) | (Ty::FloatUnknown, Ty::Scalar(s)) => {
                if !s.is_float() { self.emit_vuro3101_msg(span, &format!("cannot implicitly coerce float to {}", s.as_str()), s.as_str()); }
                Ty::Scalar(*s)
            }
            (Ty::IntUnknown, Ty::IntUnknown) => Ty::IntUnknown,
            (Ty::FloatUnknown, Ty::FloatUnknown) => Ty::FloatUnknown,
            (x, y) if x == y => x.clone(),
            _ => { self.diags.push(Diagnostic::err("VURO3001", span, format!("type mismatch in '{op}': {} vs {}", a.display(), b.display()), "vuro_spec_v1#types")); a.clone() }
        }
    }

    fn check_assignable(&mut self, expected: &Ty, actual: &Ty, span: Span, ctx: &str) {
        if *expected == Ty::Unknown || *actual == Ty::Unknown { return; }
        match (expected, actual) {
            (Ty::Scalar(e), Ty::Scalar(a)) if e == a => {}
            (Ty::Scalar(e), Ty::Scalar(a)) => self.emit_vuro3101(span, *a, *e, ctx),
            (Ty::Scalar(e), Ty::IntUnknown) if e.is_int() => {}
            (Ty::Scalar(e), Ty::FloatUnknown) if e.is_float() => {}
            (Ty::Scalar(e), Ty::IntUnknown) => self.emit_vuro3101_msg(span, &format!("cannot coerce int literal to {} in {ctx}", e.as_str()), e.as_str()),
            (Ty::Scalar(e), Ty::FloatUnknown) => self.emit_vuro3101_msg(span, &format!("cannot coerce float literal to {} in {ctx}", e.as_str()), e.as_str()),
            (Ty::Option(e), Ty::Option(a)) | (Ty::Slice(e), Ty::Slice(a)) | (Ty::SharedSlice(e), Ty::SharedSlice(a))
            | (Ty::Buffer(e), Ty::Buffer(a)) | (Ty::Table(e), Ty::Table(a)) | (Ty::Pool(e), Ty::Pool(a))
            | (Ty::Handle(e), Ty::Handle(a)) => self.check_assignable(e, a, span, ctx),
            (Ty::Result { ok: eo, err: ee }, Ty::Result { ok: ao, err: ae }) => { self.check_assignable(eo, ao, span, ctx); self.check_assignable(ee, ae, span, ctx); }
            (e, a) if e == a => {}
            (e, a) => self.diags.push(Diagnostic::err("VURO3001", span, format!("type mismatch in {ctx}: expected {}, found {}", e.display(), a.display()), "vuro_spec_v1#types")),
        }
    }

    fn is_leased(&self, root: &str) -> bool { self.active_leases.iter().any(|l| l.root_name == root) }

    fn emit_vuro3101(&mut self, span: Span, from: ScalarType, to: ScalarType, ctx: &str) {
        self.emit_vuro3101_msg(span, &format!("zero implicit scalar coercion in {ctx}: '{}' -> '{}'", from.as_str(), to.as_str()), to.as_str());
    }

    fn emit_vuro3101_msg(&mut self, span: Span, msg: &str, target: &str) {
        self.diags.push(Diagnostic::err("VURO3101", span, msg, "vuro_spec_v1#v1_2_scalars")
            .with_fix(FixHint::note(format!("Use explicit conversion `to_{target}(expr)`."), Confidence::MachineApplicable, Some(&format!("let v: {target} = to_{target}(x);"))))
            .with_counterexample(Counterexample {
                kind: CounterexampleKind::Precondition, violated_contract: "ScalarWidth.zero_implicit_coercion".into(),
                inputs: vec![CounterexampleBinding::new("target_width", "ScalarType", target)],
                trace: vec![msg.into()], observed: "implicit numeric width coercion rejected".into(),
            }));
    }

    fn emit_vuro4101(&mut self, span: Span, msg: String, fix: &str) {
        self.diags.push(Diagnostic::err("VURO4101", span, msg.clone(), "vuro_spec_v1#v1_2_memory")
            .with_fix(FixHint::note(fix, Confidence::MachineApplicable, Some("let v: u32 = shared.atomic_load(0u64);")))
            .with_counterexample(Counterexample {
                kind: CounterexampleKind::MvsAliasing, violated_contract: "SharedSlice.atomic_only".into(),
                inputs: vec![CounterexampleBinding::new("access", "MemoryOp", "non_atomic_mut_alias")],
                trace: vec![msg], observed: "SharedSlice forbids non-atomic indexing or inout aliasing".into(),
            }));
    }

    fn emit_vuro4102(&mut self, span: Span, msg: String, fix: &str) {
        let mut d = Diagnostic::err("VURO4102", span, msg.clone(), "vuro_spec_v1#v1_2_memory")
            .with_fix(FixHint::note(fix, Confidence::MachineApplicable, Some("lease(buf) |view| { let n: u64 = view.len(); }\nbuf.detach();")))
            .with_counterexample(Counterexample {
                kind: CounterexampleKind::MvsAliasing, violated_contract: "ExternalBufferLease.pinned".into(),
                inputs: vec![CounterexampleBinding::new("state", "BufferState", "Pinned")],
                trace: vec![msg], observed: "detach/resize/grow attempted inside active lexical lease".into(),
            });
        if let Some(l) = self.active_leases.last() { d = d.with_related(l.span, "active lexical lease acquired here"); }
        self.diags.push(d);
    }

    fn emit_vuro5101(&mut self, span: Span, msg: String, fix: &str, contract: &str) {
        self.diags.push(Diagnostic::err("VURO5101", span, msg.clone(), "vuro_spec_v1#v1_2_boundaries")
            .with_fix(FixHint::note(fix, Confidence::MaybeIncorrect, None))
            .with_counterexample(Counterexample {
                kind: CounterexampleKind::EffectViolation, violated_contract: contract.into(),
                inputs: vec![CounterexampleBinding::new("function", "Fn", self.cur_fn_name.clone())],
                trace: vec![msg], observed: "purity or @shader workgroup invariant violated".into(),
            }));
    }

    fn emit_vuro5102(&mut self, span: Span, msg: String, fix: &str) {
        self.diags.push(Diagnostic::err("VURO5102", span, msg.clone(), "vuro_spec_v1#v1_2_result")
            .with_fix(FixHint::note(fix, Confidence::MaybeIncorrect, Some("fn run() -> Result<i32, i32> effect(pure) { return ok(step()?); }")))
            .with_counterexample(Counterexample {
                kind: CounterexampleKind::EffectViolation, violated_contract: "Result.try_and_uncatchable_terminate".into(),
                inputs: vec![CounterexampleBinding::new("ret_type", "Type", self.cur_fn_ret.display())],
                trace: vec![msg], observed: "invalid '?' propagation or forbidden !Terminate catch".into(),
            }));
    }
}

fn effect_le(callee: Effect, caller: Effect) -> bool {
    let r = |e| match e { Effect::Pure => 0u8, Effect::Io => 1, Effect::Async => 2 };
    r(callee) <= r(caller)
}

fn expr_root_ident(expr: &Expr) -> Option<&str> {
    match &expr.kind {
        ExprKind::Ident(n) => Some(n.as_str()),
        ExprKind::Field { base, .. } | ExprKind::Index { base, .. } => expr_root_ident(base),
        _ => None,
    }
}

fn collect_expr_idents(expr: &Expr, out: &mut Vec<String>) {
    match &expr.kind {
        ExprKind::Ident(n) => out.push(n.clone()),
        ExprKind::Unary { operand, .. } | ExprKind::SomeExpr(operand)
        | ExprKind::OkExpr(operand) | ExprKind::ErrExpr(operand) | ExprKind::Try(operand) => collect_expr_idents(operand, out),
        ExprKind::Binary { lhs, rhs, .. } => { collect_expr_idents(lhs, out); collect_expr_idents(rhs, out); }
        ExprKind::Field { base, .. } | ExprKind::Pipeline { base, .. } => collect_expr_idents(base, out),
        ExprKind::Index { base, index } => { collect_expr_idents(base, out); collect_expr_idents(index, out); }
        ExprKind::Call { callee, args } => { collect_expr_idents(callee, out); for a in args { collect_expr_idents(&a.expr, out); } }
        ExprKind::MethodCall { receiver, args, .. } => { collect_expr_idents(receiver, out); for a in args { collect_expr_idents(&a.expr, out); } }
        ExprKind::StructLit { fields, .. } => { for (_, e) in fields { collect_expr_idents(e, out); } }
        _ => {}
    }
}
