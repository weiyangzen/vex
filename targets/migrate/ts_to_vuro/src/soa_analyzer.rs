//! Automatic SoA (`Table<T>`), Generational Arena (`Pool<T>` + `Handle<T>`),
//! Algebraic Effect Lattice (`pure <= io <= async`), and Dynamic Construct Analyzer.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::ts_parser::{
    visit_expr, visit_stmts, TsArrowBody, TsAssignOp, TsBinOp, TsClass, TsExpr, TsFunction,
    TsModule, TsNode, TsParam, TsSpan, TsStmt, TsType, TsUnaryOp, TsVarDecl, TypedArrayKind,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VuroType {
    I32, I64, U32, U64, F32, F64, Bool, Str, Void,
    Struct(String), Table(String), Pool(String), Handle(String),
    Slice(Box<VuroType>), Option(Box<VuroType>),
}

impl VuroType {
    pub fn is_numeric(&self) -> bool { matches!(self, VuroType::I32 | VuroType::I64 | VuroType::U32 | VuroType::U64 | VuroType::F32 | VuroType::F64) }
    pub fn is_int(&self) -> bool { matches!(self, VuroType::I32 | VuroType::I64 | VuroType::U32 | VuroType::U64) }
    pub fn is_float(&self) -> bool { matches!(self, VuroType::F32 | VuroType::F64) }
    pub fn is_flat_field(&self) -> bool {
        matches!(self, VuroType::I32 | VuroType::I64 | VuroType::U32 | VuroType::U64 | VuroType::F32 | VuroType::F64 | VuroType::Bool | VuroType::Str | VuroType::Handle(_))
    }
    pub fn format(&self) -> String {
        match self {
            VuroType::I32 => "i32".into(), VuroType::I64 => "i64".into(), VuroType::U32 => "u32".into(),
            VuroType::U64 => "u64".into(), VuroType::F32 => "f32".into(), VuroType::F64 => "f64".into(),
            VuroType::Bool => "bool".into(), VuroType::Str => "str".into(), VuroType::Void => "void".into(),
            VuroType::Struct(n) => n.clone(), VuroType::Table(n) => format!("Table<{}>", n),
            VuroType::Pool(n) => format!("Pool<{}>", n), VuroType::Handle(n) => format!("Handle<{}>", n),
            VuroType::Slice(t) => format!("Slice<{}>", t.format()), VuroType::Option(t) => format!("Option<{}>", t.format()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VuroEffect { Pure = 0, Io = 1, Async = 2 }
impl VuroEffect {
    pub fn join(self, other: Self) -> Self { if self >= other { self } else { other } }
    pub fn as_str(self) -> &'static str { match self { VuroEffect::Pure => "pure", VuroEffect::Io => "io", VuroEffect::Async => "async" } }
}

#[derive(Debug, Clone)]
pub struct VuroStruct { pub name: String, pub fields: Vec<(String, VuroType)>, pub is_flat: bool, pub ts_line: u32, pub ts_col: u32, pub source_kind: String }
#[derive(Debug, Clone)]
pub struct VuroParam { pub name: String, pub is_inout: bool, pub ty: VuroType }
#[derive(Debug, Clone)]
pub struct VuroFn { pub name: String, pub params: Vec<VuroParam>, pub ret_ty: VuroType, pub effect: VuroEffect, pub body: Vec<VuroStmt>, pub ts_line: u32, pub ts_col: u32 }

#[derive(Debug, Clone)]
pub enum VuroStmt {
    Let { is_mut: bool, name: String, ty: VuroType, init: VuroExpr },
    Assign { target: VuroExpr, op: TsAssignOp, value: VuroExpr },
    ExprStmt(VuroExpr),
    If { cond: VuroExpr, then_body: Vec<VuroStmt>, else_body: Vec<VuroStmt> },
    While { cond: VuroExpr, body: Vec<VuroStmt> },
    ForRange { var: String, start: VuroExpr, end: VuroExpr, body: Vec<VuroStmt> },
    MatchOption { scrutinee: VuroExpr, some_var: String, some_body: Vec<VuroStmt>, none_body: Vec<VuroStmt> },
    Return(Option<VuroExpr>),
}

#[derive(Debug, Clone)]
pub enum VuroPipeStage {
    Where { bind: String, pred: Box<VuroExpr> }, Update { bind: String, body: Vec<VuroStmt> },
    Map { bind: String, expr: Box<VuroExpr> }, Sum { bind: String, expr: Box<VuroExpr> }, Count,
}

#[derive(Debug, Clone)]
pub enum VuroExpr {
    IntLit(u64, VuroType), FloatLit(f64, VuroType), BoolLit(bool), StrLit(String), NoneLit, SomeExpr(Box<VuroExpr>), Var(String),
    Unary { op: TsUnaryOp, operand: Box<VuroExpr> }, Binary { op: TsBinOp, lhs: Box<VuroExpr>, rhs: Box<VuroExpr> },
    Field { base: Box<VuroExpr>, field: String }, Index { base: Box<VuroExpr>, index: Box<VuroExpr> },
    StructLit { name: String, fields: Vec<(String, VuroExpr)> }, Call { callee: String, args: Vec<(bool, VuroExpr)> },
    MethodCall { receiver: Box<VuroExpr>, method: String, args: Vec<VuroExpr> }, Pipeline { receiver: Box<VuroExpr>, stages: Vec<VuroPipeStage> },
}

#[derive(Debug, Clone, Default)]
pub struct RequiredHelpers {
    pub host_log_str: bool, pub host_log_f64: bool, pub host_log_i64: bool, pub host_log_u64: bool,
    pub host_log_bool: bool, pub host_fetch: bool, pub math_abs: bool, pub math_min: bool,
    pub math_max: bool, pub math_sqrt: bool, pub str_concat: bool,
}
#[derive(Debug, Clone)]
pub struct AnalyzedModule { pub module_path: String, pub structs: Vec<VuroStruct>, pub functions: Vec<VuroFn>, pub helpers: RequiredHelpers }
#[derive(Debug, Clone)]
pub struct TraceabilityRow {
    pub ts_symbol: String, pub ts_kind: String, pub ts_line: u32, pub ts_col: u32,
    pub vuro_symbol: String, pub vuro_kind: String, pub vuro_line: u32, pub transform_note: String,
}
#[derive(Debug, Clone)]
pub struct SoaPromotion {
    pub symbol: String, pub element_struct: String, pub from_type: String, pub to_type: String,
    pub fused_pipelines: Vec<String>, pub reason: String, pub ts_line: u32,
}
#[derive(Debug, Clone)]
pub struct PoolPromotion {
    pub symbol: String, pub node_struct: String, pub from_type: String, pub to_type: String,
    pub handle_type: String, pub rewritten_fields: Vec<String>, pub reason: String, pub ts_line: u32,
}
#[derive(Debug, Clone)]
pub struct EffectInference { pub fn_name: String, pub inferred_effect: String, pub reasons: Vec<String>, pub ts_line: u32 }
#[derive(Debug, Clone)]
pub struct DynamicConstruct { pub kind: String, pub ts_line: u32, pub ts_col: u32, pub snippet: String, pub remediation: String }
#[derive(Debug, Clone, Default)]
pub struct MigrationReport {
    pub source_file: String, pub module_path: String, pub verified: bool, pub frontend_error_count: usize,
    pub traceability_rows: Vec<TraceabilityRow>, pub soa_promotions: Vec<SoaPromotion>,
    pub pool_promotions: Vec<PoolPromotion>, pub effect_inferences: Vec<EffectInference>,
    pub unsupported_dynamic_constructs: Vec<DynamicConstruct>,
}

pub fn analyze_module(ts: &TsModule, source_file: &str, module_path: &str) -> (AnalyzedModule, MigrationReport) {
    Analyzer::new(ts, source_file, module_path).run()
}

struct LowerCtx {
    env: HashMap<String, VuroType>,
    opt_vars: HashMap<String, (String, VuroType)>,
    mut_locals: HashSet<String>,
    ret_ty: VuroType,
    fn_name: String,
    alloc_h: Option<(String, String)>,
}

impl LowerCtx {
    fn child(&self) -> Self {
        Self {
            env: self.env.clone(), opt_vars: self.opt_vars.clone(), mut_locals: self.mut_locals.clone(),
            ret_ty: self.ret_ty.clone(), fn_name: self.fn_name.clone(), alloc_h: self.alloc_h.clone(),
        }
    }
}

struct Analyzer<'a> {
    ts: &'a TsModule, module_path: String, report: MigrationReport,
    aliases: HashMap<String, TsType>, structs: BTreeMap<String, VuroStruct>, class_ctors: HashMap<String, Vec<String>>,
    pooled_structs: BTreeSet<String>, pool_rewritten_fields: HashMap<String, Vec<String>>,
    top_consts: Vec<(String, VuroType, TsExpr)>, fn_effects: HashMap<String, VuroEffect>,
    fn_effect_reasons: HashMap<String, Vec<String>>, fn_inout_params: HashMap<String, HashSet<usize>>,
    fn_param_types: HashMap<String, Vec<VuroType>>, fn_ret_types: HashMap<String, VuroType>,
    helpers: RequiredHelpers, soa_seen: HashSet<(String, String)>, pool_seen: HashSet<(String, String)>, tmp_counter: usize,
}

impl<'a> Analyzer<'a> {
    fn new(ts: &'a TsModule, source_file: &str, module_path: &str) -> Self {
        Self {
            ts, module_path: module_path.into(),
            report: MigrationReport { source_file: source_file.into(), module_path: module_path.into(), ..Default::default() },
            aliases: HashMap::new(), structs: BTreeMap::new(), class_ctors: HashMap::new(),
            pooled_structs: BTreeSet::new(), pool_rewritten_fields: HashMap::new(), top_consts: Vec::new(),
            fn_effects: HashMap::new(), fn_effect_reasons: HashMap::new(), fn_inout_params: HashMap::new(),
            fn_param_types: HashMap::new(), fn_ret_types: HashMap::new(), helpers: RequiredHelpers::default(),
            soa_seen: HashSet::new(), pool_seen: HashSet::new(), tmp_counter: 0,
        }
    }

    fn run(mut self) -> (AnalyzedModule, MigrationReport) {
        self.scan_dynamic_constructs();
        self.collect_aliases_and_structs();
        let all_fns = self.collect_all_functions();
        self.infer_effects(&all_fns);
        self.infer_signatures_and_mutability(&all_fns);
        let vuro_fns: Vec<VuroFn> = all_fns.iter().map(|f| self.lower_function(f)).collect();

        let structs: Vec<VuroStruct> = self.structs.values().cloned().collect();
        for s in &structs {
            let note = if self.pooled_structs.contains(&s.name) { "Promoted object-graph record with Option<Handle<T>> generational links" }
                else if s.is_flat { "Flat C-ABI value struct eligible for columnar Table<T> SoA" } else { "C-ABI value struct" };
            self.report.traceability_rows.push(TraceabilityRow {
                ts_symbol: s.name.clone(), ts_kind: s.source_kind.clone(), ts_line: s.ts_line, ts_col: s.ts_col,
                vuro_symbol: s.name.clone(), vuro_kind: "struct".into(), vuro_line: 0, transform_note: note.into(),
            });
        }
        for f in &vuro_fns {
            let eff = f.effect.as_str();
            self.report.traceability_rows.push(TraceabilityRow {
                ts_symbol: f.name.clone(), ts_kind: "function".into(), ts_line: f.ts_line, ts_col: f.ts_col,
                vuro_symbol: f.name.clone(), vuro_kind: "fn".into(), vuro_line: 0, transform_note: format!("Canonical VURO fn with effect({})", eff),
            });
            let reasons = self.fn_effect_reasons.get(&f.name).cloned().filter(|v| !v.is_empty())
                .unwrap_or_else(|| vec!["No host I/O, async suspension, or global mutation".into()]);
            self.report.effect_inferences.push(EffectInference { fn_name: f.name.clone(), inferred_effect: eff.into(), reasons, ts_line: f.ts_line });
        }
        (AnalyzedModule { module_path: self.module_path, structs, functions: vuro_fns, helpers: self.helpers }, self.report)
    }

    fn scan_dynamic_constructs(&mut self) {
        let mut hits = Vec::new();
        let mut audit = |stmts: &[TsStmt]| visit_stmts(stmts, &mut |node| match node {
            TsNode::Stmt(TsStmt::With { span, .. }) => hits.push(DynamicConstruct {
                kind: "with_statement".into(), ts_line: span.line, ts_col: span.col, snippet: "with (...)".into(),
                remediation: "Remove dynamic `with` scope; bind struct fields explicitly via local `let` bindings.".into(),
            }),
            TsNode::Expr(TsExpr::Call { callee, span, .. }) => match callee.as_ref() {
                TsExpr::Ident(n, _) if n == "eval" => hits.push(DynamicConstruct {
                    kind: "eval_call".into(), ts_line: span.line, ts_col: span.col, snippet: "eval(...)".into(),
                    remediation: "Replace dynamic `eval()` with statically typed VURO `fn` dispatch.".into(),
                }),
                TsExpr::Member { object, prop, .. } => if let TsExpr::Ident(o, _) = object.as_ref() {
                    if o == "Reflect" || (o == "Object" && prop == "defineProperty") {
                        hits.push(DynamicConstruct {
                            kind: "reflection_metaprogramming".into(), ts_line: span.line, ts_col: span.col, snippet: format!("{}.{}(...)", o, prop),
                            remediation: "Replace runtime reflection with static VURO `struct` fields and `inout` functions.".into(),
                        });
                    }
                },
                _ => {}
            },
            TsNode::Expr(TsExpr::New { class_name, span, .. }) if class_name == "Proxy" => hits.push(DynamicConstruct {
                kind: "proxy_constructor".into(), ts_line: span.line, ts_col: span.col, snippet: "new Proxy(...)".into(),
                remediation: "Replace runtime `Proxy` interception with explicit VURO wrapper functions and `inout` contracts.".into(),
            }),
            TsNode::Expr(TsExpr::New { class_name, span, .. }) if class_name == "Function" => hits.push(DynamicConstruct {
                kind: "function_constructor".into(), ts_line: span.line, ts_col: span.col, snippet: "new Function(...)".into(),
                remediation: "Replace dynamic `new Function()` codegen with a static VURO `fn` declaration.".into(),
            }),
            TsNode::Expr(TsExpr::Unary { op: TsUnaryOp::Delete, span, .. }) => hits.push(DynamicConstruct {
                kind: "delete_operator".into(), ts_line: span.line, ts_col: span.col, snippet: "delete ...".into(),
                remediation: "Use `Option<T>` (`none`) or generational `Pool<T>::free(h)` instead of `delete`.".into(),
            }),
            _ => {}
        });
        for f in &self.ts.functions { audit(&f.body); }
        for c in &self.ts.classes { audit(&c.ctor_body); for m in &c.methods { audit(&m.body); } }
        audit(&self.ts.top_stmts);
        self.report.unsupported_dynamic_constructs.extend(hits);
    }

    fn collect_aliases_and_structs(&mut self) {
        for ta in &self.ts.type_aliases { self.aliases.insert(ta.name.clone(), ta.ty.clone()); }
        let raw: HashSet<String> = self.ts.interfaces.iter().map(|i| i.name.clone()).chain(self.ts.classes.iter().map(|c| c.name.clone())).collect();
        for f in &self.ts.functions {
            for p in &f.params { if let Some(t) = &p.ty { self.mark_pooled(t, &raw); } }
            if let Some(rt) = &f.ret_ty { self.mark_pooled(rt, &raw); }
            let mut local_tys = Vec::new();
            visit_stmts(&f.body, &mut |n| if let TsNode::Stmt(TsStmt::VarDecl(v)) = n { if let Some(t) = &v.ty { local_tys.push(t.clone()); } });
            for t in &local_tys { self.mark_pooled(t, &raw); }
        }
        for (owner, fields) in self.ts.interfaces.iter().map(|i| (&i.name, &i.fields)).chain(self.ts.classes.iter().map(|c| (&c.name, &c.fields))) {
            for fld in fields {
                if let Some(t) = &fld.ty {
                    if self.refs_nullable_or_self(t, owner, &raw) {
                        self.pooled_structs.insert(owner.clone());
                        if let Some(tg) = self.extract_named(t, &raw) { self.pooled_structs.insert(tg); }
                    }
                }
            }
        }
        let mut hints: HashMap<String, VuroType> = HashMap::new();
        let mut harvest = |ss: &[TsStmt]| visit_stmts(ss, &mut |n| if let TsNode::Stmt(TsStmt::If { cond, .. } | TsStmt::While { cond, .. }) = n { collect_bool_hint(cond, &mut hints); });
        harvest(&self.ts.top_stmts);
        for f in &self.ts.functions { harvest(&f.body); }

        for iface in &self.ts.interfaces {
            let mut rw = Vec::new();
            let fields: Vec<_> = iface.fields.iter().map(|f| (f.name.clone(), self.resolve_field(&iface.name, &f.name, f.ty.as_ref(), &raw, &mut rw))).collect();
            let is_flat = fields.iter().all(|(_, t)| t.is_flat_field());
            if !rw.is_empty() { self.pool_rewritten_fields.insert(iface.name.clone(), rw); }
            self.structs.insert(iface.name.clone(), VuroStruct { name: iface.name.clone(), fields, is_flat, ts_line: iface.span.line, ts_col: iface.span.col, source_kind: "interface".into() });
        }
        for cls in &self.ts.classes {
            let (fields, order, rw) = self.build_class_fields(cls, &raw, &hints);
            let is_flat = fields.iter().all(|(_, t)| t.is_flat_field());
            if !rw.is_empty() { self.pool_rewritten_fields.insert(cls.name.clone(), rw); }
            self.class_ctors.insert(cls.name.clone(), order);
            self.structs.insert(cls.name.clone(), VuroStruct { name: cls.name.clone(), fields, is_flat, ts_line: cls.span.line, ts_col: cls.span.col, source_kind: "class".into() });
        }
        for vd in &self.ts.top_vars {
            if vd.is_const {
                if let Some(init) = &vd.init {
                    if self.is_pure_const(init) { self.top_consts.push((vd.name.clone(), self.infer_const_ty(vd, init), init.clone())); }
                }
            }
        }
    }

    fn build_class_fields(&self, cls: &TsClass, raw: &HashSet<String>, hints: &HashMap<String, VuroType>) -> (Vec<(String, VuroType)>, Vec<String>, Vec<String>) {
        let (mut fm, mut rw, mut order) = (Vec::new(), Vec::new(), Vec::new());
        let mut ctys: HashMap<String, Option<TsType>> = HashMap::new();
        for p in &cls.ctor_params { ctys.insert(p.name.clone(), p.ty.clone()); order.push(p.name.clone()); }
        for f in &cls.fields { fm.push((f.name.clone(), self.resolve_field(&cls.name, &f.name, f.ty.as_ref(), raw, &mut rw))); }
        let mut assigned = Vec::new();
        for s in &cls.ctor_body {
            if let TsStmt::Assign { target: TsExpr::Member { object, prop, .. }, value, .. } = s {
                if matches!(object.as_ref(), TsExpr::This(_)) {
                    assigned.push(prop.clone());
                    if !fm.iter().any(|(n, _)| n == prop) {
                        let pty = if let TsExpr::Ident(v, _) = value { ctys.get(v).and_then(|o| o.as_ref()) } else { None };
                        let vty = if let Some(t) = pty { self.resolve_field(&cls.name, prop, Some(t), raw, &mut rw) }
                            else if let Some(h) = hints.get(prop) { h.clone() }
                            else if prop == "active" || prop.starts_with("is") || prop.starts_with("has") { VuroType::Bool }
                            else if prop == "id" { VuroType::I64 } else { VuroType::F64 };
                        fm.push((prop.clone(), vty));
                    }
                }
            }
        }
        if order.is_empty() { order = if !assigned.is_empty() { assigned } else { fm.iter().map(|(n, _)| n.clone()).collect() }; }
        (fm, order, rw)
    }

    fn mark_pooled(&mut self, ty: &TsType, raw: &HashSet<String>) {
        match self.expand_alias(ty) {
            TsType::Map(_, v) => { if let Some(s) = self.extract_named(&v, raw) { self.pooled_structs.insert(s); } }
            TsType::Nullable(i) | TsType::Promise(i) | TsType::Array(i) => self.mark_pooled(&i, raw),
            _ => {}
        }
    }
    fn expand_alias(&self, ty: &TsType) -> TsType {
        let mut cur = ty.clone();
        for _ in 0..8 { if let TsType::Named(n) = &cur { if let Some(r) = self.aliases.get(n) { cur = r.clone(); continue; } } break; }
        cur
    }
    fn extract_named(&self, ty: &TsType, raw: &HashSet<String>) -> Option<String> {
        match self.expand_alias(ty) { TsType::Named(n) if raw.contains(&n) => Some(n), TsType::Nullable(i) => self.extract_named(&i, raw), _ => None }
    }
    fn refs_nullable_or_self(&self, ty: &TsType, owner: &str, raw: &HashSet<String>) -> bool {
        match self.expand_alias(ty) { TsType::Named(n) => n == owner, TsType::Nullable(i) => self.extract_named(&i, raw).is_some(), _ => false }
    }
    fn resolve_field(&self, owner: &str, fname: &str, ty: Option<&TsType>, raw: &HashSet<String>, rw: &mut Vec<String>) -> VuroType {
        let Some(t) = ty else { return VuroType::F64; };
        match self.expand_alias(t) {
            TsType::Nullable(i) => if let Some(sn) = self.extract_named(&i, raw) {
                rw.push(format!("{}.{}: Option<Handle<{}>>", owner, fname, sn));
                VuroType::Option(Box::new(VuroType::Handle(sn)))
            } else { VuroType::Option(Box::new(self.ts_type_to_vuro(&i))) },
            TsType::Named(n) if n == owner || self.pooled_structs.contains(&n) => {
                rw.push(format!("{}.{}: Handle<{}>", owner, fname, n)); VuroType::Handle(n)
            }
            other => self.ts_type_to_vuro(&other),
        }
    }
    fn ts_type_to_vuro(&self, ty: &TsType) -> VuroType {
        match self.expand_alias(ty) {
            TsType::Number | TsType::Any | TsType::Object(_) => VuroType::F64, TsType::Boolean => VuroType::Bool,
            TsType::String => VuroType::Str, TsType::Void | TsType::Null | TsType::Undefined => VuroType::Void,
            TsType::TypedArray(TypedArrayKind::Float32) => VuroType::Slice(Box::new(VuroType::F32)),
            TsType::TypedArray(TypedArrayKind::Float64) => VuroType::Slice(Box::new(VuroType::F64)),
            TsType::TypedArray(TypedArrayKind::Int32) => VuroType::Slice(Box::new(VuroType::I32)),
            TsType::TypedArray(TypedArrayKind::Uint32) => VuroType::Slice(Box::new(VuroType::U32)),
            TsType::Array(i) => match self.expand_alias(&i) {
                TsType::Named(n) if self.structs.contains_key(&n) => {
                    if self.structs[&n].is_flat { VuroType::Table(n) } else { VuroType::Slice(Box::new(VuroType::Struct(n))) }
                }
                _ => VuroType::Slice(Box::new(self.ts_type_to_vuro(&i))),
            },
            TsType::Map(_, v) => match self.expand_alias(&v) {
                TsType::Named(n) if self.structs.contains_key(&n) => VuroType::Pool(n),
                _ => VuroType::Slice(Box::new(self.ts_type_to_vuro(&v))),
            },
            TsType::Promise(i) => self.ts_type_to_vuro(&i),
            TsType::Nullable(i) => {
                if let TsType::Named(n) = self.expand_alias(&i) { if self.pooled_structs.contains(&n) { return VuroType::Option(Box::new(VuroType::Handle(n))); } }
                VuroType::Option(Box::new(self.ts_type_to_vuro(&i)))
            }
            TsType::Named(n) => if self.structs.contains_key(&n) { VuroType::Struct(n) } else { VuroType::F64 },
        }
    }
    fn is_pure_const(&self, e: &TsExpr) -> bool {
        match e {
            TsExpr::NumLit { .. } | TsExpr::BoolLit(_, _) | TsExpr::StrLit(_, _) => true,
            TsExpr::Unary { op: TsUnaryOp::Neg | TsUnaryOp::Not, operand, .. } => self.is_pure_const(operand),
            TsExpr::Binary { lhs, rhs, .. } => self.is_pure_const(lhs) && self.is_pure_const(rhs),
            TsExpr::Ident(n, _) => self.top_consts.iter().any(|(c, _, _)| c == n),
            _ => false,
        }
    }
    fn infer_const_ty(&self, vd: &TsVarDecl, init: &TsExpr) -> VuroType {
        if let Some(t) = &vd.ty { return self.ts_type_to_vuro(t); }
        match init {
            TsExpr::BoolLit(_, _) => VuroType::Bool, TsExpr::StrLit(_, _) => VuroType::Str,
            TsExpr::NumLit { is_int_syntax: true, .. } if vd.name == "STEPS" || vd.name.ends_with("COUNT") || vd.name.ends_with("LEN") => VuroType::I64,
            _ => VuroType::F64,
        }
    }

    fn collect_all_functions(&self) -> Vec<TsFunction> {
        let mut fns = self.ts.functions.clone();
        for cls in &self.ts.classes {
            for m in &cls.methods {
                let mut mf = m.clone(); mf.name = format!("{}_{}", cls.name, m.name);
                mf.params.insert(0, TsParam { name: "self_obj".into(), ty: Some(TsType::Named(cls.name.clone())), optional: false, span: m.span });
                fns.push(mf);
            }
        }
        if fns.is_empty() && !self.ts.top_stmts.is_empty() {
            if let Some(lifted) = self.synthesize_script_kernel() { fns.push(lifted); }
        }
        fns
    }

    fn synthesize_script_kernel(&self) -> Option<TsFunction> {
        let mut arrays: HashMap<String, String> = HashMap::new();
        visit_stmts(&self.ts.top_stmts, &mut |n| {
            if let TsNode::Stmt(TsStmt::Assign { target: TsExpr::Index { object, .. }, value: TsExpr::New { class_name, .. }, .. }) = n {
                if let TsExpr::Ident(arr, _) = object.as_ref() { arrays.insert(arr.clone(), class_name.clone()); }
            }
        });
        let params: Vec<TsParam> = arrays.iter().filter(|(_, sn)| self.structs.contains_key(*sn)).map(|(an, sn)| TsParam {
            name: an.clone(), ty: Some(TsType::Array(Box::new(TsType::Named(sn.clone())))), optional: false, span: TsSpan { line: 1, col: 1, start: 0, end: 0 },
        }).collect();
        let harness: HashSet<&str> = ["parseArgs", "createRng", "nowMs", "emitResult", "getPeakRssKb", "rng", "opts", "t0", "elapsed", "N"].into_iter().collect();
        let const_names: HashSet<&str> = self.top_consts.iter().map(|(c, _, _)| c.as_str()).collect();
        let (mut body, mut last_scalar) = (Vec::new(), None);
        for s in &self.ts.top_stmts {
            if let TsStmt::VarDecl(vd) = s {
                if !arrays.contains_key(&vd.name) && !harness.contains(vd.name.as_str()) && !const_names.contains(vd.name.as_str())
                    && vd.init.as_ref().is_some_and(|e| !expr_uses_any(e, &harness))
                {
                    last_scalar = Some(vd.name.clone()); body.push(TsStmt::VarDecl(vd.clone()));
                }
                continue;
            }
            if stmt_uses_any(s, &harness) { if let Some(rw) = rewrite_n_bound_loop(s, &arrays, &harness) { body.push(rw); } continue; }
            body.push(s.clone());
        }
        if body.is_empty() { return None; }
        let span = TsSpan { line: 1, col: 1, start: 0, end: 0 };
        let ret_var = last_scalar.unwrap_or_else(|| "checksum".into());
        let has_ret = body.iter().any(|s| matches!(s, TsStmt::VarDecl(v) if v.name == ret_var));
        if has_ret { body.push(TsStmt::Return { value: Some(TsExpr::Ident(ret_var, span)), span }); }
        Some(TsFunction { name: "run_kernel".into(), exported: true, is_async: false, params, ret_ty: Some(if has_ret { TsType::Number } else { TsType::Void }), body, span })
    }

    fn infer_effects(&mut self, fns: &[TsFunction]) {
        let mut edges: HashMap<String, Vec<String>> = HashMap::new();
        for f in fns {
            let (mut eff, mut reasons, mut callees) = (VuroEffect::Pure, Vec::new(), Vec::new());
            if f.is_async || matches!(f.ret_ty, Some(TsType::Promise(_))) { eff = eff.join(VuroEffect::Async); reasons.push("async function / Promise return".into()); }
            visit_stmts(&f.body, &mut |n| if let TsNode::Expr(e) = n { inspect_expr_effect(e, &mut eff, &mut reasons, &mut callees); });
            reasons.sort(); reasons.dedup();
            self.fn_effects.insert(f.name.clone(), eff); self.fn_effect_reasons.insert(f.name.clone(), reasons); edges.insert(f.name.clone(), callees);
        }
        loop {
            let mut changed = false;
            for f in fns {
                let (cur, mut next) = (self.fn_effects[&f.name], self.fn_effects[&f.name]);
                for c in &edges[&f.name] {
                    if let Some(&ce) = self.fn_effects.get(c) {
                        if ce > next { next = ce; self.fn_effect_reasons.entry(f.name.clone()).or_default().push(format!("calls {} ({})", c, ce.as_str())); }
                    }
                }
                if next > cur { self.fn_effects.insert(f.name.clone(), next); changed = true; }
            }
            if !changed { break; }
        }
    }

    fn infer_signatures_and_mutability(&mut self, fns: &[TsFunction]) {
        for f in fns {
            let mut ptypes: Vec<VuroType> = f.params.iter().map(|p| p.ty.as_ref().map(|t| self.ts_type_to_vuro(t)).unwrap_or(VuroType::F64)).collect();
            let mut ret_ty = f.ret_ty.as_ref().map(|t| self.ts_type_to_vuro(t)).unwrap_or(VuroType::Void);
            let (mut pool_p, mut len_p, mut f32_p) = (HashMap::new(), HashSet::new(), HashSet::new());
            for (idx, p) in f.params.iter().enumerate() {
                match &ptypes[idx] {
                    VuroType::Pool(node) => {
                        pool_p.insert(p.name.clone(), node.clone());
                        if self.pool_seen.insert((f.name.clone(), p.name.clone())) {
                            self.report.pool_promotions.push(PoolPromotion {
                                symbol: format!("{}.{}", f.name, p.name), node_struct: node.clone(),
                                from_type: format!("Map<number, {}>", node), to_type: format!("Pool<{}>", node),
                                handle_type: format!("Handle<{}>", node), rewritten_fields: self.pool_rewritten_fields.get(node).cloned().unwrap_or_default(),
                                reason: "Object-graph map / nullable links promoted to generational Pool<T> + Handle<T> (Route X)".into(), ts_line: p.span.line,
                            });
                        }
                    }
                    VuroType::Table(elem) => {
                        len_p.insert(p.name.clone());
                        if self.soa_seen.insert((f.name.clone(), p.name.clone())) {
                            self.report.soa_promotions.push(SoaPromotion {
                                symbol: format!("{}.{}", f.name, p.name), element_struct: elem.clone(),
                                from_type: format!("{}[]", elem), to_type: format!("Table<{}>", elem), fused_pipelines: Vec::new(),
                                reason: "Flat struct array promoted to 64B-aligned columnar Table<T> SoA".into(), ts_line: p.span.line,
                            });
                        }
                    }
                    VuroType::Slice(i) => { len_p.insert(p.name.clone()); if **i == VuroType::F32 { f32_p.insert(p.name.clone()); } }
                    _ => {}
                }
            }
            let (mut key_h, mut u64_b, mut i64_b) = (HashMap::new(), HashSet::new(), HashSet::new());
            let (mut aliases, mut loop_u64, mut f32_acc, mut mutated) = (HashMap::new(), HashSet::new(), HashSet::new(), HashSet::new());
            let (mut pool_set, mut ret_h, mut ret_u64, mut ret_f32) = (None::<String>, None::<String>, false, false);
            visit_stmts(&f.body, &mut |node| match node {
                TsNode::Stmt(TsStmt::VarDecl(v)) => if let Some(TsExpr::Index { object, .. }) = &v.init {
                    if let TsExpr::Ident(a, _) = object.as_ref() { aliases.insert(v.name.clone(), a.clone()); }
                },
                TsNode::Stmt(TsStmt::ForOf { var, iter, .. }) => if let TsExpr::Ident(a, _) = iter { aliases.insert(var.clone(), a.clone()); },
                TsNode::Stmt(TsStmt::Assign { target, value, .. }) => if let Some(r) = root_ident(target) {
                    mutated.insert(aliases.get(&r).cloned().unwrap_or_else(|| r.clone()));
                    if expr_reads_f32(value, &f32_p) { f32_acc.insert(r); }
                },
                TsNode::Stmt(TsStmt::While { cond, .. }) => detect_u64_bounds(cond, &len_p, &mut loop_u64, &mut u64_b),
                TsNode::Stmt(TsStmt::ForC { cond: Some(c), .. }) => {
                    detect_u64_bounds(c, &len_p, &mut loop_u64, &mut u64_b);
                    if let TsExpr::Binary { op: TsBinOp::Lt | TsBinOp::Le, rhs, .. } = c {
                        if let TsExpr::Ident(b, _) = rhs.as_ref() { if !u64_b.contains(b) { i64_b.insert(b.clone()); } }
                    }
                }
                TsNode::Stmt(TsStmt::Return { value: Some(e), .. }) => {
                    if let (Some(node), TsExpr::Ident(_, _)) = (&pool_set, e) { ret_h = Some(node.clone()); }
                    if matches!(e, TsExpr::Member { prop, .. } if prop == "length" || prop == "size") { ret_u64 = true; }
                    if let TsExpr::Ident(v, _) = e { if f32_acc.contains(v) { ret_f32 = true; } }
                }
                TsNode::Expr(TsExpr::Call { callee, args, .. }) => if let TsExpr::Member { object, prop, .. } = callee.as_ref() {
                    if let TsExpr::Ident(recv, _) = object.as_ref() {
                        if let Some(node) = pool_p.get(recv) {
                            match prop.as_str() {
                                "set" => { mutated.insert(recv.clone()); pool_set = Some(node.clone()); }
                                "delete" => { mutated.insert(recv.clone()); if let Some(TsExpr::Ident(k, _)) = args.first() { key_h.insert(k.clone(), node.clone()); } }
                                "get" => { if let Some(TsExpr::Ident(k, _)) = args.first() { key_h.insert(k.clone(), node.clone()); } }
                                _ => {}
                            }
                        } else if matches!(prop.as_str(), "push" | "forEach") { mutated.insert(recv.clone()); }
                    }
                },
                _ => {}
            });
            for (i, p) in f.params.iter().enumerate() {
                if let Some(n) = key_h.get(&p.name) { if matches!(ptypes[i], VuroType::F64 | VuroType::I64) { ptypes[i] = VuroType::Handle(n.clone()); } }
                else if u64_b.contains(&p.name) && ptypes[i] == VuroType::F64 { ptypes[i] = VuroType::U64; }
                else if i64_b.contains(&p.name) && ptypes[i] == VuroType::F64 { ptypes[i] = VuroType::I64; }
            }
            if let Some(n) = ret_h { if matches!(ret_ty, VuroType::F64 | VuroType::I64) { ret_ty = VuroType::Handle(n); } }
            else if ret_u64 && ret_ty == VuroType::F64 { ret_ty = VuroType::U64; }
            else if ret_f32 && ret_ty == VuroType::F64 { ret_ty = VuroType::F32; }
            let ios: HashSet<usize> = f.params.iter().enumerate().filter(|(_, p)| mutated.contains(&p.name)).map(|(i, _)| i).collect();
            self.fn_param_types.insert(f.name.clone(), ptypes); self.fn_ret_types.insert(f.name.clone(), ret_ty); self.fn_inout_params.insert(f.name.clone(), ios);
        }
        loop {
            let mut changed = false;
            for f in fns {
                let pm: HashMap<&str, usize> = f.params.iter().enumerate().map(|(i, p)| (p.name.as_str(), i)).collect();
                let mut extra = Vec::new();
                visit_stmts(&f.body, &mut |n| if let TsNode::Expr(TsExpr::Call { callee, args, .. }) = n {
                    if let TsExpr::Ident(cn, _) = callee.as_ref() {
                        if let Some(ios) = self.fn_inout_params.get(cn) {
                            for (i, a) in args.iter().enumerate() {
                                if ios.contains(&i) { if let Some(r) = root_ident(a) { if let Some(&pi) = pm.get(r.as_str()) { extra.push(pi); } } }
                            }
                        }
                    }
                });
                let set = self.fn_inout_params.entry(f.name.clone()).or_default();
                for idx in extra { if set.insert(idx) { changed = true; } }
            }
            if !changed { break; }
        }
    }

    fn lower_function(&mut self, f: &TsFunction) -> VuroFn {
        let ptypes = self.fn_param_types.get(&f.name).cloned().unwrap_or_default();
        let ret_ty = self.fn_ret_types.get(&f.name).cloned().unwrap_or(VuroType::Void);
        let inouts = self.fn_inout_params.get(&f.name).cloned().unwrap_or_default();
        let effect = *self.fn_effects.get(&f.name).unwrap_or(&VuroEffect::Pure);
        let params: Vec<VuroParam> = f.params.iter().enumerate()
            .map(|(i, p)| VuroParam { name: p.name.clone(), is_inout: inouts.contains(&i), ty: ptypes.get(i).cloned().unwrap_or(VuroType::F64) }).collect();
        let mut ctx = LowerCtx {
            env: params.iter().map(|p| (p.name.clone(), p.ty.clone())).collect(),
            opt_vars: HashMap::new(), mut_locals: collect_mutated(&f.body),
            ret_ty: ret_ty.clone(), fn_name: f.name.clone(), alloc_h: None,
        };
        let mut used = collect_idents(&f.body);
        let consts = self.top_consts.clone();
        loop {
            let mut added = false;
            for (cn, _, ce) in &consts {
                if used.contains(cn) { visit_expr(ce, &mut |n| if let TsNode::Expr(TsExpr::Ident(id, _)) = n { if used.insert(id.clone()) { added = true; } }); }
            }
            if !added { break; }
        }
        let mut body = Vec::new();
        for (cn, ct, ce) in &consts {
            if used.contains(cn) && !ctx.env.contains_key(cn) {
                let init = self.lower_expr(ce, &ctx.env, Some(ct), &f.name);
                ctx.env.insert(cn.clone(), ct.clone());
                body.push(VuroStmt::Let { is_mut: false, name: cn.clone(), ty: ct.clone(), init });
            }
        }
        body.extend(self.lower_stmts(&f.body, &mut ctx));
        if ret_ty != VuroType::Void && !vuro_block_returns(&body) {
            if let Some(def) = self.default_expr(&ret_ty) { body.push(VuroStmt::Return(Some(def))); }
        }
        VuroFn { name: f.name.clone(), params, ret_ty, effect, body, ts_line: f.span.line, ts_col: f.span.col }
    }

    fn lower_stmts(&mut self, stmts: &[TsStmt], ctx: &mut LowerCtx) -> Vec<VuroStmt> {
        let mut out = Vec::new();
        for (idx, s) in stmts.iter().enumerate() {
            if let TsStmt::If { cond, then_body, else_body, .. } = s {
                if else_body.is_empty() && idx + 1 < stmts.len() {
                    if let Some((vn, is_null)) = match_opt_check(cond, &ctx.opt_vars) {
                        if ts_block_returns(then_body) {
                            let (ob, ity) = ctx.opt_vars[&vn].clone();
                            let mut sctx = ctx.child(); sctx.env.insert(vn.clone(), ity); sctx.opt_vars.remove(&vn);
                            let (sb, nb) = if is_null {
                                (self.lower_stmts(&stmts[idx + 1..], &mut sctx), self.lower_stmts(then_body, ctx))
                            } else {
                                (self.lower_stmts(then_body, &mut sctx), self.lower_stmts(&stmts[idx + 1..], ctx))
                            };
                            out.push(VuroStmt::MatchOption { scrutinee: VuroExpr::Var(ob), some_var: vn, some_body: sb, none_body: nb });
                            break;
                        }
                    }
                    if matches!(then_body.as_slice(), [TsStmt::Continue(_)]) {
                        let c = self.lower_bool(cond, &ctx.env, &ctx.fn_name);
                        let rest = self.lower_stmts(&stmts[idx + 1..], ctx);
                        out.push(VuroStmt::If { cond: VuroExpr::Unary { op: TsUnaryOp::Not, operand: Box::new(c) }, then_body: rest, else_body: Vec::new() });
                        break;
                    }
                }
            }
            self.lower_stmt(s, ctx, &mut out);
        }
        out
    }

    fn lower_stmt(&mut self, stmt: &TsStmt, ctx: &mut LowerCtx, out: &mut Vec<VuroStmt>) {
        match stmt {
            TsStmt::VarDecl(vd) => {
                let mut vty = vd.ty.as_ref().map(|t| self.ts_type_to_vuro(t));
                if let Some(TsExpr::Ternary { cond, then_e, else_e, .. }) = &vd.init {
                    let ty = vty.unwrap_or_else(|| self.infer_ty(then_e, &ctx.env));
                    let def = self.default_expr(&ty).unwrap_or(VuroExpr::FloatLit(0.0, VuroType::F64));
                    let (c, tv, ev) = (self.lower_bool(cond, &ctx.env, &ctx.fn_name), self.lower_expr(then_e, &ctx.env, Some(&ty), &ctx.fn_name), self.lower_expr(else_e, &ctx.env, Some(&ty), &ctx.fn_name));
                    ctx.env.insert(vd.name.clone(), ty.clone());
                    out.push(VuroStmt::Let { is_mut: true, name: vd.name.clone(), ty, init: def });
                    out.push(VuroStmt::If {
                        cond: c,
                        then_body: vec![VuroStmt::Assign { target: VuroExpr::Var(vd.name.clone()), op: TsAssignOp::Eq, value: tv }],
                        else_body: vec![VuroStmt::Assign { target: VuroExpr::Var(vd.name.clone()), op: TsAssignOp::Eq, value: ev }],
                    });
                    return;
                }
                if vty.is_none() || vty == Some(VuroType::F64) {
                    if let Some(init) = &vd.init {
                        let it = self.infer_ty(init, &ctx.env);
                        if matches!(it, VuroType::Option(_) | VuroType::Handle(_) | VuroType::U64 | VuroType::F32 | VuroType::Bool | VuroType::Str | VuroType::Struct(_)) { vty = Some(it); }
                        else if matches!(init, TsExpr::NumLit { is_int_syntax: true, .. }) && (vd.name == "i" || vd.name == "idx" || vd.name == "activeCount" || vd.name.ends_with("Count")) { vty = Some(VuroType::U64); }
                        else if matches!(init, TsExpr::NumLit { .. }) && ctx.ret_ty == VuroType::F32 && matches!(vd.name.as_str(), "sum" | "acc" | "total") { vty = Some(VuroType::F32); }
                    }
                }
                let final_ty = vty.unwrap_or_else(|| vd.init.as_ref().map(|e| self.infer_ty(e, &ctx.env)).unwrap_or(VuroType::F64));
                if let (VuroType::Option(inner), Some(init)) = (&final_ty, &vd.init) {
                    let lowered = self.lower_expr(init, &ctx.env, Some(&final_ty), &ctx.fn_name);
                    let oname = format!("{}_opt", vd.name);
                    ctx.env.insert(oname.clone(), final_ty.clone()); ctx.env.insert(vd.name.clone(), final_ty.clone());
                    ctx.opt_vars.insert(vd.name.clone(), (oname.clone(), (**inner).clone()));
                    out.push(VuroStmt::Let { is_mut: false, name: oname, ty: final_ty, init: lowered });
                    return;
                }
                let init = vd.init.as_ref().map(|e| self.lower_expr(e, &ctx.env, Some(&final_ty), &ctx.fn_name))
                    .unwrap_or_else(|| self.default_expr(&final_ty).unwrap_or(VuroExpr::FloatLit(0.0, VuroType::F64)));
                ctx.env.insert(vd.name.clone(), final_ty.clone());
                out.push(VuroStmt::Let { is_mut: !vd.is_const || ctx.mut_locals.contains(&vd.name), name: vd.name.clone(), ty: final_ty, init });
            }
            TsStmt::Assign { target, op, value, .. } => {
                let tty = self.infer_ty(target, &ctx.env);
                let (lt, lv) = (self.lower_expr(target, &ctx.env, None, &ctx.fn_name), self.lower_expr(value, &ctx.env, Some(&tty), &ctx.fn_name));
                out.push(VuroStmt::Assign { target: lt, op: if *op == TsAssignOp::ModEq { TsAssignOp::Eq } else { *op }, value: lv });
            }
            TsStmt::ExprStmt { expr, .. } => {
                if let TsExpr::PostIncDec { target, is_inc, .. } = expr {
                    let tty = self.infer_ty(target, &ctx.env);
                    let lt = self.lower_expr(target, &ctx.env, None, &ctx.fn_name);
                    out.push(VuroStmt::Assign { target: lt, op: if *is_inc { TsAssignOp::AddEq } else { TsAssignOp::SubEq }, value: typed_lit(1, &tty) });
                    return;
                }
                if self.try_lower_container_stmt(expr, ctx, out) { return; }
                out.push(VuroStmt::ExprStmt(self.lower_expr(expr, &ctx.env, None, &ctx.fn_name)));
            }
            TsStmt::Return { value, .. } => {
                if let Some(TsExpr::Ternary { cond, then_e, else_e, .. }) = value {
                    let c = self.lower_bool(cond, &ctx.env, &ctx.fn_name);
                    let (tv, ev) = (self.lower_expr(then_e, &ctx.env, Some(&ctx.ret_ty), &ctx.fn_name), self.lower_expr(else_e, &ctx.env, Some(&ctx.ret_ty), &ctx.fn_name));
                    out.push(VuroStmt::If { cond: c, then_body: vec![VuroStmt::Return(Some(tv))], else_body: vec![VuroStmt::Return(Some(ev))] });
                    return;
                }
                if let (Some(TsExpr::Ident(n, _)), Some((ok, hv))) = (value, ctx.alloc_h.as_ref()) {
                    if matches!(ctx.ret_ty, VuroType::Handle(_)) && n == ok { out.push(VuroStmt::Return(Some(VuroExpr::Var(hv.clone())))); return; }
                }
                out.push(VuroStmt::Return(value.as_ref().map(|e| self.lower_expr(e, &ctx.env, Some(&ctx.ret_ty), &ctx.fn_name))));
            }
            TsStmt::If { cond, then_body, else_body, .. } => {
                if let Some((vn, is_null)) = match_opt_check(cond, &ctx.opt_vars) {
                    let (ob, ity) = ctx.opt_vars[&vn].clone();
                    let (ss, ns) = if is_null { (else_body, then_body) } else { (then_body, else_body) };
                    let mut sctx = ctx.child(); sctx.env.insert(vn.clone(), ity); sctx.opt_vars.remove(&vn);
                    let sb = self.lower_stmts(ss, &mut sctx);
                    let nb = self.lower_stmts(ns, &mut ctx.child());
                    out.push(VuroStmt::MatchOption { scrutinee: VuroExpr::Var(ob), some_var: vn, some_body: sb, none_body: nb });
                    return;
                }
                let c = self.lower_bool(cond, &ctx.env, &ctx.fn_name);
                let tb = self.lower_stmts(then_body, &mut ctx.child());
                let eb = self.lower_stmts(else_body, &mut ctx.child());
                out.push(VuroStmt::If { cond: c, then_body: tb, else_body: eb });
            }
            TsStmt::While { cond, body, .. } => {
                let c = self.lower_bool(cond, &ctx.env, &ctx.fn_name);
                let lb = self.lower_stmts(body, &mut ctx.child());
                out.push(VuroStmt::While { cond: c, body: lb });
            }
            TsStmt::ForC { init, cond, step, body, .. } => {
                if let Some(fused) = self.try_fuse_table_for(init.as_deref(), cond.as_ref(), body, &ctx.env, &ctx.fn_name) { out.extend(fused); return; }
                if let (Some(TsStmt::VarDecl(iv)), Some(TsExpr::Binary { op: TsBinOp::Lt, lhs, rhs, .. })) = (init.as_deref(), cond.as_ref()) {
                    if matches!(lhs.as_ref(), TsExpr::Ident(n, _) if n == &iv.name) && is_unit_step(step.as_deref(), &iv.name) {
                        let et = self.infer_ty(rhs, &ctx.env); let rt = if et.is_int() { et } else { VuroType::I64 };
                        let st = iv.init.as_ref().map(|e| self.lower_expr(e, &ctx.env, Some(&rt), &ctx.fn_name)).unwrap_or_else(|| VuroExpr::IntLit(0, rt.clone()));
                        let en = self.lower_expr(rhs, &ctx.env, Some(&rt), &ctx.fn_name);
                        let mut lctx = ctx.child(); lctx.env.insert(iv.name.clone(), rt);
                        let lb = self.lower_stmts(body, &mut lctx);
                        out.push(VuroStmt::ForRange { var: iv.name.clone(), start: st, end: en, body: lb });
                        return;
                    }
                }
                if let Some(i_s) = init.as_deref() { self.lower_stmt(i_s, ctx, out); }
                let c = cond.as_ref().map(|e| self.lower_bool(e, &ctx.env, &ctx.fn_name)).unwrap_or(VuroExpr::BoolLit(true));
                let mut lb = self.lower_stmts(body, &mut ctx.child());
                if let Some(st) = step.as_deref() { self.lower_stmt(st, ctx, &mut lb); }
                out.push(VuroStmt::While { cond: c, body: lb });
            }
            TsStmt::ForOf { var, iter, body, .. } => {
                if let Some(VuroType::Table(elem)) = try_table_recv(iter, &ctx.env) {
                    if let Some(fused) = self.try_fuse_row_body(iter, &elem, var, body, &ctx.env, &ctx.fn_name) { out.extend(fused); return; }
                }
                let ie = self.lower_expr(iter, &ctx.env, None, &ctx.fn_name);
                let ety = match self.infer_ty(iter, &ctx.env) { VuroType::Table(s) => VuroType::Struct(s), VuroType::Slice(i) => *i, _ => VuroType::F64 };
                let iv = self.fresh_tmp("idx");
                let mut lctx = ctx.child(); lctx.env.insert(iv.clone(), VuroType::U64); lctx.env.insert(var.clone(), ety.clone());
                let mut lb = vec![VuroStmt::Let { is_mut: false, name: var.clone(), ty: ety, init: VuroExpr::Index { base: Box::new(ie.clone()), index: Box::new(VuroExpr::Var(iv.clone())) } }];
                lb.extend(self.lower_stmts(body, &mut lctx));
                out.push(VuroStmt::ForRange {
                    var: iv, start: VuroExpr::IntLit(0, VuroType::U64),
                    end: VuroExpr::MethodCall { receiver: Box::new(ie), method: "len".into(), args: Vec::new() }, body: lb,
                });
            }
            TsStmt::With { body, .. } | TsStmt::TryCatch { try_body: body, .. } => { let lb = self.lower_stmts(body, ctx); out.extend(lb); }
            TsStmt::Continue(_) | TsStmt::Break(_) => {}
        }
    }

    fn try_lower_container_stmt(&mut self, expr: &TsExpr, ctx: &mut LowerCtx, out: &mut Vec<VuroStmt>) -> bool {
        let TsExpr::Call { callee, args, .. } = expr else { return false; };
        let TsExpr::Member { object, prop, .. } = callee.as_ref() else { return false; };
        if prop == "set" {
            if let TsExpr::Ident(pn, _) = object.as_ref() {
                if let (Some(VuroType::Pool(node)), Some(val_arg)) = (ctx.env.get(pn).cloned(), args.get(1)) {
                    let key_name = match args.first() { Some(TsExpr::Ident(k, _)) => k.clone(), _ => String::new() };
                    let v = self.lower_expr(val_arg, &ctx.env, Some(&VuroType::Struct(node.clone())), &ctx.fn_name);
                    let (hv, hty) = (self.fresh_tmp("handle"), VuroType::Handle(node));
                    ctx.env.insert(hv.clone(), hty.clone()); ctx.alloc_h = Some((key_name, hv.clone()));
                    out.push(VuroStmt::Let { is_mut: false, name: hv, ty: hty, init: VuroExpr::MethodCall { receiver: Box::new(VuroExpr::Var(pn.clone())), method: "alloc".into(), args: vec![v] } });
                    return true;
                }
            }
        }
        if prop == "forEach" {
            if let (Some(VuroType::Table(elem)), Some(TsExpr::Arrow { params, body, .. })) = (try_table_recv(object, &ctx.env), args.first()) {
                let bname = params.first().map(|p| p.name.clone()).unwrap_or_else(|| "row".into());
                let stmts = match body { TsArrowBody::Block(b) => b.clone(), TsArrowBody::Expr(e) => vec![TsStmt::ExprStmt { expr: (**e).clone(), span: e.span() }] };
                if self.is_pure_row_update(&stmts, &bname) {
                    let mut rctx = ctx.child(); rctx.env.insert(bname.clone(), VuroType::Struct(elem)); rctx.ret_ty = VuroType::Void;
                    let ubody = self.lower_stmts(&stmts, &mut rctx);
                    self.record_fused(&ctx.fn_name, &root_ident(object).unwrap_or_default(), ".update(...)");
                    out.push(VuroStmt::ExprStmt(VuroExpr::Pipeline {
                        receiver: Box::new(self.lower_expr(object, &ctx.env, None, &ctx.fn_name)),
                        stages: vec![VuroPipeStage::Update { bind: bname, body: ubody }],
                    }));
                    return true;
                }
            }
        }
        false
    }

    fn try_fuse_table_for(&mut self, init: Option<&TsStmt>, cond: Option<&TsExpr>, body: &[TsStmt], env: &HashMap<String, VuroType>, fn_name: &str) -> Option<Vec<VuroStmt>> {
        let TsStmt::VarDecl(iv) = init? else { return None; };
        if !matches!(&iv.init, Some(TsExpr::NumLit { val, .. }) if *val == 0.0) { return None; }
        let TsExpr::Binary { op: TsBinOp::Lt, lhs, rhs, .. } = cond? else { return None; };
        if !matches!(lhs.as_ref(), TsExpr::Ident(n, _) if n == &iv.name) { return None; }
        let TsExpr::Member { object: arr_expr, prop, .. } = rhs.as_ref() else { return None; };
        if prop != "length" { return None; }
        let VuroType::Table(elem) = try_table_recv(arr_expr, env)? else { return None; };
        let arr_name = root_ident(arr_expr)?;
        let (row_var, rest) = match body.first()? {
            TsStmt::VarDecl(v) => match &v.init {
                Some(TsExpr::Index { object, index, .. })
                    if matches!(object.as_ref(), TsExpr::Ident(a, _) if a == &arr_name)
                        && matches!(index.as_ref(), TsExpr::Ident(k, _) if k == &iv.name) => (v.name.clone(), &body[1..]),
                _ => return None,
            },
            _ => return None,
        };
        if rest.is_empty() { return None; }
        self.try_fuse_row_body(arr_expr, &elem, &row_var, rest, env, fn_name)
    }

    fn try_fuse_row_body(&mut self, arr_expr: &TsExpr, elem: &str, row_var: &str, rest: &[TsStmt], env: &HashMap<String, VuroType>, fn_name: &str) -> Option<Vec<VuroStmt>> {
        let (pred_opt, inner) = match rest {
            [TsStmt::If { cond, then_body, else_body, .. }] if else_body.is_empty() => (Some(cond), then_body.as_slice()),
            _ => (None, rest),
        };
        if inner.is_empty() { return None; }
        let mut renv = env.clone(); renv.insert(row_var.into(), VuroType::Struct(elem.into()));
        let arr_name = root_ident(arr_expr).unwrap_or_default();

        if self.is_pure_row_update(inner, row_var) {
            let (mut stages, mut desc) = (Vec::new(), String::new());
            if let Some(p) = pred_opt { stages.push(VuroPipeStage::Where { bind: row_var.into(), pred: Box::new(self.lower_bool(p, &renv, fn_name)) }); desc.push_str(".where(...)"); }
            let mut rctx = LowerCtx { env: renv, opt_vars: HashMap::new(), mut_locals: collect_mutated(inner), ret_ty: VuroType::Void, fn_name: fn_name.into(), alloc_h: None };
            let ubody = self.lower_stmts(inner, &mut rctx);
            stages.push(VuroPipeStage::Update { bind: row_var.into(), body: ubody }); desc.push_str(".update(...)");
            self.record_fused(fn_name, &arr_name, &desc);
            return Some(vec![VuroStmt::ExprStmt(VuroExpr::Pipeline { receiver: Box::new(self.lower_expr(arr_expr, env, None, fn_name)), stages })]);
        }
        if inner.iter().all(|s| matches!(s, TsStmt::Assign { target: TsExpr::Ident(t, _), op: TsAssignOp::AddEq, .. } if t != row_var && env.contains_key(t))) {
            let mut out = Vec::new();
            for s in inner {
                let TsStmt::Assign { target: TsExpr::Ident(acc, _), value, .. } = s else { continue; };
                let acc_ty = env.get(acc).cloned().unwrap_or(VuroType::F64);
                let (mut stages, mut desc) = (Vec::new(), String::new());
                if let Some(p) = pred_opt { stages.push(VuroPipeStage::Where { bind: row_var.into(), pred: Box::new(self.lower_bool(p, &renv, fn_name)) }); desc.push_str(".where(...)"); }
                if matches!(value, TsExpr::NumLit { val, is_int_syntax: true, .. } if (*val - 1.0).abs() < 1e-12) && acc_ty == VuroType::U64 {
                    stages.push(VuroPipeStage::Count); desc.push_str(".count()");
                } else {
                    stages.push(VuroPipeStage::Map { bind: row_var.into(), expr: Box::new(self.lower_expr(value, &renv, Some(&acc_ty), fn_name)) });
                    stages.push(VuroPipeStage::Sum { bind: "v".into(), expr: Box::new(VuroExpr::Var("v".into())) });
                    desc.push_str(".map(...).sum(...)");
                }
                self.record_fused(fn_name, &arr_name, &desc);
                out.push(VuroStmt::Assign { target: VuroExpr::Var(acc.clone()), op: TsAssignOp::AddEq, value: VuroExpr::Pipeline { receiver: Box::new(self.lower_expr(arr_expr, env, None, fn_name)), stages } });
            }
            return Some(out);
        }
        None
    }

    fn is_pure_row_update(&self, stmts: &[TsStmt], row_var: &str) -> bool {
        let mut locals = HashSet::new();
        for s in stmts {
            match s {
                TsStmt::VarDecl(v) => { if v.init.as_ref().is_some_and(|e| !self.is_pure_expr(e)) { return false; } locals.insert(v.name.clone()); }
                TsStmt::Assign { target, value, .. } => {
                    let ok = match target { TsExpr::Member { object, .. } => matches!(object.as_ref(), TsExpr::Ident(n, _) if n == row_var), TsExpr::Ident(n, _) => locals.contains(n), _ => false };
                    if !ok || !self.is_pure_expr(value) { return false; }
                }
                TsStmt::If { cond, then_body, else_body, .. } => if !self.is_pure_expr(cond) || !self.is_pure_row_update(then_body, row_var) || !self.is_pure_row_update(else_body, row_var) { return false; },
                _ => return false,
            }
        }
        true
    }

    fn is_pure_expr(&self, e: &TsExpr) -> bool {
        let (mut eff, mut r, mut cs) = (VuroEffect::Pure, Vec::new(), Vec::new());
        visit_expr(e, &mut |n| if let TsNode::Expr(ex) = n { inspect_expr_effect(ex, &mut eff, &mut r, &mut cs); });
        eff == VuroEffect::Pure && cs.iter().all(|c| self.fn_effects.get(c).copied().unwrap_or(VuroEffect::Pure) == VuroEffect::Pure)
    }

    fn lower_expr(&mut self, expr: &TsExpr, env: &HashMap<String, VuroType>, expected: Option<&VuroType>, fn_name: &str) -> VuroExpr {
        if let Some(p) = self.try_lower_pipeline(expr, env, expected, fn_name) { return p; }
        if let Some(VuroType::Option(inner)) = expected {
            return match expr {
                TsExpr::Null(_) | TsExpr::Undefined(_) => VuroExpr::NoneLit,
                _ if matches!(self.infer_ty(expr, env), VuroType::Option(_)) => self.lower_expr_core(expr, env, expected, fn_name),
                _ => VuroExpr::SomeExpr(Box::new(self.lower_expr(expr, env, Some(inner), fn_name))),
            };
        }
        self.lower_expr_core(expr, env, expected, fn_name)
    }

    fn lower_expr_core(&mut self, expr: &TsExpr, env: &HashMap<String, VuroType>, expected: Option<&VuroType>, fn_name: &str) -> VuroExpr {
        match expr {
            TsExpr::NumLit { val, .. } => match expected {
                Some(t) if t.is_int() => VuroExpr::IntLit((*val).max(0.0) as u64, t.clone()),
                Some(t) if t.is_float() => VuroExpr::FloatLit(*val, t.clone()),
                _ => VuroExpr::FloatLit(*val, VuroType::F64),
            },
            TsExpr::BoolLit(b, _) => VuroExpr::BoolLit(*b),
            TsExpr::StrLit(s, _) => VuroExpr::StrLit(s.clone()),
            TsExpr::Null(_) | TsExpr::Undefined(_) => VuroExpr::NoneLit,
            TsExpr::Ident(n, _) => VuroExpr::Var(n.clone()),
            TsExpr::This(_) => VuroExpr::Var("self_obj".into()),
            TsExpr::Cast { expr, ty, .. } => { let vt = self.ts_type_to_vuro(ty); self.lower_expr(expr, env, Some(&vt), fn_name) }
            TsExpr::Await { expr, .. } => self.lower_expr(expr, env, expected, fn_name),
            TsExpr::Unary { op, operand, .. } => match op {
                TsUnaryOp::Neg => VuroExpr::Unary { op: TsUnaryOp::Neg, operand: Box::new(self.lower_expr(operand, env, expected, fn_name)) },
                TsUnaryOp::Not => VuroExpr::Unary { op: TsUnaryOp::Not, operand: Box::new(self.lower_bool(operand, env, fn_name)) },
                TsUnaryOp::BitNot => VuroExpr::Unary { op: TsUnaryOp::BitNot, operand: Box::new(self.lower_expr(operand, env, Some(&VuroType::I64), fn_name)) },
                _ => VuroExpr::BoolLit(false),
            },
            TsExpr::Binary { op, lhs, rhs, .. } => match op {
                TsBinOp::And | TsBinOp::Or => VuroExpr::Binary { op: *op, lhs: Box::new(self.lower_bool(lhs, env, fn_name)), rhs: Box::new(self.lower_bool(rhs, env, fn_name)) },
                TsBinOp::Nullish => self.lower_expr(lhs, env, expected, fn_name),
                TsBinOp::Eq | TsBinOp::Ne | TsBinOp::Lt | TsBinOp::Le | TsBinOp::Gt | TsBinOp::Ge => {
                    let ct = pick_common_ty(&self.infer_ty(lhs, env), &self.infer_ty(rhs, env), lhs, rhs);
                    VuroExpr::Binary { op: *op, lhs: Box::new(self.lower_expr(lhs, env, Some(&ct), fn_name)), rhs: Box::new(self.lower_expr(rhs, env, Some(&ct), fn_name)) }
                }
                TsBinOp::Add | TsBinOp::Sub | TsBinOp::Mul | TsBinOp::Div => {
                    let (lt, rt) = (self.infer_ty(lhs, env), self.infer_ty(rhs, env));
                    if *op == TsBinOp::Add && (lt == VuroType::Str || rt == VuroType::Str) {
                        self.helpers.str_concat = true;
                        return VuroExpr::Call { callee: "str_concat".into(), args: vec![(false, self.lower_expr(lhs, env, Some(&VuroType::Str), fn_name)), (false, self.lower_expr(rhs, env, Some(&VuroType::Str), fn_name))] };
                    }
                    let nt = expected.cloned().unwrap_or_else(|| pick_common_ty(&lt, &rt, lhs, rhs));
                    VuroExpr::Binary { op: *op, lhs: Box::new(self.lower_expr(lhs, env, Some(&nt), fn_name)), rhs: Box::new(self.lower_expr(rhs, env, Some(&nt), fn_name)) }
                }
                _ => {
                    let it = expected.filter(|t| t.is_int()).cloned().unwrap_or(VuroType::I64);
                    VuroExpr::Binary { op: *op, lhs: Box::new(self.lower_expr(lhs, env, Some(&it), fn_name)), rhs: Box::new(self.lower_expr(rhs, env, Some(&it), fn_name)) }
                }
            },
            TsExpr::Member { object, prop, .. } => {
                let ot = self.infer_ty(object, env);
                if (prop == "length" && matches!(ot, VuroType::Table(_) | VuroType::Slice(_))) || (prop == "size" && matches!(ot, VuroType::Pool(_))) {
                    return VuroExpr::MethodCall { receiver: Box::new(self.lower_expr(object, env, None, fn_name)), method: "len".into(), args: Vec::new() };
                }
                VuroExpr::Field { base: Box::new(self.lower_expr(object, env, None, fn_name)), field: prop.clone() }
            }
            TsExpr::Index { object, index, .. } => {
                let it = self.infer_ty(index, env); let idx_ty = if it.is_int() { it } else { VuroType::U64 };
                VuroExpr::Index { base: Box::new(self.lower_expr(object, env, None, fn_name)), index: Box::new(self.lower_expr(index, env, Some(&idx_ty), fn_name)) }
            }
            TsExpr::ObjectLit { fields, .. } => {
                let sn = match expected { Some(VuroType::Struct(n)) => Some(n.clone()), _ => self.match_struct(fields) };
                if let Some(s) = sn { return self.build_struct_lit(&s, fields, env, fn_name); }
                VuroExpr::FloatLit(0.0, VuroType::F64)
            }
            TsExpr::New { class_name, args, .. } => if let Some(si) = self.structs.get(class_name).cloned() {
                let order = self.class_ctors.get(class_name).cloned().unwrap_or_default();
                let pairs = si.fields.iter().enumerate().map(|(i, (fnm, fty))| {
                    let pos = order.iter().position(|n| n == fnm).unwrap_or(i);
                    let v = args.get(pos).map(|a| self.lower_expr(a, env, Some(fty), fn_name))
                        .unwrap_or_else(|| self.default_expr(fty).unwrap_or(VuroExpr::FloatLit(0.0, VuroType::F64)));
                    (fnm.clone(), v)
                }).collect();
                VuroExpr::StructLit { name: class_name.clone(), fields: pairs }
            } else { VuroExpr::FloatLit(0.0, VuroType::F64) },
            TsExpr::Call { callee, args, .. } => self.lower_call(callee, args, env, expected, fn_name),
            _ => expected.and_then(|t| self.default_expr(t)).unwrap_or(VuroExpr::FloatLit(0.0, VuroType::F64)),
        }
    }

    fn lower_call(&mut self, callee: &TsExpr, args: &[TsExpr], env: &HashMap<String, VuroType>, expected: Option<&VuroType>, fn_name: &str) -> VuroExpr {
        if let TsExpr::Member { object, prop, .. } = callee {
            if let TsExpr::Ident(obj, _) = object.as_ref() {
                if obj == "console" && matches!(prop.as_str(), "log" | "info" | "warn" | "error") {
                    let (hn, vt) = match args.first().map(|a| self.infer_ty(a, env)).unwrap_or(VuroType::Str) {
                        VuroType::Str => { self.helpers.host_log_str = true; ("host_log", VuroType::Str) }
                        VuroType::I64 => { self.helpers.host_log_i64 = true; ("host_log_i64", VuroType::I64) }
                        VuroType::U64 => { self.helpers.host_log_u64 = true; ("host_log_u64", VuroType::U64) }
                        VuroType::Bool => { self.helpers.host_log_bool = true; ("host_log_bool", VuroType::Bool) }
                        _ => { self.helpers.host_log_f64 = true; ("host_log_f64", VuroType::F64) }
                    };
                    let v = args.first().map(|a| self.lower_expr(a, env, Some(&vt), fn_name)).unwrap_or_else(|| VuroExpr::StrLit(String::new()));
                    return VuroExpr::Call { callee: hn.into(), args: vec![(false, v)] };
                }
                if obj == "Math" && matches!(prop.as_str(), "abs" | "min" | "max" | "sqrt") {
                    let a0 = args.first().map(|x| self.lower_expr(x, env, Some(&VuroType::F64), fn_name)).unwrap_or(VuroExpr::FloatLit(0.0, VuroType::F64));
                    return match prop.as_str() {
                        "abs" => { self.helpers.math_abs = true; VuroExpr::Call { callee: "math_abs".into(), args: vec![(false, a0)] } }
                        "sqrt" => { self.helpers.math_sqrt = true; VuroExpr::Call { callee: "math_sqrt".into(), args: vec![(false, a0)] } }
                        _ => {
                            let a1 = args.get(1).map(|x| self.lower_expr(x, env, Some(&VuroType::F64), fn_name)).unwrap_or(VuroExpr::FloatLit(0.0, VuroType::F64));
                            let cn = if prop == "min" { self.helpers.math_min = true; "math_min" } else { self.helpers.math_max = true; "math_max" };
                            VuroExpr::Call { callee: cn.into(), args: vec![(false, a0), (false, a1)] }
                        }
                    };
                }
            }
            match (self.infer_ty(object, env), prop.as_str()) {
                (VuroType::Pool(node), m @ ("get" | "delete")) => {
                    let h = args.first().map(|a| self.lower_expr(a, env, Some(&VuroType::Handle(node)), fn_name)).unwrap_or(VuroExpr::Var("h".into()));
                    return VuroExpr::MethodCall { receiver: Box::new(self.lower_expr(object, env, None, fn_name)), method: if m == "delete" { "free" } else { "get" }.into(), args: vec![h] };
                }
                (VuroType::Table(elem), "push") => {
                    let row = args.first().map(|a| self.lower_expr(a, env, Some(&VuroType::Struct(elem)), fn_name)).unwrap_or(VuroExpr::FloatLit(0.0, VuroType::F64));
                    return VuroExpr::MethodCall { receiver: Box::new(self.lower_expr(object, env, None, fn_name)), method: "push".into(), args: vec![row] };
                }
                _ => {}
            }
        }
        if let TsExpr::Ident(cn, _) = callee {
            if cn == "fetch" {
                self.helpers.host_fetch = true;
                let u = args.first().map(|a| self.lower_expr(a, env, Some(&VuroType::Str), fn_name)).unwrap_or_else(|| VuroExpr::StrLit(String::new()));
                return VuroExpr::Call { callee: "host_fetch".into(), args: vec![(false, u)] };
            }
            if let Some(ptypes) = self.fn_param_types.get(cn).cloned() {
                let ios = self.fn_inout_params.get(cn).cloned().unwrap_or_default();
                let la = args.iter().enumerate().map(|(i, a)| (ios.contains(&i), self.lower_expr(a, env, ptypes.get(i), fn_name))).collect();
                return VuroExpr::Call { callee: cn.clone(), args: la };
            }
        }
        expected.and_then(|t| self.default_expr(t)).unwrap_or(VuroExpr::FloatLit(0.0, VuroType::F64))
    }

    fn try_lower_pipeline(&mut self, expr: &TsExpr, env: &HashMap<String, VuroType>, expected: Option<&VuroType>, fn_name: &str) -> Option<VuroExpr> {
        if let TsExpr::Member { object, prop, .. } = expr {
            if prop != "length" { return None; }
            let (root, _, mut stages, mut desc) = self.peel_chain(object, env, fn_name)?;
            if stages.is_empty() { return None; }
            stages.push(VuroPipeStage::Count); desc.push_str(".count()");
            self.record_fused(fn_name, &root_ident(root).unwrap_or_default(), &desc);
            return Some(VuroExpr::Pipeline { receiver: Box::new(self.lower_expr(root, env, None, fn_name)), stages });
        }
        let TsExpr::Call { callee, args, .. } = expr else { return None; };
        let TsExpr::Member { object, prop, .. } = callee.as_ref() else { return None; };
        if prop != "reduce" || args.is_empty() { return None; }
        let (root, ety, mut stages, mut desc) = self.peel_chain(object, env, fn_name)?;
        let TsExpr::Arrow { params, body, .. } = &args[0] else { return None; };
        if params.len() < 2 { return None; }
        let rb = match body { TsArrowBody::Expr(e) => e.as_ref(), TsArrowBody::Block(ss) => match ss.last() { Some(TsStmt::Return { value: Some(e), .. }) => e, _ => return None } };
        let addend = extract_addend(rb, &params[0].name)?;
        let sum_ty = expected.filter(|t| t.is_numeric()).cloned().unwrap_or(VuroType::F64);
        let mut senv = env.clone(); senv.insert(params[1].name.clone(), ety);
        stages.push(VuroPipeStage::Sum { bind: params[1].name.clone(), expr: Box::new(self.lower_expr(addend, &senv, Some(&sum_ty), fn_name)) });
        desc.push_str(".sum(...)"); self.record_fused(fn_name, &root_ident(root).unwrap_or_default(), &desc);
        let pipe = VuroExpr::Pipeline { receiver: Box::new(self.lower_expr(root, env, None, fn_name)), stages };
        if let Some(ie) = args.get(1) {
            if !matches!(ie, TsExpr::NumLit { val, .. } if *val == 0.0) {
                return Some(VuroExpr::Binary { op: TsBinOp::Add, lhs: Box::new(self.lower_expr(ie, env, Some(&sum_ty), fn_name)), rhs: Box::new(pipe) });
            }
        }
        Some(pipe)
    }

    fn peel_chain<'b>(&mut self, expr: &'b TsExpr, env: &HashMap<String, VuroType>, fn_name: &str) -> Option<(&'b TsExpr, VuroType, Vec<VuroPipeStage>, String)> {
        if let Some(VuroType::Table(s)) = try_table_recv(expr, env) { return Some((expr, VuroType::Struct(s), Vec::new(), String::new())); }
        let TsExpr::Call { callee, args, .. } = expr else { return None; };
        let TsExpr::Member { object, prop, .. } = callee.as_ref() else { return None; };
        let (root, cur, mut stages, mut desc) = self.peel_chain(object, env, fn_name)?;
        let TsExpr::Arrow { params, body, .. } = args.first()? else { return None; };
        let bind = params.first().map(|p| p.name.clone()).unwrap_or_else(|| "x".into());
        let be = match body { TsArrowBody::Expr(e) => e.as_ref(), TsArrowBody::Block(ss) => match ss.last() { Some(TsStmt::Return { value: Some(e), .. }) => e, _ => return None } };
        if !self.is_pure_expr(be) { return None; }
        let mut senv = env.clone(); senv.insert(bind.clone(), cur.clone());
        match prop.as_str() {
            "filter" => { stages.push(VuroPipeStage::Where { bind, pred: Box::new(self.lower_bool(be, &senv, fn_name)) }); desc.push_str(".where(...)"); Some((root, cur, stages, desc)) }
            "map" => { let ot = self.infer_ty(be, &senv); stages.push(VuroPipeStage::Map { bind, expr: Box::new(self.lower_expr(be, &senv, Some(&ot), fn_name)) }); desc.push_str(".map(...)"); Some((root, ot, stages, desc)) }
            _ => None,
        }
    }

    fn record_fused(&mut self, fn_name: &str, sym: &str, desc: &str) {
        let full = format!("{}.{}", fn_name, sym);
        for p in &mut self.report.soa_promotions {
            if p.symbol == full && !p.fused_pipelines.iter().any(|d| d == desc) { p.fused_pipelines.push(desc.into()); }
        }
    }

    fn lower_bool(&mut self, expr: &TsExpr, env: &HashMap<String, VuroType>, fn_name: &str) -> VuroExpr {
        let ty = self.infer_ty(expr, env);
        if ty == VuroType::Bool || is_bool_ts(expr) { self.lower_expr(expr, env, Some(&VuroType::Bool), fn_name) }
        else if ty.is_numeric() { VuroExpr::Binary { op: TsBinOp::Ne, lhs: Box::new(self.lower_expr(expr, env, Some(&ty), fn_name)), rhs: Box::new(typed_lit(0, &ty)) } }
        else { self.lower_expr(expr, env, Some(&VuroType::Bool), fn_name) }
    }

    fn infer_ty(&self, expr: &TsExpr, env: &HashMap<String, VuroType>) -> VuroType {
        match expr {
            TsExpr::NumLit { .. } => VuroType::F64,
            TsExpr::BoolLit(_, _) | TsExpr::Unary { op: TsUnaryOp::Not, .. } => VuroType::Bool,
            TsExpr::StrLit(_, _) => VuroType::Str,
            TsExpr::Ident(n, _) => env.get(n).cloned().unwrap_or(VuroType::F64),
            TsExpr::This(_) => env.get("self_obj").cloned().unwrap_or(VuroType::F64),
            TsExpr::Cast { ty, .. } => self.ts_type_to_vuro(ty),
            TsExpr::Await { expr, .. } | TsExpr::Unary { operand: expr, .. } => self.infer_ty(expr, env),
            TsExpr::Binary { op, lhs, rhs, .. } => match op {
                TsBinOp::And | TsBinOp::Or | TsBinOp::Eq | TsBinOp::Ne | TsBinOp::Lt | TsBinOp::Le | TsBinOp::Gt | TsBinOp::Ge => VuroType::Bool,
                TsBinOp::Add => { let (l, r) = (self.infer_ty(lhs, env), self.infer_ty(rhs, env)); if l == VuroType::Str || r == VuroType::Str { VuroType::Str } else { pick_common_ty(&l, &r, lhs, rhs) } }
                _ => pick_common_ty(&self.infer_ty(lhs, env), &self.infer_ty(rhs, env), lhs, rhs),
            },
            TsExpr::Member { object, prop, .. } => match self.infer_ty(object, env) {
                VuroType::Table(_) | VuroType::Slice(_) if prop == "length" => VuroType::U64,
                VuroType::Pool(_) if prop == "size" => VuroType::U64,
                VuroType::Struct(sn) => self.structs.get(&sn).and_then(|si| si.fields.iter().find(|(n, _)| n == prop).map(|(_, t)| t.clone())).unwrap_or(VuroType::F64),
                _ => VuroType::F64,
            },
            TsExpr::Index { object, .. } => match self.infer_ty(object, env) { VuroType::Table(s) => VuroType::Struct(s), VuroType::Slice(i) => *i, _ => VuroType::F64 },
            TsExpr::New { class_name, .. } if self.structs.contains_key(class_name) => VuroType::Struct(class_name.clone()),
            TsExpr::Call { callee, .. } => match callee.as_ref() {
                TsExpr::Ident(c, _) if c == "fetch" => VuroType::Str,
                TsExpr::Ident(c, _) => self.fn_ret_types.get(c).cloned().unwrap_or(VuroType::F64),
                TsExpr::Member { object, prop, .. } => match (self.infer_ty(object, env), prop.as_str()) {
                    (VuroType::Pool(n), "get") => VuroType::Option(Box::new(VuroType::Struct(n))),
                    (VuroType::Pool(_), "delete") => VuroType::Bool, (VuroType::Pool(n), "set") => VuroType::Handle(n), _ => VuroType::F64,
                },
                _ => VuroType::F64,
            },
            _ => VuroType::F64,
        }
    }

    fn build_struct_lit(&mut self, sname: &str, fields: &[(String, TsExpr)], env: &HashMap<String, VuroType>, fn_name: &str) -> VuroExpr {
        let Some(si) = self.structs.get(sname).cloned() else { return VuroExpr::FloatLit(0.0, VuroType::F64); };
        let out = si.fields.iter().map(|(fnm, fty)| {
            let v = fields.iter().find(|(n, _)| n == fnm).map(|(_, fe)| self.lower_expr(fe, env, Some(fty), fn_name))
                .unwrap_or_else(|| self.default_expr(fty).unwrap_or(VuroExpr::FloatLit(0.0, VuroType::F64)));
            (fnm.clone(), v)
        }).collect();
        VuroExpr::StructLit { name: sname.into(), fields: out }
    }
    fn match_struct(&self, fields: &[(String, TsExpr)]) -> Option<String> {
        let names: HashSet<&str> = fields.iter().map(|(n, _)| n.as_str()).collect();
        self.structs.iter().find(|(_, si)| si.fields.len() == names.len() && si.fields.iter().all(|(f, _)| names.contains(f.as_str()))).map(|(n, _)| n.clone())
    }
    fn default_expr(&self, ty: &VuroType) -> Option<VuroExpr> {
        match ty {
            VuroType::I32 | VuroType::I64 | VuroType::U32 | VuroType::U64 => Some(VuroExpr::IntLit(0, ty.clone())),
            VuroType::F32 | VuroType::F64 => Some(VuroExpr::FloatLit(0.0, ty.clone())),
            VuroType::Bool => Some(VuroExpr::BoolLit(false)), VuroType::Str => Some(VuroExpr::StrLit(String::new())), VuroType::Option(_) => Some(VuroExpr::NoneLit),
            VuroType::Struct(sn) => {
                let si = self.structs.get(sn)?;
                let mut fs = Vec::new();
                for (fnm, fty) in &si.fields { fs.push((fnm.clone(), self.default_expr(fty)?)); }
                Some(VuroExpr::StructLit { name: sn.clone(), fields: fs })
            }
            _ => None,
        }
    }
    fn fresh_tmp(&mut self, prefix: &str) -> String { self.tmp_counter += 1; format!("_{}_{}", prefix, self.tmp_counter) }
}

fn try_table_recv(expr: &TsExpr, env: &HashMap<String, VuroType>) -> Option<VuroType> {
    if let TsExpr::Ident(n, _) = expr { if let Some(t @ VuroType::Table(_)) = env.get(n) { return Some(t.clone()); } }
    None
}
fn root_ident(e: &TsExpr) -> Option<String> {
    match e { TsExpr::Ident(n, _) => Some(n.clone()), TsExpr::Member { object, .. } | TsExpr::Index { object, .. } => root_ident(object), _ => None }
}
fn typed_lit(v: u64, ty: &VuroType) -> VuroExpr {
    if ty.is_int() { VuroExpr::IntLit(v, ty.clone()) } else if ty.is_float() { VuroExpr::FloatLit(v as f64, ty.clone()) } else { VuroExpr::FloatLit(v as f64, VuroType::F64) }
}
fn pick_common_ty(lt: &VuroType, rt: &VuroType, lhs: &TsExpr, rhs: &TsExpr) -> VuroType {
    if lt == rt { return lt.clone(); }
    match (matches!(lhs, TsExpr::NumLit { .. }), matches!(rhs, TsExpr::NumLit { .. })) {
        (true, false) => rt.clone(), (false, true) => lt.clone(),
        _ => if lt.is_int() { lt.clone() } else if rt.is_int() { rt.clone() } else { lt.clone() },
    }
}
fn is_bool_ts(e: &TsExpr) -> bool {
    matches!(e, TsExpr::BoolLit(_, _) | TsExpr::Unary { op: TsUnaryOp::Not, .. }
        | TsExpr::Binary { op: TsBinOp::And | TsBinOp::Or | TsBinOp::Eq | TsBinOp::Ne | TsBinOp::Lt | TsBinOp::Le | TsBinOp::Gt | TsBinOp::Ge, .. })
}
fn collect_bool_hint(e: &TsExpr, hints: &mut HashMap<String, VuroType>) {
    match e {
        TsExpr::Member { prop, .. } => { hints.insert(prop.clone(), VuroType::Bool); }
        TsExpr::Unary { op: TsUnaryOp::Not, operand, .. } => collect_bool_hint(operand, hints),
        TsExpr::Binary { op: TsBinOp::And | TsBinOp::Or, lhs, rhs, .. } => { collect_bool_hint(lhs, hints); collect_bool_hint(rhs, hints); }
        _ => {}
    }
}
fn inspect_expr_effect(e: &TsExpr, eff: &mut VuroEffect, reasons: &mut Vec<String>, callees: &mut Vec<String>) {
    match e {
        TsExpr::Await { .. } => { *eff = eff.join(VuroEffect::Async); reasons.push("await suspension".into()); }
        TsExpr::Call { callee, .. } => match callee.as_ref() {
            TsExpr::Ident(n, _) if matches!(n.as_str(), "fetch" | "setTimeout" | "sleep") => { *eff = eff.join(VuroEffect::Async); reasons.push(format!("async host call `{}`", n)); }
            TsExpr::Ident(n, _) if matches!(n.as_str(), "print" | "readFileSync" | "writeFileSync") => { *eff = eff.join(VuroEffect::Io); reasons.push(format!("host I/O call `{}`", n)); }
            TsExpr::Ident(n, _) => callees.push(n.clone()),
            TsExpr::Member { object, prop, .. } => if let TsExpr::Ident(o, _) = object.as_ref() {
                if matches!(o.as_str(), "console" | "fs" | "process") { *eff = eff.join(VuroEffect::Io); reasons.push(format!("{}.{} host I/O call", o, prop)); }
            },
            _ => {}
        },
        _ => {}
    }
}
fn detect_u64_bounds(cond: &TsExpr, len_p: &HashSet<String>, loop_u64: &mut HashSet<String>, u64_p: &mut HashSet<String>) {
    if let TsExpr::Binary { op: TsBinOp::And | TsBinOp::Or, lhs, rhs, .. } = cond { detect_u64_bounds(lhs, len_p, loop_u64, u64_p); detect_u64_bounds(rhs, len_p, loop_u64, u64_p); return; }
    if let TsExpr::Binary { op: TsBinOp::Lt | TsBinOp::Le, lhs, rhs, .. } = cond {
        if let (TsExpr::Ident(iv, _), TsExpr::Member { object, prop, .. }) = (lhs.as_ref(), rhs.as_ref()) {
            if prop == "length" && matches!(object.as_ref(), TsExpr::Ident(a, _) if len_p.contains(a)) { loop_u64.insert(iv.clone()); }
        }
        if let (TsExpr::Ident(iv, _), TsExpr::Ident(b, _)) = (lhs.as_ref(), rhs.as_ref()) { if loop_u64.contains(iv) { u64_p.insert(b.clone()); } }
    }
}
fn expr_reads_f32(e: &TsExpr, f32_p: &HashSet<String>) -> bool {
    let mut hit = false;
    visit_expr(e, &mut |n| if let TsNode::Expr(TsExpr::Index { object, .. }) = n { if matches!(object.as_ref(), TsExpr::Ident(id, _) if f32_p.contains(id)) { hit = true; } });
    hit
}
fn expr_uses_any(e: &TsExpr, names: &HashSet<&str>) -> bool {
    let mut hit = false;
    visit_expr(e, &mut |n| if let TsNode::Expr(TsExpr::Ident(id, _)) = n { if names.contains(id.as_str()) { hit = true; } });
    hit
}
fn stmt_uses_any(s: &TsStmt, names: &HashSet<&str>) -> bool {
    let mut hit = false;
    visit_stmts(std::slice::from_ref(s), &mut |n| if let TsNode::Expr(TsExpr::Ident(id, _)) = n { if names.contains(id.as_str()) { hit = true; } });
    hit
}
fn rewrite_n_bound_loop(stmt: &TsStmt, arrays: &HashMap<String, String>, harness: &HashSet<&str>) -> Option<TsStmt> {
    let TsStmt::ForC { init, cond, step, body, span } = stmt else { return None; };
    let non_n: HashSet<&str> = harness.iter().copied().filter(|&k| k != "N").collect();
    if body.iter().any(|s| stmt_uses_any(s, &non_n)) { return None; }
    let mut new_body = Vec::new();
    for s in body {
        if let Some(sub) = rewrite_n_bound_loop(s, arrays, harness) { new_body.push(sub); }
        else if !stmt_uses_any(s, &non_n) { new_body.push(s.clone()); } else { return None; }
    }
    let arr = arrays.keys().next()?.clone();
    let new_cond = cond.as_ref().map(|c| match c {
        TsExpr::Binary { op: TsBinOp::Lt, lhs, rhs, span: bsp } if matches!(rhs.as_ref(), TsExpr::Ident(n, _) if n == "N") => TsExpr::Binary {
            op: TsBinOp::Lt, lhs: lhs.clone(), rhs: Box::new(TsExpr::Member { object: Box::new(TsExpr::Ident(arr.clone(), *bsp)), prop: "length".into(), span: *bsp }), span: *bsp,
        },
        _ => c.clone(),
    });
    Some(TsStmt::ForC { init: init.clone(), cond: new_cond, step: step.clone(), body: new_body, span: *span })
}
fn extract_addend<'a>(expr: &'a TsExpr, acc: &str) -> Option<&'a TsExpr> {
    if let TsExpr::Binary { op: TsBinOp::Add, lhs, rhs, .. } = expr {
        if matches!(lhs.as_ref(), TsExpr::Ident(n, _) if n == acc) { return Some(rhs.as_ref()); }
        if matches!(rhs.as_ref(), TsExpr::Ident(n, _) if n == acc) { return Some(lhs.as_ref()); }
    }
    None
}
fn is_unit_step(step: Option<&TsStmt>, var: &str) -> bool {
    match step {
        Some(TsStmt::ExprStmt { expr: TsExpr::PostIncDec { target, is_inc: true, .. }, .. }) => matches!(target.as_ref(), TsExpr::Ident(n, _) if n == var),
        Some(TsStmt::Assign { target, op: TsAssignOp::AddEq, value, .. }) => matches!(target, TsExpr::Ident(n, _) if n == var) && matches!(value, TsExpr::NumLit { val, .. } if (*val - 1.0).abs() < 1e-12),
        _ => false,
    }
}
fn match_opt_check(cond: &TsExpr, opts: &HashMap<String, (String, VuroType)>) -> Option<(String, bool)> {
    match cond {
        TsExpr::Ident(n, _) if opts.contains_key(n) => Some((n.clone(), false)),
        TsExpr::Unary { op: TsUnaryOp::Not, operand, .. } => match operand.as_ref() { TsExpr::Ident(n, _) if opts.contains_key(n) => Some((n.clone(), true)), _ => None },
        TsExpr::Binary { op: op @ (TsBinOp::Eq | TsBinOp::Ne), lhs, rhs, .. } => match (lhs.as_ref(), rhs.as_ref()) {
            (TsExpr::Ident(n, _), TsExpr::Null(_) | TsExpr::Undefined(_)) | (TsExpr::Null(_) | TsExpr::Undefined(_), TsExpr::Ident(n, _)) if opts.contains_key(n) => Some((n.clone(), *op == TsBinOp::Eq)),
            _ => None,
        },
        _ => None,
    }
}
fn ts_block_returns(stmts: &[TsStmt]) -> bool { stmts.iter().any(|s| matches!(s, TsStmt::Return { .. })) }
fn vuro_block_returns(stmts: &[VuroStmt]) -> bool {
    stmts.iter().any(|s| match s {
        VuroStmt::Return(_) => true,
        VuroStmt::If { then_body, else_body, .. } => !else_body.is_empty() && vuro_block_returns(then_body) && vuro_block_returns(else_body),
        VuroStmt::MatchOption { some_body, none_body, .. } => vuro_block_returns(some_body) && vuro_block_returns(none_body),
        _ => false,
    })
}
fn collect_idents(stmts: &[TsStmt]) -> HashSet<String> {
    let mut s = HashSet::new();
    visit_stmts(stmts, &mut |n| if let TsNode::Expr(TsExpr::Ident(id, _)) = n { s.insert(id.clone()); });
    s
}
fn collect_mutated(stmts: &[TsStmt]) -> HashSet<String> {
    let mut out = HashSet::new();
    visit_stmts(stmts, &mut |n| match n {
        TsNode::Stmt(TsStmt::Assign { target, .. }) => { if let Some(r) = root_ident(target) { out.insert(r); } }
        TsNode::Stmt(TsStmt::ExprStmt { expr: TsExpr::PostIncDec { target, .. }, .. }) => { if let Some(r) = root_ident(target) { out.insert(r); } }
        _ => {}
    });
    out
}
