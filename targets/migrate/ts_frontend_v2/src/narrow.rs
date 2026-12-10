// SPDX-License-Identifier: Apache-2.0
//! Flow-sensitive TypeScript control-flow type narrower, 3-tier compatibility
//! classifier (`TierAPure` / `TierBWebAbi` / `TierCDynamic`), and lowering into
//! `vuro_v14_core::types::Ty`.

use std::collections::{BTreeMap, BTreeSet};
use vuro_v14_core::types::{EffectRow, Ty};
use crate::ast::*;
use crate::dts::AmbientIndex;

const WEB_ABI_TYPES: &[&str] = &[
    "AbortSignal", "CanvasRenderingContext2D", "Crypto", "Document", "Element", "Event",
    "EventTarget", "Headers", "HTMLElement", "Location", "MessagePort", "Navigator", "Node",
    "ReadableStream", "Request", "Response", "Storage", "SubtleCrypto", "URL", "WebSocket",
    "Window", "Worker",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum CompatTier { TierAPure, TierBWebAbi, TierCDynamic }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectShape {
    pub name: Option<String>,
    pub fields: BTreeMap<String, TsType>,
    pub has_index_sig: bool,
    pub is_class_instance: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)] pub struct TypePredicate { pub param_index: usize, pub target: Box<TsType>, pub asserts: bool }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsType {
    Any, Unknown, Never, Void, Undefined, Null, Boolean, Number, String, BigInt, Symbol,
    LitStr(String), LitNum(String), LitBool(bool),
    Object(ObjectShape), Array(Box<TsType>), Tuple(Vec<TsType>),
    Function { params: Vec<TsType>, ret: Box<TsType>, predicate: Option<TypePredicate> },
    Promise(Box<TsType>), Union(Vec<TsType>), Intersection(Vec<TsType>), Named(String, Vec<TsType>),
}

impl TsType {
    pub fn object(name: Option<String>, fields: BTreeMap<String, TsType>) -> Self {
        Self::Object(ObjectShape { name, fields, has_index_sig: false, is_class_instance: false })
    }
    pub fn anon_obj() -> Self { Self::object(None, BTreeMap::new()) }
    pub fn is_singleton(&self) -> bool {
        matches!(self, Self::LitStr(_) | Self::LitNum(_) | Self::LitBool(_) | Self::Null | Self::Undefined | Self::Void)
    }

    /// Canonicalizes a union by flattening, discarding `never`, deduplicating, and folding covered literals.
    pub fn union(items: Vec<TsType>) -> TsType {
        let mut flat = Vec::new();
        for item in items {
            match item {
                TsType::Never => {}
                TsType::Union(inner) => flat.extend(inner),
                other => flat.push(other),
            }
        }
        let has_str = flat.contains(&TsType::String);
        let has_num = flat.contains(&TsType::Number);
        let has_bool = flat.contains(&TsType::Boolean)
            || (flat.contains(&TsType::LitBool(true)) && flat.contains(&TsType::LitBool(false)));
        let mut out = Vec::new();
        if has_bool && !flat.contains(&TsType::Boolean) { out.push(TsType::Boolean); }
        for t in flat {
            if (has_str && matches!(t, TsType::LitStr(_)))
                || (has_num && matches!(t, TsType::LitNum(_)))
                || (has_bool && matches!(t, TsType::LitBool(_))) { continue; }
            if !out.contains(&t) { out.push(t); }
        }
        match out.len() { 0 => TsType::Never, 1 => out.pop().unwrap(), _ => TsType::Union(out) }
    }
    pub fn members(&self) -> Vec<&TsType> {
        match self { TsType::Union(xs) => xs.iter().collect(), TsType::Never => Vec::new(), other => vec![other] }
    }
    pub fn label(&self) -> String {
        match self {
            Self::Any => "any".into(), Self::Unknown => "unknown".into(), Self::Never => "never".into(),
            Self::Void => "void".into(), Self::Undefined => "undefined".into(), Self::Null => "null".into(),
            Self::Boolean => "boolean".into(), Self::Number => "number".into(), Self::String => "string".into(),
            Self::BigInt => "bigint".into(), Self::Symbol => "symbol".into(),
            Self::LitStr(s) => format!("\"{s}\""), Self::LitNum(n) => n.clone(), Self::LitBool(b) => b.to_string(),
            Self::Object(s) => s.name.clone().unwrap_or_else(|| {
                let fs: Vec<String> = s.fields.iter().map(|(k, v)| format!("{k}: {}", v.label())).collect();
                format!("{{ {} }}", fs.join("; "))
            }),
            Self::Array(t) => format!("{}[]", t.label()),
            Self::Tuple(xs) => format!("[{}]", xs.iter().map(Self::label).collect::<Vec<_>>().join(", ")),
            Self::Function { .. } => "function".into(),
            Self::Promise(t) => format!("Promise<{}>", t.label()),
            Self::Union(xs) => xs.iter().map(Self::label).collect::<Vec<_>>().join(" | "),
            Self::Intersection(xs) => xs.iter().map(Self::label).collect::<Vec<_>>().join(" & "),
            Self::Named(n, a) if a.is_empty() => n.clone(),
            Self::Named(n, a) => format!("{n}<{}>", a.iter().map(Self::label).collect::<Vec<_>>().join(", ")),
        }
    }
}
fn named_tier(name: &str) -> Option<CompatTier> {
    if WEB_ABI_TYPES.contains(&name) { Some(CompatTier::TierBWebAbi) }
    else if matches!(name, "Function" | "Proxy" | "Reflect" | "Object") { Some(CompatTier::TierCDynamic) }
    else { None }
}

/// Classifies a narrowed TypeScript type into Vuro's 3-tier migration partition.
pub fn classify_tier(ty: &TsType) -> CompatTier {
    match ty {
        TsType::Any | TsType::Unknown | TsType::Symbol => CompatTier::TierCDynamic,
        TsType::Object(s) => s.name.as_deref().and_then(named_tier).unwrap_or_else(|| {
            if s.has_index_sig { CompatTier::TierCDynamic }
            else { s.fields.values().map(classify_tier).max().unwrap_or(CompatTier::TierAPure) }
        }),
        TsType::Array(t) | TsType::Promise(t) => classify_tier(t),
        TsType::Tuple(xs) | TsType::Union(xs) | TsType::Intersection(xs) => {
            xs.iter().map(classify_tier).max().unwrap_or(CompatTier::TierAPure)
        }
        TsType::Function { params, ret, .. } => {
            params.iter().map(classify_tier).chain(std::iter::once(classify_tier(ret))).max().unwrap_or(CompatTier::TierAPure)
        }
        TsType::Named(n, args) => named_tier(n).unwrap_or_else(|| {
            args.iter().map(classify_tier).max().unwrap_or(CompatTier::TierAPure)
        }),
        _ => CompatTier::TierAPure,
    }
}

/// Lowers pure/ADT `TsType` values into `vuro_v14_core::types::Ty`; returns `None` for dynamic Tier-C types.
pub fn to_vuro_ty(ty: &TsType) -> Option<Ty> {
    match ty {
        TsType::Any | TsType::Unknown | TsType::Symbol => None,
        TsType::Number | TsType::LitNum(_) => Some(Ty::f64()),
        TsType::BigInt => Some(Ty::i64()),
        TsType::Boolean | TsType::LitBool(_) => Some(Ty::Bool),
        TsType::String | TsType::LitStr(_) => Some(Ty::Str),
        TsType::Void | TsType::Undefined | TsType::Null => Some(Ty::Unit),
        TsType::Never => Some(Ty::named("Never", vec![])),
        TsType::Array(inner) => Some(Ty::Slice(Box::new(to_vuro_ty(inner)?))),
        TsType::Tuple(xs) => Some(Ty::Tuple(xs.iter().map(to_vuro_ty).collect::<Option<Vec<_>>>()?)),
        TsType::Promise(inner) => Some(Ty::future(to_vuro_ty(inner)?)),
        TsType::Object(s) if !s.has_index_sig => Some(Ty::named(s.name.clone().unwrap_or_else(|| "AnonRecord".into()), vec![])),
        TsType::Object(_) => None,
        TsType::Function { params, ret, .. } => Some(Ty::FnRef {
            params: params.iter().map(to_vuro_ty).collect::<Option<Vec<_>>>()?,
            ret: Box::new(to_vuro_ty(ret)?),
            effects: EffectRow::pure(),
        }),
        TsType::Named(n, args) if args.is_empty() => Some(match n.as_str() {
            "Uint8Array" => Ty::Slice(Box::new(Ty::u8())), "Uint8ClampedArray" => Ty::Slice(Box::new(Ty::u8_clamped())),
            "Int8Array" => Ty::Slice(Box::new(Ty::i8())), "Uint16Array" => Ty::Slice(Box::new(Ty::u16())),
            "Int16Array" => Ty::Slice(Box::new(Ty::i16())), "Uint32Array" => Ty::Slice(Box::new(Ty::u32())),
            "Int32Array" => Ty::Slice(Box::new(Ty::i32())), "Float32Array" => Ty::Slice(Box::new(Ty::f32())),
            "Float64Array" => Ty::Slice(Box::new(Ty::f64())), other => Ty::named(other, vec![]),
        }),
        TsType::Named(n, args) => Some(Ty::named(n, args.iter().map(to_vuro_ty).collect::<Option<Vec<_>>>()?)),
        TsType::Union(xs) => {
            let nn: Vec<&TsType> = xs.iter().filter(|t| !matches!(t, TsType::Null | TsType::Undefined | TsType::Void)).collect();
            if nn.len() == 1 && nn.len() < xs.len() { return Some(Ty::named("Option", vec![to_vuro_ty(nn[0])?])); }
            let mapped = xs.iter().map(to_vuro_ty).collect::<Option<Vec<_>>>()?;
            Some(Ty::named(if has_discriminant(xs) { "TaggedUnion" } else { "Union" }, mapped))
        }
        TsType::Intersection(xs) => Some(Ty::named("Intersection", xs.iter().map(to_vuro_ty).collect::<Option<Vec<_>>>()?)),
    }
}
fn has_discriminant(members: &[TsType]) -> bool {
    let Some(TsType::Object(first)) = members.first() else { return false };
    first.fields.iter().any(|(k, v)| {
        v.is_singleton() && members.iter().all(|m| matches!(m, TsType::Object(s) if s.fields.get(k).is_some_and(TsType::is_singleton)))
    })
}

#[derive(Debug, Clone)]
pub struct TypeEnv {
    pub bindings: BTreeMap<String, TsType>,
    pub type_defs: BTreeMap<String, TsType>,
    pub predicates: BTreeMap<String, TypePredicate>,
    pub class_names: BTreeSet<String>,
    pub reachable: bool,
}

impl Default for TypeEnv {
    fn default() -> Self {
        Self { bindings: BTreeMap::new(), type_defs: BTreeMap::new(), predicates: BTreeMap::new(), class_names: BTreeSet::new(), reachable: true }
    }
}

impl TypeEnv {
    pub fn get(&self, name: &str) -> Option<&TsType> { self.bindings.get(name) }
    pub fn join(a: &Self, b: &Self) -> Self {
        match (a.reachable, b.reachable) {
            (false, false) => Self { reachable: false, ..a.clone() },
            (true, false) => a.clone(),
            (false, true) => b.clone(),
            (true, true) => {
                let mut out = a.clone();
                for (k, vb) in &b.bindings {
                    out.bindings.entry(k.clone()).and_modify(|va| *va = TsType::union(vec![va.clone(), vb.clone()])).or_insert_with(|| vb.clone());
                }
                out
            }
        }
    }
    pub fn expand(&self, ty: &TsType, depth: usize) -> TsType {
        if depth > 16 { return ty.clone(); }
        match ty {
            TsType::Named(n, args) if args.is_empty() => self.type_defs.get(n).map_or_else(|| ty.clone(), |d| self.expand(d, depth + 1)),
            TsType::Union(xs) => TsType::union(xs.iter().map(|x| self.expand(x, depth + 1)).collect()),
            other => other.clone(),
        }
    }
    pub fn lower_type_ann(&self, ann: &TypeAnn) -> TsType {
        match ann {
            TypeAnn::Primitive(p) => match p {
                PrimType::String => TsType::String, PrimType::Number => TsType::Number, PrimType::Boolean => TsType::Boolean,
                PrimType::BigInt => TsType::BigInt, PrimType::Symbol => TsType::Symbol, PrimType::Void => TsType::Void,
                PrimType::Undefined => TsType::Undefined, PrimType::Null => TsType::Null, PrimType::Never => TsType::Never,
                PrimType::Unknown => TsType::Unknown, PrimType::Any => TsType::Any, PrimType::Object => TsType::anon_obj(),
            },
            TypeAnn::LitStr(s) => TsType::LitStr(s.clone()),
            TypeAnn::LitNum(n) => TsType::LitNum(n.clone()),
            TypeAnn::LitBool(b) => TsType::LitBool(*b),
            TypeAnn::Array(t) => TsType::Array(Box::new(self.lower_type_ann(t))),
            TypeAnn::Readonly(t) | TypeAnn::Paren(t) => self.lower_type_ann(t),
            TypeAnn::Tuple(xs) => TsType::Tuple(xs.iter().map(|e| self.lower_type_ann(&e.ty)).collect()),
            TypeAnn::Union(xs) => TsType::union(xs.iter().map(|t| self.lower_type_ann(t)).collect()),
            TypeAnn::Intersection(xs) => {
                let lowered: Vec<TsType> = xs.iter().map(|t| self.expand(&self.lower_type_ann(t), 0)).collect();
                if lowered.iter().all(|t| matches!(t, TsType::Object(_))) {
                    let (mut fields, mut has_index_sig) = (BTreeMap::new(), false);
                    for t in lowered { if let TsType::Object(s) = t { fields.extend(s.fields); has_index_sig |= s.has_index_sig; } }
                    TsType::Object(ObjectShape { name: None, fields, has_index_sig, is_class_instance: false })
                } else { TsType::Intersection(lowered) }
            }
            TypeAnn::Object(members) => self.lower_object_members(None, members, false),
            TypeAnn::Ref { name, args } => match name.as_str() {
                "Array" | "ReadonlyArray" if args.len() == 1 => TsType::Array(Box::new(self.lower_type_ann(&args[0]))),
                "Promise" if args.len() == 1 => TsType::Promise(Box::new(self.lower_type_ann(&args[0]))),
                _ => {
                    let la: Vec<TsType> = args.iter().map(|a| self.lower_type_ann(a)).collect();
                    if la.is_empty() { if let Some(def) = self.type_defs.get(name) { return def.clone(); } }
                    TsType::Named(name.clone(), la)
                }
            },
            TypeAnn::Function { params, ret, .. } => {
                let pnames: Vec<Option<&str>> = params.iter().map(|p| p.name.as_deref()).collect();
                let (ret_ty, predicate) = self.lower_ret_and_pred(&pnames, ret);
                TsType::Function { params: params.iter().map(|p| self.lower_type_ann(&p.ty)).collect(), ret: Box::new(ret_ty), predicate }
            }
            TypeAnn::KeyOf(inner) => match self.expand(&self.lower_type_ann(inner), 0) {
                TsType::Object(s) => TsType::union(s.fields.keys().cloned().map(TsType::LitStr).collect()),
                _ => TsType::String,
            },
            TypeAnn::Predicate { .. } => TsType::Boolean,
            TypeAnn::TemplateLit { .. } => TsType::String,
            TypeAnn::TypeOf(name) => self.bindings.get(name).cloned().unwrap_or(TsType::Unknown),
            _ => TsType::Unknown,
        }
    }
    pub(crate) fn lower_ret_and_pred(&self, param_names: &[Option<&str>], ret: &TypeAnn) -> (TsType, Option<TypePredicate>) {
        if let TypeAnn::Predicate { asserts, param, ty } = ret {
            let param_index = param_names.iter().position(|n| *n == Some(param.as_str())).unwrap_or(0);
            let target = Box::new(ty.as_deref().map_or(TsType::Unknown, |t| self.lower_type_ann(t)));
            return (if *asserts { TsType::Void } else { TsType::Boolean }, Some(TypePredicate { param_index, target, asserts: *asserts }));
        }
        (self.lower_type_ann(ret), None)
    }
    pub(crate) fn lower_object_members(&self, name: Option<String>, members: &[TypeMember], is_class_instance: bool) -> TsType {
        let (mut fields, mut has_index_sig) = (BTreeMap::new(), false);
        for m in members {
            match m {
                TypeMember::Property { key, ty, optional, .. } => if let Some(k) = key.static_name() {
                    let lt = self.lower_type_ann(ty);
                    fields.insert(k.to_string(), if *optional { TsType::union(vec![lt, TsType::Undefined]) } else { lt });
                },
                TypeMember::Method { key, params, ret, .. } => if let Some(k) = key.static_name() {
                    fields.insert(k.to_string(), TsType::Function {
                        params: params.iter().map(|p| self.lower_type_ann(&p.ty)).collect(),
                        ret: Box::new(self.lower_type_ann(ret)), predicate: None,
                    });
                },
                TypeMember::IndexSig(_) => has_index_sig = true,
                TypeMember::CallSig { .. } => {}
            }
        }
        TsType::Object(ObjectShape { name, fields, has_index_sig, is_class_instance })
    }
    pub(crate) fn merge_interface(&mut self, name: &str, members: &[TypeMember]) -> TsType {
        let mut shape = self.lower_object_members(Some(name.to_string()), members, false);
        if let (Some(TsType::Object(prev)), TsType::Object(ref mut cur)) = (self.type_defs.get(name), &mut shape) {
            for (k, v) in &prev.fields { cur.fields.entry(k.clone()).or_insert_with(|| v.clone()); }
            cur.has_index_sig |= prev.has_index_sig;
        }
        self.type_defs.insert(name.to_string(), shape.clone());
        shape
    }
    pub(crate) fn lower_class_shape(&mut self, name: &str, members: &[ClassMember]) -> TsType {
        let mut fields = BTreeMap::new();
        for m in members {
            if let ClassMember::Field { key, ty, is_static: false, .. } = m {
                if let Some(k) = key.static_name() {
                    fields.insert(k.to_string(), ty.as_ref().map_or(TsType::Unknown, |t| self.lower_type_ann(t)));
                }
            }
        }
        let shape = TsType::Object(ObjectShape { name: Some(name.to_string()), fields, has_index_sig: false, is_class_instance: true });
        self.class_names.insert(name.to_string());
        self.type_defs.insert(name.to_string(), shape.clone());
        shape
    }
    pub(crate) fn lower_enum_type(&mut self, name: &str, members: &[EnumMember]) -> TsType {
        let ut = TsType::union(members.iter().enumerate().map(|(i, m)| match &m.init {
            Some(Expr::Str(s, _)) => TsType::LitStr(s.clone()),
            Some(Expr::Number { raw, .. }) => TsType::LitNum(raw.clone()),
            _ => TsType::LitNum(i.to_string()),
        }).collect());
        self.type_defs.insert(name.to_string(), ut.clone());
        ut
    }
    pub(crate) fn lower_fn_sig(&self, f: &FnDecl, default_ret: TsType) -> (TsType, Option<TypePredicate>) {
        let pnames: Vec<Option<&str>> = f.params.iter().map(|p| match &p.pat { Pattern::Ident(n, _) => Some(n.as_str()), _ => None }).collect();
        let params = f.params.iter().map(|p| p.ty.as_ref().map_or(TsType::Unknown, |t| self.lower_type_ann(t))).collect();
        let (ret, pred) = f.ret_type.as_deref().map_or((default_ret, None), |r| self.lower_ret_and_pred(&pnames, r));
        (TsType::Function { params, ret: Box::new(ret), predicate: pred.clone() }, pred)
    }
}

#[derive(Debug, Clone)]
pub struct NarrowingSnapshot {
    pub scope: String, pub event: String, pub var: String, pub ty: TsType,
    pub tier: CompatTier, pub vuro_ty: Option<Ty>, pub span: Span,
}

#[derive(Debug, Clone)]
pub struct SwitchReport {
    pub disc_expr: String, pub covered_tags: Vec<String>, pub missing_tags: Vec<String>,
    pub has_default: bool, pub exhaustive: bool, pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct AnalysisReport {
    pub snapshots: Vec<NarrowingSnapshot>,
    pub switches: Vec<SwitchReport>,
    pub expr_types: BTreeMap<(usize, usize), TsType>,
    pub fn_returns: BTreeMap<String, TsType>,
}

impl AnalysisReport {
    pub fn find(&self, scope: &str, event: &str, var: &str) -> Option<&TsType> {
        self.snapshots.iter().find(|s| s.scope == scope && s.event == event && s.var == var).map(|s| &s.ty)
    }
}

#[derive(Default)] pub struct TypeNarrower { base: TypeEnv, report: AnalysisReport }

impl TypeNarrower {
    pub fn new() -> Self { Self::default() }
    pub fn with_ambient(index: &AmbientIndex) -> Self {
        let mut n = Self::new();
        n.base.type_defs.extend(index.type_defs.iter().map(|(k, v)| (k.clone(), v.clone())));
        for (k, sym) in &index.globals {
            n.base.bindings.insert(k.clone(), sym.ty.clone());
            if let Some(pred) = &sym.predicate { n.base.predicates.insert(k.clone(), pred.clone()); }
            if matches!(&sym.ty, TsType::Object(s) if s.is_class_instance) { n.base.class_names.insert(k.clone()); }
        }
        n
    }
    pub fn analyze(mut self, program: &Program) -> AnalysisReport {
        let mut env = self.base.clone();
        for item in &program.items { self.hoist_item(&mut env, item); }
        for item in &program.items { self.check_item(&mut env, "<module>", item); }
        self.report
    }
    fn record_diff(&mut self, scope: &str, event: &str, before: &TypeEnv, after: &TypeEnv, span: Span) {
        if !after.reachable { return; }
        for (k, ty) in &after.bindings {
            if before.bindings.get(k) != Some(ty) { self.record_var(scope, event, k, ty, span); }
        }
    }
    fn record_var(&mut self, scope: &str, event: &str, var: &str, ty: &TsType, span: Span) {
        self.report.snapshots.push(NarrowingSnapshot {
            scope: scope.into(), event: event.into(), var: var.into(), ty: ty.clone(),
            tier: classify_tier(ty), vuro_ty: to_vuro_ty(ty), span,
        });
    }
    fn hoist_item(&self, env: &mut TypeEnv, item: &ModuleItem) {
        match item {
            ModuleItem::Stmt(s) => self.hoist_stmt(env, s),
            ModuleItem::ExportNamed { decl: Some(s), .. } => self.hoist_stmt(env, s),
            ModuleItem::ExportDefault { value: ExportDefaultValue::Fn(f), .. } => self.hoist_fn(env, f),
            ModuleItem::ExportDefault { value: ExportDefaultValue::Class(c), .. } => {
                if let Some(name) = &c.name { let sh = env.lower_class_shape(name, &c.members); env.bindings.insert(name.clone(), sh); }
            }
            _ => {}
        }
    }
    fn hoist_stmt(&self, env: &mut TypeEnv, stmt: &Stmt) {
        match stmt {
            Stmt::InterfaceDecl { name, members, .. } => { env.merge_interface(name, members); }
            Stmt::TypeAlias { name, ty, .. } => { let lt = env.lower_type_ann(ty); env.type_defs.insert(name.clone(), lt); }
            Stmt::EnumDecl { name, members, .. } => { env.lower_enum_type(name, members); }
            Stmt::ClassDecl(c) => if let Some(name) = &c.name { let sh = env.lower_class_shape(name, &c.members); env.bindings.insert(name.clone(), sh); },
            Stmt::FnDecl(f) => self.hoist_fn(env, f),
            _ => {}
        }
    }
    fn hoist_fn(&self, env: &mut TypeEnv, f: &FnDecl) {
        let Some(name) = &f.name else { return };
        let (ty, pred) = env.lower_fn_sig(f, TsType::Unknown);
        if let Some(p) = pred { env.predicates.insert(name.clone(), p); }
        env.bindings.insert(name.clone(), ty);
    }
    fn check_item(&mut self, env: &mut TypeEnv, scope: &str, item: &ModuleItem) {
        match item {
            ModuleItem::Stmt(s) => self.check_stmt(env, scope, s),
            ModuleItem::ExportNamed { decl: Some(s), .. } => self.check_stmt(env, scope, s),
            ModuleItem::ExportDefault { value: ExportDefaultValue::Fn(f), .. } => self.check_fn(env, f),
            ModuleItem::ExportDefault { value: ExportDefaultValue::Expr(e), .. } => { let _ = self.infer_expr(env, scope, e); }
            _ => {}
        }
    }
    fn check_fn(&mut self, outer: &TypeEnv, f: &FnDecl) {
        let Some(body) = &f.body else { return };
        let mut inner = TypeEnv { reachable: true, ..outer.clone() };
        let scope = f.name.as_deref().unwrap_or("<anon>");
        for p in &f.params {
            let mut ty = p.ty.as_ref().map_or(TsType::Unknown, |t| inner.lower_type_ann(t));
            if p.optional { ty = TsType::union(vec![ty, TsType::Undefined]); }
            self.bind_pattern(&mut inner, &p.pat, ty);
        }
        for s in &body.stmts { self.hoist_stmt(&mut inner, s); }
        for s in &body.stmts { if !inner.reachable { break; } self.check_stmt(&mut inner, scope, s); }
        if let Some(name) = &f.name {
            self.report.fn_returns.insert(name.clone(), f.ret_type.as_deref().map_or(TsType::Void, |r| inner.lower_type_ann(r)));
        }
    }
    fn bind_pattern(&self, env: &mut TypeEnv, pat: &Pattern, ty: TsType) {
        match pat {
            Pattern::Ident(n, _) => { env.bindings.insert(n.clone(), ty); }
            Pattern::Assign { left, .. } | Pattern::Rest(left, _) => self.bind_pattern(env, left, ty),
            Pattern::Object(props, _) => {
                let exp = env.expand(&ty, 0);
                for p in props {
                    if let ObjPatProp::KeyValue { key, value, .. } = p {
                        let fty = match (&exp, key.static_name()) {
                            (TsType::Object(s), Some(k)) => s.fields.get(k).cloned().unwrap_or(TsType::Unknown),
                            _ => TsType::Unknown,
                        };
                        self.bind_pattern(env, value, fty);
                    }
                }
            }
            Pattern::Array(elems, _) => {
                let exp = env.expand(&ty, 0);
                for (i, el) in elems.iter().enumerate() {
                    if let Some(p) = el {
                        let ety = match &exp {
                            TsType::Tuple(ts) => ts.get(i).cloned().unwrap_or(TsType::Unknown),
                            TsType::Array(inner) => (**inner).clone(),
                            _ => TsType::Unknown,
                        };
                        self.bind_pattern(env, p, ety);
                    }
                }
            }
        }
    }
    fn bind_decls(&mut self, env: &mut TypeEnv, scope: &str, decls: &[VarDeclarator], rec: bool) {
        for d in decls {
            let init_ty = d.init.as_ref().map(|e| self.infer_expr(env, scope, e));
            let ty = d.ty.as_ref().map(|a| env.lower_type_ann(a)).or(init_ty).unwrap_or(TsType::Undefined);
            if rec { if let Pattern::Ident(n, sp) = &d.pat { self.record_var(scope, "var", n, &ty, *sp); } }
            self.bind_pattern(env, &d.pat, ty);
        }
    }
    fn check_stmt(&mut self, env: &mut TypeEnv, scope: &str, stmt: &Stmt) {
        match stmt {
            Stmt::VarDecl { decls, .. } => self.bind_decls(env, scope, decls, true),
            Stmt::FnDecl(f) => self.check_fn(env, f),
            Stmt::Block(b) => for s in &b.stmts { if !env.reachable { break; } self.check_stmt(env, scope, s); },
            Stmt::If { cond, then_branch, else_branch, span } => {
                let _ = self.infer_expr(env, scope, cond);
                let before = env.clone();
                let (mut te, mut ee) = self.narrow_condition(env, cond);
                self.record_diff(scope, "then", &before, &te, *span);
                self.check_stmt(&mut te, scope, then_branch);
                if let Some(eb) = else_branch {
                    self.record_diff(scope, "else", &before, &ee, *span);
                    self.check_stmt(&mut ee, scope, eb);
                }
                *env = TypeEnv::join(&te, &ee);
                self.record_diff(scope, "after_if", &before, env, *span);
            }
            Stmt::Switch { disc, cases, span } => self.check_switch(env, scope, disc, cases, *span),
            Stmt::While { cond, body, span } => {
                let _ = self.infer_expr(env, scope, cond);
                let before = env.clone();
                let (mut body_env, exit_env) = self.narrow_condition(env, cond);
                self.record_diff(scope, "then", &before, &body_env, *span);
                self.check_stmt(&mut body_env, scope, body);
                *env = if stmt_contains_break(body) { TypeEnv::join(&before, &exit_env) } else { exit_env };
            }
            Stmt::For { init, cond, update, body, .. } => {
                match init {
                    Some(ForInit::Var(_, ds)) => self.bind_decls(env, scope, ds, false),
                    Some(ForInit::Expr(e)) => { let _ = self.infer_expr(env, scope, e); }
                    None => {}
                }
                let mut body_env = cond.as_ref().map_or_else(|| env.clone(), |c| self.narrow_condition(env, c).0);
                self.check_stmt(&mut body_env, scope, body);
                if let Some(u) = update { let _ = self.infer_expr(&mut body_env, scope, u); }
            }
            Stmt::Return(e, _) => { if let Some(x) = e { let _ = self.infer_expr(env, scope, x); } env.reachable = false; }
            Stmt::Throw(e, _) => { let _ = self.infer_expr(env, scope, e); env.reachable = false; }
            Stmt::Break(_, _) | Stmt::Continue(_, _) => { env.reachable = false; }
            Stmt::Try { block, catch, finally, .. } => {
                let mut te = env.clone();
                self.check_stmt(&mut te, scope, &Stmt::Block(block.clone()));
                *env = if let Some(c) = catch {
                    let mut ce = env.clone();
                    if let Some(p) = &c.param { let ty = c.ty.as_ref().map_or(TsType::Unknown, |a| ce.lower_type_ann(a)); self.bind_pattern(&mut ce, p, ty); }
                    self.check_stmt(&mut ce, scope, &Stmt::Block(c.body.clone()));
                    TypeEnv::join(&te, &ce)
                } else { te };
                if let Some(f) = finally { self.check_stmt(env, scope, &Stmt::Block(f.clone())); }
            }
            Stmt::Expr(expr, span) => {
                let _ = self.infer_expr(env, scope, expr);
                if let Expr::Call { callee, args, .. } = expr {
                    if let Expr::Ident(fname, _) = callee.as_ref() {
                        if let Some(pred) = env.predicates.get(fname).filter(|p| p.asserts).cloned() {
                            if let Some(Expr::Ident(v, _)) = args.get(pred.param_index) {
                                let cur = env.bindings.get(v).cloned().unwrap_or(TsType::Unknown);
                                let narrowed = narrow_predicate(env, &cur, &pred.target, true);
                                env.bindings.insert(v.clone(), narrowed.clone());
                                self.record_var(scope, "after_assert", v, &narrowed, *span);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    fn check_switch(&mut self, env: &mut TypeEnv, scope: &str, disc: &Expr, cases: &[SwitchCase], span: Span) {
        let (target_var, disc_field, disc_label) = match disc {
            Expr::Ident(v, _) => (Some(v.clone()), None, v.clone()),
            Expr::Member { object, prop: MemberProp::Ident(f), optional: false, .. } => match object.as_ref() {
                Expr::Ident(v, _) => (Some(v.clone()), Some(f.clone()), format!("{v}.{f}")),
                _ => (None, None, "<expr>".into()),
            },
            _ => (None, None, "<expr>".into()),
        };
        let mut remaining = target_var.as_ref().and_then(|v| env.bindings.get(v)).map(|t| env.expand(t, 0));
        let all_tags: Vec<String> = match (&remaining, &disc_field) {
            (Some(rem), Some(f)) => collect_disc_tags(rem, f),
            (Some(rem), None) => rem.members().iter().filter(|m| m.is_singleton()).map(|m| m.label()).collect(),
            _ => Vec::new(),
        };
        let (mut covered, mut has_default, mut exit_envs, mut carry_env) = (Vec::new(), false, Vec::new(), None::<TypeEnv>);
        for c in cases {
            let mut ce = env.clone();
            if let Some(lit) = c.test.as_ref().and_then(expr_to_literal) {
                let tag = lit.label();
                if !covered.contains(&tag) { covered.push(tag.clone()); }
                if let (Some(v), Some(rem)) = (&target_var, remaining.take()) {
                    let (matched, rest) = match &disc_field {
                        Some(f) => (narrow_discriminant(env, &rem, f, &lit, true), narrow_discriminant(env, &rem, f, &lit, false)),
                        None => (narrow_literal_eq(&rem, &lit, true), narrow_literal_eq(&rem, &lit, false)),
                    };
                    remaining = Some(rest);
                    ce.bindings.insert(v.clone(), matched);
                    if let Some(prev) = carry_env.take() { ce = TypeEnv::join(&prev, &ce); }
                    if let Some(cur) = ce.bindings.get(v).cloned() { self.record_var(scope, &format!("case:{tag}"), v, &cur, c.span); }
                }
            } else if c.test.is_none() {
                has_default = true;
                if let (Some(v), Some(rem)) = (&target_var, &remaining) {
                    ce.bindings.insert(v.clone(), rem.clone());
                    self.record_var(scope, "default", v, rem, c.span);
                }
            }
            for s in &c.stmts { if !ce.reachable { break; } self.check_stmt(&mut ce, scope, s); }
            if ce.reachable { carry_env = Some(ce); }
            else if c.stmts.iter().any(stmt_contains_break) { ce.reachable = true; exit_envs.push(ce); }
        }
        if let Some(last) = carry_env { exit_envs.push(last); }
        let missing: Vec<String> = all_tags.into_iter().filter(|t| !covered.contains(t)).collect();
        let exhaustive = has_default || remaining.as_ref().is_some_and(|r| *r == TsType::Never) || (!covered.is_empty() && missing.is_empty());
        self.report.switches.push(SwitchReport { disc_expr: disc_label, covered_tags: covered, missing_tags: missing, has_default, exhaustive, span });
        if !has_default && !exhaustive { exit_envs.push(env.clone()); }
        if let Some(first) = exit_envs.into_iter().reduce(|a, b| TypeEnv::join(&a, &b)) { *env = first; } else { env.reachable = false; }
    }
    pub fn infer_expr(&mut self, env: &TypeEnv, scope: &str, expr: &Expr) -> TsType {
        let ty = match expr {
            Expr::Ident(n, _) if n == "undefined" => TsType::Undefined,
            Expr::Ident(n, _) => env.bindings.get(n).cloned().unwrap_or(TsType::Unknown),
            Expr::Number { is_bigint: true, .. } => TsType::BigInt,
            Expr::Number { raw, .. } => TsType::LitNum(raw.clone()),
            Expr::Str(s, _) => TsType::LitStr(s.clone()),
            Expr::Bool(b, _) => TsType::LitBool(*b),
            Expr::Null(_) => TsType::Null,
            Expr::Regex { .. } => TsType::Named("RegExp".into(), vec![]),
            Expr::Template { .. } => TsType::String,
            Expr::Paren(e, _) | Expr::Satisfies { expr: e, .. } => self.infer_expr(env, scope, e),
            Expr::As { ty, .. } => env.lower_type_ann(ty),
            Expr::NonNull { expr: e, .. } => { let t = self.infer_expr(env, scope, e); narrow_nullish(&t, true, true, false) }
            Expr::Unary { op, .. } => match op {
                UnaryOp::TypeOf => TsType::String, UnaryOp::Not | UnaryOp::Delete => TsType::Boolean,
                UnaryOp::Void => TsType::Undefined, _ => TsType::Number,
            },
            Expr::Ternary { cond, then_expr, else_expr, span } => {
                let (te, ee) = self.narrow_condition(env, cond);
                self.record_diff(scope, "ternary_then", env, &te, *span);
                self.record_diff(scope, "ternary_else", env, &ee, *span);
                TsType::union(vec![self.infer_expr(&te, scope, then_expr), self.infer_expr(&ee, scope, else_expr)])
            }
            Expr::Binary { op: op @ (BinaryOp::And | BinaryOp::Or), left, right, span } => {
                let lt = self.infer_expr(env, scope, left);
                let (te, ee) = self.narrow_condition(env, left);
                let (branch, ev, keep_truthy) = if *op == BinaryOp::And { (&te, "rhs_and", false) } else { (&ee, "rhs_or", true) };
                self.record_diff(scope, ev, env, branch, *span);
                TsType::union(vec![narrow_truthy(&lt, keep_truthy), self.infer_expr(branch, scope, right)])
            }
            Expr::Binary { op: BinaryOp::Nullish, left, right, .. } => {
                let lt = self.infer_expr(env, scope, left);
                let nn = narrow_nullish(&lt, true, true, false);
                if narrow_nullish(&lt, true, true, true) == TsType::Never { nn } else { TsType::union(vec![nn, self.infer_expr(env, scope, right)]) }
            }
            Expr::Binary { op, .. } => if matches!(op, BinaryOp::Eq | BinaryOp::Ne | BinaryOp::StrictEq | BinaryOp::StrictNe | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge | BinaryOp::InstanceOf | BinaryOp::In) { TsType::Boolean } else { TsType::Number },
            Expr::Member { object, prop: MemberProp::Ident(f), optional, .. } => {
                let ot = env.expand(&self.infer_expr(env, scope, object), 0);
                let base = if *optional { narrow_nullish(&ot, true, true, false) } else { ot.clone() };
                let res = TsType::union(base.members().into_iter().map(|m| match m {
                    TsType::Object(s) => s.fields.get(f).cloned().unwrap_or(TsType::Unknown),
                    TsType::Array(_) | TsType::String | TsType::LitStr(_) if f == "length" => TsType::Number,
                    _ => TsType::Unknown,
                }).collect());
                if *optional && narrow_nullish(&ot, true, true, true) != TsType::Never { TsType::union(vec![res, TsType::Undefined]) } else { res }
            }
            Expr::Call { callee, is_new, .. } => {
                let ct = self.infer_expr(env, scope, callee);
                if *is_new {
                    match callee.as_ref() {
                        Expr::Ident(n, _) => env.type_defs.get(n).cloned().unwrap_or_else(|| TsType::Named(n.clone(), vec![])),
                        _ => TsType::anon_obj(),
                    }
                } else if let TsType::Function { ret, .. } = ct { *ret } else { TsType::Unknown }
            }
            Expr::Array(elems, _) => TsType::Array(Box::new(TsType::union(elems.iter().flatten().map(|e| self.infer_expr(env, scope, e)).collect()))),
            Expr::Object(props, _) => {
                let mut fields = BTreeMap::new();
                for p in props {
                    if let ObjProp::KeyValue { key, value, .. } = p {
                        if let Some(k) = key.static_name() { fields.insert(k.to_string(), self.infer_expr(env, scope, value)); }
                    }
                }
                TsType::object(None, fields)
            }
            Expr::Arrow { params, ret_type, .. } => TsType::Function {
                params: params.iter().map(|p| p.ty.as_ref().map_or(TsType::Unknown, |t| env.lower_type_ann(t))).collect(),
                ret: Box::new(ret_type.as_deref().map_or(TsType::Unknown, |r| env.lower_type_ann(r))), predicate: None,
            },
            Expr::JsxElement(_) | Expr::JsxFragment { .. } => TsType::Named("HTMLElement".into(), vec![]),
            _ => TsType::Unknown,
        };
        let sp = expr.span();
        self.report.expr_types.insert((sp.start, sp.end), ty.clone());
        ty
    }

    /// Computes `(then_env, else_env)` narrowed by a JavaScript/TypeScript guard expression.
    pub fn narrow_condition(&self, env: &TypeEnv, cond: &Expr) -> (TypeEnv, TypeEnv) {
        match cond {
            Expr::Paren(inner, _) => self.narrow_condition(env, inner),
            Expr::Unary { op: UnaryOp::Not, arg, .. } => { let (t, f) = self.narrow_condition(env, arg); (f, t) }
            Expr::Binary { op: BinaryOp::And, left, right, .. } => {
                let (lt, lf) = self.narrow_condition(env, left);
                let (rt, rf) = self.narrow_condition(&lt, right);
                (rt, TypeEnv::join(&lf, &rf))
            }
            Expr::Binary { op: BinaryOp::Or, left, right, .. } => {
                let (lt, lf) = self.narrow_condition(env, left);
                let (rt, rf) = self.narrow_condition(&lf, right);
                (TypeEnv::join(&lt, &rt), rf)
            }
            Expr::Binary { op: op @ (BinaryOp::StrictEq | BinaryOp::StrictNe | BinaryOp::Eq | BinaryOp::Ne), left, right, .. } => {
                let (pos, loose) = (matches!(op, BinaryOp::StrictEq | BinaryOp::Eq), matches!(op, BinaryOp::Eq | BinaryOp::Ne));
                self.try_narrow_eq(env, left, right, pos, loose).or_else(|| self.try_narrow_eq(env, right, left, pos, loose)).unwrap_or_else(|| (env.clone(), env.clone()))
            }
            Expr::Binary { op: BinaryOp::InstanceOf, left, right, .. } => match (left.as_ref(), right.as_ref()) {
                (Expr::Ident(v, _), Expr::Ident(c, _)) => update_pair(env, v, |cur| (narrow_instanceof(env, cur, c, true), narrow_instanceof(env, cur, c, false))),
                _ => (env.clone(), env.clone()),
            },
            Expr::Binary { op: BinaryOp::In, left, right, .. } => match (left.as_ref(), right.as_ref()) {
                (Expr::Str(p, _), Expr::Ident(v, _)) => update_pair(env, v, |cur| (narrow_in_prop(env, cur, p, true), narrow_in_prop(env, cur, p, false))),
                _ => (env.clone(), env.clone()),
            },
            Expr::Call { callee, args, .. } => {
                if let Expr::Member { object, prop: MemberProp::Ident(m), .. } = callee.as_ref() {
                    if matches!(object.as_ref(), Expr::Ident(a, _) if a == "Array") && m == "isArray" {
                        if let Some(Expr::Ident(v, _)) = args.first() {
                            return update_pair(env, v, |cur| (narrow_is_array(cur, true), narrow_is_array(cur, false)));
                        }
                    }
                }
                if let Expr::Ident(fname, _) = callee.as_ref() {
                    if let Some(pred) = env.predicates.get(fname) {
                        if let Some(Expr::Ident(v, _)) = args.get(pred.param_index) {
                            return update_pair(env, v, |cur| (narrow_predicate(env, cur, &pred.target, true), narrow_predicate(env, cur, &pred.target, false)));
                        }
                    }
                }
                (env.clone(), env.clone())
            }
            Expr::Ident(v, _) => update_pair(env, v, |cur| (narrow_truthy(cur, true), narrow_truthy(cur, false))),
            _ => (env.clone(), env.clone()),
        }
    }
    fn try_narrow_eq(&self, env: &TypeEnv, lhs: &Expr, rhs: &Expr, pos: bool, loose: bool) -> Option<(TypeEnv, TypeEnv)> {
        if let (Expr::Unary { op: UnaryOp::TypeOf, arg, .. }, Expr::Str(tag, _)) = (lhs, rhs) {
            if let Expr::Ident(v, _) = arg.as_ref() {
                return Some(update_pair(env, v, |c| (narrow_typeof(env, c, tag, pos), narrow_typeof(env, c, tag, !pos))));
            }
        }
        if let Expr::Ident(v, _) = lhs {
            return match rhs {
                Expr::Null(_) => Some(update_pair(env, v, |c| (narrow_nullish(c, true, loose, pos), narrow_nullish(c, true, loose, !pos)))),
                Expr::Ident(u, _) if u == "undefined" => Some(update_pair(env, v, |c| (narrow_nullish(c, loose, true, pos), narrow_nullish(c, loose, true, !pos)))),
                _ => expr_to_literal(rhs).map(|lit| update_pair(env, v, |c| (narrow_literal_eq(c, &lit, pos), narrow_literal_eq(c, &lit, !pos)))),
            };
        }
        if let Expr::Member { object, prop: MemberProp::Ident(field), optional: false, .. } = lhs {
            if let (Expr::Ident(v, _), Some(lit)) = (object.as_ref(), expr_to_literal(rhs)) {
                return Some(update_pair(env, v, |c| (narrow_discriminant(env, c, field, &lit, pos), narrow_discriminant(env, c, field, &lit, !pos))));
            }
        }
        None
    }
}
fn update_pair(env: &TypeEnv, var: &str, f: impl FnOnce(&TsType) -> (TsType, TsType)) -> (TypeEnv, TypeEnv) {
    let cur = env.bindings.get(var).map(|t| env.expand(t, 0)).unwrap_or(TsType::Unknown);
    let (tt, ft) = f(&cur);
    let (mut te, mut fe) = (env.clone(), env.clone());
    te.bindings.insert(var.into(), tt);
    fe.bindings.insert(var.into(), ft);
    (te, fe)
}
fn expr_to_literal(expr: &Expr) -> Option<TsType> {
    match expr {
        Expr::Str(s, _) => Some(TsType::LitStr(s.clone())), Expr::Number { raw, .. } => Some(TsType::LitNum(raw.clone())),
        Expr::Bool(b, _) => Some(TsType::LitBool(*b)), Expr::Null(_) => Some(TsType::Null),
        Expr::Ident(s, _) if s == "undefined" => Some(TsType::Undefined), _ => None,
    }
}
fn narrow_typeof(env: &TypeEnv, ty: &TsType, tag: &str, positive: bool) -> TsType {
    let exp = env.expand(ty, 0);
    if matches!(exp, TsType::Unknown | TsType::Any) {
        if !positive { return exp; }
        return match tag {
            "string" => TsType::String, "number" => TsType::Number, "boolean" => TsType::Boolean,
            "bigint" => TsType::BigInt, "symbol" => TsType::Symbol, "undefined" => TsType::Undefined,
            "function" => TsType::Function { params: vec![], ret: Box::new(TsType::Unknown), predicate: None },
            // Per ECMA-262 Table 41, `typeof null === "object"`.
            "object" => TsType::union(vec![TsType::anon_obj(), TsType::Null]),
            _ => TsType::Never,
        };
    }
    TsType::union(exp.members().into_iter().filter(|m| {
        let hit = match m {
            TsType::String | TsType::LitStr(_) => tag == "string",
            TsType::Number | TsType::LitNum(_) => tag == "number",
            TsType::Boolean | TsType::LitBool(_) => tag == "boolean",
            TsType::BigInt => tag == "bigint", TsType::Symbol => tag == "symbol",
            TsType::Undefined | TsType::Void => tag == "undefined",
            TsType::Function { .. } => tag == "function",
            TsType::Null | TsType::Object(_) | TsType::Array(_) | TsType::Tuple(_) | TsType::Promise(_) | TsType::Named(_, _) => tag == "object",
            _ => true,
        };
        hit == positive
    }).cloned().collect())
}
fn narrow_nullish(ty: &TsType, match_null: bool, match_undef: bool, positive: bool) -> TsType {
    if matches!(ty, TsType::Unknown | TsType::Any) {
        if !positive { return ty.clone(); }
        let mut out = Vec::new();
        if match_null { out.push(TsType::Null); }
        if match_undef { out.push(TsType::Undefined); }
        return TsType::union(out);
    }
    TsType::union(ty.members().into_iter().filter(|m| {
        ((match_null && matches!(m, TsType::Null)) || (match_undef && matches!(m, TsType::Undefined | TsType::Void))) == positive
    }).cloned().collect())
}
fn narrow_instanceof(env: &TypeEnv, ty: &TsType, cls: &str, positive: bool) -> TsType {
    let target = env.type_defs.get(cls).cloned().unwrap_or_else(|| TsType::Named(cls.into(), vec![]));
    if matches!(ty, TsType::Unknown | TsType::Any) { return if positive { target } else { ty.clone() }; }
    TsType::union(ty.members().into_iter().filter_map(|m| {
        let hit = match m {
            TsType::Object(s) => s.name.as_deref() == Some(cls), TsType::Named(n, _) => n == cls,
            TsType::Array(_) | TsType::Tuple(_) => cls == "Array", TsType::Promise(_) => cls == "Promise",
            TsType::Function { .. } => cls == "Function", _ => false,
        };
        if hit == positive { Some(m.clone()) }
        else if positive && matches!(m, TsType::Object(s) if s.name.is_none() && s.fields.is_empty()) { Some(target.clone()) }
        else { None }
    }).collect())
}
fn narrow_in_prop(env: &TypeEnv, ty: &TsType, prop: &str, positive: bool) -> TsType {
    let exp = env.expand(ty, 0);
    if matches!(exp, TsType::Unknown | TsType::Any) {
        return if positive { TsType::object(None, BTreeMap::from([(prop.into(), TsType::Unknown)])) } else { exp };
    }
    TsType::union(exp.members().into_iter().filter(|m| match m {
        TsType::Object(s) if s.fields.contains_key(prop) => positive,
        TsType::Object(s) if s.has_index_sig => true,
        TsType::Array(_) | TsType::Tuple(_) => (prop == "length") == positive,
        TsType::Named(_, _) => true,
        _ => !positive,
    }).cloned().collect())
}
fn narrow_is_array(ty: &TsType, positive: bool) -> TsType {
    if matches!(ty, TsType::Unknown | TsType::Any) {
        return if positive { TsType::Array(Box::new(TsType::Unknown)) } else { ty.clone() };
    }
    TsType::union(ty.members().into_iter().filter(|m| matches!(m, TsType::Array(_) | TsType::Tuple(_)) == positive).cloned().collect())
}
fn narrow_literal_eq(ty: &TsType, lit: &TsType, positive: bool) -> TsType {
    if matches!(ty, TsType::Unknown | TsType::Any) { return if positive { lit.clone() } else { ty.clone() }; }
    TsType::union(ty.members().into_iter().filter_map(|m| {
        if *m == *lit { return positive.then(|| m.clone()); }
        match (m, lit) {
            (TsType::String, TsType::LitStr(_)) | (TsType::Number, TsType::LitNum(_)) => Some(if positive { lit.clone() } else { m.clone() }),
            (TsType::Boolean, TsType::LitBool(b)) => Some(TsType::LitBool(if positive { *b } else { !*b })),
            _ => (!positive).then(|| m.clone()),
        }
    }).collect())
}
fn narrow_discriminant(env: &TypeEnv, ty: &TsType, field: &str, lit: &TsType, positive: bool) -> TsType {
    TsType::union(env.expand(ty, 0).members().into_iter().filter_map(|m| {
        let TsType::Object(s) = m else { return (!positive).then(|| m.clone()); };
        let Some(ft) = s.fields.get(field) else { return (!positive).then(|| m.clone()); };
        let narrowed = narrow_literal_eq(ft, lit, positive);
        if narrowed == TsType::Never { None } else {
            let mut next = s.clone();
            next.fields.insert(field.into(), narrowed);
            Some(TsType::Object(next))
        }
    }).collect())
}
fn narrow_truthy(ty: &TsType, positive: bool) -> TsType {
    TsType::union(ty.members().into_iter().filter_map(|m| match m {
        TsType::Unknown | TsType::Any => Some(m.clone()),
        TsType::Null | TsType::Undefined | TsType::Void | TsType::LitBool(false) => (!positive).then(|| m.clone()),
        TsType::LitStr(s) if s.is_empty() => (!positive).then(|| m.clone()),
        TsType::LitNum(r) if matches!(r.as_str(), "0" | "-0" | "0.0" | "0n" | "NaN") => (!positive).then(|| m.clone()),
        TsType::Boolean => Some(TsType::LitBool(positive)),
        TsType::String => Some(if positive { TsType::String } else { TsType::LitStr(String::new()) }),
        TsType::Number => Some(if positive { TsType::Number } else { TsType::LitNum("0".into()) }),
        TsType::BigInt => Some(if positive { TsType::BigInt } else { TsType::LitNum("0n".into()) }),
        _ => positive.then(|| m.clone()),
    }).collect())
}
fn narrow_predicate(env: &TypeEnv, ty: &TsType, target: &TsType, positive: bool) -> TsType {
    let (exp_target, exp) = (env.expand(target, 0), env.expand(ty, 0));
    if matches!(exp, TsType::Unknown | TsType::Any) { return if positive { exp_target } else { exp }; }
    TsType::union(exp.members().into_iter().filter_map(|m| {
        let same = *m == exp_target || matches!((m, &exp_target), (TsType::Object(a), TsType::Object(b)) if a.name.is_some() && a.name == b.name);
        if same { positive.then(|| m.clone()) } else { (!positive).then(|| m.clone()) }
    }).collect())
}
fn collect_disc_tags(ty: &TsType, field: &str) -> Vec<String> {
    let mut tags = Vec::new();
    for m in ty.members() {
        if let TsType::Object(s) = m {
            if let Some(ft) = s.fields.get(field) {
                for fm in ft.members().into_iter().filter(|x| x.is_singleton()) {
                    let lbl = fm.label();
                    if !tags.contains(&lbl) { tags.push(lbl); }
                }
            }
        }
    }
    tags
}
fn stmt_contains_break(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Break(_, _) => true,
        Stmt::Block(b) => b.stmts.iter().any(stmt_contains_break),
        Stmt::If { then_branch, else_branch, .. } => stmt_contains_break(then_branch) || else_branch.as_deref().is_some_and(stmt_contains_break),
        _ => false,
    }
}
