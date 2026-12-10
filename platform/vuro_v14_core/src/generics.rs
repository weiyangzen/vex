// SPDX-License-Identifier: Apache-2.0
//! Monomorphized generics, static trait coherence, capture-avoiding substitution,
//! diamond supertrait hierarchy validation, deterministic mangling, and zero-vtable dispatch.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use crate::types::{DiagV14, EffectRow, Span, Ty, TypeParam};

/// Hard ceiling catching unbounded polymorphic recursion during monomorphization.
pub const MAX_MONO_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodSig {
    pub name: String, pub type_params: Vec<TypeParam>, pub params: Vec<Ty>, pub ret: Ty, pub effects: EffectRow,
}

impl MethodSig {
    pub fn canonical_sig(&self) -> String {
        let tps = if self.type_params.is_empty() { String::new() } else {
            let p: Vec<String> = self.type_params.iter().map(|tp| {
                if tp.bounds.is_empty() { tp.name.clone() } else { format!("{}: {}", tp.name, tp.bounds.join(" + ")) }
            }).collect();
            format!("<{}>", p.join(", "))
        };
        let ps: Vec<String> = self.params.iter().map(ToString::to_string).collect();
        format!("fn {}{}({}) -> {} {}", self.name, tps, ps.join(", "), self.ret, self.effects)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraitDef { pub name: String, pub supertraits: Vec<String>, pub methods: Vec<MethodSig>, pub span: Span }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraitImpl {
    pub trait_name: String, pub type_params: Vec<TypeParam>, pub target: Ty, pub methods: Vec<MethodSig>, pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraitMethodCall {
    pub trait_name: String, pub receiver: Ty, pub method: String, pub method_type_args: Vec<Ty>, pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericCallSite { pub callee: String, pub type_args: Vec<Ty>, pub span: Span }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericFnDef {
    pub name: String, pub type_params: Vec<TypeParam>, pub params: Vec<Ty>, pub ret: Ty,
    pub effects: EffectRow, pub calls: Vec<GenericCallSite>, pub trait_calls: Vec<TraitMethodCall>, pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticDispatch {
    pub trait_name: String, pub defining_trait: String, pub method: String,
    pub receiver: Ty, pub impl_target: Ty, pub resolved_symbol: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonoInstance {
    pub base_name: String, pub type_args: Vec<Ty>, pub mangled_name: String, pub params: Vec<Ty>,
    pub ret: Ty, pub effects: EffectRow, pub dispatches: Vec<StaticDispatch>, pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MonoTable {
    pub instances: BTreeMap<String, MonoInstance>,
    pub call_graph: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenericError {
    DuplicateTrait { name: String, span: Span },
    UnknownTrait { name: String, span: Span },
    SupertraitCycle { cycle: Vec<String>, span: Span },
    DuplicateImpl { trait_name: String, existing: Ty, incoming: Ty, span: Span },
    MissingSupertrait { trait_name: String, supertrait: String, target: Ty, span: Span },
    MissingMethod { trait_name: String, target: Ty, method: String, span: Span },
    UnknownImplMethod { trait_name: String, target: Ty, method: String, span: Span },
    SignatureMismatch { trait_name: String, target: Ty, method: String, expected: String, found: String, span: Span },
    AmbiguousMethod { trait_name: String, method: String, candidates: Vec<String>, span: Span },
    UnknownMethod { trait_name: String, method: String, span: Span },
    DuplicateFn { name: String, span: Span },
    UnknownGenericFn { name: String, span: Span },
    ArityMismatch { name: String, expected: usize, found: usize, span: Span },
    UnsatisfiedBound { ty: Ty, trait_name: String, context: String, span: Span },
    MonoDepthExceeded { fn_name: String, mangled: String, depth: usize, limit: usize, span: Span },
}

impl GenericError {
    pub fn to_diag(&self) -> DiagV14 {
        match self {
            Self::DuplicateTrait { name, span } => DiagV14::error("E1401", format!("duplicate trait `{name}`"), *span, format!("rename or merge `trait {name}`")),
            Self::UnknownTrait { name, span } => DiagV14::error("E1402", format!("unknown trait `{name}`"), *span, format!("declare `trait {name} {{ ... }}` before referencing it")),
            Self::SupertraitCycle { cycle, span } => DiagV14::error("E1403", format!("cyclic supertrait hierarchy: {}", cycle.join(" -> ")), *span, "break the inheritance cycle so supertraits form a DAG"),
            Self::DuplicateImpl { trait_name, existing, incoming, span } => DiagV14::error("E1404", format!("overlapping impl of `{trait_name}`: `{incoming}` overlaps `{existing}`"), *span, format!("remove the conflicting `impl {trait_name}` or wrap the type in a nominal enum")),
            Self::MissingSupertrait { trait_name, supertrait, target, span } => DiagV14::error("E1405", format!("`{target}` implements `{trait_name}` without required supertrait `{supertrait}`"), *span, format!("add `impl {supertrait} for {target}` or tighten type-parameter bounds")),
            Self::MissingMethod { trait_name, target, method, span } => DiagV14::error("E1406", format!("impl of `{trait_name}` for `{target}` misses required method `{method}`"), *span, format!("define `fn {method}(...)` inside `impl {trait_name} for {target}`")),
            Self::UnknownImplMethod { trait_name, target, method, span } => DiagV14::error("E1407", format!("method `{method}` in `impl {trait_name} for {target}` is not on `{trait_name}`"), *span, format!("remove `{method}` or declare it in `trait {trait_name}`")),
            Self::SignatureMismatch { trait_name, target, method, expected, found, span } => DiagV14::error("E1408", format!("signature mismatch for `{trait_name}::{method}` on `{target}`: expected `{expected}`, found `{found}`"), *span, format!("update `{method}` to match `{expected}` (effects equal or narrower)")),
            Self::AmbiguousMethod { trait_name, method, candidates, span } => DiagV14::error("E1409", format!("ambiguous supertrait method `{trait_name}::{method}` in: {}", candidates.join(", ")), *span, format!("disambiguate call via `{}::{method}`", candidates[0])),
            Self::UnknownMethod { trait_name, method, span } => DiagV14::error("E1410", format!("trait `{trait_name}` defines no method `{method}`"), *span, format!("add `fn {method}` to `trait {trait_name}` or fix the spelling")),
            Self::DuplicateFn { name, span } => DiagV14::error("E1411", format!("duplicate function `{name}`"), *span, format!("rename one `{name}` declaration")),
            Self::UnknownGenericFn { name, span } => DiagV14::error("E1412", format!("unknown function `{name}`"), *span, format!("declare `fn {name}` before instantiating it")),
            Self::ArityMismatch { name, expected, found, span } => DiagV14::error("E1413", format!("type argument arity mismatch for `{name}`: expected {expected}, found {found}"), *span, format!("supply {expected} generic type argument(s) to `{name}`")),
            Self::UnsatisfiedBound { ty, trait_name, context, span } => DiagV14::error("E1414", format!("bound `{ty}: {trait_name}` not satisfied in {context}"), *span, format!("add `impl {trait_name} for {ty}` or constrain the enclosing type parameter")),
            Self::MonoDepthExceeded { fn_name, mangled, depth, limit, span } => DiagV14::error("E1415", format!("monomorphization depth limit exceeded for `{fn_name}` (`{mangled}`, {depth} > {limit})"), *span, "remove polymorphic recursion or erase via indexed `Handle<T>` enum"),
        }
    }
}

impl fmt::Display for GenericError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.to_diag()) }
}

/// Deterministically mangles a generic symbol (`fn_name__u64__f32`).
pub fn mangle_symbol(base: &str, type_args: &[Ty]) -> String {
    let clean = base.replace("::", "_");
    if type_args.is_empty() { clean } else { format!("{clean}__{}", type_args.iter().map(Ty::mangle).collect::<Vec<_>>().join("__")) }
}

/// Deterministically mangles a zero-vtable static trait-method symbol.
pub fn mangle_impl_method(target: &Ty, trait_name: &str, method: &str, method_args: &[Ty]) -> String {
    mangle_symbol(&format!("impl__{}__{}__{}", target.mangle(), trait_name.replace("::", "_"), method), method_args)
}

/// Capture-avoiding substitution over `MethodSig`, alpha-renaming colliding inner binders.
pub fn substitute_method_sig(sig: &MethodSig, subst: &BTreeMap<String, Ty>) -> MethodSig {
    let mut active = subst.clone();
    let mut range_fvs = BTreeSet::new();
    active.values().for_each(|t| t.free_type_vars(&mut range_fvs));
    let mut used: BTreeSet<String> = range_fvs.iter().chain(active.keys()).chain(sig.type_params.iter().map(|t| &t.name)).cloned().collect();
    let mut new_tps = Vec::with_capacity(sig.type_params.len());
    for tp in &sig.type_params {
        if range_fvs.contains(&tp.name) {
            let fresh = (1usize..).map(|i| format!("{}_a{i}", tp.name)).find(|c| !used.contains(c)).unwrap();
            used.insert(fresh.clone());
            active.insert(tp.name.clone(), Ty::TypeVar(fresh.clone()));
            new_tps.push(TypeParam::new(fresh, tp.bounds.clone()));
        } else {
            active.remove(&tp.name);
            new_tps.push(tp.clone());
        }
    }
    MethodSig {
        name: sig.name.clone(),
        type_params: new_tps,
        params: sig.params.iter().map(|p| p.substitute(&active)).collect(),
        ret: sig.ret.substitute(&active),
        effects: sig.effects,
    }
}

fn alpha_normalize_method(sig: &MethodSig) -> MethodSig {
    let mut rename = BTreeMap::new();
    let new_tps = sig.type_params.iter().enumerate().map(|(i, tp)| {
        let norm = format!("__m{i}");
        rename.insert(tp.name.clone(), Ty::TypeVar(norm.clone()));
        let mut bounds = tp.bounds.clone();
        bounds.sort();
        bounds.dedup();
        TypeParam::new(norm, bounds)
    }).collect();
    MethodSig {
        name: sig.name.clone(),
        type_params: new_tps,
        params: sig.params.iter().map(|p| p.substitute(&rename)).collect(),
        ret: sig.ret.substitute(&rename),
        effects: sig.effects,
    }
}

fn apply_subst_rec(ty: &Ty, env: &BTreeMap<String, Ty>) -> Ty {
    let mut cur = ty.clone();
    for _ in 0..=MAX_MONO_DEPTH {
        let next = cur.substitute(env);
        if next == cur { break; }
        cur = next;
    }
    cur
}

fn occurs_in(var: &str, ty: &Ty, env: &BTreeMap<String, Ty>) -> bool {
    let mut fvs = BTreeSet::new();
    apply_subst_rec(ty, env).free_type_vars(&mut fvs);
    fvs.contains(var)
}

/// First-order Robinson unification with occurs check restricted to `flex`.
pub fn unify_types(a: &Ty, b: &Ty, flex: &BTreeSet<String>, env: &mut BTreeMap<String, Ty>) -> bool {
    let (lhs, rhs) = (apply_subst_rec(a, env), apply_subst_rec(b, env));
    if lhs == rhs { return true; }
    match (&lhs, &rhs) {
        (Ty::TypeVar(v), other) | (other, Ty::TypeVar(v)) if flex.contains(v) => {
            !occurs_in(v, other, env) && { env.insert(v.clone(), other.clone()); true }
        }
        (Ty::Named(n1, a1), Ty::Named(n2, a2)) if n1 == n2 && a1.len() == a2.len() => {
            a1.iter().zip(a2).all(|(x, y)| unify_types(x, y, flex, env))
        }
        (Ty::Tuple(a1), Ty::Tuple(a2)) if a1.len() == a2.len() => {
            a1.iter().zip(a2).all(|(x, y)| unify_types(x, y, flex, env))
        }
        (Ty::Ref { mutable: m1, inner: i1 }, Ty::Ref { mutable: m2, inner: i2 }) if m1 == m2 => {
            unify_types(i1, i2, flex, env)
        }
        (Ty::Slice(i1), Ty::Slice(i2)) | (Ty::Future(i1), Ty::Future(i2)) => unify_types(i1, i2, flex, env),
        (Ty::FnRef { params: p1, ret: r1, effects: e1 }, Ty::FnRef { params: p2, ret: r2, effects: e2 })
            if e1 == e2 && p1.len() == p2.len() =>
        {
            p1.iter().zip(p2).all(|(x, y)| unify_types(x, y, flex, env)) && unify_types(r1, r2, flex, env)
        }
        _ => false,
    }
}

fn rename_params(params: &[TypeParam], prefix: &str, flex: &mut BTreeSet<String>) -> BTreeMap<String, Ty> {
    params.iter().enumerate().map(|(i, tp)| {
        let fresh = format!("{prefix}{i}");
        flex.insert(fresh.clone());
        (tp.name.clone(), Ty::TypeVar(fresh))
    }).collect()
}

fn impls_overlap(a: &TraitImpl, b: &TraitImpl) -> bool {
    let mut flex = BTreeSet::new();
    let ra = rename_params(&a.type_params, "__coh_l_", &mut flex);
    let rb = rename_params(&b.type_params, "__coh_r_", &mut flex);
    unify_types(&a.target.substitute(&ra), &b.target.substitute(&rb), &flex, &mut BTreeMap::new())
}

fn match_impl_target(imp: &TraitImpl, query: &Ty) -> Option<BTreeMap<String, Ty>> {
    let mut flex = BTreeSet::new();
    let ren = rename_params(&imp.type_params, "__pat_", &mut flex);
    let mut env = BTreeMap::new();
    if !unify_types(&imp.target.substitute(&ren), query, &flex, &mut env) { return None; }
    Some(ren.into_iter().map(|(orig, fresh)| (orig, apply_subst_rec(&fresh, &env))).collect())
}

/// Registry storing trait declarations, coherent static impls, and generic functions.
#[derive(Debug, Clone, Default)]
pub struct TraitRegistry {
    traits: BTreeMap<String, TraitDef>,
    impls: BTreeMap<String, Vec<TraitImpl>>,
    fns: BTreeMap<String, GenericFnDef>,
}

impl TraitRegistry {
    pub fn new() -> Self { Self::default() }
    pub fn trait_names(&self) -> Vec<String> { self.traits.keys().cloned().collect() }
    pub fn impl_count(&self) -> usize { self.impls.values().map(Vec::len).sum() }
    pub fn get_trait(&self, name: &str) -> Option<&TraitDef> { self.traits.get(name) }
    pub fn get_fn(&self, name: &str) -> Option<&GenericFnDef> { self.fns.get(name) }

    pub fn register_trait(&mut self, def: TraitDef) -> Result<(), GenericError> {
        if self.traits.contains_key(&def.name) {
            return Err(GenericError::DuplicateTrait { name: def.name, span: def.span });
        }
        self.traits.insert(def.name.clone(), def);
        Ok(())
    }

    pub fn register_fn(&mut self, def: GenericFnDef) -> Result<(), GenericError> {
        if self.fns.contains_key(&def.name) {
            return Err(GenericError::DuplicateFn { name: def.name, span: def.span });
        }
        self.fns.insert(def.name.clone(), def);
        Ok(())
    }

    /// Validates all supertraits exist and form a cycle-free DAG (diamond inheritance allowed).
    pub fn validate_supertrait_hierarchy(&self) -> Result<(), Vec<GenericError>> {
        let mut errs = Vec::new();
        for def in self.traits.values() {
            for sup in &def.supertraits {
                if !self.traits.contains_key(sup) {
                    errs.push(GenericError::UnknownTrait { name: sup.clone(), span: def.span });
                }
            }
        }
        if !errs.is_empty() { return Err(errs); }
        let (mut color, mut stack) = (BTreeMap::new(), Vec::new());
        for name in self.traits.keys() {
            if color.get(name.as_str()).copied().unwrap_or(0) == 0 {
                self.dfs_super(name, &mut color, &mut stack, &mut errs);
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    fn dfs_super<'a>(&'a self, name: &'a str, color: &mut BTreeMap<&'a str, u8>, stack: &mut Vec<String>, errs: &mut Vec<GenericError>) {
        color.insert(name, 1);
        stack.push(name.to_string());
        if let Some(def) = self.traits.get(name) {
            for sup in &def.supertraits {
                match color.get(sup.as_str()).copied().unwrap_or(0) {
                    0 => self.dfs_super(sup, color, stack, errs),
                    1 => {
                        let start = stack.iter().position(|s| s == sup).unwrap_or(0);
                        let mut cycle = stack[start..].to_vec();
                        cycle.push(sup.clone());
                        errs.push(GenericError::SupertraitCycle { cycle, span: def.span });
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        color.insert(name, 2);
    }

    /// Deduplicated transitive supertraits in deterministic sorted order.
    pub fn transitive_supertraits(&self, trait_name: &str) -> Result<Vec<String>, GenericError> {
        let root = self.traits.get(trait_name).ok_or_else(|| GenericError::UnknownTrait { name: trait_name.into(), span: Span::default() })?;
        let (mut visited, mut q) = (BTreeSet::new(), VecDeque::from(root.supertraits.clone()));
        while let Some(cur) = q.pop_front() {
            if cur == trait_name {
                return Err(GenericError::SupertraitCycle { cycle: vec![trait_name.into(), cur], span: root.span });
            }
            if visited.insert(cur.clone()) {
                if let Some(d) = self.traits.get(&cur) { q.extend(d.supertraits.iter().cloned()); }
            }
        }
        Ok(visited.into_iter().collect())
    }

    /// Registers a `TraitImpl`, enforcing overlap coherence, completeness, and signature parity.
    pub fn register_impl(&mut self, imp: TraitImpl) -> Result<(), GenericError> {
        let tdef = self.traits.get(&imp.trait_name).ok_or_else(|| GenericError::UnknownTrait { name: imp.trait_name.clone(), span: imp.span })?;
        for b in imp.type_params.iter().flat_map(|tp| &tp.bounds) {
            if !self.traits.contains_key(b) {
                return Err(GenericError::UnknownTrait { name: b.clone(), span: imp.span });
            }
        }
        if let Some(existing) = self.impls.get(&imp.trait_name).and_then(|ls| ls.iter().find(|e| impls_overlap(e, &imp))) {
            return Err(GenericError::DuplicateImpl { trait_name: imp.trait_name, existing: existing.target.clone(), incoming: imp.target, span: imp.span });
        }
        let self_subst = BTreeMap::from([("Self".to_string(), imp.target.clone())]);
        let reqs: BTreeMap<&str, &MethodSig> = tdef.methods.iter().map(|m| (m.name.as_str(), m)).collect();
        let mut seen = BTreeSet::new();
        for found in &imp.methods {
            let Some(req) = reqs.get(found.name.as_str()) else {
                return Err(GenericError::UnknownImplMethod { trait_name: imp.trait_name, target: imp.target, method: found.name.clone(), span: imp.span });
            };
            seen.insert(found.name.as_str());
            let expected = substitute_method_sig(req, &self_subst);
            let (ne, nf) = (alpha_normalize_method(&expected), alpha_normalize_method(found));
            if ne.type_params != nf.type_params || ne.params != nf.params || ne.ret != nf.ret || !nf.effects.is_subset_of(ne.effects) {
                return Err(GenericError::SignatureMismatch {
                    trait_name: imp.trait_name, target: imp.target, method: found.name.clone(),
                    expected: expected.canonical_sig(), found: found.canonical_sig(), span: imp.span,
                });
            }
        }
        for req in &tdef.methods {
            if !seen.contains(req.name.as_str()) {
                return Err(GenericError::MissingMethod { trait_name: imp.trait_name, target: imp.target, method: req.name.clone(), span: imp.span });
            }
        }
        self.impls.entry(imp.trait_name.clone()).or_default().push(imp);
        Ok(())
    }

    pub fn verify_all_supertraits(&self) -> Result<(), Vec<GenericError>> {
        let mut errs = Vec::new();
        for (tname, list) in &self.impls {
            let supers = match self.transitive_supertraits(tname) { Ok(s) => s, Err(e) => { errs.push(e); continue; } };
            for imp in list {
                let assume = self.build_assumptions(&imp.type_params);
                for sup in &supers {
                    if !self.satisfies_single(&imp.target, sup, &assume, 0) {
                        errs.push(GenericError::MissingSupertrait {
                            trait_name: tname.clone(), supertrait: sup.clone(), target: imp.target.clone(), span: imp.span,
                        });
                    }
                }
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    fn build_assumptions(&self, params: &[TypeParam]) -> BTreeMap<String, BTreeSet<String>> {
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for tp in params {
            let entry = out.entry(tp.name.clone()).or_default();
            for b in &tp.bounds {
                entry.insert(b.clone());
                if let Ok(supers) = self.transitive_supertraits(b) { entry.extend(supers); }
            }
        }
        out
    }

    pub fn satisfies_bounds(&self, ty: &Ty, bounds: &[String], scope: &[TypeParam]) -> Result<(), String> {
        let assume = self.build_assumptions(scope);
        for b in bounds {
            if !self.satisfies_single(ty, b, &assume, 0) { return Err(b.clone()); }
        }
        Ok(())
    }

    fn find_matching_impl<'a>(&'a self, ty: &Ty, trait_name: &str, assume: &BTreeMap<String, BTreeSet<String>>, depth: usize) -> Option<&'a TraitImpl> {
        if depth > MAX_MONO_DEPTH { return None; }
        self.impls.get(trait_name)?.iter().find(|imp| {
            let Some(subst) = match_impl_target(imp, ty) else { return false; };
            imp.type_params.iter().all(|tp| {
                let arg = subst.get(&tp.name).cloned().unwrap_or_else(|| Ty::tvar(&tp.name));
                tp.bounds.iter().all(|b| self.satisfies_single(&arg, b, assume, depth + 1))
            })
        })
    }

    fn satisfies_single(&self, ty: &Ty, trait_name: &str, assume: &BTreeMap<String, BTreeSet<String>>, depth: usize) -> bool {
        if let Ty::TypeVar(v) = ty {
            if assume.get(v).is_some_and(|s| s.contains(trait_name)) { return true; }
        }
        self.find_matching_impl(ty, trait_name, assume, depth).is_some()
    }

    /// Resolves a trait method on a concrete receiver to a deterministic direct-call symbol.
    pub fn resolve_static_dispatch(&self, trait_name: &str, receiver: &Ty, method: &str, margs: &[Ty], span: Span) -> Result<StaticDispatch, GenericError> {
        let root = self.traits.get(trait_name).ok_or_else(|| GenericError::UnknownTrait { name: trait_name.into(), span })?;
        let defining_trait = if root.methods.iter().any(|m| m.name == method) {
            trait_name.to_string()
        } else {
            let mut hits: Vec<String> = self.transitive_supertraits(trait_name)?.into_iter()
                .filter(|s| self.traits.get(s).is_some_and(|d| d.methods.iter().any(|m| m.name == method)))
                .collect();
            match hits.len() {
                0 => return Err(GenericError::UnknownMethod { trait_name: trait_name.into(), method: method.into(), span }),
                1 => hits.remove(0),
                _ => return Err(GenericError::AmbiguousMethod { trait_name: trait_name.into(), method: method.into(), candidates: hits, span }),
            }
        };
        let dm = self.traits[&defining_trait].methods.iter().find(|m| m.name == method).unwrap();
        if dm.type_params.len() != margs.len() {
            return Err(GenericError::ArityMismatch { name: format!("{defining_trait}::{method}"), expected: dm.type_params.len(), found: margs.len(), span });
        }
        let empty = BTreeMap::new();
        for (tp, arg) in dm.type_params.iter().zip(margs) {
            if let Err(missing) = self.satisfies_bounds(arg, &tp.bounds, &[]) {
                return Err(GenericError::UnsatisfiedBound { ty: arg.clone(), trait_name: missing, context: format!("method `{defining_trait}::{method}`"), span });
            }
        }
        let Some(imp) = self.find_matching_impl(receiver, &defining_trait, &empty, 0) else {
            return Err(GenericError::UnsatisfiedBound { ty: receiver.clone(), trait_name: defining_trait, context: format!("static dispatch of `{method}`"), span });
        };
        Ok(StaticDispatch {
            trait_name: trait_name.into(), defining_trait: defining_trait.clone(), method: method.into(),
            receiver: receiver.clone(), impl_target: imp.target.clone(),
            resolved_symbol: mangle_impl_method(receiver, &defining_trait, method, margs),
        })
    }

    /// Fixed-point FIFO monomorphization bounded by `MAX_MONO_DEPTH`.
    pub fn monomorphize(&self, roots: &[(String, Vec<Ty>, Span)]) -> Result<MonoTable, Vec<GenericError>> {
        self.validate_supertrait_hierarchy()?;
        let mut errs = self.verify_all_supertraits().err().unwrap_or_default();
        let (mut table, mut queued, mut queue) = (MonoTable::default(), BTreeSet::new(), VecDeque::new());
        for (name, args, span) in roots {
            if queued.insert(mangle_symbol(name, args)) {
                queue.push_back((name.clone(), args.clone(), 0usize, *span));
            }
        }
        while let Some((name, type_args, depth, span)) = queue.pop_front() {
            let mangled = mangle_symbol(&name, &type_args);
            if depth > MAX_MONO_DEPTH {
                errs.push(GenericError::MonoDepthExceeded { fn_name: name, mangled, depth, limit: MAX_MONO_DEPTH, span });
                continue;
            }
            let Some(def) = self.fns.get(&name) else {
                errs.push(GenericError::UnknownGenericFn { name, span });
                continue;
            };
            if def.type_params.len() != type_args.len() {
                errs.push(GenericError::ArityMismatch { name, expected: def.type_params.len(), found: type_args.len(), span });
                continue;
            }
            let (mut subst, mut ok) = (BTreeMap::new(), true);
            for (tp, arg) in def.type_params.iter().zip(&type_args) {
                if let Err(missing) = self.satisfies_bounds(arg, &tp.bounds, &[]) {
                    errs.push(GenericError::UnsatisfiedBound { ty: arg.clone(), trait_name: missing, context: format!("instantiation of `{name}`"), span });
                    ok = false;
                }
                subst.insert(tp.name.clone(), arg.clone());
            }
            if !ok { continue; }
            let mut dispatches = Vec::new();
            for tc in &def.trait_calls {
                let margs: Vec<Ty> = tc.method_type_args.iter().map(|a| a.substitute(&subst)).collect();
                match self.resolve_static_dispatch(&tc.trait_name, &tc.receiver.substitute(&subst), &tc.method, &margs, tc.span) {
                    Ok(d) => dispatches.push(d),
                    Err(e) => errs.push(e),
                }
            }
            let mut callees = Vec::new();
            for call in &def.calls {
                let cargs: Vec<Ty> = call.type_args.iter().map(|a| a.substitute(&subst)).collect();
                let cm = mangle_symbol(&call.callee, &cargs);
                callees.push(cm.clone());
                if queued.insert(cm) { queue.push_back((call.callee.clone(), cargs, depth + 1, call.span)); }
            }
            table.call_graph.insert(mangled.clone(), callees);
            table.instances.insert(mangled.clone(), MonoInstance {
                base_name: name, type_args, mangled_name: mangled, depth, effects: def.effects, dispatches,
                params: def.params.iter().map(|p| p.substitute(&subst)).collect(),
                ret: def.ret.substitute(&subst),
            });
        }
        if errs.is_empty() { Ok(table) } else { Err(errs) }
    }
}
