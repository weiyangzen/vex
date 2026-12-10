// SPDX-License-Identifier: Apache-2.0
//! Zero-escape lexical closure analyzer and lowerer producing flat anonymous
//! environment structs and static top-level functions without GC heap environments.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::types::{align_up, DiagV14, EffectRow, LayoutInfo, Span, Ty};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureMode { BySharedRef, ByValueCopy, ByUniqueMove }

impl CaptureMode {
    pub const fn as_str(self) -> &'static str {
        match self { Self::BySharedRef => "by_shared_ref", Self::ByValueCopy => "by_value_copy", Self::ByUniqueMove => "by_unique_move" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvPassMode { NoEnv, BySharedRef, ByValue }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscapeSite {
    LocalImmediateCall,
    NonEscapingCallArg { callee: String },
    ReturnFromFn,
    StoreInLongLivedSlot { container: String },
    SpawnAcrossAsync,
}

impl EscapeSite {
    pub fn escapes_frame(&self) -> bool {
        matches!(self, Self::ReturnFromFn | Self::StoreInLongLivedSlot { .. } | Self::SpawnAcrossAsync)
    }
    pub fn label(&self) -> String {
        match self {
            Self::LocalImmediateCall => "local immediate call".into(),
            Self::NonEscapingCallArg { callee } => format!("non-escaping arg to `{callee}`"),
            Self::ReturnFromFn => "return from function".into(),
            Self::StoreInLongLivedSlot { container } => format!("storage in long-lived container `{container}`"),
            Self::SpawnAcrossAsync => "spawn across async frame".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarBinding { pub name: String, pub ty: Ty, pub is_copy: bool, pub mutated_in_outer: bool, pub moved: bool }

impl VarBinding {
    pub fn new(name: impl Into<String>, ty: Ty) -> Self {
        let is_copy = ty.is_copy();
        Self { name: name.into(), ty, is_copy, mutated_in_outer: false, moved: false }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureStmt {
    LetLocal { name: String, ty: Ty },
    ReadVar(String),
    MoveVar(String),
    MutBorrowVar(String),
    Call { callee: String, effects: EffectRow, args: Vec<String> },
    NestedClosure(ClosureExpr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FnClosureStmt {
    Closure(ClosureExpr),
    ReadOuter { name: String, span: Span },
    MoveOuter { name: String, span: Span },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureExpr {
    pub id: u32, pub name_hint: String, pub params: Vec<(String, Ty)>, pub ret: Ty,
    pub declared_effects: EffectRow, pub expected_effects: Option<EffectRow>,
    pub move_owned: bool, pub body: Vec<ClosureStmt>, pub escape: EscapeSite, pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureSpec {
    pub name: String, pub source_ty: Ty, pub field_ty: Ty, pub mode: CaptureMode, pub layout: LayoutInfo, pub offset: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvStruct { pub name: String, pub fields: Vec<CaptureSpec>, pub layout: LayoutInfo }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticClosureFn {
    pub name: String, pub env_pass: EnvPassMode, pub env_param_ty: Option<Ty>,
    pub params: Vec<(String, Ty)>, pub ret: Ty, pub effects: EffectRow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredClosure {
    pub id: u32, pub free_vars: Vec<String>, pub captures: Vec<CaptureSpec>, pub inferred_effects: EffectRow,
    pub escapes: bool, pub env_struct: EnvStruct, pub static_fn: StaticClosureFn, pub nested: Vec<LoweredClosure>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureError {
    EscapingCapture { closure: String, var: String, mode: CaptureMode, site: String, span: Span },
    EscapingBorrowedType { closure: String, var: String, ty: Ty, site: String, span: Span },
    EffectViolation { closure: String, actual: EffectRow, allowed: EffectRow, excess: EffectRow, context: String, span: Span },
    MutatingCaptureForbidden { closure: String, var: String, span: Span },
    UseAfterMove { var: String, context: String, span: Span },
    UnknownVariable { closure: String, var: String, span: Span },
}

impl ClosureError {
    pub fn to_diag(&self) -> DiagV14 {
        match self {
            Self::EscapingCapture { closure, var, mode, site, span } => DiagV14::error("E1441", format!("closure `{closure}` cannot escape via {site}: captures `{var}` ({})", mode.as_str()), *span, format!("use `move` with an owned/`Copy` value (or `Handle<T>`) for `{var}`, or pass non-escaping")),
            Self::EscapingBorrowedType { closure, var, ty, site, span } => DiagV14::error("E1442", format!("closure `{closure}` cannot escape via {site}: `{var}` has borrowed type `{ty}`"), *span, format!("copy the underlying value or store `Handle<T>` instead of `{ty}`")),
            Self::EffectViolation { closure, actual, allowed, excess, context, span } => DiagV14::error("E1443", format!("effect violation in `{closure}` ({context}): `{actual}` exceeds `{allowed}` (extra: `{excess}`)"), *span, format!("remove `{excess}` or add `{}` to the effect row", excess.canonical_str())),
            Self::MutatingCaptureForbidden { closure, var, span } => DiagV14::error("E1444", format!("closure `{closure}` cannot mutably capture `{var}`"), *span, format!("pass `{var}` explicitly as `&mut` to avoid hidden heap boxing")),
            Self::UseAfterMove { var, context, span } => DiagV14::error("E1445", format!("use of moved variable `{var}` in {context}"), *span, format!("borrow `{var}` in a non-escaping closure or store a `Handle<T>`")),
            Self::UnknownVariable { closure, var, span } => DiagV14::error("E1446", format!("unresolved identifier `{var}` inside closure `{closure}`"), *span, format!("declare `{var}` in scope or add it as a parameter")),
        }
    }
}

impl fmt::Display for ClosureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.to_diag()) }
}

#[derive(Default, Clone, Copy)]
struct VarUse { moves: usize, mut_borrows: usize }

fn collect_uses(stmts: &[ClosureStmt], bound: &mut BTreeSet<String>, uses: &mut BTreeMap<String, VarUse>, effects: &mut EffectRow) {
    let mut added = Vec::new();
    for stmt in stmts {
        match stmt {
            ClosureStmt::LetLocal { name, .. } => if bound.insert(name.clone()) { added.push(name.clone()); },
            ClosureStmt::ReadVar(v) => if !bound.contains(v) { uses.entry(v.clone()).or_default(); },
            ClosureStmt::MoveVar(v) => if !bound.contains(v) { uses.entry(v.clone()).or_default().moves += 1; },
            ClosureStmt::MutBorrowVar(v) => if !bound.contains(v) { uses.entry(v.clone()).or_default().mut_borrows += 1; },
            ClosureStmt::Call { effects: ce, args, .. } => {
                *effects = effects.union(*ce);
                for a in args { if !bound.contains(a) { uses.entry(a.clone()).or_default(); } }
            }
            ClosureStmt::NestedClosure(inner) => {
                let mut ib = bound.clone();
                ib.extend(inner.params.iter().map(|(p, _)| p.clone()));
                let mut ie = EffectRow::pure();
                collect_uses(&inner.body, &mut ib, uses, &mut ie);
                if matches!(inner.escape, EscapeSite::LocalImmediateCall) {
                    *effects = effects.union(inner.declared_effects.union(ie));
                }
            }
        }
    }
    for n in added { bound.remove(&n); }
}

/// Analyzes free variables, capture modes, escape legality, and effect subtyping, then lowers to a flat env struct + static fn.
pub fn analyze_and_lower_closure(closure: &ClosureExpr, outer: &mut BTreeMap<String, VarBinding>) -> Result<LoweredClosure, Vec<ClosureError>> {
    let mut errs = Vec::new();
    let label = if closure.name_hint.is_empty() { format!("closure_{}", closure.id) } else { closure.name_hint.clone() };
    let mut bound: BTreeSet<String> = closure.params.iter().map(|(n, _)| n.clone()).collect();
    let (mut uses, mut inferred) = (BTreeMap::new(), EffectRow::pure());
    collect_uses(&closure.body, &mut bound, &mut uses, &mut inferred);

    for (actual, allowed, ctx) in [
        (inferred, closure.declared_effects, "body vs declared effect row"),
        (closure.declared_effects, closure.expected_effects.unwrap_or(closure.declared_effects), "declared vs expected effect row"),
    ] {
        if !actual.is_subset_of(allowed) {
            errs.push(ClosureError::EffectViolation { closure: label.clone(), actual, allowed, excess: actual.difference(allowed), context: ctx.into(), span: closure.span });
        }
    }

    let escapes = closure.escape.escapes_frame();
    let (mut free_vars, mut captures, mut moved) = (Vec::new(), Vec::new(), Vec::new());
    for (var, u) in &uses {
        let Some(b) = outer.get(var) else {
            errs.push(ClosureError::UnknownVariable { closure: label.clone(), var: var.clone(), span: closure.span });
            continue;
        };
        if b.moved {
            errs.push(ClosureError::UseAfterMove { var: var.clone(), context: format!("closure `{label}`"), span: closure.span });
            continue;
        }
        if u.mut_borrows > 0 {
            errs.push(ClosureError::MutatingCaptureForbidden { closure: label.clone(), var: var.clone(), span: closure.span });
            continue;
        }
        let mode = if !b.is_copy && (u.moves > 0 || closure.move_owned) { CaptureMode::ByUniqueMove }
            else if b.is_copy && (!b.mutated_in_outer || closure.move_owned) { CaptureMode::ByValueCopy }
            else { CaptureMode::BySharedRef };
        if escapes && b.ty.is_borrowed() {
            errs.push(ClosureError::EscapingBorrowedType { closure: label.clone(), var: var.clone(), ty: b.ty.clone(), site: closure.escape.label(), span: closure.span });
            continue;
        }
        if escapes && (mode == CaptureMode::BySharedRef || (mode == CaptureMode::ByUniqueMove && !closure.move_owned)) {
            errs.push(ClosureError::EscapingCapture { closure: label.clone(), var: var.clone(), mode, site: closure.escape.label(), span: closure.span });
            continue;
        }
        let field_ty = if mode == CaptureMode::BySharedRef { Ty::shared_ref(b.ty.clone()) } else { b.ty.clone() };
        let layout = field_ty.builtin_layout().unwrap_or(LayoutInfo::PTR);
        free_vars.push(var.clone());
        captures.push(CaptureSpec { name: var.clone(), source_ty: b.ty.clone(), field_ty, mode, layout, offset: 0 });
        if mode == CaptureMode::ByUniqueMove { moved.push(var.clone()); }
    }

    let mut child = outer.clone();
    for (p, ty) in &closure.params { child.insert(p.clone(), VarBinding::new(p.clone(), ty.clone())); }
    let mut nested = Vec::new();
    for stmt in &closure.body {
        match stmt {
            ClosureStmt::LetLocal { name, ty } => { child.insert(name.clone(), VarBinding::new(name.clone(), ty.clone())); }
            ClosureStmt::NestedClosure(inner) => match analyze_and_lower_closure(inner, &mut child) {
                Ok(l) => nested.push(l),
                Err(mut e) => errs.append(&mut e),
            },
            _ => {}
        }
    }
    if !errs.is_empty() { return Err(errs); }
    for mv in moved { if let Some(b) = outer.get_mut(&mv) { b.moved = true; } }

    captures.sort_by(|a, b| b.layout.align.cmp(&a.layout.align).then_with(|| a.name.cmp(&b.name)));
    let (mut off, mut max_a) = (0u32, 1u32);
    for cap in &mut captures {
        let a = cap.layout.align.max(1);
        off = align_up(off, a).unwrap_or(u32::MAX);
        cap.offset = off;
        off = off.saturating_add(cap.layout.size);
        max_a = max_a.max(a);
    }
    let env_layout = if captures.is_empty() { LayoutInfo::ZERO } else { LayoutInfo::new(align_up(off, max_a).unwrap_or(off), max_a) };
    let env_name = format!("__vuro_env_{label}_{}", closure.id);
    let env_pass = if captures.is_empty() { EnvPassMode::NoEnv }
        else if captures.iter().any(|c| c.mode == CaptureMode::BySharedRef) { EnvPassMode::BySharedRef }
        else { EnvPassMode::ByValue };
    let env_param_ty = match env_pass {
        EnvPassMode::NoEnv => None,
        EnvPassMode::BySharedRef => Some(Ty::shared_ref(Ty::named(env_name.clone(), Vec::new()))),
        EnvPassMode::ByValue => Some(Ty::named(env_name.clone(), Vec::new())),
    };
    Ok(LoweredClosure {
        id: closure.id, free_vars, captures: captures.clone(), inferred_effects: inferred, escapes, nested,
        env_struct: EnvStruct { name: env_name, fields: captures, layout: env_layout },
        static_fn: StaticClosureFn { name: format!("__vuro_closure_{label}_{}", closure.id), env_pass, env_param_ty, params: closure.params.clone(), ret: closure.ret.clone(), effects: closure.declared_effects },
    })
}

pub fn analyze_function_closures(outer_bindings: Vec<VarBinding>, stmts: &[FnClosureStmt]) -> Result<Vec<LoweredClosure>, Vec<ClosureError>> {
    let mut scope: BTreeMap<String, VarBinding> = outer_bindings.into_iter().map(|b| (b.name.clone(), b)).collect();
    let (mut lowered, mut errs) = (Vec::new(), Vec::new());
    for stmt in stmts {
        match stmt {
            FnClosureStmt::Closure(c) => match analyze_and_lower_closure(c, &mut scope) {
                Ok(l) => lowered.push(l),
                Err(mut e) => errs.append(&mut e),
            },
            FnClosureStmt::ReadOuter { name, span } => if scope.get(name).is_some_and(|b| b.moved) {
                errs.push(ClosureError::UseAfterMove { var: name.clone(), context: "outer read after closure move".into(), span: *span });
            },
            FnClosureStmt::MoveOuter { name, span } => if let Some(b) = scope.get_mut(name) {
                if b.moved {
                    errs.push(ClosureError::UseAfterMove { var: name.clone(), context: "outer move after closure move".into(), span: *span });
                } else if !b.is_copy { b.moved = true; }
            },
        }
    }
    if errs.is_empty() { Ok(lowered) } else { Err(errs) }
}
