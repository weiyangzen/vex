// SPDX-License-Identifier: Apache-2.0
//! Tagged-union ADT registry, recursive `Handle<T>` indirection checks, zero-GC
//! checked layout calculator, and Maranget constructor-matrix exhaustiveness checker.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::types::{align_up, DiagV14, LayoutInfo, Span, Ty, TypeParam};

const MAX_LAYOUT_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VariantKind { Unit, Tuple(Vec<Ty>), Struct(Vec<(String, Ty)>) }

impl VariantKind {
    pub fn field_types(&self) -> Vec<Ty> {
        match self {
            Self::Unit => Vec::new(),
            Self::Tuple(tys) => tys.clone(),
            Self::Struct(fs) => fs.iter().map(|(_, t)| t.clone()).collect(),
        }
    }
    pub fn field_names(&self) -> Option<Vec<&str>> {
        match self { Self::Struct(fs) => Some(fs.iter().map(|(n, _)| n.as_str()).collect()), _ => None }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantDef { pub name: String, pub kind: VariantKind, pub discriminant: u32 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdtDef { pub name: String, pub type_params: Vec<TypeParam>, pub variants: Vec<VariantDef>, pub span: Span }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantLayout {
    pub name: String, pub discriminant: u32, pub payload_offset: u32,
    pub payload_size: u32, pub payload_align: u32, pub field_offsets: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdtLayout {
    pub name: String, pub type_args: Vec<Ty>, pub tag_bytes: u32, pub tag_align: u32,
    pub total_size: u32, pub total_align: u32, pub is_copy: bool, pub variants: Vec<VariantLayout>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConcreteVariant { pub name: String, pub field_types: Vec<Ty>, pub struct_fields: Option<Vec<String>> }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    Wildcard,
    Binding(String),
    BoolLit(bool),
    IntRange { start: i128, end: i128, inclusive: bool },
    Tuple(Vec<Pattern>),
    Variant { enum_name: Option<String>, variant: String, fields: Vec<Pattern> },
}

impl Pattern {
    pub fn int_lit(value: i128) -> Self { Self::IntRange { start: value, end: value, inclusive: true } }
    pub fn normalized_range(&self) -> Option<(i128, i128)> {
        let Self::IntRange { start, end, inclusive } = *self else { return None; };
        let hi = if inclusive { end } else { end.checked_sub(1)? };
        (start <= hi).then_some((start, hi))
    }
    pub fn is_wild_or_bind(&self) -> bool { matches!(self, Self::Wildcard | Self::Binding(_)) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchArm { pub pattern: Pattern, pub has_guard: bool, pub arm_index: usize, pub span: Span }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchReport { pub exhaustive: bool, pub missing_witnesses: Vec<String>, pub unreachable_arms: Vec<usize> }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdtError {
    DuplicateAdt { name: String, span: Span },
    DuplicateVariant { adt: String, variant: String, span: Span },
    DuplicateField { adt: String, variant: String, field: String, span: Span },
    UnknownAdt { name: String, span: Span },
    ArityMismatch { adt: String, expected: usize, found: usize, span: Span },
    InfiniteSizeCycle { cycle: Vec<String>, span: Span },
    LayoutOverflow { adt: String, span: Span },
    UnresolvedTypeLayout { adt: String, ty: Ty, span: Span },
    InvalidPattern { arm_index: usize, detail: String, span: Span },
}

impl AdtError {
    pub fn to_diag(&self) -> DiagV14 {
        match self {
            Self::DuplicateAdt { name, span } => DiagV14::error("E1420", format!("duplicate enum `{name}`"), *span, format!("rename or remove duplicate `enum {name}`")),
            Self::DuplicateVariant { adt, variant, span } => DiagV14::error("E1421", format!("duplicate variant `{variant}` in `{adt}`"), *span, "use unique variant names"),
            Self::DuplicateField { adt, variant, field, span } => DiagV14::error("E1422", format!("duplicate field `{field}` in `{adt}::{variant}`"), *span, format!("rename duplicate field `{field}`")),
            Self::UnknownAdt { name, span } => DiagV14::error("E1423", format!("unknown enum `{name}`"), *span, format!("declare `enum {name} {{ ... }}` before use")),
            Self::ArityMismatch { adt, expected, found, span } => DiagV14::error("E1424", format!("enum `{adt}` expects {expected} type argument(s), found {found}"), *span, format!("pass {expected} type argument(s) to `{adt}`")),
            Self::InfiniteSizeCycle { cycle, span } => DiagV14::error("E1427", format!("recursive enum has infinite zero-GC stack size: {}", cycle.join(" -> ")), *span, "break direct by-value recursion using `Handle<T>`"),
            Self::LayoutOverflow { adt, span } => DiagV14::error("E1428", format!("byte layout overflow sizing enum `{adt}`"), *span, "move large inline payloads behind `Handle<T>`"),
            Self::UnresolvedTypeLayout { adt, ty, span } => DiagV14::error("E1429", format!("unresolved field type `{ty}` while sizing `{adt}`"), *span, format!("instantiate type parameters and define `{ty}`")),
            Self::InvalidPattern { arm_index, detail, span } => DiagV14::error("E1430", format!("invalid pattern in arm {arm_index}: {detail}"), *span, "match scrutinee constructor, arity, and integer domain"),
        }
    }
}

impl fmt::Display for AdtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.to_diag()) }
}

/// Tag width in bytes for a tagged enum (`0` for 0/1 variants, `1` for 2..=256, `2` for ..=65536, else `4`).
pub const fn discriminant_bytes(variant_count: usize) -> u32 {
    match variant_count { 0 | 1 => 0, 2..=256 => 1, 257..=65_536 => 2, _ => 4 }
}

#[derive(Debug, Clone, Default)]
pub struct AdtRegistry { adts: BTreeMap<String, AdtDef> }

impl AdtRegistry {
    pub fn new() -> Self { Self::default() }
    pub fn names(&self) -> Vec<String> { self.adts.keys().cloned().collect() }
    pub fn get(&self, name: &str) -> Option<&AdtDef> { self.adts.get(name) }

    pub fn register(&mut self, def: AdtDef) -> Result<(), AdtError> {
        if self.adts.contains_key(&def.name) {
            return Err(AdtError::DuplicateAdt { name: def.name, span: def.span });
        }
        let mut seen_v = BTreeSet::new();
        for v in &def.variants {
            if !seen_v.insert(v.name.as_str()) {
                return Err(AdtError::DuplicateVariant { adt: def.name, variant: v.name.clone(), span: def.span });
            }
            if let VariantKind::Struct(fields) = &v.kind {
                let mut seen_f = BTreeSet::new();
                for (fname, _) in fields {
                    if !seen_f.insert(fname.as_str()) {
                        return Err(AdtError::DuplicateField { adt: def.name, variant: v.name.clone(), field: fname.clone(), span: def.span });
                    }
                }
            }
        }
        self.adts.insert(def.name.clone(), def);
        Ok(())
    }

    pub fn instantiate_variants(&self, name: &str, args: &[Ty], span: Span) -> Result<Vec<ConcreteVariant>, AdtError> {
        let def = self.adts.get(name).ok_or_else(|| AdtError::UnknownAdt { name: name.into(), span })?;
        if def.type_params.len() != args.len() {
            return Err(AdtError::ArityMismatch { adt: name.into(), expected: def.type_params.len(), found: args.len(), span });
        }
        let subst: BTreeMap<String, Ty> = def.type_params.iter().zip(args).map(|(tp, a)| (tp.name.clone(), a.clone())).collect();
        Ok(def.variants.iter().map(|v| ConcreteVariant {
            name: v.name.clone(),
            field_types: v.kind.field_types().into_iter().map(|t| t.substitute(&subst)).collect(),
            struct_fields: v.kind.field_names().map(|ns| ns.into_iter().map(str::to_string).collect()),
        }).collect())
    }

    /// Rejects recursive by-value enum cycles unless broken by `Handle<T>`, `&T`, `[T]`, or container handle.
    pub fn check_indirection(&self, name: &str, span: Span) -> Result<(), AdtError> {
        let def = self.adts.get(name).ok_or_else(|| AdtError::UnknownAdt { name: name.into(), span })?;
        let formal: Vec<Ty> = def.type_params.iter().map(|tp| Ty::tvar(&tp.name)).collect();
        self.walk_adt_cycle(name, &formal, &mut vec![name.to_string()], span)
    }

    fn walk_adt_cycle(&self, name: &str, args: &[Ty], stack: &mut Vec<String>, span: Span) -> Result<(), AdtError> {
        if stack.len() > MAX_LAYOUT_DEPTH {
            return Err(AdtError::InfiniteSizeCycle { cycle: stack.clone(), span });
        }
        for v in self.instantiate_variants(name, args, span)? {
            for fty in v.field_types { self.walk_ty_cycle(&fty, stack, span)?; }
        }
        Ok(())
    }

    fn walk_ty_cycle(&self, ty: &Ty, stack: &mut Vec<String>, span: Span) -> Result<(), AdtError> {
        match ty {
            Ty::Tuple(xs) => xs.iter().try_for_each(|x| self.walk_ty_cycle(x, stack, span)),
            Ty::Named(n, a) if !ty.is_handle() && self.adts.contains_key(n) => {
                if let Some(pos) = stack.iter().position(|s| s == n) {
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(n.clone());
                    return Err(AdtError::InfiniteSizeCycle { cycle, span });
                }
                stack.push(n.clone());
                self.walk_adt_cycle(n, a, stack, span)?;
                stack.pop();
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn compute_layout(&self, name: &str, type_args: &[Ty], span: Span) -> Result<AdtLayout, AdtError> {
        self.check_indirection(name, span)?;
        self.compute_layout_inner(name, type_args, &mut Vec::new(), span)
    }

    fn checked_fields(&self, owner: &str, tys: &[Ty], active: &mut Vec<String>, span: Span) -> Result<(Vec<u32>, LayoutInfo, bool), AdtError> {
        let ovf = || AdtError::LayoutOverflow { adt: owner.into(), span };
        let (mut off, mut max_a, mut copy, mut offs) = (0u32, 1u32, true, Vec::with_capacity(tys.len()));
        for ty in tys {
            let (lay, ic) = self.layout_of_ty(owner, ty, active, span)?;
            copy &= ic;
            let a = lay.align.max(1);
            off = align_up(off, a).ok_or_else(ovf)?;
            offs.push(off);
            off = off.checked_add(lay.size).ok_or_else(ovf)?;
            max_a = max_a.max(a);
        }
        Ok((offs, LayoutInfo::new(align_up(off, max_a).ok_or_else(ovf)?, max_a), copy))
    }

    fn compute_layout_inner(&self, name: &str, args: &[Ty], active: &mut Vec<String>, span: Span) -> Result<AdtLayout, AdtError> {
        let key = crate::generics::mangle_symbol(name, args);
        if active.contains(&key) || active.len() >= MAX_LAYOUT_DEPTH {
            let mut cycle = active.clone();
            cycle.push(key);
            return Err(AdtError::InfiniteSizeCycle { cycle, span });
        }
        let ovf = || AdtError::LayoutOverflow { adt: name.into(), span };
        let def = self.adts.get(name).ok_or_else(|| AdtError::UnknownAdt { name: name.into(), span })?;
        let concrete = self.instantiate_variants(name, args, span)?;
        active.push(key);
        let tag_bytes = discriminant_bytes(concrete.len());
        let tag_align = tag_bytes.max(1);
        let (mut max_align, mut max_end, mut all_copy) = (tag_align, tag_bytes, true);
        let mut variants = Vec::with_capacity(concrete.len());
        for (vd, cv) in def.variants.iter().zip(concrete) {
            let (field_offsets, play, vcopy) = self.checked_fields(name, &cv.field_types, active, span)?;
            all_copy &= vcopy;
            let payload_offset = align_up(tag_bytes, play.align).ok_or_else(ovf)?;
            max_end = max_end.max(payload_offset.checked_add(play.size).ok_or_else(ovf)?);
            max_align = max_align.max(play.align);
            variants.push(VariantLayout {
                name: cv.name, discriminant: vd.discriminant, payload_offset,
                payload_size: play.size, payload_align: play.align, field_offsets,
            });
        }
        active.pop();
        Ok(AdtLayout {
            name: name.into(), type_args: args.to_vec(), tag_bytes, tag_align,
            total_size: align_up(max_end, max_align).ok_or_else(ovf)?, total_align: max_align, is_copy: all_copy, variants,
        })
    }

    pub fn type_layout(&self, ty: &Ty, span: Span) -> Result<(LayoutInfo, bool), AdtError> {
        self.layout_of_ty("<expr>", ty, &mut Vec::new(), span)
    }

    fn layout_of_ty(&self, owner: &str, ty: &Ty, active: &mut Vec<String>, span: Span) -> Result<(LayoutInfo, bool), AdtError> {
        if let Some(lay) = ty.builtin_layout() { return Ok((lay, ty.is_copy())); }
        match ty {
            Ty::Tuple(xs) => { let (_, l, c) = self.checked_fields(owner, xs, active, span)?; Ok((l, c)) }
            Ty::Named(n, a) if self.adts.contains_key(n) => {
                let l = self.compute_layout_inner(n, a, active, span)?;
                Ok((LayoutInfo::new(l.total_size, l.total_align), l.is_copy))
            }
            _ => Err(AdtError::UnresolvedTypeLayout { adt: owner.into(), ty: ty.clone(), span }),
        }
    }

    fn is_inhabited(&self, ty: &Ty, depth: usize) -> bool {
        if depth > MAX_LAYOUT_DEPTH { return true; }
        match ty {
            Ty::Tuple(xs) => xs.iter().all(|t| self.is_inhabited(t, depth + 1)),
            Ty::Named(n, a) if self.adts.contains_key(n) => self.instantiate_variants(n, a, Span::default())
                .map_or(true, |vs| vs.iter().any(|v| v.field_types.iter().all(|f| self.is_inhabited(f, depth + 1)))),
            _ => true,
        }
    }

    fn validate_pattern(&self, pat: &Pattern, ty: &Ty, arm: usize, span: Span) -> Result<(), AdtError> {
        let bad = |detail: String| AdtError::InvalidPattern { arm_index: arm, detail, span };
        match pat {
            Pattern::Wildcard | Pattern::Binding(_) => Ok(()),
            Pattern::BoolLit(_) if *ty == Ty::Bool => Ok(()),
            Pattern::BoolLit(_) => Err(bad(format!("boolean literal cannot match `{ty}`"))),
            Pattern::IntRange { start, end, inclusive } => {
                let (dmin, dmax) = ty.int_domain().ok_or_else(|| bad(format!("integer pattern cannot match `{ty}`")))?;
                let (lo, hi) = pat.normalized_range().ok_or_else(|| bad(format!("empty integer range `{start}{}{end}`", if *inclusive { "..=" } else { ".." })))?;
                if lo < dmin || hi > dmax { return Err(bad(format!("range `{lo}..={hi}` exceeds domain `{dmin}..={dmax}` of `{ty}`"))); }
                Ok(())
            }
            Pattern::Tuple(ps) => match ty {
                Ty::Unit if ps.is_empty() => Ok(()),
                Ty::Tuple(ts) if ps.len() == ts.len() => ps.iter().zip(ts).try_for_each(|(p, t)| self.validate_pattern(p, t, arm, span)),
                _ => Err(bad(format!("tuple arity {} does not match `{ty}`", ps.len()))),
            },
            Pattern::Variant { enum_name, variant, fields } => {
                let Ty::Named(ename, args) = ty else { return Err(bad(format!("variant `{variant}` cannot match `{ty}`"))); };
                if let Some(q) = enum_name { if q != ename { return Err(bad(format!("qualifier `{q}` does not match enum `{ename}`"))); } }
                let vars = self.instantiate_variants(ename, args, span)?;
                let cv = vars.iter().find(|v| v.name == *variant).ok_or_else(|| bad(format!("enum `{ename}` has no variant `{variant}`")))?;
                if fields.len() != cv.field_types.len() {
                    return Err(bad(format!("`{ename}::{variant}` expects {} field(s), found {}", cv.field_types.len(), fields.len())));
                }
                fields.iter().zip(&cv.field_types).try_for_each(|(p, t)| self.validate_pattern(p, t, arm, span))
            }
        }
    }

    /// Runs Maranget exhaustiveness and unreachable-arm checking on `arms`.
    pub fn check_match(&self, scrutinee_ty: &Ty, arms: &[MatchArm], max_witnesses: usize, span: Span) -> Result<MatchReport, AdtError> {
        for arm in arms { self.validate_pattern(&arm.pattern, scrutinee_ty, arm.arm_index, arm.span)?; }
        let (mut matrix, mut unreachable_arms) = (Vec::new(), Vec::new());
        let tys = std::slice::from_ref(scrutinee_ty);
        for arm in arms {
            let row = vec![arm.pattern.clone()];
            if !self.is_useful(&matrix, &row, tys) {
                unreachable_arms.push(arm.arm_index);
            } else if !arm.has_guard {
                matrix.push(row);
            }
        }
        let missing_witnesses = self.find_witnesses(&matrix, tys, max_witnesses.max(1), span)
            .into_iter().filter_map(|mut w| w.pop().map(|x| x.render())).collect::<Vec<_>>();
        Ok(MatchReport { exhaustive: missing_witnesses.is_empty(), missing_witnesses, unreachable_arms })
    }

    fn partition_int(matrix: &[Vec<Pattern>], lo: i128, hi: i128) -> Vec<(i128, i128)> {
        let mut cuts = vec![lo, hi + 1];
        for row in matrix {
            if let Some((rlo, rhi)) = row[0].normalized_range() {
                if rhi >= lo && rlo <= hi { cuts.push(rlo.max(lo)); cuts.push(rhi.min(hi) + 1); }
            }
        }
        cuts.sort_unstable();
        cuts.dedup();
        cuts.windows(2).filter_map(|w| (w[0] < w[1]).then_some((w[0], w[1] - 1))).collect()
    }

    fn column_ctors(&self, matrix: &[Vec<Pattern>], col_ty: &Ty, span: Span) -> Option<Vec<(Ctor, Vec<Ty>)>> {
        if let Some((dmin, dmax)) = col_ty.int_domain() {
            return Some(Self::partition_int(matrix, dmin, dmax).into_iter().map(|(a, b)| (Ctor::Int(a, b), Vec::new())).collect());
        }
        match col_ty {
            Ty::Unit => Some(vec![(Ctor::Unit, Vec::new())]),
            Ty::Bool => Some(vec![(Ctor::Bool(false), Vec::new()), (Ctor::Bool(true), Vec::new())]),
            Ty::Tuple(elems) => Some(vec![(Ctor::Tuple(elems.len()), elems.clone())]),
            Ty::Named(en, args) if self.adts.contains_key(en) => self.instantiate_variants(en, args, span).ok().map(|vs| {
                vs.into_iter().map(|cv| (Ctor::Variant { enum_name: en.clone(), name: cv.name, arity: cv.field_types.len(), struct_fields: cv.struct_fields }, cv.field_types)).collect()
            }),
            _ => None,
        }
    }

    fn spec_row(row: &[Pattern], ctor: &Ctor) -> Option<Vec<Pattern>> {
        let mut out = Vec::new();
        match (&row[0], ctor) {
            (p, c) if p.is_wild_or_bind() => out.extend(std::iter::repeat(Pattern::Wildcard).take(c.arity())),
            (Pattern::BoolLit(b), Ctor::Bool(cb)) if b == cb => {}
            (p @ Pattern::IntRange { .. }, Ctor::Int(lo, hi)) => {
                let (rlo, rhi) = p.normalized_range()?;
                if !(rlo <= *lo && *hi <= rhi) { return None; }
            }
            (Pattern::Tuple(ps), Ctor::Unit) if ps.is_empty() => {}
            (Pattern::Tuple(ps), Ctor::Tuple(n)) if ps.len() == *n => out.extend(ps.iter().cloned()),
            (Pattern::Variant { variant, fields, .. }, Ctor::Variant { name, arity, .. }) if variant == name && fields.len() == *arity => {
                out.extend(fields.iter().cloned());
            }
            _ => return None,
        }
        out.extend_from_slice(&row[1..]);
        Some(out)
    }

    fn spec_matrix(matrix: &[Vec<Pattern>], ctor: &Ctor) -> Vec<Vec<Pattern>> {
        matrix.iter().filter_map(|r| Self::spec_row(r, ctor)).collect()
    }

    fn step_ctor(&self, matrix: &[Vec<Pattern>], row: &[Pattern], ctor: &Ctor, mut sub: Vec<Ty>, rest: &[Ty]) -> bool {
        let sm = Self::spec_matrix(matrix, ctor);
        let Some(sr) = Self::spec_row(row, ctor) else { return false; };
        sub.extend_from_slice(rest);
        self.is_useful(&sm, &sr, &sub)
    }

    fn is_useful(&self, matrix: &[Vec<Pattern>], row: &[Pattern], tys: &[Ty]) -> bool {
        let Some((col_ty, rest)) = tys.split_first() else { return matrix.is_empty(); };
        match &row[0] {
            Pattern::BoolLit(b) => self.step_ctor(matrix, row, &Ctor::Bool(*b), Vec::new(), rest),
            Pattern::IntRange { .. } => row[0].normalized_range().is_some_and(|(lo, hi)| {
                Self::partition_int(matrix, lo, hi).into_iter().any(|(a, b)| self.step_ctor(matrix, row, &Ctor::Int(a, b), Vec::new(), rest))
            }),
            Pattern::Tuple(ps) => match col_ty {
                Ty::Unit => self.step_ctor(matrix, row, &Ctor::Unit, Vec::new(), rest),
                Ty::Tuple(es) => self.step_ctor(matrix, row, &Ctor::Tuple(ps.len()), es.clone(), rest),
                _ => false,
            },
            Pattern::Variant { variant, .. } => {
                let Ty::Named(en, args) = col_ty else { return false; };
                let Some(cv) = self.instantiate_variants(en, args, Span::default()).ok().and_then(|vs| vs.into_iter().find(|v| v.name == *variant)) else { return false; };
                let c = Ctor::Variant { enum_name: en.clone(), name: cv.name, arity: cv.field_types.len(), struct_fields: cv.struct_fields };
                self.step_ctor(matrix, row, &c, cv.field_types, rest)
            }
            Pattern::Wildcard | Pattern::Binding(_) => {
                if let Some(ctors) = self.column_ctors(matrix, col_ty, Span::default()) {
                    ctors.into_iter().any(|(c, sub)| self.step_ctor(matrix, row, &c, sub, rest))
                } else {
                    let dm: Vec<Vec<Pattern>> = matrix.iter().filter(|r| r[0].is_wild_or_bind()).map(|r| r[1..].to_vec()).collect();
                    self.is_useful(&dm, &row[1..], rest)
                }
            }
        }
    }

    fn find_witnesses(&self, matrix: &[Vec<Pattern>], tys: &[Ty], limit: usize, span: Span) -> Vec<Vec<Witness>> {
        if limit == 0 { return Vec::new(); }
        let Some((col_ty, rest)) = tys.split_first() else {
            return if matrix.is_empty() { vec![Vec::new()] } else { Vec::new() };
        };
        if matrix.is_empty() {
            return if tys.iter().all(|t| self.is_inhabited(t, 0)) { vec![vec![Witness::Wild; tys.len()]] } else { Vec::new() };
        }
        let mut out = Vec::new();
        if let Some(ctors) = self.column_ctors(matrix, col_ty, span) {
            for (ctor, mut sub) in ctors {
                if out.len() >= limit { break; }
                let arity = sub.len();
                let sm = Self::spec_matrix(matrix, &ctor);
                sub.extend_from_slice(rest);
                for mut w in self.find_witnesses(&sm, &sub, limit - out.len(), span) {
                    let tail = w.split_off(arity);
                    let mut full = vec![Witness::from_ctor(&ctor, w)];
                    full.extend(tail);
                    out.push(full);
                }
            }
        } else {
            let dm: Vec<Vec<Pattern>> = matrix.iter().filter(|r| r[0].is_wild_or_bind()).map(|r| r[1..].to_vec()).collect();
            for w in self.find_witnesses(&dm, rest, limit, span) {
                let mut full = vec![Witness::Wild];
                full.extend(w);
                out.push(full);
            }
        }
        out
    }
}

enum Ctor {
    Unit, Bool(bool), Int(i128, i128), Tuple(usize),
    Variant { enum_name: String, name: String, arity: usize, struct_fields: Option<Vec<String>> },
}
impl Ctor {
    fn arity(&self) -> usize {
        match self { Self::Tuple(n) => *n, Self::Variant { arity, .. } => *arity, _ => 0 }
    }
}

#[derive(Clone)]
enum Witness {
    Wild, Unit, Bool(bool), Int(i128, i128), Tuple(Vec<Witness>),
    Variant { enum_name: String, name: String, struct_fields: Option<Vec<String>>, args: Vec<Witness> },
}
impl Witness {
    fn from_ctor(c: &Ctor, args: Vec<Self>) -> Self {
        match c {
            Ctor::Unit => Self::Unit, Ctor::Bool(b) => Self::Bool(*b), Ctor::Int(l, h) => Self::Int(*l, *h),
            Ctor::Tuple(_) => Self::Tuple(args),
            Ctor::Variant { enum_name, name, struct_fields, .. } => Self::Variant {
                enum_name: enum_name.clone(), name: name.clone(), struct_fields: struct_fields.clone(), args,
            },
        }
    }
    fn render(&self) -> String {
        match self {
            Self::Wild => "_".into(), Self::Unit => "()".into(), Self::Bool(b) => b.to_string(),
            Self::Int(l, h) if l == h => l.to_string(), Self::Int(l, h) => format!("{l}..={h}"),
            Self::Tuple(xs) => format!("({})", xs.iter().map(Self::render).collect::<Vec<_>>().join(", ")),
            Self::Variant { enum_name, name, args, .. } if args.is_empty() => format!("{enum_name}::{name}"),
            Self::Variant { enum_name, name, struct_fields: Some(fs), args } => {
                let p: Vec<String> = fs.iter().zip(args).map(|(f, a)| format!("{f}: {}", a.render())).collect();
                format!("{enum_name}::{name} {{ {} }}", p.join(", "))
            }
            Self::Variant { enum_name, name, args, .. } => {
                format!("{enum_name}::{name}({})", args.iter().map(Self::render).collect::<Vec<_>>().join(", "))
            }
        }
    }
}
