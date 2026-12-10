// SPDX-License-Identifier: Apache-2.0
//! Canonical Vuro v1.4 type AST, effect-row lattice, deterministic mangling,
//! checked zero-GC layout helpers, and JSON-serializable diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use vuro_v12::ScalarType;

/// Source position for deterministic diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span { pub line: usize, pub col: usize, pub offset: usize }

impl Span {
    pub const fn new(line: usize, col: usize, offset: usize) -> Self { Self { line, col, offset } }
}

/// Diagnostic severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagSeverity { Error, Warning }

impl DiagSeverity {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Error => "error", Self::Warning => "warning" }
    }
}

/// Structured diagnostic with a deterministic machine-consumable fix hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagV14 {
    pub code: String,
    pub severity: DiagSeverity,
    pub message: String,
    pub span: Span,
    pub fix_hint: String,
}

impl DiagV14 {
    pub fn error(code: impl Into<String>, message: impl Into<String>, span: Span, fix_hint: impl Into<String>) -> Self {
        Self { code: code.into(), severity: DiagSeverity::Error, message: message.into(), span, fix_hint: fix_hint.into() }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"code\":\"{}\",\"severity\":\"{}\",\"line\":{},\"col\":{},\"offset\":{},\"message\":\"{}\",\"fix_hint\":\"{}\"}}",
            escape_json(&self.code), self.severity.as_str(), self.span.line, self.span.col, self.span.offset,
            escape_json(&self.message), escape_json(&self.fix_hint),
        )
    }
}

impl fmt::Display for DiagV14 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}[{}:{}:{}]: {} (hint: {})",
            self.severity.as_str(), self.code, self.span.line, self.span.col, self.message, self.fix_hint)
    }
}

/// Escapes a string safely for RFC 8259 JSON string literals.
pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Serializes a slice of diagnostics as a deterministic JSON envelope.
pub fn diags_to_json(diags: &[DiagV14]) -> String {
    let items: Vec<String> = diags.iter().map(DiagV14::to_json).collect();
    format!("{{\"status\":\"error\",\"count\":{},\"diagnostics\":[{}]}}", diags.len(), items.join(","))
}

/// Byte size and alignment descriptor for zero-GC static value layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutInfo { pub size: u32, pub align: u32 }

impl LayoutInfo {
    pub const ZERO: Self = Self { size: 0, align: 1 };
    pub const PTR: Self = Self { size: 8, align: 8 };
    pub const FAT_PTR: Self = Self { size: 16, align: 8 };
    pub const fn new(size: u32, align: u32) -> Self { Self { size, align } }
}

/// Overflow-checked alignment rounding for non-zero alignments.
#[inline]
pub fn align_up(offset: u32, align: u32) -> Option<u32> {
    if align <= 1 { return Some(offset); }
    let rem = offset % align;
    if rem == 0 { Some(offset) } else { offset.checked_add(align - rem) }
}

/// Static algebraic effect row bitset (`pure`, `alloc`, `io`, `net`, `fs`, `async_io`, `unsafe_ffi`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct EffectRow(u16);

impl EffectRow {
    pub const PURE: Self = Self(0);
    pub const ALLOC: Self = Self(1 << 0);
    pub const IO: Self = Self(1 << 1);
    pub const NET: Self = Self(1 << 2);
    pub const FS: Self = Self(1 << 3);
    pub const ASYNC_IO: Self = Self(1 << 4);
    pub const UNSAFE_FFI: Self = Self(1 << 5);
    pub const ALL_BITS: [(Self, &'static str); 6] = [
        (Self::ALLOC, "alloc"), (Self::IO, "io"), (Self::NET, "net"),
        (Self::FS, "fs"), (Self::ASYNC_IO, "async_io"), (Self::UNSAFE_FFI, "unsafe_ffi"),
    ];

    #[inline] pub const fn pure() -> Self { Self::PURE }
    #[inline] pub const fn bits(self) -> u16 { self.0 }
    #[inline] pub const fn is_pure(self) -> bool { self.0 == 0 }
    #[inline] pub const fn union(self, other: Self) -> Self { Self(self.0 | other.0) }
    #[inline] pub const fn intersect(self, other: Self) -> Self { Self(self.0 & other.0) }
    #[inline] pub const fn difference(self, other: Self) -> Self { Self(self.0 & !other.0) }
    #[inline] pub const fn contains(self, req: Self) -> bool { (self.0 & req.0) == req.0 }
    /// True iff every effect in `self` is permitted by `allowed`.
    #[inline] pub const fn is_subset_of(self, allowed: Self) -> bool { (self.0 & !allowed.0) == 0 }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "pure" => Some(Self::PURE), "alloc" => Some(Self::ALLOC), "io" => Some(Self::IO),
            "net" => Some(Self::NET), "fs" => Some(Self::FS), "async_io" => Some(Self::ASYNC_IO),
            "unsafe_ffi" => Some(Self::UNSAFE_FFI), _ => None,
        }
    }

    pub fn from_names(names: &[&str]) -> Result<Self, String> {
        let mut row = Self::PURE;
        for name in names {
            row = row.union(Self::from_name(name).ok_or_else(|| format!("unknown effect `{name}`"))?);
        }
        Ok(row)
    }

    pub fn names(self) -> Vec<&'static str> {
        if self.is_pure() { return vec!["pure"]; }
        Self::ALL_BITS.iter().filter_map(|(b, n)| self.contains(*b).then_some(*n)).collect()
    }

    pub fn canonical_str(self) -> String { self.names().join(", ") }
}

impl fmt::Display for EffectRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "effect({})", self.canonical_str()) }
}

/// Formal generic type parameter with zero or more static trait bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeParam { pub name: String, pub bounds: Vec<String> }

impl TypeParam {
    pub fn new(name: impl Into<String>, bounds: Vec<String>) -> Self { Self { name: name.into(), bounds } }
    pub fn unbounded(name: impl Into<String>) -> Self { Self { name: name.into(), bounds: Vec::new() } }
}

/// Canonical Vuro v1.4 type representation supporting all 12 scalar widths from `vuro-v12`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ty {
    Scalar(ScalarType),
    Bool,
    Str,
    Unit,
    TypeVar(String),
    Named(String, Vec<Ty>),
    Ref { mutable: bool, inner: Box<Ty> },
    Tuple(Vec<Ty>),
    Slice(Box<Ty>),
    FnRef { params: Vec<Ty>, ret: Box<Ty>, effects: EffectRow },
    Future(Box<Ty>),
}

impl Ty {
    pub const fn u8() -> Self { Self::Scalar(ScalarType::U8) }
    pub const fn i8() -> Self { Self::Scalar(ScalarType::I8) }
    pub const fn u16() -> Self { Self::Scalar(ScalarType::U16) }
    pub const fn i16() -> Self { Self::Scalar(ScalarType::I16) }
    pub const fn u32() -> Self { Self::Scalar(ScalarType::U32) }
    pub const fn i32() -> Self { Self::Scalar(ScalarType::I32) }
    pub const fn u64() -> Self { Self::Scalar(ScalarType::U64) }
    pub const fn i64() -> Self { Self::Scalar(ScalarType::I64) }
    pub const fn f16() -> Self { Self::Scalar(ScalarType::F16) }
    pub const fn f32() -> Self { Self::Scalar(ScalarType::F32) }
    pub const fn f64() -> Self { Self::Scalar(ScalarType::F64) }
    pub const fn u8_clamped() -> Self { Self::Scalar(ScalarType::U8Clamped) }
    pub fn named(name: impl Into<String>, args: Vec<Ty>) -> Self { Self::Named(name.into(), args) }
    pub fn tvar(name: impl Into<String>) -> Self { Self::TypeVar(name.into()) }
    pub fn shared_ref(inner: Ty) -> Self { Self::Ref { mutable: false, inner: Box::new(inner) } }
    pub fn mut_ref(inner: Ty) -> Self { Self::Ref { mutable: true, inner: Box::new(inner) } }
    pub fn handle(inner: Ty) -> Self { Self::Named("Handle".to_string(), vec![inner]) }
    pub fn future(inner: Ty) -> Self { Self::Future(Box::new(inner)) }

    pub fn parse_primitive(name: &str) -> Option<Self> {
        match name {
            "u8" => Some(Self::u8()), "i8" => Some(Self::i8()), "u16" => Some(Self::u16()),
            "i16" => Some(Self::i16()), "u32" => Some(Self::u32()), "i32" => Some(Self::i32()),
            "u64" => Some(Self::u64()), "i64" => Some(Self::i64()), "f16" => Some(Self::f16()),
            "f32" => Some(Self::f32()), "f64" => Some(Self::f64()), "u8_clamped" => Some(Self::u8_clamped()),
            "bool" => Some(Self::Bool), "str" => Some(Self::Str), "unit" => Some(Self::Unit),
            _ => None,
        }
    }

    /// Verifies typed-array shift/subtraction bounds parity against `vuro-v12`.
    pub fn verify_scalar_bounds(scalar: ScalarType, byte_offset: u64, count: u64, buf_len: u64) -> bool {
        vuro_v12::verify_bounds_shift_contract(scalar, byte_offset, count, buf_len)
    }

    /// Closed inclusive domain bounds for finite integer scalars using overflow-free `i128`.
    pub const fn int_domain(&self) -> Option<(i128, i128)> {
        match self {
            Self::Scalar(ScalarType::U8 | ScalarType::U8Clamped) => Some((0, u8::MAX as i128)),
            Self::Scalar(ScalarType::I8) => Some((i8::MIN as i128, i8::MAX as i128)),
            Self::Scalar(ScalarType::U16) => Some((0, u16::MAX as i128)),
            Self::Scalar(ScalarType::I16) => Some((i16::MIN as i128, i16::MAX as i128)),
            Self::Scalar(ScalarType::U32) => Some((0, u32::MAX as i128)),
            Self::Scalar(ScalarType::I32) => Some((i32::MIN as i128, i32::MAX as i128)),
            Self::Scalar(ScalarType::U64) => Some((0, u64::MAX as i128)),
            Self::Scalar(ScalarType::I64) => Some((i64::MIN as i128, i64::MAX as i128)),
            _ => None,
        }
    }

    pub fn is_handle(&self) -> bool { matches!(self, Self::Named(n, a) if n == "Handle" && a.len() == 1) }

    pub fn is_long_lived_container(&self) -> bool {
        matches!(self, Self::Named(n, _) if matches!(n.as_str(), "Pool" | "Table" | "Arena" | "SlotMap"))
    }

    pub fn is_borrowed(&self) -> bool {
        match self {
            Self::Ref { .. } => true,
            Self::Tuple(xs) | Self::Named(_, xs) => xs.iter().any(Self::is_borrowed),
            Self::Slice(inner) | Self::Future(inner) => inner.is_borrowed(),
            _ => false,
        }
    }

    pub fn is_copy_with(&self, copy_nominals: &BTreeSet<String>) -> bool {
        match self {
            Self::Scalar(_) | Self::Bool | Self::Unit | Self::FnRef { .. } | Self::Ref { mutable: false, .. } => true,
            Self::Tuple(xs) => xs.iter().all(|t| t.is_copy_with(copy_nominals)),
            Self::Named(n, a) if n == "Handle" && a.len() == 1 => true,
            Self::Named(n, a) => copy_nominals.contains(n) && a.iter().all(|t| t.is_copy_with(copy_nominals)),
            _ => false,
        }
    }

    pub fn is_copy(&self) -> bool { self.is_copy_with(&BTreeSet::new()) }

    pub fn free_type_vars(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::TypeVar(v) => { out.insert(v.clone()); }
            Self::Named(_, xs) | Self::Tuple(xs) => xs.iter().for_each(|a| a.free_type_vars(out)),
            Self::Ref { inner, .. } | Self::Slice(inner) | Self::Future(inner) => inner.free_type_vars(out),
            Self::FnRef { params, ret, .. } => { params.iter().for_each(|p| p.free_type_vars(out)); ret.free_type_vars(out); }
            _ => {}
        }
    }

    pub fn is_ground(&self) -> bool { let mut s = BTreeSet::new(); self.free_type_vars(&mut s); s.is_empty() }

    pub fn substitute_avoiding(&self, env: &BTreeMap<String, Ty>, bound: &BTreeSet<String>) -> Self {
        match self {
            Self::TypeVar(v) if !bound.contains(v) => env.get(v).cloned().unwrap_or_else(|| self.clone()),
            Self::Named(n, a) => Self::Named(n.clone(), a.iter().map(|x| x.substitute_avoiding(env, bound)).collect()),
            Self::Ref { mutable, inner } => Self::Ref { mutable: *mutable, inner: Box::new(inner.substitute_avoiding(env, bound)) },
            Self::Tuple(xs) => Self::Tuple(xs.iter().map(|x| x.substitute_avoiding(env, bound)).collect()),
            Self::Slice(inner) => Self::Slice(Box::new(inner.substitute_avoiding(env, bound))),
            Self::Future(inner) => Self::Future(Box::new(inner.substitute_avoiding(env, bound))),
            Self::FnRef { params, ret, effects } => Self::FnRef {
                params: params.iter().map(|p| p.substitute_avoiding(env, bound)).collect(),
                ret: Box::new(ret.substitute_avoiding(env, bound)),
                effects: *effects,
            },
            _ => self.clone(),
        }
    }

    pub fn substitute(&self, env: &BTreeMap<String, Ty>) -> Self { self.substitute_avoiding(env, &BTreeSet::new()) }

    /// Deterministic ASCII mangling segment for monomorphized symbols.
    pub fn mangle(&self) -> String {
        match self {
            Self::Scalar(sc) => sc.as_str().to_string(),
            Self::Bool => "bool".into(), Self::Str => "str".into(), Self::Unit => "unit".into(),
            Self::TypeVar(v) => format!("tv_{v}"),
            Self::Named(n, a) => {
                let c = n.replace("::", "_");
                if a.is_empty() { c } else { format!("{c}__{}", a.iter().map(Self::mangle).collect::<Vec<_>>().join("__")) }
            }
            Self::Ref { mutable: false, inner } => format!("ref_{}", inner.mangle()),
            Self::Ref { mutable: true, inner } => format!("refmut_{}", inner.mangle()),
            Self::Tuple(xs) if xs.is_empty() => "unit".into(),
            Self::Tuple(xs) => format!("tup{}_{}", xs.len(), xs.iter().map(Self::mangle).collect::<Vec<_>>().join("_")),
            Self::Slice(inner) => format!("slice_{}", inner.mangle()),
            Self::Future(inner) => format!("fut_{}", inner.mangle()),
            Self::FnRef { params, ret, effects } => {
                format!("fn_{}_to_{}_e{}", params.iter().map(Self::mangle).collect::<Vec<_>>().join("_"), ret.mangle(), effects.bits())
            }
        }
    }

    /// Computes layout for built-in types without querying an ADT registry.
    pub fn builtin_layout(&self) -> Option<LayoutInfo> {
        match self {
            Self::Scalar(sc) => Some(LayoutInfo::new(sc.byte_width(), sc.byte_width())),
            Self::Bool => Some(LayoutInfo::new(1, 1)),
            Self::Unit => Some(LayoutInfo::ZERO),
            Self::Ref { .. } => Some(LayoutInfo::PTR),
            Self::Str | Self::Slice(_) | Self::FnRef { .. } | Self::Future(_) => Some(LayoutInfo::FAT_PTR),
            Self::Named(n, a) if n == "Handle" && a.len() == 1 => Some(LayoutInfo::PTR),
            Self::Named(n, _) if n == "Resource" => Some(LayoutInfo::new(8, 8)),
            Self::Named(n, _) if matches!(n.as_str(), "Vec" | "String" | "Buffer") => Some(LayoutInfo::new(24, 8)),
            Self::Named(n, _) if matches!(n.as_str(), "Pool" | "Table" | "Arena" | "SlotMap") => Some(LayoutInfo::new(32, 8)),
            Self::Tuple(xs) => layout_sequence(xs.iter().map(Self::builtin_layout))?,
            Self::Named(_, _) | Self::TypeVar(_) => None,
        }
    }
}

/// Computes C-ABI sequential product layout `(size, align)` with checked arithmetic.
pub fn layout_sequence<I: IntoIterator<Item = Option<LayoutInfo>>>(items: I) -> Option<Option<LayoutInfo>> {
    let (mut offset, mut max_align) = (0u32, 1u32);
    for item in items {
        let Some(lay) = item else { return Some(None); };
        let a = lay.align.max(1);
        offset = align_up(offset, a)?.checked_add(lay.size)?;
        max_align = max_align.max(a);
    }
    Some(Some(LayoutInfo::new(align_up(offset, max_align)?, max_align)))
}

impl fmt::Display for Ty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let join = |xs: &[Ty]| xs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
        match self {
            Self::Scalar(sc) => write!(f, "{}", sc.as_str()),
            Self::Bool => write!(f, "bool"), Self::Str => write!(f, "str"), Self::Unit => write!(f, "unit"),
            Self::TypeVar(v) => write!(f, "{v}"),
            Self::Named(n, a) if a.is_empty() => write!(f, "{n}"),
            Self::Named(n, a) => write!(f, "{n}<{}>", join(a)),
            Self::Ref { mutable: false, inner } => write!(f, "&{inner}"),
            Self::Ref { mutable: true, inner } => write!(f, "&mut {inner}"),
            Self::Tuple(xs) => write!(f, "({})", join(xs)),
            Self::Slice(inner) => write!(f, "[{inner}]"),
            Self::Future(inner) => write!(f, "Future<{inner}>"),
            Self::FnRef { params, ret, effects } => write!(f, "fn({}) -> {} {}", join(params), ret, effects),
        }
    }
}
