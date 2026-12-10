// SPDX-License-Identifier: Apache-2.0
//! Deterministic WebIDL IR normalizer, mixin/partial merger, cycle & strict type validator,
//! opcode allocator, and FIPS 180-4 SHA-256 schema fingerprinter.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use vuro_open_idls::crypto::sha256;

use crate::webidl::{
    parse_document, Argument, DefKind, DefaultValue, Diagnostic, DictMember, ExtAttr, ExtAttrValue,
    IdlType, InterfaceMember, MemberKind, PrimType, Span, SpecialOp, TypeQualifiers, MAX_PARSE_DEPTH,
};

pub const SCHEMA_TAG: &str = "vuro.web_abi.v1";
pub const SCHEMA_VERSION: u32 = 1;

pub const EFFECT_DOM: u32 = 1 << 0;
pub const EFFECT_GPU: u32 = 1 << 1;
pub const EFFECT_NET: u32 = 1 << 2;
pub const EFFECT_STORAGE: u32 = 1 << 3;
pub const EFFECT_CRYPTO: u32 = 1 << 4;
pub const EFFECT_AUDIO: u32 = 1 << 5;
pub const EFFECT_CLIPBOARD: u32 = 1 << 6;

pub const ALL_EFFECTS: [(u8, u32, &str); 7] = [
    (0, EFFECT_DOM, "dom"), (1, EFFECT_GPU, "gpu"), (2, EFFECT_NET, "net"),
    (3, EFFECT_STORAGE, "storage"), (4, EFFECT_CRYPTO, "crypto"),
    (5, EFFECT_AUDIO, "audio"), (6, EFFECT_CLIPBOARD, "clipboard"),
];

pub fn effect_names(mask: u32) -> Vec<&'static str> {
    ALL_EFFECTS.iter().filter(|(_, b, _)| (mask & b) != 0).map(|(_, _, n)| *n).collect()
}

pub fn effect_mask_from_name(name: &str) -> Option<u32> {
    ALL_EFFECTS.iter().find(|(_, _, n)| *n == name).map(|(_, b, _)| *b)
}

#[derive(Debug, Clone, Copy)]
pub struct DomainSpec<'a> {
    pub domain_id: u16, pub name: &'a str, pub file_name: &'a str,
    pub effect_mask: u32, pub force_secure_context: bool, pub source: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceKind { Interface, CallbackInterface, Namespace }
impl InterfaceKind {
    pub fn as_str(self) -> &'static str {
        match self { Self::Interface => "interface", Self::CallbackInterface => "callback_interface", Self::Namespace => "namespace" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberOpKind { Constructor, Getter, Setter, Operation, Iterable, AsyncIterable, MaplikeOp, SetlikeOp }
impl MemberOpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Constructor => "constructor", Self::Getter => "getter", Self::Setter => "setter",
            Self::Operation => "operation", Self::Iterable => "iterable",
            Self::AsyncIterable => "async_iterable", Self::MaplikeOp => "maplike", Self::SetlikeOp => "setlike",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ResolvedType {
    Prim(PrimType, TypeQualifiers), Promise(Box<ResolvedType>), Sequence(Box<ResolvedType>),
    FrozenArray(Box<ResolvedType>), ObservableArray(Box<ResolvedType>), Record(PrimType, Box<ResolvedType>),
    Nullable(Box<ResolvedType>), Union(Vec<ResolvedType>),
    Interface(String), Dictionary(String), Enum(String), Callback(String),
}
impl ResolvedType {
    pub fn canonical_name(&self) -> String {
        match self {
            Self::Prim(p, q) => format!("{}{}", p.webidl_name(), q.suffix()),
            Self::Promise(t) => format!("Promise<{}>", t.canonical_name()),
            Self::Sequence(t) => format!("sequence<{}>", t.canonical_name()),
            Self::FrozenArray(t) => format!("FrozenArray<{}>", t.canonical_name()),
            Self::ObservableArray(t) => format!("ObservableArray<{}>", t.canonical_name()),
            Self::Record(k, v) => format!("record<{}, {}>", k.webidl_name(), v.canonical_name()),
            Self::Nullable(t) => format!("{}?", t.canonical_name()),
            Self::Union(vs) => format!("({})", vs.iter().map(Self::canonical_name).collect::<Vec<_>>().join(" or ")),
            Self::Interface(n) | Self::Dictionary(n) | Self::Enum(n) | Self::Callback(n) => n.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParamIr { pub name: String, pub ty: ResolvedType, pub optional: bool, pub variadic: bool, pub default: Option<DefaultValue> }
#[derive(Debug, Clone, PartialEq)]
pub struct ConstIr { pub name: String, pub ty: ResolvedType, pub value: DefaultValue }
#[derive(Debug, Clone, PartialEq)]
pub struct DictFieldIr { pub name: String, pub ty: ResolvedType, pub required: bool, pub default: Option<DefaultValue> }
#[derive(Debug, Clone, PartialEq)]
pub struct DictIr { pub name: String, pub domain_id: u16, pub inherits: Option<String>, pub fields: Vec<DictFieldIr> }
#[derive(Debug, Clone, PartialEq)]
pub struct EnumIr { pub name: String, pub domain_id: u16, pub values: Vec<String> }
#[derive(Debug, Clone, PartialEq)]
pub struct TypedefIr { pub name: String, pub domain_id: u16, pub target: ResolvedType }
#[derive(Debug, Clone, PartialEq)]
pub struct CallbackIr { pub name: String, pub domain_id: u16, pub return_type: ResolvedType, pub params: Vec<ParamIr> }
#[derive(Debug, Clone, PartialEq)]
pub struct DomainIr { pub domain_id: u16, pub name: String, pub file_name: String, pub effect_mask: u32, pub force_secure_context: bool, pub interface_count: usize, pub opcode_count: usize }
#[derive(Debug, Clone, PartialEq)]
pub struct InterfaceIr { pub name: String, pub kind: InterfaceKind, pub domain_id: u16, pub domain: String, pub inherits: Option<String>, pub mixins: Vec<String>, pub exposed: Vec<String>, pub secure_context: bool, pub effect_mask: u32, pub consts: Vec<ConstIr> }
#[derive(Debug, Clone, PartialEq)]
pub struct OpcodeEntry {
    pub opcode: u32, pub domain_id: u16, pub domain: String, pub iface: String, pub member: String,
    pub symbol: String, pub kind: MemberOpKind, pub is_static: bool, pub self_handle: bool,
    pub min_args: u16, pub max_args: u16, pub variadic: bool, pub params: Vec<ParamIr>,
    pub return_type: ResolvedType, pub effect_mask: u32, pub secure_context: bool,
    pub exposed: Vec<String>, pub sig_fnv1a: u64,
}
#[derive(Debug, Clone, PartialEq)]
pub struct WebAbiIr {
    pub domains: Vec<DomainIr>, pub interfaces: Vec<InterfaceIr>, pub mixin_names: Vec<String>,
    pub dictionaries: Vec<DictIr>, pub enums: Vec<EnumIr>, pub typedefs: Vec<TypedefIr>,
    pub callbacks: Vec<CallbackIr>, pub opcodes: Vec<OpcodeEntry>,
    pub abi_sha256: String, pub abi_sha256_bytes: [u8; 32],
}
impl WebAbiIr {
    pub fn find_opcode(&self, iface: &str, symbol: &str) -> Option<&OpcodeEntry> { self.opcodes.iter().find(|o| o.iface == iface && o.symbol == symbol) }
    pub fn find_interface(&self, name: &str) -> Option<&InterfaceIr> { self.interfaces.iter().find(|i| i.name == name) }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SymKind { Interface, CallbackInterface, Namespace, Mixin, Dictionary, Enum, Typedef, Callback }
#[derive(Clone)]
struct StagedMember { source: String, source_effect: u32, source_secure: bool, member: InterfaceMember }
struct RawContainer {
    kind: InterfaceKind, domain_id: u16, source: String, span: Span, inherits: Option<String>,
    exposed: BTreeSet<String>, mixins: BTreeSet<String>, secure_context: bool, effect_mask: u32, members: Vec<StagedMember>,
}
struct RawDict { domain_id: u16, source: String, span: Span, inherits: Option<String>, members: Vec<(String, DictMember)> }
struct RawTypedef { domain_id: u16, source: String, span: Span, ty: IdlType }
struct RawCallback { domain_id: u16, source: String, return_type: IdlType, args: Vec<Argument> }
struct PartialBlock { domain_id: u16, source: String, span: Span, effect_mask: u32, secure: bool, name: String, members: Vec<InterfaceMember> }
type SymMap = BTreeMap<String, (SymKind, String, Span)>;

fn has_ext(attrs: &[ExtAttr], name: &str) -> bool { attrs.iter().any(|a| a.name == name) }
fn extract_exposed(attrs: &[ExtAttr]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for a in attrs.iter().filter(|a| a.name == "Exposed") {
        match &a.value {
            ExtAttrValue::Wildcard => { out.insert("*".into()); }
            ExtAttrValue::Ident(s) => { out.insert(s.clone()); }
            ExtAttrValue::IdentList(vs) => out.extend(vs.iter().cloned()),
            _ => {}
        }
    }
    out
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes { s.push(HEX[(b >> 4) as usize] as char); s.push(HEX[(b & 0x0f) as usize] as char); }
    s
}

fn register_sym(syms: &mut SymMap, name: &str, kind: SymKind, source: &str, span: Span, errors: &mut Vec<Diagnostic>) {
    if let Some((pk, ps, _)) = syms.get(name) {
        errors.push(Diagnostic::new(if *pk == kind { "E2321" } else { "E2322" }, source, span, format!("duplicate top-level symbol '{name}' (previously in {ps})")));
    } else {
        syms.insert(name.into(), (kind, source.into(), span));
    }
}

fn merge_partials(targets: &mut BTreeMap<String, RawContainer>, mut list: Vec<PartialBlock>, expect_ns: Option<bool>, label: &str, errors: &mut Vec<Diagnostic>) {
    list.sort_by(|a, b| (a.name.as_str(), a.domain_id, a.source.as_str()).cmp(&(b.name.as_str(), b.domain_id, b.source.as_str())));
    for p in list {
        match targets.get_mut(&p.name) {
            Some(c) if expect_ns.is_none_or(|ns| (c.kind == InterfaceKind::Namespace) == ns) => {
                for m in p.members {
                    let sec = c.secure_context || p.secure || has_ext(&m.ext_attrs, "SecureContext");
                    c.members.push(StagedMember { source: p.source.clone(), source_effect: p.effect_mask, source_secure: sec, member: m });
                }
            }
            _ => errors.push(Diagnostic::new("E2325", p.source, p.span, format!("partial {label} targets unknown {label} '{}'", p.name))),
        }
    }
}

fn validate_inheritance(label: &str, edges: &BTreeMap<String, (Option<String>, String, Span)>, syms: &SymMap, ok_kind: impl Fn(SymKind) -> bool, errors: &mut Vec<Diagnostic>) {
    for (name, (parent, src, sp)) in edges {
        if let Some(p) = parent {
            match syms.get(p).map(|(k, _, _)| *k) {
                Some(k) if ok_kind(k) => {}
                Some(_) => errors.push(Diagnostic::new("E2332", src, *sp, format!("{label} '{name}' cannot inherit from '{p}'"))),
                None => errors.push(Diagnostic::new("E2331", src, *sp, format!("{label} '{name}' inherits from unknown '{p}'"))),
            }
        }
    }
    let (mut color, mut stack) = (BTreeMap::<&str, u8>::new(), Vec::<String>::new());
    for name in edges.keys() {
        if color.get(name.as_str()).copied().unwrap_or(0) != 0 { continue; }
        let mut cur = name.as_str();
        stack.clear();
        loop {
            match color.get(cur).copied().unwrap_or(0) {
                2 => break,
                1 => {
                    let st = stack.iter().position(|s| s == cur).unwrap_or(0);
                    let mut chain = stack[st..].to_vec();
                    chain.push(cur.into());
                    let (_, src, sp) = &edges[cur];
                    errors.push(Diagnostic::new("E2333", src, *sp, format!("{label} inheritance cycle: {}", chain.join(" -> "))));
                    break;
                }
                _ => {
                    color.insert(cur, 1);
                    stack.push(cur.into());
                    match edges.get(cur).and_then(|(p, _, _)| p.as_deref()) {
                        Some(p) if edges.contains_key(p) => cur = p,
                        _ => break,
                    }
                }
            }
        }
        for n in &stack { if let Some((k, _)) = edges.get_key_value(n.as_str()) { color.insert(k.as_str(), 2); } }
    }
}

struct Resolver<'a> {
    syms: &'a SymMap, raw_tds: &'a BTreeMap<String, RawTypedef>,
    color: BTreeMap<String, u8>, stack: Vec<String>, done: BTreeMap<String, ResolvedType>,
    errors: &'a mut Vec<Diagnostic>,
}
impl<'a> Resolver<'a> {
    fn resolve_td(&mut self, name: &str) -> Option<ResolvedType> {
        if let Some(t) = self.done.get(name) { return Some(t.clone()); }
        let raw = self.raw_tds.get(name)?;
        if self.color.get(name).copied().unwrap_or(0) == 1 {
            let st = self.stack.iter().position(|s| s == name).unwrap_or(0);
            let mut chain = self.stack[st..].to_vec();
            chain.push(name.into());
            self.errors.push(Diagnostic::new("E2330", &raw.source, raw.span, format!("cyclic typedef chain: {}", chain.join(" -> "))));
            return None;
        }
        self.color.insert(name.into(), 1);
        self.stack.push(name.into());
        let ty = self.resolve_ty(&raw.ty, &raw.source, raw.span, 0);
        self.stack.pop();
        self.color.insert(name.into(), 2);
        if let Some(ref r) = ty { self.done.insert(name.into(), r.clone()); }
        ty
    }
    fn resolve_ty(&mut self, ty: &IdlType, src: &str, sp: Span, depth: usize) -> Option<ResolvedType> {
        if depth > MAX_PARSE_DEPTH {
            self.errors.push(Diagnostic::new("E2310", src, sp, "resolved type nesting exceeds depth cap"));
            return None;
        }
        Some(match ty {
            IdlType::Prim(p, q) => ResolvedType::Prim(*p, *q),
            IdlType::Promise(t) => ResolvedType::Promise(Box::new(self.resolve_ty(t, src, sp, depth + 1)?)),
            IdlType::Sequence(t) => ResolvedType::Sequence(Box::new(self.resolve_ty(t, src, sp, depth + 1)?)),
            IdlType::FrozenArray(t) => ResolvedType::FrozenArray(Box::new(self.resolve_ty(t, src, sp, depth + 1)?)),
            IdlType::ObservableArray(t) => ResolvedType::ObservableArray(Box::new(self.resolve_ty(t, src, sp, depth + 1)?)),
            IdlType::Record(k, v) => ResolvedType::Record(*k, Box::new(self.resolve_ty(v, src, sp, depth + 1)?)),
            IdlType::Nullable(t) => {
                let inner = self.resolve_ty(t, src, sp, depth + 1)?;
                if matches!(inner, ResolvedType::Nullable(_) | ResolvedType::Promise(_) | ResolvedType::Prim(PrimType::Any | PrimType::Undefined, _)) {
                    self.errors.push(Diagnostic::new("E2336", src, sp, format!("invalid nullable type '{}?'", inner.canonical_name())));
                    return None;
                }
                ResolvedType::Nullable(Box::new(inner))
            }
            IdlType::Union(vs) => ResolvedType::Union(vs.iter().map(|v| self.resolve_ty(v, src, sp, depth + 1)).collect::<Option<Vec<_>>>()?),
            IdlType::Named(n, q) => match self.syms.get(n).map(|(k, _, _)| *k) {
                Some(SymKind::Interface | SymKind::CallbackInterface) => ResolvedType::Interface(n.clone()),
                Some(SymKind::Dictionary) => ResolvedType::Dictionary(n.clone()),
                Some(SymKind::Enum) => ResolvedType::Enum(n.clone()),
                Some(SymKind::Callback) => ResolvedType::Callback(n.clone()),
                Some(SymKind::Typedef) => {
                    let mut r = self.resolve_td(n)?;
                    if let ResolvedType::Prim(_, ref mut rq) = r { rq.merge(*q); }
                    r
                }
                Some(SymKind::Mixin | SymKind::Namespace) => { self.errors.push(Diagnostic::new("E2335", src, sp, format!("mixin/namespace '{n}' is not a value type"))); return None; }
                None => { self.errors.push(Diagnostic::new("E2334", src, sp, format!("unknown WebIDL type '{n}'"))); return None; }
            },
        })
    }
    fn resolve_args(&mut self, args: &[Argument], src: &str) -> Option<Vec<ParamIr>> {
        let mut out = Vec::with_capacity(args.len());
        let mut ok = true;
        for a in args {
            match self.resolve_ty(&a.ty, src, a.span, 0) {
                Some(ty) => out.push(ParamIr { name: a.name.clone(), ty, optional: a.optional, variadic: a.variadic, default: a.default.clone() }),
                None => ok = false,
            }
        }
        ok.then_some(out)
    }
}

fn check_dicts(dicts: &BTreeMap<String, DictIr>, meta: &BTreeMap<String, RawDict>, errors: &mut Vec<Diagnostic>) {
    fn dfs(n: &str, ds: &BTreeMap<String, DictIr>, c: &mut BTreeMap<String, u8>, st: &mut Vec<String>, m: &BTreeMap<String, RawDict>, errs: &mut Vec<Diagnostic>) {
        c.insert(n.into(), 1);
        st.push(n.into());
        for f in &ds[n].fields {
            if let ResolvedType::Dictionary(t) = &f.ty {
                match c.get(t).copied().unwrap_or(0) {
                    1 => {
                        let idx = st.iter().position(|s| s == t).unwrap_or(0);
                        let mut ch = st[idx..].to_vec();
                        ch.push(t.clone());
                        errs.push(Diagnostic::new("E2337", &m[n].source, m[n].span, format!("recursive dictionary cycle: {}", ch.join(" -> "))));
                    }
                    0 => dfs(t, ds, c, st, m, errs),
                    _ => {}
                }
            }
        }
        st.pop();
        c.insert(n.into(), 2);
    }
    let (mut color, mut stack) = (BTreeMap::new(), Vec::new());
    for (name, d) in dicts {
        if color.get(name).copied().unwrap_or(0) == 0 { dfs(name, dicts, &mut color, &mut stack, meta, errors); }
        let own: BTreeSet<&str> = d.fields.iter().map(|f| f.name.as_str()).collect();
        let mut cur = d.inherits.as_deref();
        while let Some(anc) = cur.and_then(|a| dicts.get(a)) {
            for f in &anc.fields {
                if own.contains(f.name.as_str()) {
                    errors.push(Diagnostic::new("E2328", &meta[name].source, meta[name].span, format!("dictionary '{name}' redeclares inherited member '{}'", f.name)));
                }
            }
            cur = anc.inherits.as_deref();
        }
    }
}

pub fn verify_opcode_table(opcodes: &[OpcodeEntry]) -> Result<(), Diagnostic> {
    let (mut ops, mut syms) = (BTreeSet::new(), BTreeSet::new());
    for e in opcodes {
        if e.domain_id == 0 || (e.opcode >> 16) as u16 != e.domain_id || (e.opcode & 0xffff) == 0 {
            return Err(Diagnostic::new("E2338", &e.domain, Span::default(), format!("malformed opcode 0x{:08x} for {}.{}", e.opcode, e.iface, e.symbol)));
        }
        if !ops.insert(e.opcode) {
            return Err(Diagnostic::new("E2338", &e.domain, Span::default(), format!("opcode collision at 0x{:08x} ({}.{})", e.opcode, e.iface, e.symbol)));
        }
        if !syms.insert((e.iface.as_str(), e.symbol.as_str())) {
            return Err(Diagnostic::new("E2338", &e.domain, Span::default(), format!("duplicate dispatch symbol '{}.{}'", e.iface, e.symbol)));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn make_op(domain_id: u16, domain: &str, iface: &str, kind_owner: InterfaceKind, exposed: &[String], member: String, symbol: String, kind: MemberOpKind, is_static: bool, eff: u32, sec: bool, params: Vec<ParamIr>, ret: ResolvedType) -> OpcodeEntry {
    let min_args = params.iter().filter(|p| !p.optional && !p.variadic).count() as u16;
    let max_args = params.len() as u16;
    let variadic = params.last().is_some_and(|p| p.variadic);
    let self_handle = !is_static && kind_owner != InterfaceKind::Namespace && kind != MemberOpKind::Constructor;
    let sig = format!("{domain}.{iface}.{symbol}({})->{};s={is_static};h={self_handle};e={eff};sc={sec};v={variadic}",
        params.iter().map(|p| p.ty.canonical_name()).collect::<Vec<_>>().join(","), ret.canonical_name());
    OpcodeEntry {
        opcode: 0, domain_id, domain: domain.into(), iface: iface.into(), member, symbol, kind,
        is_static, self_handle, min_args, max_args, variadic, params, return_type: ret,
        effect_mask: eff, secure_context: sec, exposed: exposed.to_vec(), sig_fnv1a: fnv1a_64(sig.as_bytes()),
    }
}

pub fn compile_specs(specs: &[DomainSpec<'_>]) -> Result<WebAbiIr, Vec<Diagnostic>> {
    if specs.is_empty() {
        return Err(vec![Diagnostic::new("E2320", "<bundle>", Span::default(), "at least one WebIDL domain is required")]);
    }
    let mut errors = Vec::new();
    let mut sorted = specs.to_vec();
    sorted.sort_by_key(|s| (s.domain_id, s.name, s.file_name));
    let (mut domain_names, mut seen_names) = (BTreeMap::new(), BTreeSet::new());
    for s in &sorted {
        if s.domain_id == 0 || s.domain_id == u16::MAX { errors.push(Diagnostic::new("E2320", s.file_name, Span::default(), "domain_id must be in 1..=65534")); }
        if domain_names.insert(s.domain_id, s.name.to_string()).is_some() { errors.push(Diagnostic::new("E2320", s.file_name, Span::default(), format!("duplicate domain_id {}", s.domain_id))); }
        if !seen_names.insert(s.name) { errors.push(Diagnostic::new("E2320", s.file_name, Span::default(), format!("duplicate domain name '{}'", s.name))); }
    }

    let (mut syms, mut containers, mut mixins) = (SymMap::new(), BTreeMap::new(), BTreeMap::new());
    let (mut dicts, mut enums, mut tds, mut cbs) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let (mut p_ifaces, mut p_mixins, mut p_ns, mut p_dicts, mut includes) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());

    for spec in &sorted {
        let doc = match parse_document(spec.file_name, spec.source) { Ok(d) => d, Err(e) => { errors.push(e); continue; } };
        for def in doc.definitions {
            let dsec = spec.force_secure_context || has_ext(&def.ext_attrs, "SecureContext");
            let exposed = extract_exposed(&def.ext_attrs);
            let stage = |ms: Vec<InterfaceMember>| ms.into_iter().map(|m| StagedMember { source: spec.file_name.into(), source_effect: spec.effect_mask, source_secure: dsec || has_ext(&m.ext_attrs, "SecureContext"), member: m }).collect();
            let mk_partial = |name, members| PartialBlock { domain_id: spec.domain_id, source: spec.file_name.into(), span: def.span, effect_mask: spec.effect_mask, secure: dsec, name, members };
            match def.kind {
                DefKind::Interface { partial: false, callback, name, inherits, members } => {
                    let (sk, ik) = if callback { (SymKind::CallbackInterface, InterfaceKind::CallbackInterface) } else { (SymKind::Interface, InterfaceKind::Interface) };
                    register_sym(&mut syms, &name, sk, spec.file_name, def.span, &mut errors);
                    containers.entry(name).or_insert_with(|| RawContainer { kind: ik, domain_id: spec.domain_id, source: spec.file_name.into(), span: def.span, inherits, exposed, mixins: BTreeSet::new(), secure_context: dsec, effect_mask: spec.effect_mask, members: stage(members) });
                }
                DefKind::Interface { partial: true, name, members, .. } => p_ifaces.push(mk_partial(name, members)),
                DefKind::InterfaceMixin { partial: false, name, members } => {
                    register_sym(&mut syms, &name, SymKind::Mixin, spec.file_name, def.span, &mut errors);
                    mixins.entry(name).or_insert_with(|| RawContainer { kind: InterfaceKind::Interface, domain_id: spec.domain_id, source: spec.file_name.into(), span: def.span, inherits: None, exposed, mixins: BTreeSet::new(), secure_context: dsec, effect_mask: spec.effect_mask, members: stage(members) });
                }
                DefKind::InterfaceMixin { partial: true, name, members } => p_mixins.push(mk_partial(name, members)),
                DefKind::Namespace { partial: false, name, members } => {
                    register_sym(&mut syms, &name, SymKind::Namespace, spec.file_name, def.span, &mut errors);
                    containers.entry(name).or_insert_with(|| RawContainer { kind: InterfaceKind::Namespace, domain_id: spec.domain_id, source: spec.file_name.into(), span: def.span, inherits: None, exposed, mixins: BTreeSet::new(), secure_context: dsec, effect_mask: spec.effect_mask, members: stage(members) });
                }
                DefKind::Namespace { partial: true, name, members } => p_ns.push(mk_partial(name, members)),
                DefKind::Includes { target, mixin } => includes.push((target, mixin, spec.file_name.to_string(), def.span, dsec)),
                DefKind::Dictionary { partial: false, name, inherits, members } => {
                    register_sym(&mut syms, &name, SymKind::Dictionary, spec.file_name, def.span, &mut errors);
                    dicts.entry(name).or_insert_with(|| RawDict { domain_id: spec.domain_id, source: spec.file_name.into(), span: def.span, inherits, members: members.into_iter().map(|m| (spec.file_name.into(), m)).collect() });
                }
                DefKind::Dictionary { partial: true, name, members, .. } => p_dicts.push((name, spec.file_name.to_string(), def.span, members)),
                DefKind::Enum { name, values } => {
                    register_sym(&mut syms, &name, SymKind::Enum, spec.file_name, def.span, &mut errors);
                    if values.is_empty() { errors.push(Diagnostic::new("E2324", spec.file_name, def.span, format!("empty enum '{name}'"))); }
                    let mut uniq = BTreeSet::new();
                    for v in &values { if !uniq.insert(v.as_str()) { errors.push(Diagnostic::new("E2323", spec.file_name, def.span, format!("duplicate enum value \"{v}\" in '{name}'"))); } }
                    enums.entry(name).or_insert((spec.domain_id, values));
                }
                DefKind::Typedef { name, ty } => {
                    register_sym(&mut syms, &name, SymKind::Typedef, spec.file_name, def.span, &mut errors);
                    tds.entry(name).or_insert(RawTypedef { domain_id: spec.domain_id, source: spec.file_name.into(), span: def.span, ty });
                }
                DefKind::Callback { name, return_type, args } => {
                    register_sym(&mut syms, &name, SymKind::Callback, spec.file_name, def.span, &mut errors);
                    cbs.entry(name).or_insert(RawCallback { domain_id: spec.domain_id, source: spec.file_name.into(), return_type, args });
                }
            }
        }
    }

    merge_partials(&mut mixins, p_mixins, None, "interface mixin", &mut errors);
    merge_partials(&mut containers, p_ifaces, Some(false), "interface", &mut errors);
    merge_partials(&mut containers, p_ns, Some(true), "namespace", &mut errors);
    p_dicts.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    for (name, src, sp, ms) in p_dicts {
        if let Some(d) = dicts.get_mut(&name) { d.members.extend(ms.into_iter().map(|m| (src.clone(), m))); }
        else { errors.push(Diagnostic::new("E2325", src, sp, format!("partial dictionary targets unknown '{name}'"))); }
    }
    includes.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
    let mut seen_inc = BTreeSet::new();
    for (target, mixin, src, sp, isec) in includes {
        if !seen_inc.insert((target.clone(), mixin.clone())) {
            errors.push(Diagnostic::new("E2326", src, sp, format!("duplicate includes '{target} includes {mixin}'"))); continue;
        }
        let Some((msec, mmems)) = mixins.get(&mixin).map(|m| (m.secure_context, m.members.clone())) else {
            errors.push(Diagnostic::new("E2327", src, sp, format!("includes references unknown mixin '{mixin}'"))); continue;
        };
        let Some(tc) = containers.get_mut(&target).filter(|c| c.kind != InterfaceKind::Namespace) else {
            errors.push(Diagnostic::new("E2327", src, sp, format!("includes targets unknown interface '{target}'"))); continue;
        };
        tc.mixins.insert(mixin);
        for mut sm in mmems { sm.source_secure = tc.secure_context || isec || msec || sm.source_secure; tc.members.push(sm); }
    }

    let iedges: BTreeMap<_, _> = containers.iter().map(|(n, c)| (n.clone(), (c.inherits.clone(), c.source.clone(), c.span))).collect();
    validate_inheritance("interface", &iedges, &syms, |k| matches!(k, SymKind::Interface | SymKind::CallbackInterface), &mut errors);
    let dedges: BTreeMap<_, _> = dicts.iter().map(|(n, d)| (n.clone(), (d.inherits.clone(), d.source.clone(), d.span))).collect();
    validate_inheritance("dictionary", &dedges, &syms, |k| k == SymKind::Dictionary, &mut errors);

    loop {
        let sec_set: BTreeSet<String> = containers.iter().filter(|(_, c)| c.secure_context).map(|(n, _)| n.clone()).collect();
        let mut changed = false;
        for c in containers.values_mut() {
            if !c.secure_context && c.inherits.as_ref().is_some_and(|p| sec_set.contains(p)) {
                c.secure_context = true;
                for m in &mut c.members { m.source_secure = true; }
                changed = true;
            }
        }
        if !changed { break; }
    }

    let mut res = Resolver { syms: &syms, raw_tds: &tds, color: BTreeMap::new(), stack: Vec::new(), done: BTreeMap::new(), errors: &mut errors };
    for name in tds.keys() { res.resolve_td(name); }
    let mut out_dicts = BTreeMap::new();
    for (name, d) in &dicts {
        let (mut seen, mut fields) = (BTreeSet::new(), Vec::new());
        for (src, m) in &d.members {
            if !seen.insert(m.name.clone()) { res.errors.push(Diagnostic::new("E2328", src, m.span, format!("duplicate member '{}' in dictionary '{name}'", m.name))); continue; }
            if let Some(ty) = res.resolve_ty(&m.ty, src, m.span, 0) { fields.push(DictFieldIr { name: m.name.clone(), ty, required: m.required, default: m.default.clone() }); }
        }
        fields.sort_by(|a, b| a.name.cmp(&b.name));
        out_dicts.insert(name.clone(), DictIr { name: name.clone(), domain_id: d.domain_id, inherits: d.inherits.clone(), fields });
    }
    let mut out_cbs = Vec::new();
    for (name, cb) in &cbs {
        if let (Some(ret), Some(params)) = (res.resolve_ty(&cb.return_type, &cb.source, Span::default(), 0), res.resolve_args(&cb.args, &cb.source)) {
            out_cbs.push(CallbackIr { name: name.clone(), domain_id: cb.domain_id, return_type: ret, params });
        }
    }

    let (mut out_ifaces, mut staged_ops) = (Vec::new(), BTreeMap::<u16, Vec<OpcodeEntry>>::new());
    let undef = || ResolvedType::Prim(PrimType::Undefined, TypeQualifiers::default());
    for (name, c) in &containers {
        let (mut seen, mut ctors, mut consts) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
        let ctor_n = c.members.iter().filter(|m| matches!(m.member.kind, MemberKind::Constructor { .. })).count();
        let dom = domain_names.get(&c.domain_id).cloned().unwrap_or_default();
        let exp: Vec<String> = c.exposed.iter().cloned().collect();
        let bucket = staged_ops.entry(c.domain_id).or_default();
        for sm in &c.members {
            let eff = c.effect_mask | sm.source_effect;
            let sec = c.secure_context || sm.source_secure || has_ext(&sm.member.ext_attrs, "SecureContext");
            let mut dup = |k: &str| {
                if seen.insert(k.to_string()) { true }
                else { res.errors.push(Diagnostic::new("E2328", &sm.source, sm.member.span, format!("duplicate member '{k}' in '{name}'"))); false }
            };
            match &sm.member.kind {
                MemberKind::Const { ty, name: cn, value } if dup(cn) => {
                    if let Some(rt) = res.resolve_ty(ty, &sm.source, sm.member.span, 0) { consts.push(ConstIr { name: cn.clone(), ty: rt, value: value.clone() }); }
                }
                MemberKind::Constructor { args } => {
                    if c.kind != InterfaceKind::Interface { res.errors.push(Diagnostic::new("E2329", &sm.source, sm.member.span, format!("'{name}' cannot declare a constructor"))); }
                    else if !ctors.insert(args.len()) { res.errors.push(Diagnostic::new("E2328", &sm.source, sm.member.span, format!("duplicate constructor arity {} in '{name}'", args.len()))); }
                    else if let Some(ps) = res.resolve_args(args, &sm.source) {
                        let sym = if ctor_n == 1 { "new".into() } else { format!("new_{}", ps.len()) };
                        bucket.push(make_op(c.domain_id, &dom, name, c.kind, &exp, "constructor".into(), sym, MemberOpKind::Constructor, true, eff, sec, ps, ResolvedType::Interface(name.clone())));
                    }
                }
                MemberKind::Attribute { is_readonly, is_static, ty, name: an, .. } if dup(an) => {
                    if let Some(rt) = res.resolve_ty(ty, &sm.source, sm.member.span, 0) {
                        bucket.push(make_op(c.domain_id, &dom, name, c.kind, &exp, an.clone(), format!("get_{an}"), MemberOpKind::Getter, *is_static, eff, sec, Vec::new(), rt.clone()));
                        if !is_readonly {
                            let p = vec![ParamIr { name: "value".into(), ty: rt, optional: false, variadic: false, default: None }];
                            bucket.push(make_op(c.domain_id, &dom, name, c.kind, &exp, an.clone(), format!("set_{an}"), MemberOpKind::Setter, *is_static, eff, sec, p, undef()));
                        }
                    }
                }
                MemberKind::Operation { is_static, special, return_type, name: on, args, .. } => {
                    let mn = on.clone().unwrap_or_else(|| match special { Some(SpecialOp::Getter) => "__getter", Some(SpecialOp::Setter) => "__setter", Some(SpecialOp::Deleter) => "__deleter", None => "__stringifier" }.into());
                    if dup(&mn) {
                        if let (Some(rt), Some(ps)) = (res.resolve_ty(return_type, &sm.source, sm.member.span, 0), res.resolve_args(args, &sm.source)) {
                            bucket.push(make_op(c.domain_id, &dom, name, c.kind, &exp, mn.clone(), mn, MemberOpKind::Operation, *is_static, eff, sec, ps, rt));
                        }
                    }
                }
                MemberKind::Iterable { is_async, key_type, value_type, args } => {
                    let sym = match (is_async, key_type.is_some()) { (false, false) => "iter_values", (false, true) => "iter_entries", (true, false) => "async_iter_values", (true, true) => "async_iter_entries" };
                    if dup(sym) {
                        let kr = match key_type { Some(k) => res.resolve_ty(k, &sm.source, sm.member.span, 0).map(Some), None => Some(None) };
                        if let (Some(kt), Some(vt), Some(ps)) = (kr, res.resolve_ty(value_type, &sm.source, sm.member.span, 0), res.resolve_args(args, &sm.source)) {
                            let item = match kt { Some(k) => ResolvedType::Union(vec![k, vt]), None => vt };
                            let seq = ResolvedType::Sequence(Box::new(item));
                            let (ret, mk) = if *is_async { (ResolvedType::Promise(Box::new(seq)), MemberOpKind::AsyncIterable) } else { (seq, MemberOpKind::Iterable) };
                            bucket.push(make_op(c.domain_id, &dom, name, c.kind, &exp, sym.into(), sym.into(), mk, false, eff, sec, ps, ret));
                        }
                    }
                }
                MemberKind::Maplike { is_readonly, key_type, value_type } => {
                    if let (Some(kt), Some(vt)) = (res.resolve_ty(key_type, &sm.source, sm.member.span, 0), res.resolve_ty(value_type, &sm.source, sm.member.span, 0)) {
                        let kp = |t: &ResolvedType| ParamIr { name: "key".into(), ty: t.clone(), optional: false, variadic: false, default: None };
                        if seen.insert("map_get".into()) { bucket.push(make_op(c.domain_id, &dom, name, c.kind, &exp, "map_get".into(), "map_get".into(), MemberOpKind::MaplikeOp, false, eff, sec, vec![kp(&kt)], ResolvedType::Prim(PrimType::Any, TypeQualifiers::default()))); }
                        if seen.insert("map_has".into()) { bucket.push(make_op(c.domain_id, &dom, name, c.kind, &exp, "map_has".into(), "map_has".into(), MemberOpKind::MaplikeOp, false, eff, sec, vec![kp(&kt)], ResolvedType::Prim(PrimType::Boolean, TypeQualifiers::default()))); }
                        if !is_readonly && seen.insert("map_set".into()) {
                            let vp = ParamIr { name: "value".into(), ty: vt, optional: false, variadic: false, default: None };
                            bucket.push(make_op(c.domain_id, &dom, name, c.kind, &exp, "map_set".into(), "map_set".into(), MemberOpKind::MaplikeOp, false, eff, sec, vec![kp(&kt), vp], ResolvedType::Interface(name.clone())));
                        }
                    }
                }
                MemberKind::Setlike { is_readonly, value_type } => {
                    if let Some(vt) = res.resolve_ty(value_type, &sm.source, sm.member.span, 0) {
                        let vp = |t: &ResolvedType| vec![ParamIr { name: "value".into(), ty: t.clone(), optional: false, variadic: false, default: None }];
                        if seen.insert("set_has".into()) { bucket.push(make_op(c.domain_id, &dom, name, c.kind, &exp, "set_has".into(), "set_has".into(), MemberOpKind::SetlikeOp, false, eff, sec, vp(&vt), ResolvedType::Prim(PrimType::Boolean, TypeQualifiers::default()))); }
                        if !is_readonly && seen.insert("set_add".into()) { bucket.push(make_op(c.domain_id, &dom, name, c.kind, &exp, "set_add".into(), "set_add".into(), MemberOpKind::SetlikeOp, false, eff, sec, vp(&vt), ResolvedType::Interface(name.clone()))); }
                    }
                }
                MemberKind::Const { .. } | MemberKind::Attribute { .. } => {}
            }
        }
        consts.sort_by(|a, b| a.name.cmp(&b.name));
        out_ifaces.push(InterfaceIr { name: name.clone(), kind: c.kind, domain_id: c.domain_id, domain: dom, inherits: c.inherits.clone(), mixins: c.mixins.iter().cloned().collect(), exposed: exp, secure_context: c.secure_context, effect_mask: c.effect_mask, consts });
    }

    let resolved_tds = res.done;
    if errors.is_empty() { check_dicts(&out_dicts, &dicts, &mut errors); }
    let (mut opcodes, mut domains) = (Vec::new(), Vec::new());
    for s in &sorted {
        let mut bucket = staged_ops.remove(&s.domain_id).unwrap_or_default();
        bucket.sort_by(|a, b| (a.iface.as_str(), a.symbol.as_str()).cmp(&(b.iface.as_str(), b.symbol.as_str())));
        if bucket.len() >= usize::from(u16::MAX) { errors.push(Diagnostic::new("E2338", s.file_name, Span::default(), "domain exceeds 65534 opcodes")); }
        for (idx, e) in bucket.iter_mut().enumerate() { e.opcode = (u32::from(s.domain_id) << 16) | ((idx as u32) + 1); }
        let opcode_count = bucket.len();
        let interface_count = out_ifaces.iter().filter(|i| i.domain_id == s.domain_id).count();
        opcodes.extend(bucket);
        domains.push(DomainIr { domain_id: s.domain_id, name: s.name.into(), file_name: s.file_name.into(), effect_mask: s.effect_mask, force_secure_context: s.force_secure_context, interface_count, opcode_count });
    }
    if let Err(e) = verify_opcode_table(&opcodes) { errors.push(e); }
    if !errors.is_empty() {
        errors.sort_by(|a, b| (&a.source, a.span.line, a.span.col, a.code, &a.message).cmp(&(&b.source, b.span.line, b.span.col, b.code, &b.message)));
        return Err(errors);
    }
    let mut ir = WebAbiIr {
        domains, interfaces: out_ifaces, mixin_names: mixins.into_keys().collect(),
        dictionaries: out_dicts.into_values().collect(),
        enums: enums.into_iter().map(|(name, (domain_id, values))| EnumIr { name, domain_id, values }).collect(),
        typedefs: tds.into_iter().map(|(name, r)| TypedefIr { domain_id: r.domain_id, target: resolved_tds[&name].clone(), name }).collect(),
        callbacks: out_cbs, opcodes, abi_sha256: String::new(), abi_sha256_bytes: [0u8; 32],
    };
    ir.abi_sha256_bytes = compute_abi_fingerprint(&ir);
    ir.abi_sha256 = hex_encode(&ir.abi_sha256_bytes);
    Ok(ir)
}

fn compute_abi_fingerprint(ir: &WebAbiIr) -> [u8; 32] {
    let mut buf = String::with_capacity(16 * 1024);
    let _ = writeln!(buf, "{SCHEMA_TAG}:v{SCHEMA_VERSION}");
    for d in &ir.domains { let _ = writeln!(buf, "D|{}|{}|{}|{}", d.domain_id, d.name, d.effect_mask, d.force_secure_context); }
    for e in &ir.enums { let _ = writeln!(buf, "E|{}|{}|{}", e.domain_id, e.name, e.values.join(",")); }
    for d in &ir.dictionaries {
        let _ = write!(buf, "K|{}|{}|{:?}", d.domain_id, d.name, d.inherits);
        for f in &d.fields { let _ = write!(buf, "|{}:{}:{}:{}", f.name, f.ty.canonical_name(), f.required, f.default.as_ref().map_or("-".into(), DefaultValue::canonical_repr)); }
        buf.push('\n');
    }
    for t in &ir.typedefs { let _ = writeln!(buf, "T|{}|{}|{}", t.domain_id, t.name, t.target.canonical_name()); }
    for cb in &ir.callbacks { let _ = writeln!(buf, "B|{}|{}|({})->{}", cb.domain_id, cb.name, cb.params.iter().map(|p| format!("{}:{}", p.name, p.ty.canonical_name())).collect::<Vec<_>>().join(","), cb.return_type.canonical_name()); }
    for i in &ir.interfaces {
        let _ = write!(buf, "I|{}|{}|{}|{:?}|{}|{}|{}|{}", i.domain_id, i.kind.as_str(), i.name, i.inherits, i.mixins.join(","), i.exposed.join(","), i.secure_context, i.effect_mask);
        for c in &i.consts { let _ = write!(buf, "|C:{}={}", c.name, c.value.canonical_repr()); }
        buf.push('\n');
    }
    for o in &ir.opcodes {
        let _ = writeln!(buf, "O|0x{:08x}|{}|{}|{}|{}|{}|{}:{}|v={}|e={}|sc={}|exp={}|sig={:016x}",
            o.opcode, o.domain_id, o.iface, o.symbol, o.kind.as_str(), o.self_handle, o.min_args, o.max_args, o.variadic, o.effect_mask, o.secure_context, o.exposed.join(","), o.sig_fnv1a);
    }
    sha256(buf.as_bytes())
}
