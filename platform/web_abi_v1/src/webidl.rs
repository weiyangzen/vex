// SPDX-License-Identifier: Apache-2.0
//! Declarative WebIDL 2nd Edition lexer, recursive-descent parser, AST, and diagnostics.

use std::fmt;

pub const MAX_PARSE_DEPTH: usize = 64;
pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span { pub start: usize, pub end: usize, pub line: u32, pub col: u32 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic { pub code: &'static str, pub source: String, pub span: Span, pub message: String }

impl Diagnostic {
    pub fn new(code: &'static str, source: impl Into<String>, span: Span, message: impl Into<String>) -> Self {
        Self { code, source: source.into(), span, message: message.into() }
    }
}
impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}:{}:{}]: {}", self.code, self.source, self.span.line, self.span.col, self.message)
    }
}
impl std::error::Error for Diagnostic {}

#[derive(Debug, Clone, PartialEq)]
pub struct Document { pub source: String, pub definitions: Vec<Definition> }

#[derive(Debug, Clone, PartialEq)]
pub struct Definition { pub ext_attrs: Vec<ExtAttr>, pub span: Span, pub kind: DefKind }

#[derive(Debug, Clone, PartialEq)]
pub enum DefKind {
    Interface { partial: bool, callback: bool, name: String, inherits: Option<String>, members: Vec<InterfaceMember> },
    InterfaceMixin { partial: bool, name: String, members: Vec<InterfaceMember> },
    Includes { target: String, mixin: String },
    Dictionary { partial: bool, name: String, inherits: Option<String>, members: Vec<DictMember> },
    Enum { name: String, values: Vec<String> },
    Typedef { name: String, ty: IdlType },
    Callback { name: String, return_type: IdlType, args: Vec<Argument> },
    Namespace { partial: bool, name: String, members: Vec<InterfaceMember> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExtAttr { pub name: String, pub value: ExtAttrValue, pub span: Span }

#[derive(Debug, Clone, PartialEq)]
pub enum ExtAttrValue {
    Bare, Wildcard, Ident(String), IdentList(Vec<String>), Str(String),
    Args(Vec<Argument>), NamedArgs(String, Vec<Argument>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TypeQualifiers { pub clamp: bool, pub enforce_range: bool, pub allow_shared: bool }

impl TypeQualifiers {
    pub fn merge(&mut self, o: Self) {
        self.clamp |= o.clamp;
        self.enforce_range |= o.enforce_range;
        self.allow_shared |= o.allow_shared;
    }
    pub fn suffix(self) -> &'static str {
        match (self.clamp, self.enforce_range, self.allow_shared) {
            (false, false, false) => "",
            (true, false, false) => "[Clamp]",
            (false, true, false) => "[EnforceRange]",
            (false, false, true) => "[AllowShared]",
            (true, true, false) => "[Clamp,EnforceRange]",
            (true, false, true) => "[Clamp,AllowShared]",
            (false, true, true) => "[EnforceRange,AllowShared]",
            (true, true, true) => "[Clamp,EnforceRange,AllowShared]",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialOp { Getter, Setter, Deleter }

#[derive(Debug, Clone, PartialEq)]
pub struct InterfaceMember { pub ext_attrs: Vec<ExtAttr>, pub span: Span, pub kind: MemberKind }

#[derive(Debug, Clone, PartialEq)]
pub enum MemberKind {
    Attribute { is_readonly: bool, is_static: bool, is_inherit: bool, stringifier: bool, ty: IdlType, name: String },
    Operation { is_static: bool, stringifier: bool, special: Option<SpecialOp>, return_type: IdlType, name: Option<String>, args: Vec<Argument> },
    Constructor { args: Vec<Argument> },
    Const { ty: IdlType, name: String, value: DefaultValue },
    Iterable { is_async: bool, key_type: Option<IdlType>, value_type: IdlType, args: Vec<Argument> },
    Maplike { is_readonly: bool, key_type: IdlType, value_type: IdlType },
    Setlike { is_readonly: bool, value_type: IdlType },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Argument {
    pub ext_attrs: Vec<ExtAttr>, pub optional: bool, pub variadic: bool,
    pub ty: IdlType, pub name: String, pub default: Option<DefaultValue>, pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DictMember {
    pub ext_attrs: Vec<ExtAttr>, pub required: bool, pub ty: IdlType,
    pub name: String, pub default: Option<DefaultValue>, pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DefaultValue { Int(i64), Uint(u64), Float(f64), Str(String), Bool(bool), Null, EmptySeq, EmptyDict }

impl DefaultValue {
    pub fn canonical_repr(&self) -> String {
        match self {
            Self::Int(v) => v.to_string(),
            Self::Uint(v) => v.to_string(),
            Self::Float(v) if v.is_nan() => "NaN".into(),
            Self::Float(v) if v.is_infinite() => if v.is_sign_negative() { "-Infinity" } else { "Infinity" }.into(),
            Self::Float(v) => format!("{v:?}"),
            Self::Str(s) => format!("{s:?}"),
            Self::Bool(b) => b.to_string(),
            Self::Null => "null".into(),
            Self::EmptySeq => "[]".into(),
            Self::EmptyDict => "{}".into(),
        }
    }
}

macro_rules! define_prims {
    (single: [$( $sv:ident => $sn:expr ),* $(,)?], multi: [$( $mv:ident => $mn:expr ),* $(,)?]) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum PrimType { $( $sv, )* $( $mv, )* }
        impl PrimType {
            pub fn from_single_ident(s: &str) -> Option<Self> {
                match s { "void" => Some(Self::Undefined), $( $sn => Some(Self::$sv), )* _ => None }
            }
            pub fn webidl_name(self) -> &'static str {
                match self { $( Self::$sv => $sn, )* $( Self::$mv => $mn, )* }
            }
        }
    };
}

define_prims!(
    single: [
        Undefined => "undefined", Boolean => "boolean", Byte => "byte", Octet => "octet",
        Short => "short", Long => "long", Float => "float", Double => "double", BigInt => "bigint",
        DomString => "DOMString", ByteString => "ByteString", UsvString => "USVString",
        Object => "object", Symbol => "symbol", Any => "any",
        ArrayBuffer => "ArrayBuffer", SharedArrayBuffer => "SharedArrayBuffer", DataView => "DataView",
        Int8Array => "Int8Array", Int16Array => "Int16Array", Int32Array => "Int32Array",
        Uint8Array => "Uint8Array", Uint16Array => "Uint16Array", Uint32Array => "Uint32Array",
        Uint8ClampedArray => "Uint8ClampedArray", BigInt64Array => "BigInt64Array",
        BigUint64Array => "BigUint64Array", Float16Array => "Float16Array",
        Float32Array => "Float32Array", Float64Array => "Float64Array",
    ],
    multi: [
        UnsignedShort => "unsigned short", UnsignedLong => "unsigned long",
        LongLong => "long long", UnsignedLongLong => "unsigned long long",
        UnrestrictedFloat => "unrestricted float", UnrestrictedDouble => "unrestricted double",
    ]
);

impl PrimType {
    pub fn is_string(self) -> bool { matches!(self, Self::DomString | Self::ByteString | Self::UsvString) }
}

#[derive(Debug, Clone, PartialEq)]
pub enum IdlType {
    Prim(PrimType, TypeQualifiers),
    Promise(Box<IdlType>), Sequence(Box<IdlType>), FrozenArray(Box<IdlType>),
    ObservableArray(Box<IdlType>), Record(PrimType, Box<IdlType>),
    Nullable(Box<IdlType>), Union(Vec<IdlType>), Named(String, TypeQualifiers),
}

#[derive(Debug, Clone, PartialEq)]
enum TokKind {
    Ident(String), Str(String), Num(String),
    LBrace, RBrace, LParen, RParen, LBracket, RBracket,
    Lt, Gt, Semi, Colon, Comma, Eq, Question, Star, Ellipsis, Minus, Plus, Eof,
}

struct Token { kind: TokKind, span: Span }

fn tokenize(source: &str, input: &str) -> Result<Vec<Token>, Diagnostic> {
    if input.len() > MAX_SOURCE_BYTES {
        return Err(Diagnostic::new("E2300", source, Span { start: 0, end: 0, line: 1, col: 1 }, "source exceeds 4 MiB limit"));
    }
    let b = input.as_bytes();
    let (mut out, mut i, mut line, mut col) = (Vec::new(), 0usize, 1u32, 1u32);
    while i < b.len() {
        let ch = b[i];
        if matches!(ch, b' ' | b'\t' | b'\r') { i += 1; col += 1; continue; }
        if ch == b'\n' { i += 1; line += 1; col = 1; continue; }
        if ch == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' { i += 1; col += 1; }
            continue;
        }
        let (start, sline, scol) = (i, line, col);
        let mk_span = |end| Span { start, end, line: sline, col: scol };
        if ch == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2; col += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' { line += 1; col = 1; } else { col += 1; }
                i += 1;
            }
            if i + 1 >= b.len() { return Err(Diagnostic::new("E2301", source, mk_span(start + 2), "unterminated block comment")); }
            i += 2; col += 2; continue;
        }
        if ch == b'"' {
            i += 1; col += 1;
            let mut s = String::new();
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\n' { return Err(Diagnostic::new("E2302", source, mk_span(i), "unterminated string literal")); }
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 1; col += 1;
                    s.push(match b[i] { b'n' => '\n', b'r' => '\r', b't' => '\t', b'"' => '"', b'\\' => '\\', o => o as char });
                    i += 1; col += 1;
                } else {
                    let c = input[i..].chars().next().unwrap();
                    s.push(c); i += c.len_utf8(); col += 1;
                }
            }
            if i >= b.len() { return Err(Diagnostic::new("E2302", source, mk_span(i), "unterminated string literal")); }
            i += 1; col += 1;
            out.push(Token { kind: TokKind::Str(s), span: mk_span(i) }); continue;
        }
        if b[i..].starts_with(b"...") {
            i += 3; col += 3;
            out.push(Token { kind: TokKind::Ellipsis, span: mk_span(i) }); continue;
        }
        if ch.is_ascii_digit() {
            if ch == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) {
                i += 2; col += 2;
                let hs = i;
                while i < b.len() && b[i].is_ascii_hexdigit() { i += 1; col += 1; }
                if i == hs { return Err(Diagnostic::new("E2303", source, mk_span(i), "expected hex digits after 0x")); }
            } else {
                while i < b.len() && b[i].is_ascii_digit() { i += 1; col += 1; }
                if b.get(i) == Some(&b'.') && b.get(i + 1) != Some(&b'.') {
                    i += 1; col += 1;
                    while i < b.len() && b[i].is_ascii_digit() { i += 1; col += 1; }
                }
                if matches!(b.get(i), Some(b'e' | b'E')) {
                    i += 1; col += 1;
                    if matches!(b.get(i), Some(b'+' | b'-')) { i += 1; col += 1; }
                    let es = i;
                    while i < b.len() && b[i].is_ascii_digit() { i += 1; col += 1; }
                    if i == es { return Err(Diagnostic::new("E2303", source, mk_span(i), "malformed float exponent")); }
                }
            }
            out.push(Token { kind: TokKind::Num(input[start..i].into()), span: mk_span(i) }); continue;
        }
        if ch.is_ascii_alphabetic() || ch == b'_' {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; col += 1; }
            out.push(Token { kind: TokKind::Ident(input[start..i].into()), span: mk_span(i) }); continue;
        }
        let kind = match ch {
            b'{' => TokKind::LBrace, b'}' => TokKind::RBrace, b'(' => TokKind::LParen, b')' => TokKind::RParen,
            b'[' => TokKind::LBracket, b']' => TokKind::RBracket, b'<' => TokKind::Lt, b'>' => TokKind::Gt,
            b';' => TokKind::Semi, b':' => TokKind::Colon, b',' => TokKind::Comma, b'=' => TokKind::Eq,
            b'?' => TokKind::Question, b'*' => TokKind::Star, b'-' => TokKind::Minus, b'+' => TokKind::Plus,
            _ => return Err(Diagnostic::new("E2304", source, mk_span(i + 1), format!("unexpected character '{}'", ch as char))),
        };
        i += 1; col += 1;
        out.push(Token { kind, span: mk_span(i) });
    }
    out.push(Token { kind: TokKind::Eof, span: Span { start: i, end: i, line, col } });
    Ok(out)
}

fn quals_from(attrs: &[ExtAttr]) -> TypeQualifiers {
    let mut q = TypeQualifiers::default();
    for a in attrs {
        match a.name.as_str() { "Clamp" => q.clamp = true, "EnforceRange" => q.enforce_range = true, "AllowShared" => q.allow_shared = true, _ => {} }
    }
    q
}

struct Parser<'a> { source: &'a str, tokens: Vec<Token>, pos: usize, depth: usize }

impl<'a> Parser<'a> {
    fn cur(&self) -> &Token { &self.tokens[self.pos.min(self.tokens.len() - 1)] }
    fn peek_kw(&self, off: usize, kw: &str) -> bool { matches!(&self.tokens[(self.pos + off).min(self.tokens.len() - 1)].kind, TokKind::Ident(s) if s == kw) }
    fn err(&self, code: &'static str, msg: impl Into<String>) -> Diagnostic { Diagnostic::new(code, self.source, self.cur().span, msg) }
    fn at(&self, k: &TokKind) -> bool { &self.cur().kind == k }
    fn at_kw(&self, kw: &str) -> bool { self.peek_kw(0, kw) }
    fn eat(&mut self, k: &TokKind) -> bool { if self.at(k) { self.pos += 1; true } else { false } }
    fn eat_kw(&mut self, kw: &str) -> bool { if self.at_kw(kw) { self.pos += 1; true } else { false } }
    fn expect(&mut self, k: &TokKind, label: &str) -> Result<Span, Diagnostic> {
        if self.at(k) { let s = self.cur().span; self.pos += 1; Ok(s) }
        else { Err(self.err("E2305", format!("expected {label}, found {:?}", self.cur().kind))) }
    }
    fn expect_ident(&mut self, label: &str) -> Result<(String, Span), Diagnostic> {
        match self.cur().kind.clone() {
            TokKind::Ident(s) if !matches!(s.as_str(), "true" | "false" | "null" | "Infinity" | "NaN") => { let sp = self.cur().span; self.pos += 1; Ok((s, sp)) }
            _ => Err(self.err("E2305", format!("expected {label}, found {:?}", self.cur().kind))),
        }
    }
    fn expect_str(&mut self) -> Result<String, Diagnostic> {
        match self.cur().kind.clone() {
            TokKind::Str(s) => { self.pos += 1; Ok(s) }
            _ => Err(self.err("E2305", format!("expected string literal, found {:?}", self.cur().kind))),
        }
    }
    fn opt_inherits(&mut self, allowed: bool) -> Result<Option<String>, Diagnostic> {
        if allowed && self.eat(&TokKind::Colon) { Ok(Some(self.expect_ident("base identifier")?.0)) } else { Ok(None) }
    }
    fn with_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, Diagnostic>) -> Result<T, Diagnostic> {
        if self.depth >= MAX_PARSE_DEPTH { return Err(self.err("E2310", format!("maximum WebIDL nesting depth ({MAX_PARSE_DEPTH}) exceeded"))); }
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        r
    }

    fn parse_ext_attrs(&mut self) -> Result<Vec<ExtAttr>, Diagnostic> {
        let mut attrs = Vec::new();
        while self.eat(&TokKind::LBracket) {
            self.with_depth(|p| {
                loop {
                    let (name, span) = p.expect_ident("extended attribute name")?;
                    let value = if p.eat(&TokKind::Eq) {
                        if p.eat(&TokKind::Star) {
                            ExtAttrValue::Wildcard
                        } else if p.eat(&TokKind::LParen) {
                            let mut list = vec![p.expect_ident("identifier")?.0];
                            while p.eat(&TokKind::Comma) { list.push(p.expect_ident("identifier")?.0); }
                            p.expect(&TokKind::RParen, "')'")?;
                            ExtAttrValue::IdentList(list)
                        } else if matches!(p.cur().kind, TokKind::Str(_)) {
                            ExtAttrValue::Str(p.expect_str()?)
                        } else {
                            let (rhs, _) = p.expect_ident("extended attribute value")?;
                            if p.at(&TokKind::LParen) { ExtAttrValue::NamedArgs(rhs, p.parse_arg_list()?) } else { ExtAttrValue::Ident(rhs) }
                        }
                    } else if p.at(&TokKind::LParen) {
                        ExtAttrValue::Args(p.parse_arg_list()?)
                    } else { ExtAttrValue::Bare };
                    attrs.push(ExtAttr { name, value, span });
                    if !p.eat(&TokKind::Comma) { break; }
                }
                p.expect(&TokKind::RBracket, "']'")
            })?;
        }
        Ok(attrs)
    }

    fn parse_definition(&mut self) -> Result<Definition, Diagnostic> {
        let ext_attrs = self.parse_ext_attrs()?;
        let span = self.cur().span;
        let partial = self.eat_kw("partial");
        let kind = if self.eat_kw("interface") {
            let is_mixin = self.eat_kw("mixin");
            let name = self.expect_ident("interface name")?.0;
            if is_mixin { DefKind::InterfaceMixin { partial, name, members: self.parse_member_block()? } }
            else { DefKind::Interface { partial, callback: false, name, inherits: self.opt_inherits(!partial)?, members: self.parse_member_block()? } }
        } else if !partial && self.eat_kw("callback") {
            if self.eat_kw("interface") {
                DefKind::Interface { partial: false, callback: true, name: self.expect_ident("callback interface name")?.0, inherits: self.opt_inherits(true)?, members: self.parse_member_block()? }
            } else {
                let name = self.expect_ident("callback name")?.0;
                self.expect(&TokKind::Eq, "'='")?;
                let (return_type, args) = (self.parse_type(TypeQualifiers::default())?, self.parse_arg_list()?);
                self.expect(&TokKind::Semi, "';'")?;
                DefKind::Callback { name, return_type, args }
            }
        } else if self.eat_kw("dictionary") {
            let (name, inherits) = (self.expect_ident("dictionary name")?.0, self.opt_inherits(!partial)?);
            self.expect(&TokKind::LBrace, "'{'")?;
            let mut members = Vec::new();
            while !self.at(&TokKind::RBrace) { members.push(self.parse_dict_member()?); }
            self.expect(&TokKind::RBrace, "'}'")?;
            self.expect(&TokKind::Semi, "';'")?;
            DefKind::Dictionary { partial, name, inherits, members }
        } else if self.eat_kw("namespace") {
            DefKind::Namespace { partial, name: self.expect_ident("namespace name")?.0, members: self.parse_member_block()? }
        } else if !partial && self.eat_kw("enum") {
            let name = self.expect_ident("enum name")?.0;
            self.expect(&TokKind::LBrace, "'{'")?;
            let mut values = Vec::new();
            while !self.at(&TokKind::RBrace) { values.push(self.expect_str()?); if !self.eat(&TokKind::Comma) { break; } }
            self.expect(&TokKind::RBrace, "'}'")?;
            self.expect(&TokKind::Semi, "';'")?;
            DefKind::Enum { name, values }
        } else if !partial && self.eat_kw("typedef") {
            let (ty, name) = (self.parse_type(TypeQualifiers::default())?, self.expect_ident("typedef name")?.0);
            self.expect(&TokKind::Semi, "';'")?;
            DefKind::Typedef { name, ty }
        } else if !partial && self.peek_kw(1, "includes") {
            let target = self.expect_ident("target interface")?.0;
            self.pos += 1;
            let mixin = self.expect_ident("mixin name")?.0;
            self.expect(&TokKind::Semi, "';'")?;
            DefKind::Includes { target, mixin }
        } else {
            return Err(self.err("E2306", format!("unexpected token starting definition: {:?}", self.cur().kind)));
        };
        Ok(Definition { ext_attrs, span, kind })
    }

    fn parse_member_block(&mut self) -> Result<Vec<InterfaceMember>, Diagnostic> {
        self.expect(&TokKind::LBrace, "'{'")?;
        let mut members = Vec::new();
        while !self.at(&TokKind::RBrace) {
            if self.at(&TokKind::Eof) { return Err(self.err("E2305", "unexpected EOF inside member block")); }
            members.push(self.parse_interface_member()?);
        }
        self.expect(&TokKind::RBrace, "'}'")?;
        self.expect(&TokKind::Semi, "';'")?;
        Ok(members)
    }

    fn parse_interface_member(&mut self) -> Result<InterfaceMember, Diagnostic> {
        let ext_attrs = self.parse_ext_attrs()?;
        let span = self.cur().span;
        let q0 = TypeQualifiers::default();
        let kind = if self.eat_kw("constructor") {
            let args = self.parse_arg_list()?;
            self.expect(&TokKind::Semi, "';'")?;
            MemberKind::Constructor { args }
        } else if self.eat_kw("const") {
            let (ty, name) = (self.parse_type(q0)?, self.expect_ident("constant name")?.0);
            self.expect(&TokKind::Eq, "'='")?;
            let value = self.parse_default_value()?;
            self.expect(&TokKind::Semi, "';'")?;
            MemberKind::Const { ty, name, value }
        } else if self.at_kw("iterable") || (self.at_kw("async") && self.peek_kw(1, "iterable")) {
            let is_async = self.eat_kw("async");
            self.pos += 1;
            self.expect(&TokKind::Lt, "'<'")?;
            let first = self.parse_type(q0)?;
            let (key_type, value_type) = if self.eat(&TokKind::Comma) { (Some(first), self.parse_type(q0)?) } else { (None, first) };
            self.expect(&TokKind::Gt, "'>'")?;
            let args = if is_async && self.at(&TokKind::LParen) { self.parse_arg_list()? } else { Vec::new() };
            self.expect(&TokKind::Semi, "';'")?;
            MemberKind::Iterable { is_async, key_type, value_type, args }
        } else if self.at_kw("maplike") || (self.at_kw("readonly") && self.peek_kw(1, "maplike")) {
            let is_readonly = self.eat_kw("readonly");
            self.pos += 1;
            self.expect(&TokKind::Lt, "'<'")?;
            let key_type = self.parse_type(q0)?;
            self.expect(&TokKind::Comma, "','")?;
            let value_type = self.parse_type(q0)?;
            self.expect(&TokKind::Gt, "'>'")?;
            self.expect(&TokKind::Semi, "';'")?;
            MemberKind::Maplike { is_readonly, key_type, value_type }
        } else if self.at_kw("setlike") || (self.at_kw("readonly") && self.peek_kw(1, "setlike")) {
            let is_readonly = self.eat_kw("readonly");
            self.pos += 1;
            self.expect(&TokKind::Lt, "'<'")?;
            let value_type = self.parse_type(q0)?;
            self.expect(&TokKind::Gt, "'>'")?;
            self.expect(&TokKind::Semi, "';'")?;
            MemberKind::Setlike { is_readonly, value_type }
        } else {
            let is_static = self.eat_kw("static");
            let stringifier = !is_static && self.eat_kw("stringifier");
            if stringifier && self.eat(&TokKind::Semi) {
                return Ok(InterfaceMember { ext_attrs, span, kind: MemberKind::Operation { is_static: false, stringifier: true, special: None, return_type: IdlType::Prim(PrimType::DomString, q0), name: None, args: Vec::new() } });
            }
            let is_inherit = !is_static && !stringifier && self.eat_kw("inherit");
            let is_readonly = !is_inherit && self.eat_kw("readonly");
            if self.eat_kw("attribute") {
                let (ty, name) = (self.parse_type(q0)?, self.expect_ident("attribute name")?.0);
                self.expect(&TokKind::Semi, "';'")?;
                MemberKind::Attribute { is_readonly, is_static, is_inherit, stringifier, ty, name }
            } else {
                if is_readonly || is_inherit { return Err(self.err("E2305", "expected 'attribute' modifier target")); }
                let special = if is_static || stringifier { None }
                    else if self.eat_kw("getter") { Some(SpecialOp::Getter) }
                    else if self.eat_kw("setter") { Some(SpecialOp::Setter) }
                    else if self.eat_kw("deleter") { Some(SpecialOp::Deleter) } else { None };
                let return_type = self.parse_type(q0)?;
                let name = if self.at(&TokKind::LParen) { None } else { Some(self.expect_ident("operation name")?.0) };
                if name.is_none() && special.is_none() && !stringifier { return Err(self.err("E2305", "regular operation must declare a name")); }
                let args = self.parse_arg_list()?;
                self.expect(&TokKind::Semi, "';'")?;
                MemberKind::Operation { is_static, stringifier, special, return_type, name, args }
            }
        };
        Ok(InterfaceMember { ext_attrs, span, kind })
    }

    fn parse_dict_member(&mut self) -> Result<DictMember, Diagnostic> {
        let ext_attrs = self.parse_ext_attrs()?;
        let span = self.cur().span;
        let required = self.eat_kw("required");
        let (ty, name) = (self.parse_type(quals_from(&ext_attrs))?, self.expect_ident("dictionary member")?.0);
        let default = if self.eat(&TokKind::Eq) { Some(self.parse_default_value()?) } else { None };
        if required && default.is_some() {
            return Err(Diagnostic::new("E2307", self.source, span, format!("required dictionary member '{name}' cannot have a default")));
        }
        self.expect(&TokKind::Semi, "';'")?;
        Ok(DictMember { ext_attrs, required, ty, name, default, span })
    }

    fn parse_arg_list(&mut self) -> Result<Vec<Argument>, Diagnostic> {
        self.expect(&TokKind::LParen, "'('")?;
        let mut args = Vec::new();
        while !self.at(&TokKind::RParen) {
            let ext_attrs = self.parse_ext_attrs()?;
            let span = self.cur().span;
            let optional = self.eat_kw("optional");
            let ty = self.parse_type(quals_from(&ext_attrs))?;
            let variadic = self.eat(&TokKind::Ellipsis);
            let name = self.expect_ident("argument name")?.0;
            let default = if self.eat(&TokKind::Eq) { Some(self.parse_default_value()?) } else { None };
            if variadic && (optional || default.is_some()) {
                return Err(Diagnostic::new("E2308", self.source, span, format!("variadic argument '{name}' cannot be optional or defaulted")));
            }
            if default.is_some() && !optional {
                return Err(Diagnostic::new("E2309", self.source, span, format!("defaulted argument '{name}' must be marked optional")));
            }
            let more = self.eat(&TokKind::Comma);
            if variadic && more {
                return Err(Diagnostic::new("E2308", self.source, span, format!("variadic argument '{name}' must be last")));
            }
            args.push(Argument { ext_attrs, optional, variadic, ty, name, default, span });
            if !more { break; }
        }
        self.expect(&TokKind::RParen, "')'")?;
        Ok(args)
    }

    fn parse_generic(&mut self) -> Result<Box<IdlType>, Diagnostic> {
        self.expect(&TokKind::Lt, "'<'")?;
        let inner = self.parse_type(TypeQualifiers::default())?;
        self.expect(&TokKind::Gt, "'>'")?;
        Ok(Box::new(inner))
    }

    fn parse_type(&mut self, mut quals: TypeQualifiers) -> Result<IdlType, Diagnostic> {
        self.with_depth(|p| {
            let inline = p.parse_ext_attrs()?;
            quals.merge(quals_from(&inline));
            let base = if p.eat(&TokKind::LParen) {
                let mut items = vec![p.parse_type(TypeQualifiers::default())?];
                while p.eat_kw("or") { items.push(p.parse_type(TypeQualifiers::default())?); }
                p.expect(&TokKind::RParen, "')'")?;
                if items.len() < 2 { return Err(p.err("E2312", "union type requires at least two branches")); }
                IdlType::Union(items)
            } else if p.eat_kw("Promise") { IdlType::Promise(p.parse_generic()?) }
            else if p.eat_kw("sequence") { IdlType::Sequence(p.parse_generic()?) }
            else if p.eat_kw("FrozenArray") { IdlType::FrozenArray(p.parse_generic()?) }
            else if p.eat_kw("ObservableArray") { IdlType::ObservableArray(p.parse_generic()?) }
            else if p.eat_kw("record") {
                p.expect(&TokKind::Lt, "'<'")?;
                let (ki, ks) = p.expect_ident("record key type")?;
                let kp = PrimType::from_single_ident(&ki).filter(|t| t.is_string())
                    .ok_or_else(|| Diagnostic::new("E2313", p.source, ks, format!("invalid record key type '{ki}'")))?;
                p.expect(&TokKind::Comma, "','")?;
                let v = p.parse_type(TypeQualifiers::default())?;
                p.expect(&TokKind::Gt, "'>'")?;
                IdlType::Record(kp, Box::new(v))
            } else if p.eat_kw("unsigned") {
                let prim = if p.eat_kw("short") { PrimType::UnsignedShort }
                    else if p.eat_kw("long") { if p.eat_kw("long") { PrimType::UnsignedLongLong } else { PrimType::UnsignedLong } }
                    else { return Err(p.err("E2305", "expected 'short' or 'long' after 'unsigned'")); };
                IdlType::Prim(prim, quals)
            } else if p.eat_kw("unrestricted") {
                let prim = if p.eat_kw("float") { PrimType::UnrestrictedFloat }
                    else if p.eat_kw("double") { PrimType::UnrestrictedDouble }
                    else { return Err(p.err("E2305", "expected 'float' or 'double' after 'unrestricted'")); };
                IdlType::Prim(prim, quals)
            } else if p.eat_kw("long") {
                IdlType::Prim(if p.eat_kw("long") { PrimType::LongLong } else { PrimType::Long }, quals)
            } else {
                let id = p.expect_ident("type name")?.0;
                PrimType::from_single_ident(&id).map_or_else(|| IdlType::Named(id, quals), |pr| IdlType::Prim(pr, quals))
            };
            if p.eat(&TokKind::Question) {
                if p.at(&TokKind::Question) || matches!(base, IdlType::Promise(_) | IdlType::Nullable(_) | IdlType::Prim(PrimType::Any | PrimType::Undefined, _)) {
                    return Err(p.err("E2311", "invalid or nested nullable type '?'"));
                }
                Ok(IdlType::Nullable(Box::new(base)))
            } else { Ok(base) }
        })
    }

    fn parse_default_value(&mut self) -> Result<DefaultValue, Diagnostic> {
        if self.eat_kw("true") { return Ok(DefaultValue::Bool(true)); }
        if self.eat_kw("false") { return Ok(DefaultValue::Bool(false)); }
        if self.eat_kw("null") { return Ok(DefaultValue::Null); }
        if self.eat_kw("NaN") { return Ok(DefaultValue::Float(f64::NAN)); }
        if self.eat_kw("Infinity") { return Ok(DefaultValue::Float(f64::INFINITY)); }
        if self.eat(&TokKind::LBracket) { self.expect(&TokKind::RBracket, "']'")?; return Ok(DefaultValue::EmptySeq); }
        if self.eat(&TokKind::LBrace) { self.expect(&TokKind::RBrace, "'}'")?; return Ok(DefaultValue::EmptyDict); }
        if matches!(self.cur().kind, TokKind::Str(_)) { return Ok(DefaultValue::Str(self.expect_str()?)); }
        let neg = self.eat(&TokKind::Minus);
        if !neg { self.eat(&TokKind::Plus); }
        if neg && self.eat_kw("Infinity") { return Ok(DefaultValue::Float(f64::NEG_INFINITY)); }
        let span = self.cur().span;
        let raw = match self.cur().kind.clone() {
            TokKind::Num(s) => { self.pos += 1; s }
            other => return Err(Diagnostic::new("E2305", self.source, span, format!("expected literal, found {other:?}"))),
        };
        let num_err = |msg| Diagnostic::new("E2303", self.source, span, msg);
        if raw.starts_with("0x") || raw.starts_with("0X") {
            let v = u64::from_str_radix(&raw[2..], 16).map_err(|_| num_err(format!("hex out of range: {raw}")))?;
            if neg { i64::try_from(v).ok().and_then(i64::checked_neg).map(DefaultValue::Int).ok_or_else(|| num_err(format!("int out of range: -{raw}"))) }
            else { Ok(DefaultValue::Uint(v)) }
        } else if raw.contains(['.', 'e', 'E']) {
            let full = if neg { format!("-{raw}") } else { raw };
            full.parse::<f64>().map(DefaultValue::Float).map_err(|_| num_err(format!("invalid float: {full}")))
        } else if neg {
            let full = format!("-{raw}");
            full.parse::<i64>().map(DefaultValue::Int).map_err(|_| num_err(format!("int out of range: {full}")))
        } else if let Ok(v) = raw.parse::<i64>() { Ok(DefaultValue::Int(v)) }
        else { raw.parse::<u64>().map(DefaultValue::Uint).map_err(|_| num_err(format!("uint out of range: {raw}"))) }
    }
}

pub fn parse_document(source: &str, input: &str) -> Result<Document, Diagnostic> {
    let mut parser = Parser { source, tokens: tokenize(source, input)?, pos: 0, depth: 0 };
    let mut definitions = Vec::new();
    while !parser.at(&TokKind::Eof) { definitions.push(parser.parse_definition()?); }
    Ok(Document { source: source.into(), definitions })
}
