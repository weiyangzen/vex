//! Deterministic WASI Component Model WIT parser and semantic AST validator.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitParseError { pub line: usize, pub message: String }
impl fmt::Display for WitParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "WIT error (line {}): {}", self.line, self.message) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageId { pub namespace: String, pub name: String, pub version: (u32, u32, u32) }
impl PackageId {
    pub fn canonical_id(&self) -> String { format!("{}:{}@{}.{}.{}", self.namespace, self.name, self.version.0, self.version.1, self.version.2) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitPrim { Bool, U8, U16, U32, U64, S8, S16, S32, S64, F32, F64, Char, StringTy }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitType {
    Prim(WitPrim), List(Box<WitType>), Option(Box<WitType>),
    Result { ok: Option<Box<WitType>>, err: Option<Box<WitType>> }, Named(String),
}

#[derive(Debug, Clone, PartialEq, Eq)] pub struct WitField { pub name: String, pub ty: WitType }
#[derive(Debug, Clone, PartialEq, Eq)] pub enum WitTypeKind { Enum(Vec<String>), Flags(Vec<String>), Record(Vec<WitField>), Alias(WitType) }
#[derive(Debug, Clone, PartialEq, Eq)] pub struct WitTypeDef { pub name: String, pub docs: Vec<String>, pub kind: WitTypeKind, pub line: usize }
#[derive(Debug, Clone, PartialEq, Eq)] pub struct WitFunc { pub name: String, pub docs: Vec<String>, pub params: Vec<WitField>, pub result: Option<WitType>, pub line: usize }
#[derive(Debug, Clone, PartialEq, Eq)] pub struct WitInterface { pub name: String, pub types: Vec<WitTypeDef>, pub funcs: Vec<WitFunc>, pub line: usize }
#[derive(Debug, Clone, PartialEq, Eq)] pub struct WitWorld { pub name: String, pub imports: Vec<String>, pub exports: Vec<String>, pub line: usize }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitDocument {
    pub source_name: String, pub spdx_open_license: bool, pub package: PackageId,
    pub interfaces: Vec<WitInterface>, pub worlds: Vec<WitWorld>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind { Ident(String), Int(u32), Doc(String), Colon, Semi, Comma, At, Dot, Arrow, Eq, LBrace, RBrace, LParen, RParen, Lt, Gt, Underscore, Eof }
#[derive(Debug, Clone)] struct Tok { kind: TokKind, line: usize }

pub fn is_valid_wit_ident(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && !s.ends_with('-') && !s.contains("--")
        && s.split('-').all(|seg| {
            let mut ch = seg.chars();
            ch.next().map_or(false, |c| c.is_ascii_lowercase()) && ch.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

fn tokenize_wit(src: &str) -> Result<Vec<Tok>, WitParseError> {
    let (bytes, mut i, mut line, mut out) = (src.as_bytes(), 0usize, 1usize, Vec::new());
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' { line += 1; i += 1; continue; }
        if b.is_ascii_whitespace() { i += 1; continue; }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let is_doc = bytes.get(i + 2) == Some(&b'/');
            i += if is_doc { 3 } else { 2 };
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            if is_doc { out.push(Tok { kind: TokKind::Doc(src[start..i].trim().into()), line }); }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let (start_line, mut closed) = (line, false); i += 2;
            while i + 1 < bytes.len() {
                if bytes[i] == b'\n' { line += 1; }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' { i += 2; closed = true; break; }
                i += 1;
            }
            if !closed { return Err(WitParseError { line: start_line, message: "unterminated block comment".into() }); }
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'>') { out.push(Tok { kind: TokKind::Arrow, line }); i += 2; continue; }
        if b.is_ascii_alphabetic() || b == b'%' {
            if b == b'%' { i += 1; }
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') { i += 1; }
            out.push(Tok { kind: TokKind::Ident(src[start..i].into()), line }); continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() { i += 1; }
            let val = src[start..i].parse::<u32>().map_err(|_| WitParseError { line, message: "integer overflow".into() })?;
            out.push(Tok { kind: TokKind::Int(val), line }); continue;
        }
        let kind = match b {
            b':' => TokKind::Colon, b';' => TokKind::Semi, b',' => TokKind::Comma, b'@' => TokKind::At, b'.' => TokKind::Dot,
            b'=' => TokKind::Eq, b'{' => TokKind::LBrace, b'}' => TokKind::RBrace, b'(' => TokKind::LParen, b')' => TokKind::RParen,
            b'<' => TokKind::Lt, b'>' => TokKind::Gt, b'_' => TokKind::Underscore,
            _ => return Err(WitParseError { line, message: format!("unexpected character '{}'", b as char) }),
        };
        out.push(Tok { kind, line }); i += 1;
    }
    out.push(Tok { kind: TokKind::Eof, line }); Ok(out)
}

struct WitParser { toks: Vec<Tok>, pos: usize }
impl WitParser {
    fn cur(&self) -> &Tok { &self.toks[self.pos] }
    fn bump(&mut self) -> Tok { let t = self.toks[self.pos].clone(); if self.pos + 1 < self.toks.len() { self.pos += 1; } t }
    fn drain_docs(&mut self) -> Vec<String> {
        let mut docs = Vec::new();
        while let TokKind::Doc(d) = &self.cur().kind { docs.push(d.clone()); self.bump(); }
        docs
    }
    fn expect(&mut self, want: &TokKind, label: &str) -> Result<usize, WitParseError> {
        let _ = self.drain_docs();
        if &self.cur().kind == want { Ok(self.bump().line) }
        else { Err(WitParseError { line: self.cur().line, message: format!("expected {label}, found {:?}", self.cur().kind) }) }
    }
    fn expect_kw(&mut self, kw: &str) -> Result<usize, WitParseError> {
        let _ = self.drain_docs();
        if matches!(&self.cur().kind, TokKind::Ident(s) if s == kw) { Ok(self.bump().line) }
        else { Err(WitParseError { line: self.cur().line, message: format!("expected '{kw}', found {:?}", self.cur().kind) }) }
    }
    fn expect_ident(&mut self, label: &str) -> Result<(String, usize), WitParseError> {
        let _ = self.drain_docs();
        if let TokKind::Ident(s) = self.cur().kind.clone() {
            let line = self.bump().line;
            if !is_valid_wit_ident(&s) { return Err(WitParseError { line, message: format!("invalid kebab-case {label} '{s}'") }); }
            Ok((s, line))
        } else { Err(WitParseError { line: self.cur().line, message: format!("expected {label}, found {:?}", self.cur().kind) }) }
    }
    fn expect_int(&mut self) -> Result<u32, WitParseError> {
        if let TokKind::Int(v) = self.cur().kind { self.bump(); Ok(v) }
        else { Err(WitParseError { line: self.cur().line, message: "expected version integer".into() }) }
    }

    fn parse_doc(&mut self, source_name: &str, spdx_open_license: bool) -> Result<WitDocument, WitParseError> {
        self.expect_kw("package")?;
        let (namespace, _) = self.expect_ident("namespace")?;
        self.expect(&TokKind::Colon, "':'")?;
        let (name, _) = self.expect_ident("package name")?;
        self.expect(&TokKind::At, "'@'")?;
        let major = self.expect_int()?; self.expect(&TokKind::Dot, "'.'")?;
        let minor = self.expect_int()?; self.expect(&TokKind::Dot, "'.'")?;
        let patch = self.expect_int()?; self.expect(&TokKind::Semi, "';'")?;
        let (mut interfaces, mut worlds) = (Vec::new(), Vec::new());
        loop {
            let _ = self.drain_docs();
            if self.cur().kind == TokKind::Eof { break; }
            match &self.cur().kind {
                TokKind::Ident(k) if k == "interface" => interfaces.push(self.parse_interface()?),
                TokKind::Ident(k) if k == "world" => worlds.push(self.parse_world()?),
                other => return Err(WitParseError { line: self.cur().line, message: format!("unexpected token {other:?}") }),
            }
        }
        Ok(WitDocument { source_name: source_name.into(), spdx_open_license, package: PackageId { namespace, name, version: (major, minor, patch) }, interfaces, worlds })
    }

    fn parse_fields(&mut self, end: &TokKind) -> Result<Vec<WitField>, WitParseError> {
        let mut fields = Vec::new();
        while &self.cur().kind != end {
            let _ = self.drain_docs();
            if &self.cur().kind == end { break; }
            let (fname, _) = self.expect_ident("field/param name")?;
            self.expect(&TokKind::Colon, "':'")?;
            fields.push(WitField { name: fname, ty: self.parse_type()? });
            if self.cur().kind == TokKind::Comma { self.bump(); } else { break; }
        }
        self.expect(end, "closing delimiter")?;
        Ok(fields)
    }

    fn parse_interface(&mut self) -> Result<WitInterface, WitParseError> {
        let line = self.expect_kw("interface")?;
        let (name, _) = self.expect_ident("interface name")?;
        self.expect(&TokKind::LBrace, "'{'")?;
        let (mut types, mut funcs) = (Vec::new(), Vec::new());
        loop {
            let docs = self.drain_docs();
            if self.cur().kind == TokKind::RBrace { self.bump(); break; }
            let TokKind::Ident(head) = self.cur().kind.clone() else {
                return Err(WitParseError { line: self.cur().line, message: "expected interface item".into() });
            };
            match head.as_str() {
                "enum" | "flags" => {
                    let (is_enum, item_line) = (head == "enum", self.bump().line);
                    let (tname, _) = self.expect_ident("type name")?;
                    self.expect(&TokKind::LBrace, "'{'")?;
                    let mut cases = Vec::new();
                    while self.cur().kind != TokKind::RBrace {
                        let _ = self.drain_docs();
                        if self.cur().kind == TokKind::RBrace { break; }
                        cases.push(self.expect_ident("case name")?.0);
                        if self.cur().kind == TokKind::Comma { self.bump(); } else { break; }
                    }
                    self.expect(&TokKind::RBrace, "'}'")?;
                    types.push(WitTypeDef { name: tname, docs, kind: if is_enum { WitTypeKind::Enum(cases) } else { WitTypeKind::Flags(cases) }, line: item_line });
                }
                "record" => {
                    let item_line = self.bump().line;
                    let (tname, _) = self.expect_ident("record name")?;
                    self.expect(&TokKind::LBrace, "'{'")?;
                    let fields = self.parse_fields(&TokKind::RBrace)?;
                    types.push(WitTypeDef { name: tname, docs, kind: WitTypeKind::Record(fields), line: item_line });
                }
                "type" => {
                    let item_line = self.bump().line;
                    let (tname, _) = self.expect_ident("alias name")?;
                    self.expect(&TokKind::Eq, "'='")?;
                    let ty = self.parse_type()?;
                    self.expect(&TokKind::Semi, "';'")?;
                    types.push(WitTypeDef { name: tname, docs, kind: WitTypeKind::Alias(ty), line: item_line });
                }
                _ => {
                    let (fname, item_line) = self.expect_ident("function name")?;
                    self.expect(&TokKind::Colon, "':'")?; self.expect_kw("func")?; self.expect(&TokKind::LParen, "'('")?;
                    let params = self.parse_fields(&TokKind::RParen)?;
                    let result = if self.cur().kind == TokKind::Arrow { self.bump(); Some(self.parse_type()?) } else { None };
                    self.expect(&TokKind::Semi, "';'")?;
                    funcs.push(WitFunc { name: fname, docs, params, result, line: item_line });
                }
            }
        }
        Ok(WitInterface { name, types, funcs, line })
    }

    fn parse_world(&mut self) -> Result<WitWorld, WitParseError> {
        let line = self.expect_kw("world")?;
        let (name, _) = self.expect_ident("world name")?;
        self.expect(&TokKind::LBrace, "'{'")?;
        let (mut imports, mut exports) = (Vec::new(), Vec::new());
        while self.cur().kind != TokKind::RBrace {
            let _ = self.drain_docs();
            if self.cur().kind == TokKind::RBrace { break; }
            let TokKind::Ident(kw) = self.cur().kind.clone() else { return Err(WitParseError { line: self.cur().line, message: "expected import/export".into() }); };
            self.bump();
            let (target, _) = self.expect_ident("world target")?;
            self.expect(&TokKind::Semi, "';'")?;
            match kw.as_str() { "import" => imports.push(target), "export" => exports.push(target), _ => return Err(WitParseError { line, message: format!("unknown world item '{kw}'") }) }
        }
        self.expect(&TokKind::RBrace, "'}'")?;
        Ok(WitWorld { name, imports, exports, line })
    }

    fn parse_type(&mut self) -> Result<WitType, WitParseError> {
        let (name, line) = self.expect_ident("type")?;
        Ok(match name.as_str() {
            "bool" => WitType::Prim(WitPrim::Bool), "u8" => WitType::Prim(WitPrim::U8),
            "u16" => WitType::Prim(WitPrim::U16), "u32" => WitType::Prim(WitPrim::U32), "u64" => WitType::Prim(WitPrim::U64),
            "s8" => WitType::Prim(WitPrim::S8), "s16" => WitType::Prim(WitPrim::S16), "s32" => WitType::Prim(WitPrim::S32), "s64" => WitType::Prim(WitPrim::S64),
            "f32" => WitType::Prim(WitPrim::F32), "f64" => WitType::Prim(WitPrim::F64), "char" => WitType::Prim(WitPrim::Char), "string" => WitType::Prim(WitPrim::StringTy),
            "list" => { self.expect(&TokKind::Lt, "'<'")?; let t = self.parse_type()?; self.expect(&TokKind::Gt, "'>'")?; WitType::List(Box::new(t)) }
            "option" => { self.expect(&TokKind::Lt, "'<'")?; let t = self.parse_type()?; self.expect(&TokKind::Gt, "'>'")?; WitType::Option(Box::new(t)) }
            "result" if self.cur().kind != TokKind::Lt => WitType::Result { ok: None, err: None },
            "result" => {
                self.bump();
                let ok = if self.cur().kind == TokKind::Underscore { self.bump(); None } else { Some(Box::new(self.parse_type()?)) };
                let err = if self.cur().kind == TokKind::Comma {
                    self.bump();
                    if self.cur().kind == TokKind::Underscore { self.bump(); None } else { Some(Box::new(self.parse_type()?)) }
                } else { None };
                self.expect(&TokKind::Gt, "'>'")?;
                WitType::Result { ok, err }
            }
            _ if self.cur().kind == TokKind::Lt => return Err(WitParseError { line, message: format!("unsupported generic '{name}'") }),
            _ => WitType::Named(name),
        })
    }
}

pub fn has_open_spdx_header(src: &str) -> bool {
    src.lines().take(6).any(|l| l.contains("SPDX-License-Identifier:") && (l.contains("Apache-2.0") || l.contains("CC0-1.0")))
}
pub fn parse_and_validate_wit(source_name: &str, src: &str) -> Result<WitDocument, WitParseError> {
    let spdx = has_open_spdx_header(src);
    if !spdx { return Err(WitParseError { line: 1, message: format!("{source_name}: missing Apache-2.0/CC0 SPDX header") }); }
    let doc = WitParser { toks: tokenize_wit(src)?, pos: 0 }.parse_doc(source_name, spdx)?;
    validate_wit_document(&doc)?; Ok(doc)
}

pub fn validate_wit_document(doc: &WitDocument) -> Result<(), WitParseError> {
    if doc.interfaces.is_empty() { return Err(WitParseError { line: 1, message: "missing interface".into() }); }
    let mut iface_names = BTreeSet::new();
    for iface in &doc.interfaces {
        if !iface_names.insert(iface.name.clone()) { return Err(WitParseError { line: iface.line, message: format!("duplicate interface '{}'", iface.name) }); }
        let mut type_map = BTreeMap::new();
        for td in &iface.types {
            if type_map.insert(td.name.clone(), td).is_some() { return Err(WitParseError { line: td.line, message: format!("duplicate type '{}'", td.name) }); }
            match &td.kind {
                WitTypeKind::Enum(cases) | WitTypeKind::Flags(cases) => {
                    if cases.is_empty() || cases.len() > 255 { return Err(WitParseError { line: td.line, message: format!("'{}' must have 1..=255 cases", td.name) }); }
                    let mut seen = BTreeSet::new();
                    for c in cases { if !seen.insert(c) { return Err(WitParseError { line: td.line, message: format!("duplicate case '{c}'") }); } }
                }
                WitTypeKind::Record(fields) => {
                    if fields.is_empty() { return Err(WitParseError { line: td.line, message: format!("empty record '{}'", td.name) }); }
                    let mut seen = BTreeSet::new();
                    for f in fields { if !seen.insert(&f.name) { return Err(WitParseError { line: td.line, message: format!("duplicate field '{}'", f.name) }); } }
                }
                WitTypeKind::Alias(_) => {}
            }
        }
        for td in &iface.types {
            match &td.kind {
                WitTypeKind::Record(fields) => for f in fields { check_type_refs(&f.ty, &type_map, td.line)?; },
                WitTypeKind::Alias(ty) => check_type_refs(ty, &type_map, td.line)?,
                _ => {}
            }
        }
        let (mut state, mut fn_names) = (BTreeMap::new(), BTreeSet::new());
        for name in type_map.keys() { detect_value_cycle(name, &type_map, &mut state)?; }
        for func in &iface.funcs {
            if !fn_names.insert(&func.name) { return Err(WitParseError { line: func.line, message: format!("duplicate func '{}'", func.name) }); }
            let mut pseen = BTreeSet::new();
            for p in &func.params {
                if !pseen.insert(&p.name) { return Err(WitParseError { line: func.line, message: format!("duplicate param '{}'", p.name) }); }
                check_type_refs(&p.ty, &type_map, func.line)?;
            }
            if let Some(ret) = &func.result { check_type_refs(ret, &type_map, func.line)?; }
        }
    }
    for w in &doc.worlds {
        for exp in w.exports.iter().chain(w.imports.iter()) {
            if !iface_names.contains(exp) { return Err(WitParseError { line: w.line, message: format!("unknown world interface '{exp}'") }); }
        }
    }
    Ok(())
}

fn check_type_refs(ty: &WitType, known: &BTreeMap<String, &WitTypeDef>, line: usize) -> Result<(), WitParseError> {
    match ty {
        WitType::Prim(_) => Ok(()),
        WitType::List(inner) | WitType::Option(inner) => check_type_refs(inner, known, line),
        WitType::Result { ok, err } => { if let Some(o) = ok { check_type_refs(o, known, line)?; } if let Some(e) = err { check_type_refs(e, known, line)?; } Ok(()) }
        WitType::Named(n) if known.contains_key(n) => Ok(()),
        WitType::Named(n) => Err(WitParseError { line, message: format!("undefined type '{n}'") }),
    }
}

fn collect_direct_value_deps<'a>(ty: &'a WitType, out: &mut Vec<&'a str>) {
    match ty {
        WitType::Named(n) => out.push(n.as_str()),
        WitType::Option(inner) => collect_direct_value_deps(inner, out),
        WitType::Result { ok, err } => { if let Some(o) = ok { collect_direct_value_deps(o, out); } if let Some(e) = err { collect_direct_value_deps(e, out); } }
        WitType::Prim(_) | WitType::List(_) => {}
    }
}

fn detect_value_cycle<'a>(name: &'a str, known: &BTreeMap<String, &'a WitTypeDef>, state: &mut BTreeMap<&'a str, u8>) -> Result<(), WitParseError> {
    match state.get(name).copied() {
        Some(2) => return Ok(()),
        Some(1) => return Err(WitParseError { line: known.get(name).map_or(1, |t| t.line), message: format!("recursive value cycle at '{name}'") }),
        _ => {}
    }
    state.insert(name, 1);
    if let Some(td) = known.get(name) {
        let mut deps = Vec::new();
        match &td.kind {
            WitTypeKind::Record(fields) => for f in fields { collect_direct_value_deps(&f.ty, &mut deps); },
            WitTypeKind::Alias(ty) => collect_direct_value_deps(ty, &mut deps),
            _ => {}
        }
        for dep in deps { detect_value_cycle(dep, known, state)?; }
    }
    state.insert(name, 2); Ok(())
}
