//! WebAssembly Interface Types (`.wit`) parser, dual `.vuro` / C11 C-ABI header
//! codegen, and built-in VURO v1.0 syntax validator (`platform/spec/grammar.ebnf`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::{FfiWasmError, FfiWasmResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitPackage { pub namespace: String, pub name: String, pub version: Option<String> }

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WitType {
    Bool, U8, U16, U32, U64, S8, S16, S32, S64, F32, F64, Char, String,
    List(Box<WitType>),
    Option(Box<WitType>),
    Result { ok: Option<Box<WitType>>, err: Option<Box<WitType>> },
    Named(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitParam { pub name: String, pub ty: WitType }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitRecord { pub name: String, pub fields: Vec<WitParam> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitEnum { pub name: String, pub cases: Vec<String> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitTypeAlias { pub name: String, pub target: WitType }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitFunc { pub name: String, pub params: Vec<WitParam>, pub result: Option<WitType> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitWorld { pub name: String, pub imports: Vec<String>, pub exports: Vec<String> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VuroSyntaxSummary { pub module_path: String, pub struct_count: usize, pub fn_count: usize }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitInterface {
    pub name: String,
    pub records: Vec<WitRecord>,
    pub enums: Vec<WitEnum>,
    pub aliases: Vec<WitTypeAlias>,
    pub funcs: Vec<WitFunc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitDocument {
    pub package: Option<WitPackage>,
    pub interfaces: Vec<WitInterface>,
    pub worlds: Vec<WitWorld>,
}

// =========================================================================
// WIT Lexer & Recursive-Descent Parser
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String), Version(String),
    Colon, Semi, Comma, LBrace, RBrace, LParen, RParen, LAngle, RAngle, Arrow, Eq, At, Underscore, Eof,
}

#[derive(Debug, Clone)]
struct Tok { kind: TokKind, line: usize, col: usize }

struct WitLexer<'a> { bytes: &'a [u8], pos: usize, line: usize, col: usize }

impl<'a> WitLexer<'a> {
    fn new(src: &'a str) -> Self { Self { bytes: src.as_bytes(), pos: 0, line: 1, col: 1 } }
    fn peek(&self) -> Option<u8> { self.bytes.get(self.pos).copied() }
    fn peek2(&self) -> Option<u8> { self.bytes.get(self.pos + 1).copied() }
    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' { self.line += 1; self.col = 1; } else { self.col += 1; }
        Some(b)
    }

    fn skip_ws_comments(&mut self) -> FfiWasmResult<()> {
        loop {
            while self.peek().is_some_and(|b| b.is_ascii_whitespace()) { self.bump(); }
            if self.peek() == Some(b'/') && self.peek2() == Some(b'/') {
                while let Some(b) = self.bump() { if b == b'\n' { break; } }
                continue;
            }
            if self.peek() == Some(b'/') && self.peek2() == Some(b'*') {
                let (sl, sc) = (self.line, self.col);
                self.bump(); self.bump();
                let mut depth = 1usize;
                while depth > 0 {
                    match (self.peek(), self.peek2()) {
                        (Some(b'/'), Some(b'*')) => { self.bump(); self.bump(); depth += 1; }
                        (Some(b'*'), Some(b'/')) => { self.bump(); self.bump(); depth -= 1; }
                        (Some(_), _) => { self.bump(); }
                        (None, _) => return Err(FfiWasmError::WitParse { line: sl, col: sc, message: "unterminated block comment".into() }),
                    }
                }
                continue;
            }
            return Ok(());
        }
    }

    fn tokenize(mut self) -> FfiWasmResult<Vec<Tok>> {
        let mut out = Vec::new();
        loop {
            self.skip_ws_comments()?;
            let (line, col) = (self.line, self.col);
            let Some(b) = self.peek() else { out.push(Tok { kind: TokKind::Eof, line, col }); return Ok(out); };
            let kind = match b {
                b':' => { self.bump(); TokKind::Colon }
                b';' => { self.bump(); TokKind::Semi }
                b',' => { self.bump(); TokKind::Comma }
                b'{' => { self.bump(); TokKind::LBrace }
                b'}' => { self.bump(); TokKind::RBrace }
                b'(' => { self.bump(); TokKind::LParen }
                b')' => { self.bump(); TokKind::RParen }
                b'<' => { self.bump(); TokKind::LAngle }
                b'>' => { self.bump(); TokKind::RAngle }
                b'=' => { self.bump(); TokKind::Eq }
                b'-' if self.peek2() == Some(b'>') => { self.bump(); self.bump(); TokKind::Arrow }
                b'@' => {
                    self.bump();
                    out.push(Tok { kind: TokKind::At, line, col });
                    let (vl, vc, start) = (self.line, self.col, self.pos);
                    while self.peek().is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'+')) { self.bump(); }
                    out.push(Tok { kind: TokKind::Version(std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("").into()), line: vl, col: vc });
                    continue;
                }
                b'_' if !self.peek2().is_some_and(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') => { self.bump(); TokKind::Underscore }
                b'%' | b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                    if b == b'%' { self.bump(); }
                    let start = self.pos;
                    while self.peek().is_some_and(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') { self.bump(); }
                    TokKind::Ident(std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("").into())
                }
                other => return Err(FfiWasmError::WitParse { line, col, message: format!("unexpected char '{}'", other as char) }),
            };
            out.push(Tok { kind, line, col });
        }
    }
}

struct WitParser { toks: Vec<Tok>, idx: usize }

impl WitParser {
    fn cur(&self) -> &Tok { &self.toks[self.idx.min(self.toks.len() - 1)] }
    fn bump(&mut self) -> Tok { let t = self.cur().clone(); if self.idx + 1 < self.toks.len() { self.idx += 1; } t }
    fn err<T>(&self, msg: impl Into<String>) -> FfiWasmResult<T> {
        Err(FfiWasmError::WitParse { line: self.cur().line, col: self.cur().col, message: msg.into() })
    }
    fn expect(&mut self, exp: TokKind) -> FfiWasmResult<()> {
        if self.cur().kind == exp { self.bump(); Ok(()) } else { self.err(format!("expected {exp:?}, got {:?}", self.cur().kind)) }
    }
    fn expect_ident(&mut self) -> FfiWasmResult<String> {
        match &self.cur().kind { TokKind::Ident(s) => { let s = s.clone(); self.bump(); Ok(s) } o => self.err(format!("expected ident, got {o:?}")) }
    }
    fn is_kw(&self, kw: &str) -> bool { matches!(&self.cur().kind, TokKind::Ident(s) if s == kw) }

    fn parse_doc(&mut self) -> FfiWasmResult<WitDocument> {
        let (mut package, mut interfaces, mut worlds) = (None, Vec::new(), Vec::new());
        while self.cur().kind != TokKind::Eof {
            if self.is_kw("package") { package = Some(self.parse_package()?); }
            else if self.is_kw("interface") { interfaces.push(self.parse_interface()?); }
            else if self.is_kw("world") { worlds.push(self.parse_world()?); }
            else { return self.err(format!("unexpected top-level token {:?}", self.cur().kind)); }
        }
        Ok(WitDocument { package, interfaces, worlds })
    }

    fn parse_package(&mut self) -> FfiWasmResult<WitPackage> {
        self.bump();
        let namespace = self.expect_ident()?;
        self.expect(TokKind::Colon)?;
        let name = self.expect_ident()?;
        let version = if self.cur().kind == TokKind::At {
            self.bump();
            match &self.cur().kind { TokKind::Version(v) => { let v = v.clone(); self.bump(); Some(v) } _ => return self.err("expected semver") }
        } else { None };
        self.expect(TokKind::Semi)?;
        Ok(WitPackage { namespace, name, version })
    }

    fn parse_interface(&mut self) -> FfiWasmResult<WitInterface> {
        self.bump();
        let name = self.expect_ident()?;
        self.expect(TokKind::LBrace)?;
        let mut iface = WitInterface { name, records: Vec::new(), enums: Vec::new(), aliases: Vec::new(), funcs: Vec::new() };
        while self.cur().kind != TokKind::RBrace {
            if self.is_kw("record") { iface.records.push(self.parse_record()?); }
            else if self.is_kw("enum") { iface.enums.push(self.parse_enum()?); }
            else if self.is_kw("type") {
                self.bump();
                let n = self.expect_ident()?;
                self.expect(TokKind::Eq)?;
                let target = self.parse_type()?;
                self.expect(TokKind::Semi)?;
                iface.aliases.push(WitTypeAlias { name: n, target });
            } else { iface.funcs.push(self.parse_func()?); }
        }
        self.expect(TokKind::RBrace)?;
        Ok(iface)
    }

    fn parse_world(&mut self) -> FfiWasmResult<WitWorld> {
        self.bump();
        let name = self.expect_ident()?;
        self.expect(TokKind::LBrace)?;
        let (mut imports, mut exports) = (Vec::new(), Vec::new());
        while self.cur().kind != TokKind::RBrace {
            let is_imp = if self.is_kw("import") { true } else if self.is_kw("export") { false } else { return self.err("expected import/export"); };
            self.bump();
            let tgt = self.expect_ident()?;
            self.expect(TokKind::Semi)?;
            if is_imp { imports.push(tgt); } else { exports.push(tgt); }
        }
        self.expect(TokKind::RBrace)?;
        Ok(WitWorld { name, imports, exports })
    }

    fn parse_record(&mut self) -> FfiWasmResult<WitRecord> {
        self.bump();
        let name = self.expect_ident()?;
        self.expect(TokKind::LBrace)?;
        let mut fields = Vec::new();
        while self.cur().kind != TokKind::RBrace {
            let fnm = self.expect_ident()?;
            self.expect(TokKind::Colon)?;
            fields.push(WitParam { name: fnm, ty: self.parse_type()? });
            if self.cur().kind == TokKind::Comma { self.bump(); } else { break; }
        }
        self.expect(TokKind::RBrace)?;
        Ok(WitRecord { name, fields })
    }

    fn parse_enum(&mut self) -> FfiWasmResult<WitEnum> {
        self.bump();
        let name = self.expect_ident()?;
        self.expect(TokKind::LBrace)?;
        let mut cases = Vec::new();
        while self.cur().kind != TokKind::RBrace {
            cases.push(self.expect_ident()?);
            if self.cur().kind == TokKind::Comma { self.bump(); } else { break; }
        }
        self.expect(TokKind::RBrace)?;
        if cases.is_empty() { return self.err("empty WIT enum"); }
        Ok(WitEnum { name, cases })
    }

    fn parse_func(&mut self) -> FfiWasmResult<WitFunc> {
        let name = self.expect_ident()?;
        self.expect(TokKind::Colon)?;
        if !self.is_kw("func") { return self.err("expected 'func'"); }
        self.bump();
        self.expect(TokKind::LParen)?;
        let mut params = Vec::new();
        while self.cur().kind != TokKind::RParen {
            let pn = self.expect_ident()?;
            self.expect(TokKind::Colon)?;
            params.push(WitParam { name: pn, ty: self.parse_type()? });
            if self.cur().kind == TokKind::Comma { self.bump(); } else { break; }
        }
        self.expect(TokKind::RParen)?;
        let result = if self.cur().kind == TokKind::Arrow { self.bump(); Some(self.parse_type()?) } else { None };
        self.expect(TokKind::Semi)?;
        Ok(WitFunc { name, params, result })
    }

    fn parse_type(&mut self) -> FfiWasmResult<WitType> {
        let id = self.expect_ident()?;
        match id.as_str() {
            "bool" => Ok(WitType::Bool), "u8" => Ok(WitType::U8), "u16" => Ok(WitType::U16),
            "u32" => Ok(WitType::U32), "u64" => Ok(WitType::U64), "s8" => Ok(WitType::S8),
            "s16" => Ok(WitType::S16), "s32" => Ok(WitType::S32), "s64" => Ok(WitType::S64),
            "f32" => Ok(WitType::F32), "f64" => Ok(WitType::F64), "char" => Ok(WitType::Char),
            "string" => Ok(WitType::String),
            "list" => { self.expect(TokKind::LAngle)?; let t = self.parse_type()?; self.expect(TokKind::RAngle)?; Ok(WitType::List(Box::new(t))) }
            "option" => { self.expect(TokKind::LAngle)?; let t = self.parse_type()?; self.expect(TokKind::RAngle)?; Ok(WitType::Option(Box::new(t))) }
            "result" => {
                if self.cur().kind != TokKind::LAngle { return Ok(WitType::Result { ok: None, err: None }); }
                self.expect(TokKind::LAngle)?;
                let ok = if self.cur().kind == TokKind::Underscore { self.bump(); None } else { Some(Box::new(self.parse_type()?)) };
                let err = if self.cur().kind == TokKind::Comma { self.bump(); Some(Box::new(self.parse_type()?)) } else { None };
                self.expect(TokKind::RAngle)?;
                Ok(WitType::Result { ok, err })
            }
            _ => Ok(WitType::Named(id)),
        }
    }
}

pub fn parse_wit(src: &str) -> FfiWasmResult<WitDocument> {
    WitParser { toks: WitLexer::new(src).tokenize()?, idx: 0 }.parse_doc()
}

// =========================================================================
// Dual Codegen: Canonical VURO `.vuro` Extern Stubs + Strict C11 ABI Header
// =========================================================================

pub fn to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, ch) in s.chars().enumerate() {
        if ch == '-' || ch == ' ' { out.push('_'); }
        else if ch.is_ascii_uppercase() { if i > 0 && !out.ends_with('_') { out.push('_'); } out.push(ch.to_ascii_lowercase()); }
        else { out.push(ch); }
    }
    if matches!(out.as_str(), "module"|"import"|"struct"|"fn"|"inout"|"effect"|"pure"|"io"|"async"|"pre"|"post"|"let"|"mut"|"if"|"else"|"while"|"for"|"in"|"match"|"some"|"none"|"return"|"true"|"false"|"str"|"void"|"bool") {
        format!("v_{out}")
    } else { out }
}

pub fn to_pascal(s: &str) -> String {
    let (mut out, mut up) = (String::with_capacity(s.len()), true);
    for ch in s.chars() {
        if ch == '-' || ch == '_' || ch == ' ' { up = true; }
        else if up { out.push(ch.to_ascii_uppercase()); up = false; }
        else { out.push(ch); }
    }
    out
}

fn type_mangle(ty: &WitType) -> String {
    match ty {
        WitType::Bool => "bool".into(), WitType::U8 => "u8".into(), WitType::U16 => "u16".into(),
        WitType::U32 => "u32".into(), WitType::U64 => "u64".into(), WitType::S8 => "s8".into(),
        WitType::S16 => "s16".into(), WitType::S32 => "s32".into(), WitType::S64 => "s64".into(),
        WitType::F32 => "f32".into(), WitType::F64 => "f64".into(), WitType::Char => "char".into(),
        WitType::String => "string".into(),
        WitType::List(t) => format!("list_{}", type_mangle(t)),
        WitType::Option(t) => format!("opt_{}", type_mangle(t)),
        WitType::Result { ok, err } => format!("res_{}_{}", ok.as_deref().map_or_else(|| "unit".into(), type_mangle), err.as_deref().map_or_else(|| "unit".into(), type_mangle)),
        WitType::Named(n) => to_snake(n),
    }
}

fn vuro_type(ty: &WitType) -> String {
    match ty {
        WitType::Bool => "bool".into(),
        WitType::U8 | WitType::U16 | WitType::U32 | WitType::Char => "u32".into(),
        WitType::U64 => "u64".into(),
        WitType::S8 | WitType::S16 | WitType::S32 => "i32".into(),
        WitType::S64 => "i64".into(),
        WitType::F32 => "f32".into(), WitType::F64 => "f64".into(), WitType::String => "str".into(),
        WitType::List(t) => format!("Slice<{}>", vuro_type(t)),
        WitType::Option(t) => format!("Option<{}>", vuro_type(t)),
        WitType::Result { ok, err } => format!("Result_{}_{}", to_pascal(&ok.as_deref().map_or_else(|| "unit".into(), type_mangle)), to_pascal(&err.as_deref().map_or_else(|| "unit".into(), type_mangle))),
        WitType::Named(n) => to_pascal(n),
    }
}

fn c_type(ty: &WitType, pfx: &str) -> String {
    match ty {
        WitType::Bool => "bool".into(), WitType::U8 => "uint8_t".into(), WitType::U16 => "uint16_t".into(),
        WitType::U32 | WitType::Char => "uint32_t".into(), WitType::U64 => "uint64_t".into(),
        WitType::S8 => "int8_t".into(), WitType::S16 => "int16_t".into(), WitType::S32 => "int32_t".into(),
        WitType::S64 => "int64_t".into(), WitType::F32 => "float".into(), WitType::F64 => "double".into(),
        WitType::String => "VuroWitString".into(),
        WitType::List(t) => format!("{pfx}_list_{}", type_mangle(t)),
        WitType::Option(t) => format!("{pfx}_opt_{}", type_mangle(t)),
        WitType::Result { ok, err } => format!("{pfx}_res_{}_{}", ok.as_deref().map_or_else(|| "unit".into(), type_mangle), err.as_deref().map_or_else(|| "unit".into(), type_mangle)),
        WitType::Named(n) => format!("{pfx}_{}", to_snake(n)),
    }
}

fn collect_compounds(ty: &WitType, res: &mut BTreeSet<(Option<WitType>, Option<WitType>)>, lists: &mut BTreeSet<WitType>, opts: &mut BTreeSet<WitType>) {
    match ty {
        WitType::List(t) => { collect_compounds(t, res, lists, opts); lists.insert((**t).clone()); }
        WitType::Option(t) => { collect_compounds(t, res, lists, opts); opts.insert((**t).clone()); }
        WitType::Result { ok, err } => {
            if let Some(o) = ok { collect_compounds(o, res, lists, opts); }
            if let Some(e) = err { collect_compounds(e, res, lists, opts); }
            res.insert((ok.as_deref().cloned(), err.as_deref().cloned()));
        }
        _ => {}
    }
}

fn scan_compounds(doc: &WitDocument) -> (BTreeSet<(Option<WitType>, Option<WitType>)>, BTreeSet<WitType>, BTreeSet<WitType>) {
    let (mut r, mut l, mut o) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for iface in &doc.interfaces {
        for rec in &iface.records { for f in &rec.fields { collect_compounds(&f.ty, &mut r, &mut l, &mut o); } }
        for al in &iface.aliases { collect_compounds(&al.target, &mut r, &mut l, &mut o); }
        for f in &iface.funcs {
            for p in &f.params { collect_compounds(&p.ty, &mut r, &mut l, &mut o); }
            if let Some(ret) = &f.result { collect_compounds(ret, &mut r, &mut l, &mut o); }
        }
    }
    (r, l, o)
}

pub fn emit_vuro_stubs(doc: &WitDocument) -> String {
    let mut out = String::new();
    let (mod_path, pkg_pfx) = match &doc.package {
        Some(p) => (format!("wit::{}::{}", to_snake(&p.namespace), to_snake(&p.name)), format!("{}_{}", to_snake(&p.namespace), to_snake(&p.name))),
        None => ("wit::component".into(), "vuro_wit".into()),
    };
    let _ = writeln!(out, "// Auto-generated canonical VURO v1.0 WIT extern stubs\nmodule {mod_path};\n");
    let (results, _, _) = scan_compounds(doc);

    for iface in &doc.interfaces {
        for e in &iface.enums {
            let en = to_pascal(&e.name);
            let _ = writeln!(out, "struct {en} {{\n    tag: u32,\n}}\n");
            for (idx, c) in e.cases.iter().enumerate() {
                let _ = writeln!(out, "fn {}_{}() -> {en} effect(pure) {{\n    return {en} {{ tag: {idx}u32 }};\n}}\n", to_snake(&e.name), to_snake(c));
            }
        }
        for r in &iface.records {
            let _ = writeln!(out, "struct {} {{", to_pascal(&r.name));
            for f in &r.fields { let _ = writeln!(out, "    {}: {},", to_snake(&f.name), vuro_type(&f.ty)); }
            let _ = writeln!(out, "}}\n");
        }
    }
    for (ok, err) in &results {
        let sname = vuro_type(&WitType::Result { ok: ok.clone().map(Box::new), err: err.clone().map(Box::new) });
        let ok_t = ok.as_ref().map_or_else(|| "u32".into(), vuro_type);
        let err_t = err.as_ref().map_or_else(|| "u32".into(), vuro_type);
        let _ = writeln!(out, "struct {sname} {{\n    is_err: bool,\n    ok_val: {ok_t},\n    err_val: {err_t},\n}}\n");
    }
    for iface in &doc.interfaces {
        let ip = to_snake(&iface.name);
        for f in &iface.funcs {
            let fn_name = format!("{ip}_{}", to_snake(&f.name));
            let c_sym = format!("{pkg_pfx}_{fn_name}");
            let params: Vec<String> = f.params.iter().map(|p| format!("{}: {}", to_snake(&p.name), vuro_type(&p.ty))).collect();
            let args: Vec<String> = f.params.iter().map(|p| to_snake(&p.name)).collect();
            let ret = f.result.as_ref().map_or_else(|| "void".into(), vuro_type);
            let _ = writeln!(out, "// @vuro.extern(abi = \"c-abi\", interface = \"{}\", symbol = \"{c_sym}\")", iface.name);
            let _ = writeln!(out, "fn {fn_name}({}) -> {ret} effect(io) {{", params.join(", "));
            if ret == "void" { let _ = writeln!(out, "    __vuro_extern_{c_sym}({});\n    return;\n}}\n", args.join(", ")); }
            else { let _ = writeln!(out, "    return __vuro_extern_{c_sym}({});\n}}\n", args.join(", ")); }
        }
    }
    out
}

pub fn emit_c_abi_header(doc: &WitDocument) -> String {
    let pfx = match &doc.package {
        Some(p) => format!("{}_{}", to_snake(&p.namespace), to_snake(&p.name)),
        None => "vuro_wit".into(),
    };
    let guard = format!("VURO_WIT_{}_H", pfx.to_ascii_uppercase());
    let mut out = format!(
        "/* Auto-generated VURO Wasm Component Model C-ABI glue header */\n\
         #ifndef {guard}\n#define {guard}\n#include <stdbool.h>\n#include <stddef.h>\n#include <stdint.h>\n\
         #ifdef __cplusplus\nextern \"C\" {{\n#endif\n\
         #ifndef VURO_WIT_STRING_DEFINED\n#define VURO_WIT_STRING_DEFINED\n\
         typedef struct VuroWitString {{ const uint8_t *ptr; uint32_t len; }} VuroWitString;\n#endif\n\n"
    );
    let (results, lists, options) = scan_compounds(doc);

    for iface in &doc.interfaces {
        for e in &iface.enums {
            let cn = format!("{pfx}_{}", to_snake(&e.name));
            let _ = writeln!(out, "typedef uint32_t {cn};");
            for (i, c) in e.cases.iter().enumerate() {
                let _ = writeln!(out, "#define {}_{} ((uint32_t){i}u)", cn.to_ascii_uppercase(), to_snake(c).to_ascii_uppercase());
            }
        }
        for r in &iface.records {
            let cn = format!("{pfx}_{}", to_snake(&r.name));
            let _ = writeln!(out, "typedef struct {cn} {cn};");
        }
    }
    for inner in &lists {
        let ln = format!("{pfx}_list_{}", type_mangle(inner));
        let _ = writeln!(out, "typedef struct {ln} {{ const {} *ptr; uint32_t len; }} {ln};", c_type(inner, &pfx));
    }
    let mut deferred_opts = Vec::new();
    for inner in &options {
        if matches!(inner, WitType::Named(_)) { deferred_opts.push(inner); }
        else {
            let on = format!("{pfx}_opt_{}", type_mangle(inner));
            let _ = writeln!(out, "typedef struct {on} {{ uint8_t is_some; {} val; }} {on};", c_type(inner, &pfx));
        }
    }
    for iface in &doc.interfaces {
        for r in &iface.records {
            let _ = writeln!(out, "struct {pfx}_{} {{", to_snake(&r.name));
            for f in &r.fields { let _ = writeln!(out, "    {} {};", c_type(&f.ty, &pfx), to_snake(&f.name)); }
            let _ = writeln!(out, "}};");
        }
        for a in &iface.aliases { let _ = writeln!(out, "typedef {} {pfx}_{};", c_type(&a.target, &pfx), to_snake(&a.name)); }
    }
    for inner in deferred_opts {
        let on = format!("{pfx}_opt_{}", type_mangle(inner));
        let _ = writeln!(out, "typedef struct {on} {{ uint8_t is_some; {} val; }} {on};", c_type(inner, &pfx));
    }
    for (ok, err) in &results {
        let rn = c_type(&WitType::Result { ok: ok.clone().map(Box::new), err: err.clone().map(Box::new) }, &pfx);
        let _ = writeln!(out, "typedef struct {rn} {{ uint8_t is_err;");
        if let Some(o) = ok { let _ = writeln!(out, "    {} ok_val;", c_type(o, &pfx)); }
        if let Some(e) = err { let _ = writeln!(out, "    {} err_val;", c_type(e, &pfx)); }
        let _ = writeln!(out, "}} {rn};");
    }
    for iface in &doc.interfaces {
        let ip = to_snake(&iface.name);
        for f in &iface.funcs {
            let sym = format!("{pfx}_{ip}_{}", to_snake(&f.name));
            let ret = f.result.as_ref().map_or_else(|| "void".into(), |t| c_type(t, &pfx));
            let params = if f.params.is_empty() { "void".into() }
                else { f.params.iter().map(|p| format!("{} {}", c_type(&p.ty, &pfx), to_snake(&p.name))).collect::<Vec<_>>().join(", ") };
            let _ = writeln!(out, "{ret} {sym}({params});");
        }
    }
    let _ = writeln!(out, "#ifdef __cplusplus\n}}\n#endif\n#endif /* {guard} */");
    out
}

// =========================================================================
// Canonical VURO v1.0 Syntax Validator (mirrors platform/spec/grammar.ebnf)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum VTok { Ident(String), Lit, ColonColon, Arrow, Colon, Semi, Comma, LBrace, RBrace, LParen, RParen, LAngle, RAngle, Eof }

fn lex_vuro(src: &str) -> FfiWasmResult<Vec<(VTok, usize)>> {
    let (b, mut i, mut line, mut toks) = (src.as_bytes(), 0usize, 1usize, Vec::new());
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\n' => { line += 1; i += 1; }
            b'/' if b.get(i + 1) == Some(&b'/') => while i < b.len() && b[i] != b'\n' { i += 1; },
            b':' if b.get(i + 1) == Some(&b':') => { toks.push((VTok::ColonColon, line)); i += 2; }
            b'-' if b.get(i + 1) == Some(&b'>') => { toks.push((VTok::Arrow, line)); i += 2; }
            b':' => { toks.push((VTok::Colon, line)); i += 1; }
            b';' => { toks.push((VTok::Semi, line)); i += 1; }
            b',' => { toks.push((VTok::Comma, line)); i += 1; }
            b'{' => { toks.push((VTok::LBrace, line)); i += 1; }
            b'}' => { toks.push((VTok::RBrace, line)); i += 1; }
            b'(' => { toks.push((VTok::LParen, line)); i += 1; }
            b')' => { toks.push((VTok::RParen, line)); i += 1; }
            b'<' => { toks.push((VTok::LAngle, line)); i += 1; }
            b'>' => { toks.push((VTok::RAngle, line)); i += 1; }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' { i += if b[i] == b'\\' { 2 } else { 1 }; }
                if i >= b.len() { return Err(FfiWasmError::WitParse { line, col: 1, message: "unterminated VURO string".into() }); }
                i += 1; toks.push((VTok::Lit, line));
            }
            b'0'..=b'9' => {
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') { i += 1; }
                toks.push((VTok::Lit, line));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let s = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
                toks.push((VTok::Ident(std::str::from_utf8(&b[s..i]).unwrap_or("").into()), line));
            }
            o => return Err(FfiWasmError::WitParse { line, col: 1, message: format!("illegal VURO token '{}'", o as char) }),
        }
    }
    toks.push((VTok::Eof, line));
    Ok(toks)
}

struct VuroCheck { toks: Vec<(VTok, usize)>, pos: usize }

impl VuroCheck {
    fn cur(&self) -> &VTok { &self.toks[self.pos.min(self.toks.len() - 1)].0 }
    fn err<T>(&self, msg: &str) -> FfiWasmResult<T> {
        Err(FfiWasmError::WitParse { line: self.toks[self.pos.min(self.toks.len() - 1)].1, col: 1, message: msg.into() })
    }
    fn eat(&mut self, t: VTok) -> FfiWasmResult<()> { if *self.cur() == t { self.pos += 1; Ok(()) } else { self.err("unexpected token") } }
    fn eat_kw(&mut self, kw: &str) -> FfiWasmResult<()> {
        if matches!(self.cur(), VTok::Ident(s) if s == kw) { self.pos += 1; Ok(()) } else { self.err(kw) }
    }
    fn eat_ident(&mut self) -> FfiWasmResult<String> {
        match self.cur().clone() { VTok::Ident(s) => { self.pos += 1; Ok(s) } _ => self.err("expected ident") }
    }
    fn parse_path(&mut self) -> FfiWasmResult<String> {
        let mut s = self.eat_ident()?;
        while *self.cur() == VTok::ColonColon { self.pos += 1; s.push_str("::"); s.push_str(&self.eat_ident()?); }
        Ok(s)
    }
    fn parse_ty(&mut self) -> FfiWasmResult<()> {
        let name = self.parse_path()?;
        if matches!(name.as_str(), "Table" | "Pool" | "Handle" | "Slice" | "Option") {
            self.eat(VTok::LAngle)?; self.parse_ty()?; self.eat(VTok::RAngle)?;
        }
        Ok(())
    }
    fn parse_expr(&mut self) -> FfiWasmResult<()> {
        match self.cur() {
            VTok::Lit => { self.pos += 1; Ok(()) }
            VTok::Ident(_) => {
                self.parse_path()?;
                if *self.cur() == VTok::LParen {
                    self.pos += 1;
                    while *self.cur() != VTok::RParen { self.parse_expr()?; if *self.cur() == VTok::Comma { self.pos += 1; } else { break; } }
                    self.eat(VTok::RParen)?;
                } else if *self.cur() == VTok::LBrace {
                    self.pos += 1;
                    while *self.cur() != VTok::RBrace {
                        self.eat_ident()?; self.eat(VTok::Colon)?; self.parse_expr()?;
                        if *self.cur() == VTok::Comma { self.pos += 1; } else { break; }
                    }
                    self.eat(VTok::RBrace)?;
                }
                Ok(())
            }
            _ => self.err("expected VURO expr"),
        }
    }
}

pub fn validate_vuro_syntax(src: &str) -> FfiWasmResult<VuroSyntaxSummary> {
    let mut p = VuroCheck { toks: lex_vuro(src)?, pos: 0 };
    p.eat_kw("module")?;
    let module_path = p.parse_path()?;
    p.eat(VTok::Semi)?;
    let (mut struct_count, mut fn_count) = (0, 0);
    while *p.cur() != VTok::Eof {
        match p.cur().clone() {
            VTok::Ident(k) if k == "struct" => {
                p.pos += 1; p.eat_ident()?; p.eat(VTok::LBrace)?;
                while *p.cur() != VTok::RBrace {
                    p.eat_ident()?; p.eat(VTok::Colon)?; p.parse_ty()?;
                    if *p.cur() == VTok::Comma { p.pos += 1; } else { break; }
                }
                p.eat(VTok::RBrace)?; struct_count += 1;
            }
            VTok::Ident(k) if k == "fn" => {
                p.pos += 1; p.eat_ident()?; p.eat(VTok::LParen)?;
                while *p.cur() != VTok::RParen {
                    p.eat_ident()?; p.eat(VTok::Colon)?;
                    if matches!(p.cur(), VTok::Ident(kw) if kw == "inout") { p.pos += 1; }
                    p.parse_ty()?;
                    if *p.cur() == VTok::Comma { p.pos += 1; } else { break; }
                }
                p.eat(VTok::RParen)?; p.eat(VTok::Arrow)?; p.parse_ty()?;
                p.eat_kw("effect")?; p.eat(VTok::LParen)?;
                let eff = p.eat_ident()?;
                if !matches!(eff.as_str(), "pure" | "io" | "async") { return p.err("invalid effect"); }
                p.eat(VTok::RParen)?; p.eat(VTok::LBrace)?;
                while *p.cur() != VTok::RBrace {
                    if matches!(p.cur(), VTok::Ident(kw) if kw == "return") {
                        p.pos += 1; if *p.cur() != VTok::Semi { p.parse_expr()?; } p.eat(VTok::Semi)?;
                    } else { p.parse_expr()?; p.eat(VTok::Semi)?; }
                }
                p.eat(VTok::RBrace)?; fn_count += 1;
            }
            _ => return p.err("expected top-level struct or fn"),
        }
    }
    Ok(VuroSyntaxSummary { module_path, struct_count, fn_count })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wit_parse_and_dual_codegen() {
        let doc = parse_wit(r#"
            package vuro:compute@1.0.0;
            interface kernels {
                enum status { ok, overflow, bad-input }
                record vec2 { x: f64, y: f64 }
                dot: func(a: list<f64>, b: list<f64>) -> result<f64, status>;
                label: func(v: option<vec2>, tag: string) -> string;
            }
        "#).unwrap();
        let vx = emit_vuro_stubs(&doc);
        let s = validate_vuro_syntax(&vx).unwrap();
        assert_eq!((s.module_path.as_str(), s.struct_count, s.fn_count), ("wit::vuro::compute", 3, 5));
        let hdr = emit_c_abi_header(&doc);
        assert!(hdr.contains("vuro_compute_kernels_dot") && hdr.contains("VuroWitString"));
    }
}
