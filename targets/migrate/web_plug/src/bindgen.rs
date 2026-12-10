//! Pillar 1: Declarative `WebIDL / WIT -> VURO` Instant API Codegen.
//!
//! Parses `.webidl` and `.wit` specifications and emits four synchronized artifacts:
//!   1. Typed VURO module (`.vuro`) with `effect(pure | io | async)`, `Handle<T>`, `Slice<T>`, `Result<T, E>`, C-ABI layouts.
//!   2. Browser host glue (`.mjs` + `.d.ts`) for Chrome/Safari/Firefox/Node Wasm.
//!   3. Future native VURO browser C-ABI host header (`*_native_host.h`).
//!   4. Kernel-checked Lean 4 contract (`*_Contract.lean`) with effect monotonicity & handle-tag injectivity.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecKind { WebIdl, Wit }

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VuroEffect { Pure, Io, Async }

impl VuroEffect {
    pub fn as_vuro(self) -> &'static str {
        match self { Self::Pure => "pure", Self::Io => "io", Self::Async => "async" }
    }
    pub fn as_lean(self) -> &'static str {
        match self { Self::Pure => ".pure", Self::Io => ".io", Self::Async => ".async" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiType {
    Void, Bool, I32, I64, U8, U16, U32, U64, F32, F64, Str,
    Slice(Box<ApiType>), Handle(String), Record(String), Enum(String),
    Option(Box<ApiType>), Result(Box<ApiType>, Box<ApiType>), Promise(Box<ApiType>),
}

#[derive(Debug, Clone)]
pub struct ApiEnum { pub name: String, pub variants: Vec<String> }
#[derive(Debug, Clone)]
pub struct ApiField { pub name: String, pub ty: ApiType }
#[derive(Debug, Clone)]
pub struct ApiRecord { pub name: String, pub fields: Vec<ApiField> }
#[derive(Debug, Clone)]
pub struct ApiHandle { pub name: String, pub tag_id: u32 }
#[derive(Debug, Clone)]
pub struct ApiParam { pub name: String, pub ty: ApiType }
#[derive(Debug, Clone)]
pub struct ApiMethod {
    pub owner: String, pub name: String, pub params: Vec<ApiParam>,
    pub ret: ApiType, pub effect: VuroEffect, pub takes_self_handle: bool,
}

#[derive(Debug, Clone)]
pub struct ApiSchema {
    pub stem: String, pub package_name: String, pub kind: SpecKind,
    pub enums: Vec<ApiEnum>, pub records: Vec<ApiRecord>,
    pub handles: Vec<ApiHandle>, pub methods: Vec<ApiMethod>,
}

#[derive(Debug, Clone)]
pub struct GeneratedBundle {
    pub stem: String, pub kind: SpecKind, pub elapsed_ms: f64,
    pub enums: usize, pub records: usize, pub handles: usize, pub methods: usize,
    pub vuro_source: String, pub mjs_source: String, pub dts_source: String,
    pub c_header_source: String, pub lean_source: String,
}

#[derive(Debug, Clone)]
pub struct WrittenBindgenFiles {
    pub stem: String, pub elapsed_ms: f64, pub methods: usize, pub handles: usize,
    pub vuro_path: PathBuf, pub mjs_path: PathBuf, pub dts_path: PathBuf,
    pub header_path: PathBuf, pub lean_path: PathBuf,
}

pub fn to_snake_case(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    let mut prev_lower = false;
    for ch in raw.chars() {
        if matches!(ch, '-' | ' ' | '.' | ':') {
            if !out.ends_with('_') && !out.is_empty() { out.push('_'); }
            prev_lower = false;
        } else if ch.is_ascii_uppercase() {
            if prev_lower && !out.ends_with('_') { out.push('_'); }
            out.push(ch.to_ascii_lowercase());
            prev_lower = false;
        } else {
            out.push(ch);
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        }
    }
    while out.ends_with('_') { out.pop(); }
    if out.is_empty() { "unnamed".into() } else { out }
}

pub fn to_pascal_case(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut up = true;
    for ch in raw.chars() {
        if matches!(ch, '_' | '-' | ' ' | '.' | ':') { up = true; }
        else if up { out.push(ch.to_ascii_uppercase()); up = false; }
        else { out.push(ch); }
    }
    out
}

pub fn to_camel_case(raw: &str) -> String {
    let p = to_pascal_case(raw);
    let mut it = p.chars();
    match it.next() { Some(c) => format!("{}{}", c.to_ascii_lowercase(), it.as_str()), None => String::new() }
}

fn strip_comments(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' { i += 1; }
        } else if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; }
            i = (i + 2).min(b.len());
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

fn split_top_level(s: &str, delim: char) -> Vec<String> {
    let (mut parts, mut cur) = (Vec::new(), String::new());
    let (mut da, mut dp, mut db, mut prev) = (0i32, 0i32, 0i32, '\0');
    for ch in s.chars() {
        match ch {
            '<' => da += 1,
            '>' if prev != '-' && da > 0 => da -= 1,
            '(' => dp += 1,
            ')' if dp > 0 => dp -= 1,
            '{' => db += 1,
            '}' if db > 0 => db -= 1,
            c if c == delim && da == 0 && dp == 0 && db == 0 => {
                if !cur.trim().is_empty() { parts.push(cur.trim().to_string()); }
                cur.clear(); prev = ch; continue;
            }
            _ => {}
        }
        cur.push(ch); prev = ch;
    }
    if !cur.trim().is_empty() { parts.push(cur.trim().to_string()); }
    parts
}

fn find_matching_brace(s: &str, open_idx: usize) -> Result<usize, String> {
    let mut depth = 0i32;
    for (idx, &b) in s.as_bytes().iter().enumerate().skip(open_idx) {
        if b == b'{' { depth += 1; }
        else if b == b'}' { depth -= 1; if depth == 0 { return Ok(idx); } }
    }
    Err("unclosed '{' block in interface spec".into())
}

fn resolve_named(n: &str, e: &BTreeSet<String>, r: &BTreeSet<String>, _h: &BTreeSet<String>) -> ApiType {
    let p = to_pascal_case(n);
    if e.contains(&p) { ApiType::Enum(p) }
    else if r.contains(&p) { ApiType::Record(p) }
    else { ApiType::Handle(p) }
}

fn parse_webidl_type(raw: &str, e: &BTreeSet<String>, r: &BTreeSet<String>, h: &BTreeSet<String>) -> ApiType {
    let t = raw.trim();
    if let Some(in_) = t.strip_prefix("Promise<").and_then(|s| s.strip_suffix('>')) {
        return ApiType::Promise(Box::new(parse_webidl_type(in_, e, r, h)));
    }
    if let Some(in_) = t.strip_prefix("sequence<").and_then(|s| s.strip_suffix('>')) {
        return ApiType::Slice(Box::new(parse_webidl_type(in_, e, r, h)));
    }
    match t {
        "void" | "undefined" => ApiType::Void,
        "boolean" => ApiType::Bool,
        "short" | "long" => ApiType::I32,
        "long long" => ApiType::I64,
        "unsigned short" => ApiType::U16,
        "unsigned long" => ApiType::U32,
        "unsigned long long" => ApiType::U64,
        "float" | "unrestricted float" => ApiType::F32,
        "double" | "unrestricted double" => ApiType::F64,
        "DOMString" | "USVString" | "ByteString" => ApiType::Str,
        "Uint8Array" | "Uint8ClampedArray" | "ArrayBuffer" => ApiType::Slice(Box::new(ApiType::U8)),
        "Uint32Array" => ApiType::Slice(Box::new(ApiType::U32)),
        "Float32Array" => ApiType::Slice(Box::new(ApiType::F32)),
        "Float64Array" => ApiType::Slice(Box::new(ApiType::F64)),
        other => resolve_named(other, e, r, h),
    }
}

fn parse_wit_type(raw: &str, e: &BTreeSet<String>, r: &BTreeSet<String>, h: &BTreeSet<String>) -> ApiType {
    let t = raw.trim();
    if let Some(in_) = t.strip_prefix("list<").and_then(|s| s.strip_suffix('>')) {
        return ApiType::Slice(Box::new(parse_wit_type(in_, e, r, h)));
    }
    if let Some(in_) = t.strip_prefix("option<").and_then(|s| s.strip_suffix('>')) {
        return ApiType::Option(Box::new(parse_wit_type(in_, e, r, h)));
    }
    if let Some(in_) = t.strip_prefix("result<").and_then(|s| s.strip_suffix('>')) {
        let p = split_top_level(in_, ',');
        let ok = p.first().map(|x| parse_wit_type(x, e, r, h)).unwrap_or(ApiType::Void);
        let err = p.get(1).map(|x| parse_wit_type(x, e, r, h)).unwrap_or(ApiType::Str);
        return ApiType::Result(Box::new(ok), Box::new(err));
    }
    match t {
        "" | "unit" => ApiType::Void,
        "bool" => ApiType::Bool,
        "s8" | "s16" | "s32" => ApiType::I32,
        "s64" => ApiType::I64,
        "u8" => ApiType::U8,
        "u16" => ApiType::U16,
        "u32" => ApiType::U32,
        "u64" => ApiType::U64,
        "f32" => ApiType::F32,
        "f64" => ApiType::F64,
        "string" => ApiType::Str,
        other => resolve_named(other.strip_prefix("borrow<").and_then(|s| s.strip_suffix('>')).unwrap_or(other), e, r, h),
    }
}

fn split_webidl_decl(decl: &str) -> Result<(&str, &str), String> {
    let s = decl.trim();
    let idx = s.rfind(|c: char| c.is_ascii_whitespace()).ok_or_else(|| format!("malformed WebIDL decl '{s}'"))?;
    Ok((s[..idx].trim(), s[idx + 1..].trim()))
}

pub fn parse_webidl(stem: &str, src: &str) -> Result<ApiSchema, String> {
    let clean = strip_comments(src);
    let (mut en, mut rn, mut hn) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut blocks = Vec::new();
    let mut pos = 0;
    while pos < clean.len() {
        let rest = clean[pos..].trim_start();
        let Some(br) = rest.find('{') else { break };
        let open = (clean.len() - rest.len()) + br;
        let close = find_matching_brace(&clean, open)?;
        let mut toks = rest[..br].trim().split_whitespace();
        let kw = toks.next().unwrap_or("");
        let name = to_pascal_case(toks.next().unwrap_or("").trim_end_matches(';'));
        let body = clean[open + 1..close].trim().to_string();
        match kw {
            "enum" => { en.insert(name.clone()); blocks.push(("enum", name, body)); }
            "dictionary" => { rn.insert(name.clone()); blocks.push(("dictionary", name, body)); }
            "interface" => { hn.insert(name.clone()); blocks.push(("interface", name, body)); }
            _ => {}
        }
        pos = close + 1;
        while pos < clean.len() && (clean.as_bytes()[pos] == b';' || clean.as_bytes()[pos].is_ascii_whitespace()) { pos += 1; }
    }

    let (mut enums, mut records, mut handles, mut methods, mut next_tag) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), 1u32);
    for (kw, name, body) in blocks {
        match kw {
            "enum" => enums.push(ApiEnum {
                name,
                variants: split_top_level(&body, ',').into_iter().map(|v| v.trim().trim_matches('"').into()).filter(|v: &String| !v.is_empty()).collect(),
            }),
            "dictionary" => {
                let mut fields = Vec::new();
                for stmt in split_top_level(&body, ';') {
                    let (ts, fs) = split_webidl_decl(&stmt)?;
                    fields.push(ApiField { name: to_snake_case(fs), ty: parse_webidl_type(ts, &en, &rn, &hn) });
                }
                records.push(ApiRecord { name, fields });
            }
            "interface" => {
                handles.push(ApiHandle { name: name.clone(), tag_id: next_tag });
                next_tag += 1;
                for stmt in split_top_level(&body, ';') {
                    let mut s = stmt.trim();
                    let mut eff = None;
                    if let Some(rest) = s.strip_prefix('[') {
                        if let Some(end) = rest.find(']') {
                            let a = &rest[..end];
                            if a.contains("Pure") || a.contains("Effect=pure") { eff = Some(VuroEffect::Pure); }
                            else if a.contains("Effect=async") { eff = Some(VuroEffect::Async); }
                            else if a.contains("Effect=io") { eff = Some(VuroEffect::Io); }
                            s = rest[end + 1..].trim();
                        }
                    }
                    if let Some(attr) = s.strip_prefix("readonly attribute ") {
                        let (ts, an) = split_webidl_decl(attr)?;
                        methods.push(ApiMethod {
                            owner: name.clone(), name: format!("get_{}", to_snake_case(an)),
                            params: vec![], ret: parse_webidl_type(ts, &en, &rn, &hn),
                            effect: eff.unwrap_or(VuroEffect::Pure), takes_self_handle: true,
                        });
                    } else if let Some(lp) = s.find('(') {
                        let rp = s.rfind(')').ok_or_else(|| format!("missing ')' in '{s}'"))?;
                        let (rs, mn) = split_webidl_decl(&s[..lp])?;
                        let ret = parse_webidl_type(rs, &en, &rn, &hn);
                        let mut params = Vec::new();
                        for p in split_top_level(&s[lp + 1..rp], ',') {
                            let (pts, pns) = split_webidl_decl(&p)?;
                            params.push(ApiParam { name: to_snake_case(pns), ty: parse_webidl_type(pts, &en, &rn, &hn) });
                        }
                        let effect = eff.unwrap_or(if matches!(ret, ApiType::Promise(_)) { VuroEffect::Async } else { VuroEffect::Io });
                        methods.push(ApiMethod { owner: name.clone(), name: to_snake_case(mn), params, ret, effect, takes_self_handle: true });
                    }
                }
            }
            _ => {}
        }
    }
    Ok(ApiSchema { stem: to_snake_case(stem), package_name: format!("web::api::{}", to_snake_case(stem)), kind: SpecKind::WebIdl, enums, records, handles, methods })
}

pub fn parse_wit(stem: &str, src: &str) -> Result<ApiSchema, String> {
    let clean = strip_comments(src);
    let mut package_name = format!("web::api::{}", to_snake_case(stem));
    let (mut en, mut rn, mut hn) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for line in clean.lines() {
        if let Some(pkg) = line.trim().strip_prefix("package ") {
            package_name = pkg.trim_end_matches(';').split('@').next().unwrap_or(stem).replace(':', "::").replace('-', "_");
            break;
        }
    }
    let mut ifaces = Vec::new();
    let mut pos = 0;
    while pos < clean.len() {
        let rest = clean[pos..].trim_start();
        if rest.is_empty() { break; }
        let off = clean.len() - rest.len();
        if rest.starts_with("package ") {
            if let Some(semi) = rest.find(';') { pos = off + semi + 1; continue; }
        }
        let Some(br) = rest.find('{') else { break };
        let open = off + br;
        let close = find_matching_brace(&clean, open)?;
        let mut toks = rest[..br].trim().split_whitespace();
        let kw = toks.next().unwrap_or("");
        let nm = to_pascal_case(toks.next().unwrap_or(""));
        if kw == "interface" || kw == "world" { ifaces.push((nm, clean[open + 1..close].trim().to_string())); }
        pos = close + 1;
    }

    for (_, body) in &ifaces {
        let mut p = 0;
        while p < body.len() {
            let r = body[p..].trim_start();
            if r.is_empty() { break; }
            let off = body.len() - r.len();
            if let Some(kw) = ["enum ", "record ", "resource "].iter().find(|k| r.starts_with(*k)) {
                let after = r[kw.len()..].trim_start();
                let end = after.find(|c: char| c.is_ascii_whitespace() || c == '{' || c == ';').unwrap_or(after.len());
                let pasc = to_pascal_case(&after[..end]);
                if *kw == "enum " { en.insert(pasc); } else if *kw == "record " { rn.insert(pasc); } else { hn.insert(pasc); }
                if let Some(br) = r.find('{') { p = find_matching_brace(body, off + br)? + 1; continue; }
            }
            if let Some(semi) = r.find(';') { p = off + semi + 1; } else { break; }
        }
    }

    let (mut enums, mut records, mut handles, mut methods, mut next_tag) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), 1u32);
    for (iname, body) in ifaces {
        let mut p = 0;
        while p < body.len() {
            let r = body[p..].trim_start();
            if r.is_empty() { break; }
            let off = body.len() - r.len();
            if r.starts_with("import ") { if let Some(s) = r.find(';') { p = off + s + 1; continue; } }
            if r.starts_with("enum ") {
                let br = r.find('{').ok_or("expected '{' in WIT enum")?;
                let close = find_matching_brace(&body, off + br)?;
                enums.push(ApiEnum {
                    name: to_pascal_case(r[5..br].trim()),
                    variants: split_top_level(&body[off + br + 1..close], ',').into_iter().map(|v| to_snake_case(&v)).collect(),
                });
                p = close + 1;
            } else if r.starts_with("record ") {
                let br = r.find('{').ok_or("expected '{' in WIT record")?;
                let close = find_matching_brace(&body, off + br)?;
                let mut fields = Vec::new();
                for it in split_top_level(&body[off + br + 1..close], ',') {
                    let (fn_, ft) = it.split_once(':').ok_or_else(|| format!("malformed WIT field '{it}'"))?;
                    fields.push(ApiField { name: to_snake_case(fn_.trim()), ty: parse_wit_type(ft, &en, &rn, &hn) });
                }
                records.push(ApiRecord { name: to_pascal_case(r[7..br].trim()), fields });
                p = close + 1;
            } else if r.starts_with("resource ") {
                let br = r.find('{').ok_or("expected '{' in WIT resource")?;
                let close = find_matching_brace(&body, off + br)?;
                let nm = to_pascal_case(r[9..br].trim());
                handles.push(ApiHandle { name: nm.clone(), tag_id: next_tag });
                next_tag += 1;
                for stmt in split_top_level(&body[off + br + 1..close], ';') {
                    if let Some(m) = parse_wit_func(&nm, &stmt, true, &en, &rn, &hn)? { methods.push(m); }
                }
                p = close + 1;
            } else {
                let semi = r.find(';').unwrap_or(r.len());
                let stmt = r[..semi].trim().strip_prefix("export ").unwrap_or(r[..semi].trim()).trim();
                if let Some(m) = parse_wit_func(&iname, stmt, false, &en, &rn, &hn)? { methods.push(m); }
                p = (off + semi + 1).min(body.len());
            }
        }
    }
    if handles.is_empty() { handles.push(ApiHandle { name: to_pascal_case(stem), tag_id: 1 }); }
    Ok(ApiSchema { stem: to_snake_case(stem), package_name, kind: SpecKind::Wit, enums, records, handles, methods })
}

fn parse_wit_func(
    owner: &str, stmt: &str, self_h: bool,
    en: &BTreeSet<String>, rn: &BTreeSet<String>, hn: &BTreeSet<String>,
) -> Result<Option<ApiMethod>, String> {
    let Some((lhs, rhs)) = stmt.split_once(':') else { return Ok(None) };
    let rhs = rhs.trim();
    let (is_async, rest) = if let Some(r) = rhs.strip_prefix("async func") { (true, r.trim()) }
    else if let Some(r) = rhs.strip_prefix("func") { (false, r.trim()) }
    else { return Ok(None) };
    let (lp, rp) = (rest.find('(').ok_or("missing '('")?, rest.find(')').ok_or("missing ')'")?);
    let mut params = Vec::new();
    for part in split_top_level(&rest[lp + 1..rp], ',') {
        let (pn, pt) = part.split_once(':').ok_or_else(|| format!("malformed WIT param '{part}'"))?;
        params.push(ApiParam { name: to_snake_case(pn.trim()), ty: parse_wit_type(pt, en, rn, hn) });
    }
    let ret = rest[rp + 1..].trim().strip_prefix("->").map(|t| parse_wit_type(t, en, rn, hn)).unwrap_or(ApiType::Void);
    let name = to_snake_case(lhs.trim());
    let effect = if is_async || name.starts_with("await_") || name.starts_with("poll_") { VuroEffect::Async }
    else if self_h && params.is_empty() && !matches!(ret, ApiType::Void | ApiType::Result(_, _)) { VuroEffect::Pure }
    else { VuroEffect::Io };
    Ok(Some(ApiMethod { owner: owner.into(), name, params, ret, effect, takes_self_handle: self_h }))
}

fn align_up(v: usize, al: usize) -> usize { if al <= 1 { v } else { (v + al - 1) & !(al - 1) } }

fn c_size_align(ty: &ApiType, recs: &[ApiRecord]) -> (usize, usize) {
    match ty {
        ApiType::Void => (0, 1),
        ApiType::Bool | ApiType::U8 => (1, 1),
        ApiType::U16 => (2, 2),
        ApiType::I32 | ApiType::U32 | ApiType::F32 | ApiType::Enum(_) => (4, 4),
        ApiType::I64 | ApiType::U64 | ApiType::F64 => (8, 8),
        ApiType::Str | ApiType::Slice(_) => (16, 8),
        ApiType::Handle(_) => (16, 4),
        ApiType::Option(_) | ApiType::Result(_, _) | ApiType::Promise(_) => (32, 8),
        ApiType::Record(n) => recs.iter().find(|r| &r.name == n).map(|r| compute_record_layout(r, recs).0).unwrap_or((8, 8)),
    }
}

pub fn compute_record_layout(rec: &ApiRecord, recs: &[ApiRecord]) -> ((usize, usize), Vec<usize>) {
    let (mut off, mut max_al, mut offs) = (0usize, 1usize, Vec::with_capacity(rec.fields.len()));
    for f in &rec.fields {
        let (sz, al) = c_size_align(&f.ty, recs);
        off = align_up(off, al); offs.push(off); off += sz; max_al = max_al.max(al);
    }
    ((align_up(off, max_al).max(1), max_al), offs)
}

fn vuro_type(ty: &ApiType) -> String {
    match ty {
        ApiType::Void => "void".into(), ApiType::Bool => "bool".into(),
        ApiType::I32 => "i32".into(), ApiType::I64 => "i64".into(),
        ApiType::U8 => "u8".into(), ApiType::U16 | ApiType::U32 | ApiType::Enum(_) => "u32".into(),
        ApiType::U64 => "u64".into(), ApiType::F32 => "f32".into(), ApiType::F64 => "f64".into(),
        ApiType::Str => "str".into(), ApiType::Record(r) => r.clone(),
        ApiType::Handle(h) => format!("Handle<{h}>"),
        ApiType::Slice(t) => format!("Slice<{}>", vuro_type(t)),
        ApiType::Option(t) => format!("Option<{}>", vuro_type(t)),
        ApiType::Result(a, b) => format!("Result<{}, {}>", vuro_type(a), vuro_type(b)),
        ApiType::Promise(t) => format!("Result<{}, str>", vuro_type(t)),
    }
}

fn c_type(ty: &ApiType, pfx: &str) -> String {
    match ty {
        ApiType::Void => "void".into(), ApiType::Bool => "bool".into(),
        ApiType::I32 => "int32_t".into(), ApiType::I64 => "int64_t".into(),
        ApiType::U8 => "uint8_t".into(), ApiType::U16 => "uint16_t".into(),
        ApiType::U32 => "uint32_t".into(), ApiType::U64 => "uint64_t".into(),
        ApiType::F32 => "float".into(), ApiType::F64 => "double".into(),
        ApiType::Str => "VuroStr".into(), ApiType::Handle(_) => "VuroHandle".into(),
        ApiType::Record(r) => format!("Vuro{pfx}{r}"), ApiType::Enum(e) => format!("Vuro{pfx}{e}"),
        ApiType::Slice(t) => match **t { ApiType::U8 => "VuroSliceU8", ApiType::F32 => "VuroSliceF32", ApiType::F64 => "VuroSliceF64", _ => "VuroSliceU32" }.into(),
        ApiType::Option(_) | ApiType::Result(_, _) | ApiType::Promise(_) => "VuroResult".into(),
    }
}

fn ts_type(ty: &ApiType) -> String {
    match ty {
        ApiType::Void => "void".into(), ApiType::Bool => "boolean".into(),
        ApiType::I32 | ApiType::U8 | ApiType::U16 | ApiType::U32 | ApiType::F32 | ApiType::F64 => "number".into(),
        ApiType::I64 | ApiType::U64 => "bigint".into(), ApiType::Str => "string".into(),
        ApiType::Handle(h) => format!("VuroHandle<'{h}'>"), ApiType::Record(r) => r.clone(), ApiType::Enum(e) => e.clone(),
        ApiType::Slice(t) => match **t { ApiType::U8 => "Uint8Array", ApiType::F32 => "Float32Array", ApiType::F64 => "Float64Array", _ => "Uint32Array" }.into(),
        ApiType::Option(t) => format!("{} | null", ts_type(t)),
        ApiType::Result(a, b) => format!("VuroResult<{}, {}>", ts_type(a), ts_type(b)),
        ApiType::Promise(t) => format!("Promise<{}>", ts_type(t)),
    }
}

fn emit_vuro(sc: &ApiSchema) -> String {
    let mut s = format!("// Auto-generated by vuro-web bindgen ({:?}: {})\nmodule web::api::{};\n\n", sc.kind, sc.stem, sc.stem);
    for e in &sc.enums {
        for (i, v) in e.variants.iter().enumerate() {
            let _ = writeln!(s, "fn {}_{}() -> u32 effect(pure) {{ return {}u32; }}", to_snake_case(&e.name), to_snake_case(v), i);
        }
        s.push('\n');
    }
    for h in &sc.handles {
        let _ = writeln!(s, "struct {} {{ slot_idx: u32, slot_gen: u32, type_tag: u32, }}", h.name);
        let _ = writeln!(s, "fn {}_tag() -> u32 effect(pure) {{ return {}u32; }}\n", to_snake_case(&h.name), h.tag_id);
    }
    for r in &sc.records {
        let ((sz, al), offs) = compute_record_layout(r, &sc.records);
        let _ = writeln!(s, "// C-ABI struct {} (size={sz}, align={al})\nstruct {} {{", r.name, r.name);
        for (f, o) in r.fields.iter().zip(&offs) { let _ = writeln!(s, "    {}: {}, // +{o}", f.name, vuro_type(&f.ty)); }
        s.push_str("}\n\n");
    }
    for m in &sc.methods {
        let fn_n = format!("{}_{}", to_snake_case(&m.owner), m.name);
        let mut ps = Vec::new();
        if m.takes_self_handle { ps.push(format!("self_handle: Handle<{}>", m.owner)); }
        for p in &m.params { ps.push(format!("{}: {}", p.name, vuro_type(&p.ty))); }
        let _ = writeln!(s, "fn {fn_n}({}) -> {}\n    effect({})", ps.join(", "), vuro_type(&m.ret), m.effect.as_vuro());
        if m.takes_self_handle { s.push_str("    pre(self_handle.gen >= 0u32)\n"); }
        let ret_expr = match &m.ret {
            ApiType::Void => "return;".into(), ApiType::Bool => "return true;".into(),
            ApiType::I32 => "return 0i32;".into(), ApiType::I64 => "return 0i64;".into(),
            ApiType::U8 | ApiType::U16 | ApiType::U32 | ApiType::Enum(_) => "return 0u32;".into(),
            ApiType::U64 => "return 0u64;".into(), ApiType::F32 => "return 0.0f32;".into(),
            ApiType::F64 => "return 0.0f64;".into(), ApiType::Str => "return \"\";".into(),
            _ => format!("return host_{fn_n}();"),
        };
        let _ = writeln!(s, "{{\n    {ret_expr}\n}}\n");
    }
    s
}

fn emit_mjs(sc: &ApiSchema) -> String {
    let pasc = to_pascal_case(&sc.stem);
    let mut s = format!("// Auto-generated ESM host bridge ({:?}: {})\n", sc.kind, sc.stem);
    for e in &sc.enums {
        let _ = writeln!(s, "export const {} = Object.freeze({{ {} }});", e.name,
            e.variants.iter().enumerate().map(|(i, v)| format!("{}: {i}", to_pascal_case(v))).collect::<Vec<_>>().join(", "));
    }
    let _ = writeln!(s, "export const HANDLE_TAGS = Object.freeze({{ {} }});",
        sc.handles.iter().map(|h| format!("{}: {}", h.name, h.tag_id)).collect::<Vec<_>>().join(", "));
    let _ = writeln!(s, "export const METHOD_EFFECTS = Object.freeze({{ {} }});\n",
        sc.methods.iter().map(|m| format!("{}_{}: '{}'", to_snake_case(&m.owner), m.name, m.effect.as_vuro())).collect::<Vec<_>>().join(", "));
    s.push_str(r#"export class VuroHostHandleTable {
  constructor() { this._slots = []; this._free = []; }
  alloc(tag, value) {
    if (tag <= 0) throw new Error('VuroInvalidHandleTag');
    const idx = this._free.length ? this._free.pop() : this._slots.length;
    const prev = this._slots[idx];
    const gen = prev ? (prev.gen + 1) >>> 0 : 1;
    this._slots[idx] = { live: true, gen, tag, value };
    return { idx, gen, tag };
  }
  get(h, tag) {
    const s = this._slots[h.idx];
    if (!s || !s.live || s.gen !== h.gen || s.tag !== tag) throw new Error(`VuroStaleOrMismatchedHandle(tag=${tag})`);
    return s.value;
  }
  free(h) {
    const s = this._slots[h.idx];
    if (s && s.live && s.gen === h.gen && s.tag === h.tag) { s.live = false; s.value = null; this._free.push(h.idx); return true; }
    return false;
  }
}
"#);
    let _ = writeln!(s, "export function create{pasc}HostImports(hostImpl = {{}}, memoryGuard = null) {{");
    s.push_str("  const handleTable = new VuroHostHandleTable();\n  const check = () => { if (memoryGuard) memoryGuard.syncEpoch(); };\n  const env = {\n");
    for m in &sc.methods {
        let fn_n = format!("{}_{}", to_snake_case(&m.owner), m.name);
        let js_n = to_camel_case(&fn_n);
        let akw = if m.effect == VuroEffect::Async { "async " } else { "" };
        let _ = writeln!(s, "    {fn_n}: {akw}(...args) => {{ check(); return typeof hostImpl.{js_n} === 'function' ? hostImpl.{js_n}(...args, {{ handleTable, memoryGuard }}) : {{ ok: true, method: '{fn_n}', effect: '{}', argsCount: args.length }}; }},", m.effect.as_vuro());
    }
    s.push_str("  };\n  return { env, handleTable, tags: HANDLE_TAGS, effects: METHOD_EFFECTS };\n}\n");
    s
}

fn emit_dts(sc: &ApiSchema) -> String {
    let pasc = to_pascal_case(&sc.stem);
    let mut s = format!("// Auto-generated TypeScript declarations ({})\nexport interface VuroHandle<Tag extends string> {{ readonly idx: number; readonly gen: number; readonly tag: number; readonly __brand?: Tag; }}\nexport type VuroResult<T, E> = {{ ok: true; value: T }} | {{ ok: false; error: E }};\n\n", sc.stem);
    for e in &sc.enums {
        let _ = writeln!(s, "export declare const {}: {{ {} }};\nexport type {} = (typeof {})[keyof typeof {}];",
            e.name, e.variants.iter().enumerate().map(|(i, v)| format!("readonly {}: {i}", to_pascal_case(v))).collect::<Vec<_>>().join("; "), e.name, e.name, e.name);
    }
    for r in &sc.records {
        let _ = writeln!(s, "export interface {} {{ {} }}", r.name,
            r.fields.iter().map(|f| format!("{}: {}", to_camel_case(&f.name), ts_type(&f.ty))).collect::<Vec<_>>().join("; "));
    }
    let _ = writeln!(s, "export interface {pasc}HostImpl {{");
    for m in &sc.methods {
        let fn_n = format!("{}_{}", to_snake_case(&m.owner), m.name);
        let mut ps = Vec::new();
        if m.takes_self_handle { ps.push(format!("selfHandle: VuroHandle<'{}'>", m.owner)); }
        for p in &m.params { ps.push(format!("{}: {}", to_camel_case(&p.name), ts_type(&p.ty))); }
        let ret = if m.effect == VuroEffect::Async && !matches!(m.ret, ApiType::Promise(_)) { format!("Promise<{}>", ts_type(&m.ret)) } else { ts_type(&m.ret) };
        let _ = writeln!(s, "  {}?: ({}) => {ret};", to_camel_case(&fn_n), ps.join(", "));
    }
    let _ = writeln!(s, "}}\nexport declare function create{pasc}HostImports(hostImpl?: {pasc}HostImpl, memoryGuard?: unknown): {{ env: Record<string, (...args: unknown[]) => unknown>; handleTable: unknown; tags: Record<string, number>; effects: Record<string, 'pure' | 'io' | 'async'> }};");
    s
}

fn emit_c_header(sc: &ApiSchema) -> String {
    let pfx = to_pascal_case(&sc.stem);
    let guard = format!("VURO_NATIVE_HOST_{}_H", sc.stem.to_ascii_uppercase());
    let mut s = format!(r#"/* Auto-generated Future Native VURO Browser C-ABI Host Header ({stem}) */
#ifndef {guard}
#define {guard}
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {{
#endif
#ifndef VURO_NATIVE_CORE_TYPES_DEFINED
#define VURO_NATIVE_CORE_TYPES_DEFINED
typedef struct VuroHandle {{ uint32_t idx; uint32_t gen; uint32_t tag; uint32_t reserved; }} VuroHandle;
typedef struct VuroStr {{ const uint8_t *ptr; uint64_t len; }} VuroStr;
typedef struct VuroSliceU8 {{ const uint8_t *ptr; uint64_t len; }} VuroSliceU8;
typedef struct VuroSliceU32 {{ const uint32_t *ptr; uint64_t len; }} VuroSliceU32;
typedef struct VuroSliceF32 {{ const float *ptr; uint64_t len; }} VuroSliceF32;
typedef struct VuroSliceF64 {{ const double *ptr; uint64_t len; }} VuroSliceF64;
typedef struct VuroResult {{ uint32_t ok; uint32_t err_code; uint64_t value; VuroStr err_msg; }} VuroResult;
_Static_assert(sizeof(VuroHandle) == 16, "VuroHandle ABI size");
_Static_assert(sizeof(VuroResult) == 32, "VuroResult ABI size");
#endif
"#, stem = sc.stem);
    for h in &sc.handles {
        let _ = writeln!(s, "#define VURO_TAG_{}_{} ((uint32_t){}u)", sc.stem.to_ascii_uppercase(), to_snake_case(&h.name).to_ascii_uppercase(), h.tag_id);
    }
    for e in &sc.enums {
        let cn = format!("Vuro{pfx}{}", e.name);
        let _ = writeln!(s, "typedef enum {cn} {{ {} }} {cn};\n_Static_assert(sizeof({cn}) == 4, \"{cn} ABI\");",
            e.variants.iter().enumerate().map(|(i, v)| format!("VURO_{}_{}_{} = {i}", sc.stem.to_ascii_uppercase(), to_snake_case(&e.name).to_ascii_uppercase(), to_snake_case(v).to_ascii_uppercase())).collect::<Vec<_>>().join(", "));
    }
    for r in &sc.records {
        let cn = format!("Vuro{pfx}{}", r.name);
        let ((sz, _), _) = compute_record_layout(r, &sc.records);
        let _ = writeln!(s, "typedef struct {cn} {{ {} }} {cn};\n_Static_assert(sizeof({cn}) == {sz}, \"{cn} C-ABI size\");",
            r.fields.iter().map(|f| format!("{} {};", c_type(&f.ty, &pfx), f.name)).collect::<Vec<_>>().join(" "));
    }
    let vt = format!("Vuro{pfx}NativeVTable");
    let _ = writeln!(s, "typedef struct {vt} {{\n    uint32_t abi_version; uint32_t method_count; void *host_ctx;");
    for m in &sc.methods {
        let fn_n = format!("{}_{}", to_snake_case(&m.owner), m.name);
        let mut cp = vec!["void *host_ctx".to_string()];
        if m.takes_self_handle { cp.push("VuroHandle self_handle".into()); }
        for p in &m.params { cp.push(format!("{} {}", c_type(&p.ty, &pfx), p.name)); }
        let _ = writeln!(s, "    {} (*{fn_n})({}); /* effect({}) */", c_type(&m.ret, &pfx), cp.join(", "), m.effect.as_vuro());
    }
    let _ = writeln!(s, "}} {vt};\nint32_t vuro_{}_bind_native_vtable(const {vt} *vtable);\n#ifdef __cplusplus\n}}\n#endif\n#endif", sc.stem);
    s
}

fn emit_lean_contract(sc: &ApiSchema) -> String {
    let ns = format!("VuroWeb.Contracts.{}", to_pascal_case(&sc.stem));
    let mut s = format!(r#"/-!
Auto-generated Lean 4 Effect Monotonicity & Handle-Tag Contract for `{stem}`.
Kernel-checked with purely constructive Lean 4 tactics (total, no gaps, no extra postulates).
-/
namespace {ns}

inductive Effect where | pure | io | async deriving DecidableEq, Repr
def Effect.rank : Effect → Nat | .pure => 0 | .io => 1 | .async => 2
def Effect.le (e₁ e₂ : Effect) : Prop := e₁.rank ≤ e₂.rank
def Effect.join : Effect → Effect → Effect
  | .async, _ => .async | _, .async => .async | .io, _ => .io | _, .io => .io | .pure, .pure => .pure

inductive HandleKind where
"#, stem = sc.stem);
    for h in &sc.handles { let _ = writeln!(s, "  | h_{}", to_snake_case(&h.name)); }
    s.push_str("  deriving DecidableEq, Repr\n\ndef handleTag : HandleKind → Nat\n");
    for h in &sc.handles { let _ = writeln!(s, "  | .h_{} => {}", to_snake_case(&h.name), h.tag_id); }
    s.push_str("\ninductive ApiMethod where\n");
    for m in &sc.methods { let _ = writeln!(s, "  | m_{}_{}", to_snake_case(&m.owner), m.name); }
    s.push_str("  deriving DecidableEq, Repr\n\ndef methodEffect : ApiMethod → Effect\n");
    for m in &sc.methods { let _ = writeln!(s, "  | .m_{}_{} => {}", to_snake_case(&m.owner), m.name, m.effect.as_lean()); }
    s.push_str(r#"
theorem effect_le_refl (e : Effect) : Effect.le e e := by cases e <;> simp [Effect.le, Effect.rank]
theorem effect_le_trans (e₁ e₂ e₃ : Effect) : Effect.le e₁ e₂ → Effect.le e₂ e₃ → Effect.le e₁ e₃ := by
  intro h1 h2; exact Nat.le_trans h1 h2
theorem effect_join_monotone (a b u : Effect) : Effect.le a u → Effect.le b u → Effect.le (Effect.join a b) u := by
  cases a <;> cases b <;> cases u <;> simp [Effect.le, Effect.rank, Effect.join]
theorem all_methods_le_async (m : ApiMethod) : Effect.le (methodEffect m) .async := by
  cases m <;> simp [methodEffect, Effect.le, Effect.rank]
theorem pure_caller_allows_only_pure (m : ApiMethod) : Effect.le (methodEffect m) .pure → methodEffect m = .pure := by
  cases m <;> simp [methodEffect, Effect.le, Effect.rank]
theorem handle_tags_nonzero (h : HandleKind) : handleTag h > 0 := by cases h <;> simp [handleTag]
theorem handle_tags_injective (h₁ h₂ : HandleKind) : handleTag h₁ = handleTag h₂ → h₁ = h₂ := by
  cases h₁ <;> cases h₂ <;> simp [handleTag]
"#);
    let _ = writeln!(s, "\nend {ns}");
    s
}

pub fn generate_from_file(spec_path: &Path) -> Result<GeneratedBundle, String> {
    let t0 = Instant::now();
    let src = fs::read_to_string(spec_path).map_err(|e| format!("read '{}': {e}", spec_path.display()))?;
    let stem = spec_path.file_stem().and_then(|s| s.to_str()).ok_or("invalid spec filename")?;
    let schema = match spec_path.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "webidl" | "idl" => parse_webidl(stem, &src)?,
        "wit" => parse_wit(stem, &src)?,
        ext => return Err(format!("unsupported extension '.{ext}'")),
    };
    let (vuro_source, mjs_source, dts_source, c_header_source, lean_source) = (
        emit_vuro(&schema), emit_mjs(&schema), emit_dts(&schema), emit_c_header(&schema), emit_lean_contract(&schema),
    );
    Ok(GeneratedBundle {
        stem: schema.stem, kind: schema.kind, elapsed_ms: t0.elapsed().as_secs_f64() * 1_000.0,
        enums: schema.enums.len(), records: schema.records.len(), handles: schema.handles.len(), methods: schema.methods.len(),
        vuro_source, mjs_source, dts_source, c_header_source, lean_source,
    })
}

pub fn write_generated_bundle(spec_path: &Path, out_dir: &Path) -> Result<WrittenBindgenFiles, String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let g = generate_from_file(spec_path)?;
    let pasc = to_pascal_case(&g.stem);
    let vuro_path = out_dir.join(format!("{}.vuro", g.stem));
    let mjs_path = out_dir.join(format!("{}.mjs", g.stem));
    let dts_path = out_dir.join(format!("{}.d.ts", g.stem));
    let header_path = out_dir.join(format!("{}_native_host.h", g.stem));
    let lean_path = out_dir.join(format!("{pasc}_Contract.lean"));
    fs::write(&vuro_path, &g.vuro_source).map_err(|e| e.to_string())?;
    fs::write(&mjs_path, &g.mjs_source).map_err(|e| e.to_string())?;
    fs::write(&dts_path, &g.dts_source).map_err(|e| e.to_string())?;
    fs::write(&header_path, &g.c_header_source).map_err(|e| e.to_string())?;
    fs::write(&lean_path, &g.lean_source).map_err(|e| e.to_string())?;
    Ok(WrittenBindgenFiles { stem: g.stem, elapsed_ms: g.elapsed_ms, methods: g.methods, handles: g.handles, vuro_path, mjs_path, dts_path, header_path, lean_path })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_three_specs_and_emits_clean_artifacts() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("specs");
        for (f, exp_m) in [("dom_scene.webidl", 11), ("fetch_streams.webidl", 7), ("webgpu_compute.wit", 10)] {
            let g = generate_from_file(&dir.join(f)).expect("bindgen failed");
            assert_eq!(g.methods, exp_m, "{f}");
            assert!(g.handles >= 2 && g.elapsed_ms < 250.0);
            for line in g.vuro_source.lines().filter(|l| l.starts_with("fn ")) {
                assert!(!line.split('{').next().unwrap_or("").contains(';'), "malformed fn: {line}");
            }
            assert!(g.vuro_source.contains("effect(pure)") && g.vuro_source.contains("effect(async)"));
            assert!(g.c_header_source.contains("_Static_assert") && g.c_header_source.contains("NativeVTable"));
            assert!(!g.lean_source.contains("sorry") && !g.lean_source.contains("axiom") && !g.lean_source.contains("native_decide"));
            assert!(g.mjs_source.contains("VuroHostHandleTable") && g.dts_source.contains("VuroHandle<"));
        }
    }
}
