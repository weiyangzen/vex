// SPDX-License-Identifier: Apache-2.0
//! Zero-sugar canonical Vuro v1.4 lexer, recursive-descent parser, and unified
//! `check_module` pipeline returning deterministic JSON-serializable fix hints.

use std::collections::{BTreeMap, BTreeSet};

use crate::adt_match::{AdtDef, AdtLayout, AdtRegistry, MatchArm, MatchReport, Pattern, VariantDef, VariantKind};
use crate::async_lower::{lower_async_fn, AsyncFnIr, AsyncLocal, AsyncStmt, AwaitOpKind, StateMachineIr};
use crate::closures::{analyze_function_closures, ClosureExpr, ClosureStmt, EscapeSite, FnClosureStmt, LoweredClosure, VarBinding};
use crate::generics::{GenericCallSite, GenericFnDef, MethodSig, MonoTable, TraitDef, TraitImpl, TraitMethodCall, TraitRegistry};
use crate::types::{escape_json, DiagV14, EffectRow, Span, Ty, TypeParam};

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String), Int(i128), Str(String),
    LBrace, RBrace, LParen, RParen, LBracket, RBracket, Lt, Gt,
    Comma, Semi, Colon, ColonColon, Arrow, FatArrow, Dot, DotDot, DotDotEq, Pipe, Plus, Minus, Amp, Eq, Eof,
}

#[derive(Debug, Clone)]
struct Tok { kind: TokKind, span: Span }

struct Lexer<'a> { bytes: &'a [u8], pos: usize, line: usize, col: usize }

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self { Self { bytes: src.as_bytes(), pos: 0, line: 1, col: 1 } }
    fn span(&self) -> Span { Span::new(self.line, self.col, self.pos) }
    fn peek(&self) -> Option<u8> { self.bytes.get(self.pos).copied() }
    fn peek2(&self) -> Option<u8> { self.bytes.get(self.pos + 1).copied() }
    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' { self.line += 1; self.col = 1; } else { self.col += 1; }
        Some(b)
    }

    fn skip_ws(&mut self) -> Result<(), DiagV14> {
        loop {
            while self.peek().is_some_and(|b| b.is_ascii_whitespace()) { self.bump(); }
            if self.peek() == Some(b'/') && self.peek2() == Some(b'/') {
                while let Some(b) = self.bump() { if b == b'\n' { break; } }
            } else if self.peek() == Some(b'/') && self.peek2() == Some(b'*') {
                let sp = self.span();
                self.bump(); self.bump();
                let mut closed = false;
                while let Some(b) = self.bump() {
                    if b == b'*' && self.peek() == Some(b'/') { self.bump(); closed = true; break; }
                }
                if !closed { return Err(DiagV14::error("E1460", "unterminated block comment", sp, "close with `*/`")); }
            } else { return Ok(()); }
        }
    }

    fn tokenize(mut self) -> Result<Vec<Tok>, Vec<DiagV14>> {
        let mut out = Vec::new();
        loop {
            self.skip_ws().map_err(|e| vec![e])?;
            let span = self.span();
            let Some(b) = self.peek() else { out.push(Tok { kind: TokKind::Eof, span }); return Ok(out); };
            let kind = match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                    let s = self.pos;
                    while self.peek().is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_') { self.bump(); }
                    TokKind::Ident(std::str::from_utf8(&self.bytes[s..self.pos]).unwrap_or("").into())
                }
                b'0'..=b'9' => {
                    let s = self.pos;
                    while self.peek().is_some_and(|c| c.is_ascii_digit() || c == b'_') { self.bump(); }
                    let raw = std::str::from_utf8(&self.bytes[s..self.pos]).unwrap_or("").replace('_', "");
                    TokKind::Int(raw.parse::<i128>().map_err(|_| vec![DiagV14::error("E1461", format!("integer overflow: `{raw}`"), span, "fit literal in i128")])?)
                }
                b'"' => {
                    self.bump();
                    let (mut s, mut closed) = (String::new(), false);
                    while let Some(c) = self.bump() {
                        if c == b'"' { closed = true; break; }
                        if c == b'\\' {
                            s.push(match self.bump().unwrap_or(b'\\') { b'n' => '\n', b't' => '\t', b'"' => '"', o => o as char });
                        } else { s.push(c as char); }
                    }
                    if !closed { return Err(vec![DiagV14::error("E1462", "unterminated string literal", span, "close with `\"`")]); }
                    TokKind::Str(s)
                }
                b'{' => { self.bump(); TokKind::LBrace }   b'}' => { self.bump(); TokKind::RBrace }
                b'(' => { self.bump(); TokKind::LParen }   b')' => { self.bump(); TokKind::RParen }
                b'[' => { self.bump(); TokKind::LBracket } b']' => { self.bump(); TokKind::RBracket }
                b'<' => { self.bump(); TokKind::Lt }       b'>' => { self.bump(); TokKind::Gt }
                b',' => { self.bump(); TokKind::Comma }    b';' => { self.bump(); TokKind::Semi }
                b'|' => { self.bump(); TokKind::Pipe }     b'+' => { self.bump(); TokKind::Plus }
                b'&' => { self.bump(); TokKind::Amp }
                b':' => { self.bump(); if self.peek() == Some(b':') { self.bump(); TokKind::ColonColon } else { TokKind::Colon } }
                b'-' => { self.bump(); if self.peek() == Some(b'>') { self.bump(); TokKind::Arrow } else { TokKind::Minus } }
                b'=' => { self.bump(); if self.peek() == Some(b'>') { self.bump(); TokKind::FatArrow } else { TokKind::Eq } }
                b'.' => {
                    self.bump();
                    if self.peek() == Some(b'.') {
                        self.bump();
                        if self.peek() == Some(b'=') { self.bump(); TokKind::DotDotEq } else { TokKind::DotDot }
                    } else { TokKind::Dot }
                }
                o => return Err(vec![DiagV14::error("E1463", format!("unexpected character `{}`", o as char), span, "use canonical Vuro v1.4 syntax")]),
            };
            out.push(Tok { kind, span });
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawPattern {
    Wildcard, Ident(String), BoolLit(bool),
    IntRange { start: i128, end: i128, inclusive: bool },
    Tuple(Vec<RawPattern>),
    TupleVariant { enum_name: Option<String>, variant: String, fields: Vec<RawPattern> },
    StructVariant { enum_name: Option<String>, variant: String, fields: Vec<(String, RawPattern)> },
}

#[derive(Debug, Clone)]
pub struct ParsedMatch { pub fn_name: String, pub scrutinee_ty: Ty, pub arms: Vec<(RawPattern, bool, usize, Span)>, pub span: Span }

#[derive(Debug, Clone)]
pub struct ParsedFnBody { pub def: GenericFnDef, pub bindings: Vec<VarBinding>, pub closure_stmts: Vec<FnClosureStmt>, pub matches: Vec<ParsedMatch> }

#[derive(Debug, Clone, Default)]
pub struct ParsedModuleV14 {
    pub module_name: String, pub traits: Vec<TraitDef>, pub impls: Vec<TraitImpl>,
    pub adts: Vec<AdtDef>, pub fns: Vec<ParsedFnBody>, pub async_fns: Vec<AsyncFnIr>,
}

#[derive(Debug, Clone)]
pub struct CheckedModuleV14 {
    pub module_name: String, pub traits: Vec<String>, pub impl_count: usize, pub adts: Vec<String>,
    pub adt_layouts: BTreeMap<String, AdtLayout>, pub mono_table: MonoTable,
    pub match_reports: Vec<(String, MatchReport)>, pub lowered_closures: Vec<LoweredClosure>, pub state_machines: Vec<StateMachineIr>,
}

impl CheckedModuleV14 {
    pub fn to_json(&self) -> String {
        let monos: Vec<String> = self.mono_table.instances.keys().map(|k| format!("\"{}\"", escape_json(k))).collect();
        let layouts: Vec<String> = self.adt_layouts.values().map(|l| {
            format!("{{\"name\":\"{}\",\"tag_bytes\":{},\"size\":{},\"align\":{},\"is_copy\":{}}}", escape_json(&l.name), l.tag_bytes, l.total_size, l.total_align, l.is_copy)
        }).collect();
        let sms: Vec<String> = self.state_machines.iter().map(|m| {
            format!("{{\"name\":\"{}\",\"states\":{},\"suspended\":{},\"frame_size\":{},\"unpacked_sum_size\":{}}}", escape_json(&m.fn_name), m.states.len(), m.suspended_count(), m.frame_size, m.unpacked_sum_size)
        }).collect();
        format!(
            "{{\"status\":\"ok\",\"module\":\"{}\",\"trait_count\":{},\"impl_count\":{},\"adt_count\":{},\"adt_layouts\":[{}],\"mono_instances\":[{}],\"matches_checked\":{},\"closures_lowered\":{},\"async_machines\":[{}]}}",
            escape_json(&self.module_name), self.traits.len(), self.impl_count, self.adts.len(),
            layouts.join(","), monos.join(","), self.match_reports.len(), self.lowered_closures.len(), sms.join(","),
        )
    }
}

struct Parser { toks: Vec<Tok>, pos: usize, next_closure_id: u32, next_yield_id: u32 }

impl Parser {
    fn new(toks: Vec<Tok>) -> Self { Self { toks, pos: 0, next_closure_id: 0, next_yield_id: 1 } }
    fn cur(&self) -> &Tok { self.toks.get(self.pos).unwrap_or_else(|| self.toks.last().unwrap()) }
    fn peek_kind(&self, n: usize) -> &TokKind { &self.toks.get(self.pos + n).unwrap_or_else(|| self.toks.last().unwrap()).kind }
    fn bump(&mut self) -> Tok { let t = self.cur().clone(); if self.pos + 1 < self.toks.len() { self.pos += 1; } t }
    fn is_kw(&self, kw: &str) -> bool { matches!(&self.cur().kind, TokKind::Ident(s) if s == kw) }
    fn eat_kw(&mut self, kw: &str) -> bool { self.is_kw(kw) && { self.bump(); true } }
    fn eat(&mut self, k: &TokKind) -> bool { &self.cur().kind == k && { self.bump(); true } }

    fn expect(&mut self, k: &TokKind, label: &str) -> Result<Tok, DiagV14> {
        if &self.cur().kind == k { Ok(self.bump()) }
        else { Err(DiagV14::error("E1464", format!("expected `{label}`, found `{:?}`", self.cur().kind), self.cur().span, format!("insert `{label}`"))) }
    }

    fn expect_ident(&mut self, role: &str) -> Result<(String, Span), DiagV14> {
        let t = self.cur().clone();
        if let TokKind::Ident(s) = t.kind { self.bump(); Ok((s, t.span)) }
        else { Err(DiagV14::error("E1465", format!("expected {role} identifier, found `{:?}`", t.kind), t.span, format!("supply a {role} identifier"))) }
    }

    fn parse_int(&mut self) -> Result<i128, DiagV14> {
        let neg = self.eat(&TokKind::Minus);
        let t = self.cur().clone();
        if let TokKind::Int(v) = t.kind { self.bump(); Ok(if neg { -v } else { v }) }
        else { Err(DiagV14::error("E1466", "expected integer literal", t.span, "write a base-10 integer")) }
    }

    fn parse_comma_list<T>(&mut self, end: TokKind, mut f: impl FnMut(&mut Self) -> Result<T, DiagV14>) -> Result<Vec<T>, DiagV14> {
        let mut out = Vec::new();
        while self.cur().kind != end && self.cur().kind != TokKind::Eof {
            out.push(f(self)?);
            if !self.eat(&TokKind::Comma) { break; }
        }
        self.expect(&end, &format!("{end:?}"))?;
        Ok(out)
    }

    fn parse_type_params(&mut self) -> Result<Vec<TypeParam>, DiagV14> {
        if !self.eat(&TokKind::Lt) { return Ok(Vec::new()); }
        self.parse_comma_list(TokKind::Gt, |p| {
            let (name, _) = p.expect_ident("type parameter")?;
            let mut bounds = Vec::new();
            if p.eat(&TokKind::Colon) {
                loop { bounds.push(p.expect_ident("trait bound")?.0); if !p.eat(&TokKind::Plus) { break; } }
            }
            Ok(TypeParam::new(name, bounds))
        })
    }

    fn parse_effects(&mut self) -> Result<EffectRow, DiagV14> {
        if !self.eat_kw("effect") { return Ok(EffectRow::pure()); }
        self.expect(&TokKind::LParen, "(")?;
        let names = self.parse_comma_list(TokKind::RParen, |p| p.expect_ident("effect"))?;
        let mut row = EffectRow::pure();
        for (n, sp) in names {
            let b = EffectRow::from_name(&n).ok_or_else(|| DiagV14::error("E1467", format!("unknown effect `{n}`"), sp, "use pure, alloc, io, net, fs, async_io, or unsafe_ffi"))?;
            row = row.union(b);
        }
        Ok(row)
    }

    fn parse_type(&mut self, tvars: &BTreeSet<String>) -> Result<Ty, DiagV14> {
        if self.eat(&TokKind::Amp) {
            let mutable = self.eat_kw("mut");
            return Ok(Ty::Ref { mutable, inner: Box::new(self.parse_type(tvars)?) });
        }
        if self.eat(&TokKind::LParen) {
            let mut xs = self.parse_comma_list(TokKind::RParen, |p| p.parse_type(tvars))?;
            return Ok(match xs.len() { 0 => Ty::Unit, 1 => xs.remove(0), _ => Ty::Tuple(xs) });
        }
        if self.eat(&TokKind::LBracket) {
            let inner = self.parse_type(tvars)?;
            self.expect(&TokKind::RBracket, "]")?;
            return Ok(Ty::Slice(Box::new(inner)));
        }
        if self.eat_kw("fn") {
            self.expect(&TokKind::LParen, "(")?;
            let params = self.parse_comma_list(TokKind::RParen, |p| p.parse_type(tvars))?;
            let ret = if self.eat(&TokKind::Arrow) { self.parse_type(tvars)? } else { Ty::Unit };
            return Ok(Ty::FnRef { params, ret: Box::new(ret), effects: self.parse_effects()? });
        }
        let (name, _) = self.expect_ident("type")?;
        if name == "Self" { return Ok(Ty::tvar("Self")); }
        if name == "Future" && self.eat(&TokKind::Lt) {
            let inner = self.parse_type(tvars)?;
            self.expect(&TokKind::Gt, ">")?;
            return Ok(Ty::Future(Box::new(inner)));
        }
        if let Some(prim) = Ty::parse_primitive(&name) { return Ok(prim); }
        if self.eat(&TokKind::Lt) {
            Ok(Ty::Named(name, self.parse_comma_list(TokKind::Gt, |p| p.parse_type(tvars))?))
        } else if tvars.contains(&name) { Ok(Ty::TypeVar(name)) } else { Ok(Ty::Named(name, Vec::new())) }
    }

    fn parse_params(&mut self, tvars: &BTreeSet<String>) -> Result<Vec<(String, Ty)>, DiagV14> {
        self.expect(&TokKind::LParen, "(")?;
        self.parse_comma_list(TokKind::RParen, |p| {
            let (name, _) = p.expect_ident("parameter")?;
            let ty = if name == "self" && p.cur().kind != TokKind::Colon { Ty::tvar("Self") }
                else { p.expect(&TokKind::Colon, ":")?; p.parse_type(tvars)? };
            Ok((name, ty))
        })
    }

    fn parse_method_sig(&mut self, outer: &BTreeSet<String>) -> Result<MethodSig, DiagV14> {
        let (name, _) = self.expect_ident("method")?;
        let type_params = self.parse_type_params()?;
        let mut tvars = outer.clone();
        tvars.extend(type_params.iter().map(|t| t.name.clone()));
        let params = self.parse_params(&tvars)?.into_iter().map(|(_, t)| t).collect();
        let ret = if self.eat(&TokKind::Arrow) { self.parse_type(&tvars)? } else { Ty::Unit };
        Ok(MethodSig { name, type_params, params, ret, effects: self.parse_effects()? })
    }

    fn skip_balanced(&mut self, open: TokKind, close: TokKind) -> Result<(), DiagV14> {
        let sp = self.cur().span;
        self.expect(&open, "block open")?;
        let mut d = 1usize;
        while d > 0 {
            let k = self.bump().kind;
            if k == open { d += 1; } else if k == close { d -= 1; }
            else if k == TokKind::Eof { return Err(DiagV14::error("E1468", "unclosed block", sp, "insert matching delimiter")); }
        }
        Ok(())
    }

    fn skip_until(&mut self, stop_comma: bool) {
        let mut d = 0usize;
        while self.cur().kind != TokKind::Eof {
            match self.cur().kind {
                TokKind::LParen | TokKind::LBracket | TokKind::LBrace => { d += 1; self.bump(); }
                TokKind::RParen | TokKind::RBracket => { if d == 0 { break; } d -= 1; self.bump(); }
                TokKind::RBrace if d == 0 => break,
                TokKind::RBrace => { d -= 1; self.bump(); }
                TokKind::Comma if d == 0 && stop_comma => break,
                TokKind::Semi if d == 0 && !stop_comma => break,
                _ => { self.bump(); }
            }
        }
    }

    fn parse_trait(&mut self, span: Span) -> Result<TraitDef, DiagV14> {
        let (name, _) = self.expect_ident("trait")?;
        let mut supertraits = Vec::new();
        if self.eat(&TokKind::Colon) {
            loop { supertraits.push(self.expect_ident("supertrait")?.0); if !self.eat(&TokKind::Plus) { break; } }
        }
        self.expect(&TokKind::LBrace, "{")?;
        let (empty, mut methods) = (BTreeSet::new(), Vec::new());
        while !matches!(self.cur().kind, TokKind::RBrace | TokKind::Eof) {
            if !self.eat_kw("fn") { return Err(DiagV14::error("E1469", "expected `fn` in trait body", self.cur().span, "declare method with `fn name(...);`")); }
            methods.push(self.parse_method_sig(&empty)?);
            self.expect(&TokKind::Semi, ";")?;
        }
        self.expect(&TokKind::RBrace, "}")?;
        Ok(TraitDef { name, supertraits, methods, span })
    }

    fn parse_impl(&mut self, span: Span) -> Result<TraitImpl, DiagV14> {
        let type_params = self.parse_type_params()?;
        let tvars: BTreeSet<String> = type_params.iter().map(|t| t.name.clone()).collect();
        let (trait_name, _) = self.expect_ident("trait")?;
        if !self.eat_kw("for") { return Err(DiagV14::error("E1470", "expected `for` in impl header", self.cur().span, "write `impl Trait for Type { ... }`")); }
        let target = self.parse_type(&tvars)?;
        self.expect(&TokKind::LBrace, "{")?;
        let mut methods = Vec::new();
        while !matches!(self.cur().kind, TokKind::RBrace | TokKind::Eof) {
            if !self.eat_kw("fn") { return Err(DiagV14::error("E1471", "expected `fn` in impl body", self.cur().span, "implement method with `fn name(...) { ... }`")); }
            methods.push(self.parse_method_sig(&tvars)?);
            self.skip_balanced(TokKind::LBrace, TokKind::RBrace)?;
        }
        self.expect(&TokKind::RBrace, "}")?;
        Ok(TraitImpl { trait_name, type_params, target, methods, span })
    }

    fn parse_enum(&mut self, span: Span) -> Result<AdtDef, DiagV14> {
        let (name, _) = self.expect_ident("enum")?;
        let type_params = self.parse_type_params()?;
        let tvars: BTreeSet<String> = type_params.iter().map(|t| t.name.clone()).collect();
        self.expect(&TokKind::LBrace, "{")?;
        let mut disc = 0u32;
        let variants = self.parse_comma_list(TokKind::RBrace, |p| {
            let (vname, _) = p.expect_ident("variant")?;
            let kind = if p.eat(&TokKind::LParen) {
                VariantKind::Tuple(p.parse_comma_list(TokKind::RParen, |p2| p2.parse_type(&tvars))?)
            } else if p.eat(&TokKind::LBrace) {
                VariantKind::Struct(p.parse_comma_list(TokKind::RBrace, |p2| {
                    let (fnm, _) = p2.expect_ident("field")?;
                    p2.expect(&TokKind::Colon, ":")?;
                    Ok((fnm, p2.parse_type(&tvars)?))
                })?)
            } else { VariantKind::Unit };
            let v = VariantDef { name: vname, kind, discriminant: disc };
            disc += 1;
            Ok(v)
        })?;
        Ok(AdtDef { name, type_params, variants, span })
    }

    fn starts_closure(&self) -> bool {
        self.cur().kind == TokKind::Pipe || (self.is_kw("move") && *self.peek_kind(1) == TokKind::Pipe)
    }

    fn parse_ident_args(&mut self) -> Result<Vec<String>, DiagV14> {
        self.expect(&TokKind::LParen, "(")?;
        let mut args = Vec::new();
        while !matches!(self.cur().kind, TokKind::RParen | TokKind::Eof) {
            if let TokKind::Ident(a) = self.bump().kind {
                if a != "true" && a != "false" { args.push(a); }
            }
            let _ = self.eat(&TokKind::Comma);
        }
        self.expect(&TokKind::RParen, ")")?;
        Ok(args)
    }

    fn parse_closure(&mut self, hint: String, escape: EscapeSite, tvars: &BTreeSet<String>) -> Result<ClosureExpr, DiagV14> {
        let span = self.cur().span;
        let move_owned = self.eat_kw("move");
        self.expect(&TokKind::Pipe, "|")?;
        let params = self.parse_comma_list(TokKind::Pipe, |p| {
            let (pn, _) = p.expect_ident("closure param")?;
            let ty = if p.eat(&TokKind::Colon) { p.parse_type(tvars)? } else { Ty::i64() };
            Ok((pn, ty))
        })?;
        let ret = if self.eat(&TokKind::Arrow) { self.parse_type(tvars)? } else { Ty::Unit };
        let declared_effects = self.parse_effects()?;
        self.expect(&TokKind::LBrace, "{")?;
        let mut body = Vec::new();
        while !matches!(self.cur().kind, TokKind::RBrace | TokKind::Eof) {
            if self.eat_kw("let") {
                let _ = self.eat_kw("mut");
                let (ln, _) = self.expect_ident("local")?;
                let lt = if self.eat(&TokKind::Colon) { self.parse_type(tvars)? } else { Ty::i64() };
                if self.eat(&TokKind::Eq) {
                    if let TokKind::Ident(rhs) = self.cur().kind.clone() { self.bump(); body.push(ClosureStmt::ReadVar(rhs)); }
                    else { self.skip_until(false); }
                }
                body.push(ClosureStmt::LetLocal { name: ln, ty: lt });
            } else if self.is_kw("move") && *self.peek_kind(1) == TokKind::LParen {
                self.bump(); self.bump();
                body.push(ClosureStmt::MoveVar(self.expect_ident("variable")?.0));
                self.expect(&TokKind::RParen, ")")?;
            } else if self.eat(&TokKind::Amp) {
                let m = self.eat_kw("mut");
                let v = self.expect_ident("variable")?.0;
                body.push(if m { ClosureStmt::MutBorrowVar(v) } else { ClosureStmt::ReadVar(v) });
            } else if self.eat_kw("call") {
                let callee = self.expect_ident("callee")?.0;
                let effects = self.parse_effects()?;
                let args = self.parse_ident_args()?;
                body.push(ClosureStmt::Call { callee, effects, args });
            } else if self.starts_closure() || (self.is_kw("return") && matches!(self.peek_kind(1), TokKind::Pipe)) {
                let esc = if self.eat_kw("return") { EscapeSite::ReturnFromFn } else { EscapeSite::LocalImmediateCall };
                body.push(ClosureStmt::NestedClosure(self.parse_closure(format!("{hint}_in"), esc, tvars)?));
            } else if let TokKind::Ident(id) = self.cur().kind.clone() {
                self.bump();
                if matches!(id.as_str(), "return" | "true" | "false") { let _ = self.eat(&TokKind::Semi); continue; }
                if self.cur().kind == TokKind::LParen {
                    body.push(ClosureStmt::Call { callee: id, effects: EffectRow::pure(), args: self.parse_ident_args()? });
                } else { body.push(ClosureStmt::ReadVar(id)); }
            } else { self.bump(); }
            let _ = self.eat(&TokKind::Semi);
        }
        self.expect(&TokKind::RBrace, "}")?;
        let id = self.next_closure_id;
        self.next_closure_id += 1;
        Ok(ClosureExpr { id, name_hint: hint, params, ret, declared_effects, expected_effects: None, move_owned, body, escape, span })
    }

    fn parse_pattern(&mut self) -> Result<RawPattern, DiagV14> {
        if self.eat(&TokKind::LParen) {
            return Ok(RawPattern::Tuple(self.parse_comma_list(TokKind::RParen, Self::parse_pattern)?));
        }
        if matches!(self.cur().kind, TokKind::Int(_) | TokKind::Minus) {
            let start = self.parse_int()?;
            return Ok(if self.eat(&TokKind::DotDotEq) { RawPattern::IntRange { start, end: self.parse_int()?, inclusive: true } }
                else if self.eat(&TokKind::DotDot) { RawPattern::IntRange { start, end: self.parse_int()?, inclusive: false } }
                else { RawPattern::IntRange { start, end: start, inclusive: true } });
        }
        let first = self.expect_ident("pattern")?.0;
        match first.as_str() {
            "_" => return Ok(RawPattern::Wildcard),
            "true" => return Ok(RawPattern::BoolLit(true)),
            "false" => return Ok(RawPattern::BoolLit(false)),
            _ => {}
        }
        let (enum_name, variant, qual) = if self.eat(&TokKind::ColonColon) {
            (Some(first), self.expect_ident("variant")?.0, true)
        } else { (None, first, false) };
        if self.eat(&TokKind::LParen) {
            Ok(RawPattern::TupleVariant { enum_name, variant, fields: self.parse_comma_list(TokKind::RParen, Self::parse_pattern)? })
        } else if self.eat(&TokKind::LBrace) {
            let fields = self.parse_comma_list(TokKind::RBrace, |p| {
                let fnm = p.expect_ident("field")?.0;
                let pat = if p.eat(&TokKind::Colon) { p.parse_pattern()? } else { RawPattern::Ident(fnm.clone()) };
                Ok((fnm, pat))
            })?;
            Ok(RawPattern::StructVariant { enum_name, variant, fields })
        } else if qual { Ok(RawPattern::TupleVariant { enum_name, variant, fields: Vec::new() }) }
        else { Ok(RawPattern::Ident(variant)) }
    }

    fn parse_fn(&mut self, span: Span) -> Result<ParsedFnBody, DiagV14> {
        let (name, _) = self.expect_ident("function")?;
        let type_params = self.parse_type_params()?;
        let tvars: BTreeSet<String> = type_params.iter().map(|t| t.name.clone()).collect();
        let params = self.parse_params(&tvars)?;
        let ret = if self.eat(&TokKind::Arrow) { self.parse_type(&tvars)? } else { Ty::Unit };
        let effects = self.parse_effects()?;
        self.expect(&TokKind::LBrace, "{")?;
        let mut local_tys: BTreeMap<String, Ty> = params.iter().cloned().collect();
        let mut bindings: Vec<VarBinding> = params.iter().map(|(n, t)| VarBinding::new(n.clone(), t.clone())).collect();
        let (mut calls, mut trait_calls, mut closure_stmts, mut matches) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());

        while !matches!(self.cur().kind, TokKind::RBrace | TokKind::Eof) {
            let sp = self.cur().span;
            if self.eat_kw("let") {
                let mutated = self.eat_kw("mut");
                let lname = self.expect_ident("local")?.0;
                let mut lty = if self.eat(&TokKind::Colon) { Some(self.parse_type(&tvars)?) } else { None };
                if self.eat(&TokKind::Eq) {
                    if self.starts_closure() {
                        let mut cl = self.parse_closure(format!("{name}_{lname}"), EscapeSite::LocalImmediateCall, &tvars)?;
                        if let Some(Ty::FnRef { effects: e, .. }) = lty { cl.expected_effects = Some(e); }
                        else if lty.is_none() {
                            lty = Some(Ty::FnRef { params: cl.params.iter().map(|(_, t)| t.clone()).collect(), ret: Box::new(cl.ret.clone()), effects: cl.declared_effects });
                        }
                        closure_stmts.push(FnClosureStmt::Closure(cl));
                    } else { self.skip_until(false); }
                }
                let fty = lty.unwrap_or(Ty::i64());
                local_tys.insert(lname.clone(), fty.clone());
                let mut vb = VarBinding::new(lname, fty);
                vb.mutated_in_outer = mutated;
                bindings.push(vb);
            } else if self.eat_kw("match") {
                let (sname, ssp) = self.expect_ident("match scrutinee")?;
                let scrutinee_ty = if self.eat(&TokKind::Colon) { self.parse_type(&tvars)? } else {
                    local_tys.get(&sname).cloned().ok_or_else(|| DiagV14::error("E1472", format!("unknown scrutinee `{sname}`"), ssp, format!("annotate `match {sname}: Type {{ ... }}`")))?
                };
                self.expect(&TokKind::LBrace, "{")?;
                let (mut arms, mut idx) = (Vec::new(), 0usize);
                while !matches!(self.cur().kind, TokKind::RBrace | TokKind::Eof) {
                    let asp = self.cur().span;
                    let pat = self.parse_pattern()?;
                    let guarded = self.eat_kw("if");
                    if guarded { while !matches!(self.cur().kind, TokKind::FatArrow | TokKind::Eof) { self.bump(); } }
                    self.expect(&TokKind::FatArrow, "=>")?;
                    if self.cur().kind == TokKind::LBrace { self.skip_balanced(TokKind::LBrace, TokKind::RBrace)?; } else { self.skip_until(true); }
                    let _ = self.eat(&TokKind::Comma);
                    arms.push((pat, guarded, idx, asp));
                    idx += 1;
                }
                self.expect(&TokKind::RBrace, "}")?;
                matches.push(ParsedMatch { fn_name: name.clone(), scrutinee_ty, arms, span: sp });
            } else if self.eat_kw("return") {
                if self.starts_closure() {
                    let mut cl = self.parse_closure(format!("{name}_ret"), EscapeSite::ReturnFromFn, &tvars)?;
                    if let Ty::FnRef { effects: e, .. } = ret { cl.expected_effects = Some(e); }
                    closure_stmts.push(FnClosureStmt::Closure(cl));
                } else { self.skip_until(false); }
            } else if self.eat_kw("spawn") {
                self.expect(&TokKind::LParen, "(")?;
                if self.starts_closure() {
                    closure_stmts.push(FnClosureStmt::Closure(self.parse_closure(format!("{name}_spawn"), EscapeSite::SpawnAcrossAsync, &tvars)?));
                }
                self.expect(&TokKind::RParen, ")")?;
            } else if self.eat_kw("move") || self.eat_kw("drop") {
                self.expect(&TokKind::LParen, "(")?;
                let (v, vsp) = self.expect_ident("variable")?;
                self.expect(&TokKind::RParen, ")")?;
                closure_stmts.push(FnClosureStmt::MoveOuter { name: v, span: vsp });
            } else if let TokKind::Ident(head) = self.cur().kind.clone() {
                self.bump();
                if self.eat(&TokKind::ColonColon) {
                    if self.eat(&TokKind::Lt) {
                        let targs = self.parse_comma_list(TokKind::Gt, |p| p.parse_type(&tvars))?;
                        if self.cur().kind == TokKind::LParen { self.skip_balanced(TokKind::LParen, TokKind::RParen)?; }
                        calls.push(GenericCallSite { callee: head, type_args: targs, span: sp });
                    } else {
                        let method = self.expect_ident("trait method")?.0;
                        let margs = if self.eat(&TokKind::ColonColon) && self.eat(&TokKind::Lt) {
                            self.parse_comma_list(TokKind::Gt, |p| p.parse_type(&tvars))?
                        } else { Vec::new() };
                        self.expect(&TokKind::LParen, "(")?;
                        let receiver = match self.cur().kind.clone() {
                            TokKind::Ident(id) if local_tys.contains_key(&id) => { self.bump(); local_tys[&id].clone() }
                            _ => self.parse_type(&tvars)?,
                        };
                        while !matches!(self.cur().kind, TokKind::RParen | TokKind::Eof) { self.bump(); }
                        self.expect(&TokKind::RParen, ")")?;
                        trait_calls.push(TraitMethodCall { trait_name: head, receiver, method, method_type_args: margs, span: sp });
                    }
                } else if self.eat(&TokKind::Dot) {
                    let m = self.expect_ident("method")?.0;
                    self.expect(&TokKind::LParen, "(")?;
                    let slot = local_tys.get(&head).is_some_and(Ty::is_long_lived_container) || matches!(m.as_str(), "insert" | "store" | "push");
                    if self.starts_closure() {
                        let esc = if slot { EscapeSite::StoreInLongLivedSlot { container: head } } else { EscapeSite::NonEscapingCallArg { callee: format!("{head}.{m}") } };
                        closure_stmts.push(FnClosureStmt::Closure(self.parse_closure(format!("{name}_{m}"), esc, &tvars)?));
                    }
                    self.expect(&TokKind::RParen, ")")?;
                } else if self.eat(&TokKind::LParen) {
                    if self.starts_closure() {
                        closure_stmts.push(FnClosureStmt::Closure(self.parse_closure(format!("{name}_arg_{head}"), EscapeSite::NonEscapingCallArg { callee: head }, &tvars)?));
                    } else {
                        while !matches!(self.cur().kind, TokKind::RParen | TokKind::Eof) { self.bump(); }
                        calls.push(GenericCallSite { callee: head, type_args: Vec::new(), span: sp });
                    }
                    self.expect(&TokKind::RParen, ")")?;
                } else {
                    closure_stmts.push(FnClosureStmt::ReadOuter { name: head, span: sp });
                    self.skip_until(false);
                }
            } else { self.bump(); }
            let _ = self.eat(&TokKind::Semi);
        }
        self.expect(&TokKind::RBrace, "}")?;
        Ok(ParsedFnBody {
            def: GenericFnDef { name, type_params, params: params.into_iter().map(|(_, t)| t).collect(), ret, effects, calls, trait_calls, span },
            bindings, closure_stmts, matches,
        })
    }

    fn lookup_async(&mut self, map: &BTreeMap<String, (u16, Ty)>, role: &str) -> Result<(u16, Ty), DiagV14> {
        let (n, sp) = self.expect_ident(role)?;
        map.get(&n).cloned().ok_or_else(|| DiagV14::error("E1474", format!("unknown async local `{n}`"), sp, format!("declare `let {n}: ...` first")))
    }

    fn parse_await_op(&mut self) -> Result<AwaitOpKind, DiagV14> {
        let (kind, sp) = self.expect_ident("await op")?;
        self.expect(&TokKind::LParen, "(")?;
        let op = match kind.as_str() {
            "ready" => AwaitOpKind::Ready(self.parse_int()? as i64),
            "pending" => AwaitOpKind::PendingToken(self.parse_int()? as u64),
            "nop" => AwaitOpKind::ReactorNop { user_data: self.parse_int()? as u64 },
            "timer" => {
                let timer_id = self.parse_int()? as u64; self.expect(&TokKind::Comma, ",")?;
                let duration_ns = self.parse_int()? as u64; self.expect(&TokKind::Comma, ",")?;
                AwaitOpKind::ReactorTimer { timer_id, duration_ns, user_data: self.parse_int()? as u64 }
            }
            _ => return Err(DiagV14::error("E1473", format!("unknown await op `{kind}`"), sp, "use ready, pending, nop, or timer")),
        };
        self.expect(&TokKind::RParen, ")")?;
        Ok(op)
    }

    fn parse_async_rhs(&mut self, dst: u16, map: &BTreeMap<String, (u16, Ty)>) -> Result<AsyncStmt, DiagV14> {
        if matches!(self.cur().kind, TokKind::Int(_) | TokKind::Minus) {
            Ok(AsyncStmt::AssignConst { dst, value: self.parse_int()? as i64 })
        } else {
            let lhs = self.lookup_async(map, "operand")?.0;
            if self.eat(&TokKind::Plus) { Ok(AsyncStmt::AddLocal { dst, lhs, rhs: self.lookup_async(map, "operand")?.0 }) }
            else { Ok(AsyncStmt::CopyLocal { dst, src: lhs }) }
        }
    }

    fn parse_async_block(&mut self, map: &mut BTreeMap<String, (u16, Ty)>, locals: &mut Vec<AsyncLocal>, next_id: &mut u16) -> Result<Vec<AsyncStmt>, DiagV14> {
        self.expect(&TokKind::LBrace, "{")?;
        let (empty, mut out) = (BTreeSet::new(), Vec::new());
        while !matches!(self.cur().kind, TokKind::RBrace | TokKind::Eof) {
            if self.eat_kw("let") {
                let _ = self.eat_kw("mut");
                let lname = self.expect_ident("async local")?.0;
                self.expect(&TokKind::Colon, ":")?;
                let lty = self.parse_type(&empty)?;
                let id = *next_id; *next_id += 1;
                let mut needs_drop = matches!(&lty, Ty::Named(n, _) if n == "Resource");
                self.expect(&TokKind::Eq, "=")?;
                let stmt = if self.eat_kw("await") {
                    let y = self.next_yield_id; self.next_yield_id += 1;
                    AsyncStmt::Await { yield_id: y, op: self.parse_await_op()?, result_dst: Some(id), live_after: Vec::new() }
                } else if self.eat_kw("resource") {
                    needs_drop = true;
                    self.expect(&TokKind::LParen, "(")?;
                    let tag = self.parse_int()? as u32;
                    self.expect(&TokKind::RParen, ")")?;
                    AsyncStmt::InitResource { dst: id, tag }
                } else if self.eat(&TokKind::Amp) {
                    AsyncStmt::BorrowLocal { dst_ref: id, mutable: self.eat_kw("mut"), src: self.lookup_async(map, "borrowed local")?.0 }
                } else { self.parse_async_rhs(id, map)? };
                out.push(stmt);
                map.insert(lname.clone(), (id, lty.clone()));
                locals.push(AsyncLocal::new(id, lname, lty, needs_drop));
            } else if self.eat_kw("await") {
                let y = self.next_yield_id; self.next_yield_id += 1;
                out.push(AsyncStmt::Await { yield_id: y, op: self.parse_await_op()?, result_dst: None, live_after: Vec::new() });
            } else if self.eat_kw("drop") {
                self.expect(&TokKind::LParen, "(")?;
                let (id, ty) = self.lookup_async(map, "local")?;
                self.expect(&TokKind::RParen, ")")?;
                out.push(if ty.is_borrowed() { AsyncStmt::EndBorrow { dst_ref: id } } else { AsyncStmt::DropLocal { local: id } });
            } else if self.eat_kw("if") {
                let cond = self.lookup_async(map, "condition")?.0;
                let then_body = self.parse_async_block(map, locals, next_id)?;
                let else_body = if self.eat_kw("else") { self.parse_async_block(map, locals, next_id)? } else { Vec::new() };
                out.push(AsyncStmt::IfNonZero { cond, then_body, else_body });
            } else if self.eat_kw("loop") {
                self.expect(&TokKind::LParen, "(")?;
                let cond = self.lookup_async(map, "loop condition")?.0; self.expect(&TokKind::Comma, ",")?;
                let max_iters = self.parse_int()? as u32; self.expect(&TokKind::Comma, ",")?;
                let step_dec = self.lookup_async(map, "step counter")?.0;
                self.expect(&TokKind::RParen, ")")?;
                out.push(AsyncStmt::Loop { cond, max_iters, step_dec, body: self.parse_async_block(map, locals, next_id)? });
            } else if self.eat_kw("return") {
                let val = if matches!(self.cur().kind, TokKind::Ident(_)) { Some(self.lookup_async(map, "return local")?.0) } else { None };
                out.push(AsyncStmt::Return(val));
            } else {
                let dst = self.lookup_async(map, "target")?.0;
                self.expect(&TokKind::Eq, "=")?;
                out.push(self.parse_async_rhs(dst, map)?);
            }
            let _ = self.eat(&TokKind::Semi);
        }
        self.expect(&TokKind::RBrace, "}")?;
        Ok(out)
    }

    fn parse_async_fn(&mut self, span: Span) -> Result<AsyncFnIr, DiagV14> {
        if !self.eat_kw("fn") { return Err(DiagV14::error("E1475", "expected `fn` after `async`", self.cur().span, "write `async fn name(...)`")); }
        let name = self.expect_ident("async fn")?.0;
        let empty = BTreeSet::new();
        let raw_params = self.parse_params(&empty)?;
        let ret_ty = if self.eat(&TokKind::Arrow) { self.parse_type(&empty)? } else { Ty::Unit };
        let effects = self.parse_effects()?;
        let (mut map, mut params, mut next_id) = (BTreeMap::new(), Vec::new(), 0u16);
        for (pn, pt) in raw_params {
            let drop = matches!(&pt, Ty::Named(n, _) if n == "Resource");
            map.insert(pn.clone(), (next_id, pt.clone()));
            params.push(AsyncLocal::new(next_id, pn, pt, drop));
            next_id += 1;
        }
        let mut locals = Vec::new();
        let body = self.parse_async_block(&mut map, &mut locals, &mut next_id)?;
        Ok(AsyncFnIr { name, params, locals, ret_ty, effects, body, span })
    }

    fn parse_module(mut self) -> Result<ParsedModuleV14, Vec<DiagV14>> {
        let mut m = ParsedModuleV14 { module_name: "anonymous".into(), ..Default::default() };
        if self.eat_kw("module") {
            let mut name = self.expect_ident("module").map_err(|e| vec![e])?.0;
            while self.eat(&TokKind::ColonColon) {
                name.push_str("::");
                name.push_str(&self.expect_ident("module segment").map_err(|e| vec![e])?.0);
            }
            self.expect(&TokKind::Semi, ";").map_err(|e| vec![e])?;
            m.module_name = name;
        }
        while self.cur().kind != TokKind::Eof {
            let sp = self.cur().span;
            let r = if self.eat_kw("trait") { self.parse_trait(sp).map(|t| m.traits.push(t)) }
                else if self.eat_kw("impl") { self.parse_impl(sp).map(|i| m.impls.push(i)) }
                else if self.eat_kw("enum") { self.parse_enum(sp).map(|a| m.adts.push(a)) }
                else if self.eat_kw("fn") { self.parse_fn(sp).map(|f| m.fns.push(f)) }
                else if self.eat_kw("async") { self.parse_async_fn(sp).map(|a| m.async_fns.push(a)) }
                else {
                    let t = self.bump();
                    Err(DiagV14::error("E1476", format!("unexpected top-level token `{:?}`", t.kind), t.span, "start declarations with trait, impl, enum, fn, or async fn"))
                };
            r.map_err(|e| vec![e])?;
        }
        Ok(m)
    }
}

fn resolve_pattern(raw: &RawPattern, ty: &Ty, adts: &AdtRegistry, arm: usize, span: Span) -> Result<Pattern, DiagV14> {
    match raw {
        RawPattern::Wildcard => Ok(Pattern::Wildcard),
        RawPattern::BoolLit(b) => Ok(Pattern::BoolLit(*b)),
        RawPattern::IntRange { start, end, inclusive } => Ok(Pattern::IntRange { start: *start, end: *end, inclusive: *inclusive }),
        RawPattern::Ident(name) => {
            if let Ty::Named(en, args) = ty {
                if adts.instantiate_variants(en, args, span).is_ok_and(|vs| vs.iter().any(|v| v.name == *name && v.field_types.is_empty())) {
                    return Ok(Pattern::Variant { enum_name: Some(en.clone()), variant: name.clone(), fields: Vec::new() });
                }
            }
            Ok(Pattern::Binding(name.clone()))
        }
        RawPattern::Tuple(xs) => {
            let ets = match ty { Ty::Tuple(ts) => ts.as_slice(), _ => &[] };
            xs.iter().enumerate().map(|(i, p)| resolve_pattern(p, ets.get(i).unwrap_or(&Ty::Unit), adts, arm, span)).collect::<Result<Vec<_>, _>>().map(Pattern::Tuple)
        }
        RawPattern::TupleVariant { enum_name, variant, fields } => {
            let fts = match ty {
                Ty::Named(en, a) => adts.instantiate_variants(en, a, span).ok().and_then(|vs| vs.into_iter().find(|v| v.name == *variant)).map(|v| v.field_types).unwrap_or_default(),
                _ => Vec::new(),
            };
            let out = fields.iter().enumerate().map(|(i, p)| resolve_pattern(p, fts.get(i).unwrap_or(&Ty::Unit), adts, arm, span)).collect::<Result<Vec<_>, _>>()?;
            Ok(Pattern::Variant { enum_name: enum_name.clone(), variant: variant.clone(), fields: out })
        }
        RawPattern::StructVariant { enum_name, variant, fields } => {
            let Ty::Named(en, a) = ty else { return Err(DiagV14::error("E1430", format!("struct variant `{variant}` cannot match `{ty}`"), span, "match a declared enum")); };
            let vars = adts.instantiate_variants(en, a, span).map_err(|e| e.to_diag())?;
            let cv = vars.into_iter().find(|v| v.name == *variant).ok_or_else(|| DiagV14::error("E1430", format!("enum `{en}` has no variant `{variant}`"), span, "check variant name"))?;
            let decl = cv.struct_fields.ok_or_else(|| DiagV14::error("E1430", format!("`{en}::{variant}` is not a struct variant"), span, "use tuple pattern syntax"))?;
            let map: BTreeMap<&str, &RawPattern> = fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
            for k in map.keys() {
                if !decl.iter().any(|d| d == k) { return Err(DiagV14::error("E1430", format!("arm {arm}: unknown field `{k}` on `{en}::{variant}`"), span, format!("valid fields: {}", decl.join(", ")))); }
            }
            let out = decl.iter().zip(&cv.field_types).map(|(fnm, fty)| {
                let rp = map.get(fnm.as_str()).ok_or_else(|| DiagV14::error("E1430", format!("arm {arm}: missing field `{fnm}`"), span, format!("add `{fnm}: _`")))?;
                resolve_pattern(rp, fty, adts, arm, span)
            }).collect::<Result<Vec<_>, _>>()?;
            Ok(Pattern::Variant { enum_name: enum_name.clone(), variant: variant.clone(), fields: out })
        }
    }
}

fn wire_closure_effects(cl: &mut ClosureExpr, fn_effs: &BTreeMap<String, EffectRow>, cb_effs: &BTreeMap<String, EffectRow>) {
    if cl.expected_effects.is_none() {
        if let EscapeSite::NonEscapingCallArg { callee } = &cl.escape {
            cl.expected_effects = cb_effs.get(callee).copied();
        }
    }
    for st in &mut cl.body {
        match st {
            ClosureStmt::Call { callee, effects, .. } => if let Some(&e) = fn_effs.get(callee) { *effects = effects.union(e); },
            ClosureStmt::NestedClosure(inner) => wire_closure_effects(inner, fn_effs, cb_effs),
            _ => {}
        }
    }
}

/// Parses canonical Vuro v1.4 module text into raw declarations and IR bodies.
pub fn parse_module(src: &str) -> Result<ParsedModuleV14, Vec<DiagV14>> {
    Parser::new(Lexer::new(src).tokenize()?).parse_module()
}

/// Parses, verifies, and lowers a Vuro v1.4 module across all four zero-GC subsystems.
pub fn check_module(src: &str) -> Result<CheckedModuleV14, Vec<DiagV14>> {
    let parsed = parse_module(src)?;
    let (mut errs, mut adts, mut adt_layouts, mut copy_adts) = (Vec::new(), AdtRegistry::new(), BTreeMap::new(), BTreeSet::new());
    for def in parsed.adts { if let Err(e) = adts.register(def) { errs.push(e.to_diag()); } }
    for name in adts.names() {
        let def = adts.get(&name).unwrap().clone();
        if let Err(e) = adts.check_indirection(&name, def.span) { errs.push(e.to_diag()); continue; }
        if def.type_params.is_empty() {
            match adts.compute_layout(&name, &[], def.span) {
                Ok(l) => { if l.is_copy { copy_adts.insert(name.clone()); } adt_layouts.insert(name, l); }
                Err(e) => errs.push(e.to_diag()),
            }
        }
    }
    let (mut traits, mut roots, mut fn_effs, mut cb_effs) = (TraitRegistry::new(), Vec::new(), BTreeMap::new(), BTreeMap::new());
    for t in parsed.traits { if let Err(e) = traits.register_trait(t) { errs.push(e.to_diag()); } }
    for i in parsed.impls { if let Err(e) = traits.register_impl(i) { errs.push(e.to_diag()); } }
    for f in &parsed.fns {
        fn_effs.insert(f.def.name.clone(), f.def.effects);
        if let Some(Ty::FnRef { effects, .. }) = f.def.params.first() { cb_effs.insert(f.def.name.clone(), *effects); }
        if f.def.type_params.is_empty() { roots.push((f.def.name.clone(), Vec::new(), f.def.span)); }
        if let Err(e) = traits.register_fn(f.def.clone()) { errs.push(e.to_diag()); }
    }
    let mono_table = traits.monomorphize(&roots).unwrap_or_else(|ge| { errs.extend(ge.into_iter().map(|e| e.to_diag())); MonoTable::default() });

    let (mut match_reports, mut lowered_closures) = (Vec::new(), Vec::new());
    for mut f in parsed.fns {
        for m in f.matches {
            let arms: Result<Vec<MatchArm>, DiagV14> = m.arms.into_iter()
                .map(|(rp, g, i, sp)| Ok(MatchArm { pattern: resolve_pattern(&rp, &m.scrutinee_ty, &adts, i, sp)?, has_guard: g, arm_index: i, span: sp }))
                .collect();
            match arms.and_then(|a| adts.check_match(&m.scrutinee_ty, &a, 4, m.span).map_err(|e| e.to_diag())) {
                Ok(rep) => {
                    if !rep.exhaustive {
                        let miss = rep.missing_witnesses.join(", ");
                        errs.push(DiagV14::error("E1425", format!("non-exhaustive match in `{}`: missing {miss}", m.fn_name), m.span, format!("add arms covering: {miss}")));
                    }
                    for arm in &rep.unreachable_arms {
                        errs.push(DiagV14::error("E1426", format!("unreachable match arm #{arm} in `{}`", m.fn_name), m.span, format!("remove redundant arm #{arm}")));
                    }
                    match_reports.push((m.fn_name, rep));
                }
                Err(d) => errs.push(d),
            }
        }
        for b in &mut f.bindings { b.is_copy = b.ty.is_copy_with(&copy_adts); }
        for st in &mut f.closure_stmts { if let FnClosureStmt::Closure(c) = st { wire_closure_effects(c, &fn_effs, &cb_effs); } }
        match analyze_function_closures(f.bindings, &f.closure_stmts) {
            Ok(mut cs) => lowered_closures.append(&mut cs),
            Err(ce) => errs.extend(ce.into_iter().map(|e| e.to_diag())),
        }
    }
    let mut state_machines = Vec::new();
    for af in parsed.async_fns {
        match lower_async_fn(&af) {
            Ok(sm) => state_machines.push(sm),
            Err(ae) => errs.extend(ae.into_iter().map(|e| e.to_diag())),
        }
    }
    if errs.is_empty() {
        Ok(CheckedModuleV14 {
            module_name: parsed.module_name, traits: traits.trait_names(), impl_count: traits.impl_count(),
            adts: adts.names(), adt_layouts, mono_table, match_reports, lowered_closures, state_machines,
        })
    } else { Err(errs) }
}
