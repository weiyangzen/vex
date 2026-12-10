// SPDX-License-Identifier: Apache-2.0
//! Recursive-descent + Pratt parser for ES2024 + TypeScript 5.x + JSX/TSX.
//!
//! Features ASI handling, memoized checkpoint backtracking for generic/arrow
//! ambiguities vs JSX tags, single-`>` splitting for nested generics, strict
//! `MAX_DEPTH` recursion guarding, and multi-error synchronization recovery.

use std::collections::HashSet;
use crate::ast::*;
use crate::lexer::{Kw, Lexer, LexerState, TokKind, Token, MAX_DEPTH};

pub(crate) type PResult<T> = Result<T, ()>;
const MAX_ERRORS: usize = 64;

#[derive(Debug, Clone)] pub struct ParseOutput { pub program: Program, pub diagnostics: Vec<Diagnostic> }

#[derive(Clone)] struct Peeked { tok: Token, allow_regex: bool, before: LexerState, diags_len: usize }

#[derive(Clone)]
pub(crate) struct Checkpoint { state: LexerState, peeked: Option<Peeked>, diags_len: usize, depth: usize }

pub struct Parser<'a> {
    pub(crate) lexer: Lexer<'a>,
    mode: SourceMode,
    peeked: Option<Peeked>,
    pub(crate) diags: Vec<Diagnostic>,
    depth: usize,
    pub(crate) hit_depth_limit: bool,
    failed_arrows: HashSet<usize>,
    failed_generics: HashSet<usize>,
    failed_call_targs: HashSet<usize>,
}

impl<'a> Parser<'a> {
    pub fn new(src: &'a str, mode: SourceMode) -> Self {
        Self {
            lexer: Lexer::new(src), mode, peeked: None, diags: Vec::new(), depth: 0,
            hit_depth_limit: false, failed_arrows: HashSet::new(),
            failed_generics: HashSet::new(), failed_call_targs: HashSet::new(),
        }
    }
    pub fn parse_program(mut self) -> ParseOutput {
        let start = self.peek(true).span;
        let mut items = Vec::new();
        while !self.at_eof() && self.diags.len() < MAX_ERRORS {
            let before = self.peek(true).span.start;
            match self.parse_module_item() {
                Ok(item) => items.push(item),
                Err(()) if self.hit_depth_limit => break,
                Err(()) => self.synchronize(before),
            }
        }
        let end = self.peek(false).span;
        ParseOutput { program: Program { mode: self.mode, items, span: start.merge(end) }, diagnostics: self.diags }
    }
    pub(crate) fn with_depth<T>(&mut self, span: Span, f: impl FnOnce(&mut Self) -> PResult<T>) -> PResult<T> {
        if self.depth >= MAX_DEPTH {
            if !self.hit_depth_limit {
                self.hit_depth_limit = true;
                self.error(span, "E_DEPTH", format!("maximum nesting depth exceeded (limit {MAX_DEPTH})"));
            }
            return Err(());
        }
        self.depth += 1;
        let out = f(self);
        self.depth -= 1;
        out
    }
    pub(crate) fn checkpoint(&self) -> Checkpoint {
        Checkpoint { state: self.lexer.state(), peeked: self.peeked.clone(), diags_len: self.diags.len(), depth: self.depth }
    }
    pub(crate) fn restore(&mut self, cp: Checkpoint) {
        self.lexer.restore(cp.state);
        self.peeked = cp.peeked;
        self.diags.truncate(cp.diags_len);
        self.depth = cp.depth;
    }
    pub(crate) fn unread_peek(&mut self) {
        if let Some(p) = self.peeked.take() { self.lexer.restore(p.before); self.diags.truncate(p.diags_len); }
    }
    pub(crate) fn peek(&mut self, allow_regex: bool) -> &Token {
        let rel = self.peeked.as_ref().is_none_or(|p| {
            p.allow_regex != allow_regex && matches!(p.tok.kind, TokKind::Slash | TokKind::SlashEq | TokKind::Regex { .. })
        });
        if rel {
            self.unread_peek();
            let (before, diags_len) = (self.lexer.state(), self.diags.len());
            let tok = self.lexer.next_token(allow_regex, &mut self.diags);
            self.peeked = Some(Peeked { tok, allow_regex, before, diags_len });
        }
        &self.peeked.as_ref().unwrap().tok
    }
    pub(crate) fn bump(&mut self, allow_regex: bool) -> Token { let _ = self.peek(allow_regex); self.peeked.take().unwrap().tok }
    pub(crate) fn peek_second(&mut self) -> Token { let cp = self.checkpoint(); self.bump(false); let s = self.bump(false); self.restore(cp); s }
    pub(crate) fn peek_second_kind(&mut self) -> Option<TokKind> { let k = self.peek_second().kind; (k != TokKind::Eof).then_some(k) }
    pub(crate) fn peek_next_is_dot(&mut self) -> bool { self.peek_second_kind() == Some(TokKind::Dot) }
    pub(crate) fn at(&mut self, kind: TokKind) -> bool { self.peek(false).kind == kind }
    pub(crate) fn at_kw(&mut self, kw: Kw) -> bool { matches!(self.peek(false).kind, TokKind::Kw(k, _) if k == kw) }
    pub(crate) fn at_eof(&mut self) -> bool { self.peek(false).kind == TokKind::Eof }
    pub(crate) fn eat(&mut self, kind: TokKind) -> bool { if self.at(kind) { self.bump(false); true } else { false } }
    pub(crate) fn eat_kw(&mut self, kw: Kw) -> bool { if self.at_kw(kw) { self.bump(false); true } else { false } }
    fn eat_var_kind(&mut self) -> Option<VarKind> {
        let vk = match self.peek(false).kind {
            TokKind::Kw(Kw::Let, _) => VarKind::Let, TokKind::Kw(Kw::Const, _) => VarKind::Const,
            TokKind::Kw(Kw::Var, _) => VarKind::Var, _ => return None,
        };
        self.bump(false);
        Some(vk)
    }
    pub(crate) fn eat_variance_kw(&mut self) -> bool {
        let is_var = self.at_kw(Kw::In) || matches!(&self.peek(false).kind, TokKind::Ident(s) if s == "out");
        if is_var && matches!(self.peek_second_kind(), Some(TokKind::Ident(_) | TokKind::Kw(_, _))) {
            self.bump(false);
            return true;
        }
        false
    }
    pub(crate) fn modifier_continues(&mut self) -> bool {
        !matches!(self.peek_second_kind(), Some(TokKind::LParen | TokKind::Colon | TokKind::Question | TokKind::Bang | TokKind::Eq | TokKind::Semi | TokKind::RBrace | TokKind::Lt))
    }
    pub(crate) fn expect(&mut self, kind: TokKind, code: &'static str, msg: &str) -> PResult<Span> {
        if self.at(kind) { Ok(self.bump(false).span) } else { let s = self.peek(false).span; self.error(s, code, msg); Err(()) }
    }
    pub(crate) fn expect_kw_or_err(&mut self, kw: Kw, msg: &str) -> PResult<Span> {
        if self.at_kw(kw) { Ok(self.bump(false).span) } else { let s = self.peek(false).span; self.error(s, "E_KW", msg); Err(()) }
    }
    pub(crate) fn expect_type_gt(&mut self) -> PResult<Span> {
        let tok = self.peek(false).clone();
        if tok.kind.is_gt_prefix() {
            self.peeked = None;
            self.lexer.consume_single_gt_from(tok.span);
            Ok(Span::new(tok.span.start, tok.span.start + 1, tok.span.line, tok.span.col))
        } else {
            self.error(tok.span, "E_TYPE", "expected `>` closing generic list");
            Err(())
        }
    }
    fn parse_paren_expr(&mut self) -> PResult<Expr> {
        self.expect(TokKind::LParen, "E_PAREN", "expected `(`")?;
        let e = self.parse_expr_bp(0, true, true)?;
        self.expect(TokKind::RParen, "E_PAREN", "expected `)`")?;
        Ok(e)
    }
    fn eat_semi(&mut self) {
        if self.eat(TokKind::Semi) { return; }
        let t = self.peek(false);
        if t.kind == TokKind::Eof || t.kind == TokKind::RBrace || t.had_newline_before { return; }
        let s = t.span;
        self.error(s, "E_SEMI", "expected `;`");
    }
    pub(crate) fn error(&mut self, span: Span, code: &'static str, msg: impl Into<String>) {
        if self.diags.len() < MAX_ERRORS { self.diags.push(Diagnostic::new(span, code, msg)); }
    }
    fn synchronize(&mut self, stuck_pos: usize) {
        if self.peek(false).span.start == stuck_pos && !self.at_eof() { self.bump(false); }
        while !self.at_eof() {
            if self.eat(TokKind::Semi) { return; }
            let t = self.peek(false);
            if t.kind == TokKind::RBrace || (t.had_newline_before && matches!(t.kind, TokKind::Kw(
                Kw::Function | Kw::Class | Kw::Let | Kw::Const | Kw::Var | Kw::If | Kw::For | Kw::While
                | Kw::Switch | Kw::Try | Kw::Return | Kw::Throw | Kw::Import | Kw::Export
                | Kw::Interface | Kw::Type | Kw::Enum | Kw::Declare, _))) { return; }
            self.bump(false);
        }
    }
    pub(crate) fn expect_binding_ident(&mut self) -> PResult<(String, Span)> {
        match self.peek(false).clone() {
            Token { kind: TokKind::Ident(s), span, .. } => { self.bump(false); Ok((s, span)) }
            Token { kind: TokKind::Kw(kw, s), span, .. } if kw.is_contextual() => { self.bump(false); Ok((s, span)) }
            t => { self.error(t.span, "E_IDENT", "expected identifier"); Err(()) }
        }
    }
    pub(crate) fn expect_prop_ident(&mut self) -> PResult<(String, Span)> {
        match self.peek(false).clone() {
            Token { kind: TokKind::Ident(s) | TokKind::Kw(_, s), span, .. } => { self.bump(false); Ok((s, span)) }
            t => { self.error(t.span, "E_IDENT", "expected property name"); Err(()) }
        }
    }
    pub(crate) fn expect_ident_or_this(&mut self) -> PResult<(String, Span)> {
        if self.at_kw(Kw::This) { Ok(("this".into(), self.bump(false).span)) } else { self.expect_binding_ident() }
    }
    pub(crate) fn expect_str(&mut self) -> PResult<(String, Span)> {
        match self.bump(false) {
            Token { kind: TokKind::Str(s), span, .. } => Ok((s, span)),
            t => { self.error(t.span, "E_STR", "expected string literal"); Err(()) }
        }
    }
    fn parse_dotted_ident(&mut self) -> PResult<Expr> {
        let (name, span) = self.expect_binding_ident()?;
        let mut e = Expr::Ident(name, span);
        while self.eat(TokKind::Dot) {
            let (prop, ps) = self.expect_prop_ident()?;
            e = Expr::Member { span: e.span().merge(ps), object: Box::new(e), prop: MemberProp::Ident(prop), optional: false };
        }
        Ok(e)
    }
    fn make_call(&self, callee: Expr, type_args: Vec<TypeAnn>, args: Vec<Expr>, optional: bool, is_new: bool, start: Span) -> Expr {
        let span = Span::new(start.start, self.lexer.state().pos, start.line, start.col);
        Expr::Call { callee: Box::new(callee), type_args, args, optional, is_new, span }
    }
    pub(crate) fn parse_prop_key(&mut self) -> PResult<PropKey> {
        match self.peek(false).clone().kind {
            TokKind::Ident(s) | TokKind::Kw(_, s) => { self.bump(false); Ok(PropKey::Ident(s)) }
            TokKind::PrivateIdent(s) => { self.bump(false); Ok(PropKey::Private(s)) }
            TokKind::Str(s) => { self.bump(false); Ok(PropKey::Str(s)) }
            TokKind::Num { raw, .. } => { self.bump(false); Ok(PropKey::Num(raw)) }
            TokKind::LBracket => {
                self.bump(false);
                let e = self.parse_expr_bp(0, true, false)?;
                self.expect(TokKind::RBracket, "E_KEY", "expected `]` closing computed property key")?;
                Ok(PropKey::Computed(Box::new(e)))
            }
            _ => { let s = self.peek(false).span; self.error(s, "E_KEY", "expected property key"); Err(()) }
        }
    }
    fn parse_decorators(&mut self) -> PResult<Vec<Decorator>> {
        let mut out = Vec::new();
        while self.at(TokKind::At) {
            let start = self.bump(false).span;
            let expr = if self.at(TokKind::LParen) {
                self.parse_paren_expr()?
            } else {
                let mut e = self.parse_dotted_ident()?;
                if self.at(TokKind::LParen) { let args = self.parse_call_args()?; e = self.make_call(e, Vec::new(), args, false, false, start); }
                e
            };
            let span = start.merge(expr.span());
            out.push(Decorator { expr, span });
        }
        Ok(out)
    }
    fn parse_module_item(&mut self) -> PResult<ModuleItem> {
        let decorators = if self.at(TokKind::At) { self.parse_decorators()? } else { Vec::new() };
        if self.at_kw(Kw::Import) && !matches!(self.peek_second_kind(), Some(TokKind::LParen | TokKind::Dot)) { return self.parse_import(); }
        if self.at_kw(Kw::Export) { return self.parse_export(decorators); }
        Ok(ModuleItem::Stmt(self.parse_stmt_with_decorators(decorators, false)?))
    }
    fn parse_named_specs(&mut self, binding_alias: bool) -> PResult<(Vec<(bool, String, String, Span)>, Span)> {
        let mut specs = Vec::new();
        while !self.at(TokKind::RBrace) && !self.at_eof() {
            let s = self.peek(false).span;
            let is_type = self.mode.allows_ts() && self.at_kw(Kw::Type)
                && !matches!(self.peek_second_kind(), Some(TokKind::Comma | TokKind::RBrace | TokKind::Kw(Kw::As, _)));
            if is_type { self.bump(false); }
            let (orig, ospan) = self.expect_prop_ident()?;
            let alias = if self.eat_kw(Kw::As) {
                if binding_alias { self.expect_binding_ident()?.0 } else { self.expect_prop_ident()?.0 }
            } else { orig.clone() };
            specs.push((is_type, orig, alias, s.merge(ospan)));
            if !self.eat(TokKind::Comma) { break; }
        }
        let end = self.expect(TokKind::RBrace, "E_SPEC", "expected `}` closing specifier list")?;
        Ok((specs, end))
    }
    fn parse_import(&mut self) -> PResult<ModuleItem> {
        let start = self.bump(false).span;
        let is_type = self.mode.allows_ts() && self.at_kw(Kw::Type)
            && !matches!(self.peek_second_kind(), Some(TokKind::Kw(Kw::From, _) | TokKind::Comma));
        if is_type { self.bump(false); }
        if matches!(self.peek(false).kind, TokKind::Str(_)) {
            let (source, end) = self.expect_str()?;
            self.eat_semi();
            return Ok(ModuleItem::Import(ImportDecl { is_type, default_binding: None, namespace: None, named: Vec::new(), source, span: start.merge(end) }));
        }
        let (mut default_binding, mut namespace, mut named) = (None, None, Vec::new());
        if !self.at(TokKind::LBrace) && !self.at(TokKind::Star) {
            default_binding = Some(self.expect_binding_ident()?.0);
            let _ = self.eat(TokKind::Comma);
        }
        if self.eat(TokKind::Star) {
            self.expect_kw_or_err(Kw::As, "expected `as` after `*`")?;
            namespace = Some(self.expect_binding_ident()?.0);
        } else if self.eat(TokKind::LBrace) {
            named = self.parse_named_specs(true)?.0.into_iter().map(|(is_type, imported, local, span)| ImportSpec { is_type, imported, local, span }).collect();
        }
        self.expect_kw_or_err(Kw::From, "expected `from` in import declaration")?;
        let (source, end) = self.expect_str()?;
        self.eat_semi();
        Ok(ModuleItem::Import(ImportDecl { is_type, default_binding, namespace, named, source, span: start.merge(end) }))
    }
    fn parse_export(&mut self, decorators: Vec<Decorator>) -> PResult<ModuleItem> {
        let start = self.bump(false).span;
        if self.eat_kw(Kw::Default) {
            let value = if self.at_kw(Kw::Function) || (self.at_kw(Kw::Async) && self.peek_second_is_fn()) {
                ExportDefaultValue::Fn(self.parse_fn_decl(false, true)?)
            } else if self.at_kw(Kw::Class) || (self.mode.allows_ts() && self.at_kw(Kw::Abstract) && matches!(self.peek_second_kind(), Some(TokKind::Kw(Kw::Class, _)))) {
                ExportDefaultValue::Class(self.parse_class_decl(decorators, false, true)?)
            } else {
                let e = self.parse_expr_bp(0, true, false)?;
                self.eat_semi();
                ExportDefaultValue::Expr(e)
            };
            let end = self.peek(false).span;
            return Ok(ModuleItem::ExportDefault { value, span: start.merge(end) });
        }
        let is_type = self.mode.allows_ts() && self.at_kw(Kw::Type) && matches!(self.peek_second_kind(), Some(TokKind::LBrace | TokKind::Star));
        if is_type { self.bump(false); }
        if self.eat(TokKind::Star) {
            let alias = self.eat_kw(Kw::As).then(|| self.expect_prop_ident().map(|x| x.0)).transpose()?;
            self.expect_kw_or_err(Kw::From, "expected `from` in export-all declaration")?;
            let (source, end) = self.expect_str()?;
            self.eat_semi();
            return Ok(ModuleItem::ExportAll { is_type, alias, source, span: start.merge(end) });
        }
        if self.eat(TokKind::LBrace) {
            let (raw, rbrace) = self.parse_named_specs(false)?;
            let specifiers = raw.into_iter().map(|(is_type, local, exported, span)| ExportSpec { is_type, local, exported, span }).collect();
            let source = self.eat_kw(Kw::From).then(|| self.expect_str().map(|x| x.0)).transpose()?;
            self.eat_semi();
            return Ok(ModuleItem::ExportNamed { is_type, decl: None, specifiers, source, span: start.merge(rbrace) });
        }
        if self.mode.allows_ts() && self.eat(TokKind::Eq) {
            let e = self.parse_expr_bp(0, true, false)?;
            self.eat_semi();
            return Ok(ModuleItem::ExportDefault { span: start.merge(e.span()), value: ExportDefaultValue::Expr(e) });
        }
        let decl = Box::new(self.parse_stmt_with_decorators(decorators, false)?);
        let end = self.peek(false).span;
        Ok(ModuleItem::ExportNamed { is_type: false, decl: Some(decl), specifiers: Vec::new(), source: None, span: start.merge(end) })
    }
    fn peek_second_is_fn(&mut self) -> bool { let s = self.peek_second(); !s.had_newline_before && matches!(s.kind, TokKind::Kw(Kw::Function, _)) }
    fn next_starts_decl_ident(&mut self) -> bool {
        let s = self.peek_second();
        !s.had_newline_before && (matches!(s.kind, TokKind::Ident(_)) || matches!(s.kind, TokKind::Kw(k, _) if k.is_contextual()))
    }
    fn next_starts_ns(&mut self) -> bool { let s = self.peek_second(); !s.had_newline_before && matches!(s.kind, TokKind::Ident(_) | TokKind::Str(_)) }
    fn parse_stmt(&mut self) -> PResult<Stmt> {
        let decorators = if self.at(TokKind::At) { self.parse_decorators()? } else { Vec::new() };
        self.parse_stmt_with_decorators(decorators, false)
    }
    fn parse_stmt_with_decorators(&mut self, decorators: Vec<Decorator>, declare: bool) -> PResult<Stmt> {
        let tok = self.peek(true).clone();
        self.with_depth(tok.span, |p| {
            if p.mode.allows_ts() && !declare && p.at_kw(Kw::Declare) {
                let next = p.peek_second();
                if !next.had_newline_before {
                    if matches!(&next.kind, TokKind::Ident(s) if s == "global") {
                        p.bump(false); p.bump(false);
                        return p.parse_namespace_body(true, "global".into(), false, tok.span);
                    }
                    if matches!(next.kind, TokKind::Kw(Kw::Var | Kw::Let | Kw::Const | Kw::Function | Kw::Async | Kw::Class | Kw::Abstract | Kw::Interface | Kw::Type | Kw::Enum | Kw::Namespace | Kw::Module, _)) {
                        p.bump(false);
                        return p.parse_stmt_with_decorators(decorators, true);
                    }
                }
            }
            if !decorators.is_empty() { return Ok(Stmt::ClassDecl(p.parse_class_decl(decorators, declare, false)?)); }
            match tok.kind {
                TokKind::Semi => { p.bump(false); Ok(Stmt::Empty(tok.span)) }
                TokKind::LBrace => Ok(Stmt::Block(p.parse_block()?)),
                TokKind::Kw(Kw::Const, _) if p.mode.allows_ts() && matches!(p.peek_second_kind(), Some(TokKind::Kw(Kw::Enum, _))) => {
                    p.bump(false); p.parse_enum_decl(declare, true, tok.span)
                }
                TokKind::Kw(Kw::Let | Kw::Const | Kw::Var, _) => {
                    let kind = p.eat_var_kind().unwrap();
                    let decls = p.parse_var_declarators(true)?;
                    p.eat_semi();
                    Ok(Stmt::VarDecl { kind, declare, decls, span: tok.span })
                }
                TokKind::Kw(Kw::Function, _) => Ok(Stmt::FnDecl(p.parse_fn_decl(declare, false)?)),
                TokKind::Kw(Kw::Async, _) if p.peek_second_is_fn() => Ok(Stmt::FnDecl(p.parse_fn_decl(declare, false)?)),
                TokKind::Kw(Kw::Class, _) => Ok(Stmt::ClassDecl(p.parse_class_decl(Vec::new(), declare, false)?)),
                TokKind::Kw(Kw::Abstract, _) if p.mode.allows_ts() && matches!(p.peek_second_kind(), Some(TokKind::Kw(Kw::Class, _))) => {
                    Ok(Stmt::ClassDecl(p.parse_class_decl(Vec::new(), declare, false)?))
                }
                TokKind::Kw(Kw::Interface, _) if p.mode.allows_ts() && p.next_starts_decl_ident() => p.parse_interface_decl(declare),
                TokKind::Kw(Kw::Type, _) if p.mode.allows_ts() && p.next_starts_decl_ident() => p.parse_type_alias(declare),
                TokKind::Kw(Kw::Enum, _) if p.mode.allows_ts() => p.parse_enum_decl(declare, false, tok.span),
                TokKind::Kw(Kw::Namespace | Kw::Module, _) if p.mode.allows_ts() && p.next_starts_ns() => p.parse_namespace_decl(declare),
                TokKind::Kw(Kw::If, _) => {
                    p.bump(false); let cond = p.parse_paren_expr()?;
                    let then_branch = Box::new(p.parse_stmt()?);
                    let else_branch = p.eat_kw(Kw::Else).then(|| p.parse_stmt().map(Box::new)).transpose()?;
                    Ok(Stmt::If { cond, then_branch, else_branch, span: tok.span })
                }
                TokKind::Kw(Kw::Switch, _) => p.parse_switch_stmt(),
                TokKind::Kw(Kw::For, _) => p.parse_for_stmt(),
                TokKind::Kw(Kw::While, _) => {
                    p.bump(false); let cond = p.parse_paren_expr()?;
                    Ok(Stmt::While { cond, body: Box::new(p.parse_stmt()?), span: tok.span })
                }
                TokKind::Kw(Kw::Do, _) => {
                    p.bump(false);
                    let body = Box::new(p.parse_stmt()?);
                    p.expect_kw_or_err(Kw::While, "expected `while`")?;
                    let cond = p.parse_paren_expr()?;
                    let _ = p.eat(TokKind::Semi);
                    Ok(Stmt::DoWhile { body, cond, span: tok.span })
                }
                TokKind::Kw(Kw::Try, _) => p.parse_try_stmt(),
                TokKind::Kw(Kw::Return, _) => {
                    p.bump(false);
                    let n = p.peek(true);
                    let val = if n.had_newline_before || matches!(n.kind, TokKind::Semi | TokKind::RBrace | TokKind::Eof) { None }
                        else { Some(p.parse_expr_bp(0, true, true)?) };
                    p.eat_semi();
                    Ok(Stmt::Return(val, tok.span))
                }
                TokKind::Kw(Kw::Throw, _) => {
                    p.bump(false);
                    if p.peek(true).had_newline_before { p.error(tok.span, "E_THROW", "illegal newline after `throw`"); }
                    let val = p.parse_expr_bp(0, true, true)?;
                    p.eat_semi();
                    Ok(Stmt::Throw(val, tok.span))
                }
                TokKind::Kw(Kw::Break | Kw::Continue, _) => {
                    let is_break = matches!(p.bump(false).kind, TokKind::Kw(Kw::Break, _));
                    let label = (!p.peek(false).had_newline_before && matches!(p.peek(false).kind, TokKind::Ident(_)))
                        .then(|| p.expect_binding_ident().map(|x| x.0)).transpose()?;
                    p.eat_semi();
                    Ok(if is_break { Stmt::Break(label, tok.span) } else { Stmt::Continue(label, tok.span) })
                }
                TokKind::Kw(Kw::Debugger, _) => { p.bump(false); p.eat_semi(); Ok(Stmt::Empty(tok.span)) }
                _ => {
                    if matches!(tok.kind, TokKind::Ident(_) | TokKind::Kw(_, _)) && p.peek_second_kind() == Some(TokKind::Colon) {
                        let (label, _) = p.expect_binding_ident()?;
                        p.bump(false);
                        return Ok(Stmt::Labeled { label, body: Box::new(p.parse_stmt()?), span: tok.span });
                    }
                    let expr = p.parse_expr_bp(0, true, true)?;
                    p.eat_semi();
                    Ok(Stmt::Expr(expr, tok.span))
                }
            }
        })
    }
    fn parse_block(&mut self) -> PResult<Block> {
        let start = self.expect(TokKind::LBrace, "E_BLK", "expected `{`")?;
        self.with_depth(start, |p| {
            let mut stmts = Vec::new();
            while !p.at(TokKind::RBrace) && !p.at_eof() && p.diags.len() < MAX_ERRORS {
                let before = p.peek(true).span.start;
                match p.parse_stmt() {
                    Ok(s) => stmts.push(s),
                    Err(()) if p.hit_depth_limit => return Err(()),
                    Err(()) => p.synchronize(before),
                }
            }
            let end = p.expect(TokKind::RBrace, "E_BLK", "expected `}`")?;
            Ok(Block { stmts, span: start.merge(end) })
        })
    }
    fn parse_var_declarators(&mut self, allow_in: bool) -> PResult<Vec<VarDeclarator>> {
        let mut decls = Vec::new();
        loop {
            let start = self.peek(false).span;
            let pat = self.parse_pattern()?;
            let definite = self.mode.allows_ts() && self.eat(TokKind::Bang);
            let ty = (self.mode.allows_ts() && self.eat(TokKind::Colon)).then(|| self.parse_type()).transpose()?;
            let init = self.eat(TokKind::Eq).then(|| self.parse_expr_bp(0, allow_in, false)).transpose()?;
            let end = init.as_ref().map_or(start, Expr::span);
            decls.push(VarDeclarator { pat, ty, definite, init, span: start.merge(end) });
            if !self.eat(TokKind::Comma) { break; }
        }
        Ok(decls)
    }
    fn parse_fn_decl(&mut self, declare: bool, allow_anon: bool) -> PResult<FnDecl> {
        let start = self.peek(false).span;
        let is_async = self.eat_kw(Kw::Async);
        self.expect_kw_or_err(Kw::Function, "expected `function`")?;
        let is_generator = self.eat(TokKind::Star);
        let name = if allow_anon && matches!(self.peek(false).kind, TokKind::LParen | TokKind::Lt) { None } else { Some(self.expect_binding_ident()?.0) };
        let type_params = if self.mode.allows_ts() && self.at(TokKind::Lt) { self.parse_type_params()? } else { Vec::new() };
        self.expect(TokKind::LParen, "E_FN", "expected `(`")?;
        let params = self.parse_param_list(false)?;
        let ret_type = (self.mode.allows_ts() && self.eat(TokKind::Colon)).then(|| self.parse_return_type().map(Box::new)).transpose()?;
        let body = if self.at(TokKind::LBrace) { Some(self.parse_block()?) } else { self.eat_semi(); None };
        let end = body.as_ref().map_or(start, |b| b.span);
        Ok(FnDecl { is_async, is_generator, declare, name, type_params, params, ret_type, body, span: start.merge(end) })
    }
    fn parse_class_decl(&mut self, decorators: Vec<Decorator>, declare: bool, allow_anon: bool) -> PResult<ClassDecl> {
        let start = self.peek(false).span;
        let is_abstract = self.mode.allows_ts() && self.eat_kw(Kw::Abstract);
        self.expect_kw_or_err(Kw::Class, "expected `class`")?;
        let name = if self.at(TokKind::LBrace) || (allow_anon && matches!(self.peek(false).kind, TokKind::Lt | TokKind::Kw(Kw::Extends | Kw::Implements, _))) {
            None
        } else { Some(self.expect_binding_ident()?.0) };
        let type_params = if self.mode.allows_ts() && self.at(TokKind::Lt) { self.parse_type_params()? } else { Vec::new() };
        let extends = if self.eat_kw(Kw::Extends) {
            let base = Box::new(self.parse_dotted_ident()?);
            let targs = if self.mode.allows_ts() && self.at(TokKind::Lt) { self.parse_type_args()? } else { Vec::new() };
            Some((base, targs))
        } else { None };
        let mut implements = Vec::new();
        if self.mode.allows_ts() && self.eat_kw(Kw::Implements) {
            loop { implements.push(self.parse_type_ref()?); if !self.eat(TokKind::Comma) { break; } }
        }
        self.expect(TokKind::LBrace, "E_CLASS", "expected `{`")?;
        let mut members = Vec::new();
        while !self.at(TokKind::RBrace) && !self.at_eof() {
            if !self.eat(TokKind::Semi) { members.push(self.parse_class_member()?); }
        }
        let end = self.expect(TokKind::RBrace, "E_CLASS", "expected `}`")?;
        Ok(ClassDecl { decorators, declare, is_abstract, name, type_params, extends, implements, members, span: start.merge(end) })
    }
    fn eat_visibility(&mut self) -> Option<Visibility> {
        if !self.mode.allows_ts() || !self.modifier_continues() { return None; }
        let v = match self.peek(false).kind {
            TokKind::Kw(Kw::Public, _) => Visibility::Public,
            TokKind::Kw(Kw::Protected, _) => Visibility::Protected,
            TokKind::Kw(Kw::Private, _) => Visibility::Private,
            _ => return None,
        };
        self.bump(false);
        Some(v)
    }
    fn parse_class_member(&mut self) -> PResult<ClassMember> {
        let decorators = if self.at(TokKind::At) { self.parse_decorators()? } else { Vec::new() };
        let span = self.peek(false).span;
        if self.at_kw(Kw::Static) && self.peek_second_kind() == Some(TokKind::LBrace) {
            self.bump(false);
            return Ok(ClassMember::StaticBlock(self.parse_block()?, span));
        }
        let (mut visibility, mut is_static, mut is_readonly, mut is_abstract, mut is_override, mut is_async, mut kind) =
            (None, false, false, false, false, false, MethodKind::Method);
        loop {
            if let Some(v) = self.eat_visibility() { visibility = Some(v); }
            else if self.at_kw(Kw::Static) && self.modifier_continues() { is_static = true; self.bump(false); }
            else if self.mode.allows_ts() && self.at_kw(Kw::Readonly) && self.modifier_continues() { is_readonly = true; self.bump(false); }
            else if self.mode.allows_ts() && self.at_kw(Kw::Abstract) && self.modifier_continues() { is_abstract = true; self.bump(false); }
            else if self.mode.allows_ts() && self.at_kw(Kw::Override) && self.modifier_continues() { is_override = true; self.bump(false); }
            else if self.at_kw(Kw::Async) && self.modifier_continues() && !self.peek_second().had_newline_before { is_async = true; self.bump(false); }
            else if self.at_kw(Kw::Get) && self.modifier_continues() { kind = MethodKind::Get; self.bump(false); }
            else if self.at_kw(Kw::Set) && self.modifier_continues() { kind = MethodKind::Set; self.bump(false); }
            else { break; }
        }
        if self.mode.allows_ts() {
            if let Some(sig) = self.try_parse_index_sig(is_readonly, span)? { self.eat_semi(); return Ok(ClassMember::IndexSig(sig)); }
        }
        let is_generator = self.eat(TokKind::Star);
        let key = self.parse_prop_key()?;
        if kind == MethodKind::Method && !is_static && matches!(&key, PropKey::Ident(s) if s == "constructor") { kind = MethodKind::Constructor; }
        let optional = self.mode.allows_ts() && self.eat(TokKind::Question);
        if self.at(TokKind::LParen) || (self.mode.allows_ts() && self.at(TokKind::Lt)) {
            let type_params = if self.mode.allows_ts() && self.at(TokKind::Lt) { self.parse_type_params()? } else { Vec::new() };
            self.expect(TokKind::LParen, "E_CLASS", "expected `(`")?;
            let params = self.parse_param_list(kind == MethodKind::Constructor)?;
            let ret_type = (self.mode.allows_ts() && self.eat(TokKind::Colon)).then(|| self.parse_return_type()).transpose()?;
            let body = if self.at(TokKind::LBrace) { Some(self.parse_block()?) } else { self.eat_semi(); None };
            Ok(ClassMember::Method { decorators, visibility, is_static, is_abstract, is_override, is_async, is_generator, kind, optional, key, type_params, params, ret_type, body, span })
        } else {
            let definite = self.mode.allows_ts() && self.eat(TokKind::Bang);
            let ty = (self.mode.allows_ts() && self.eat(TokKind::Colon)).then(|| self.parse_type()).transpose()?;
            let init = self.eat(TokKind::Eq).then(|| self.parse_expr_bp(0, true, false)).transpose()?;
            self.eat_semi();
            Ok(ClassMember::Field { decorators, visibility, is_static, is_readonly, is_abstract, is_override, optional, definite, key, ty, init, span })
        }
    }
    fn parse_interface_decl(&mut self, declare: bool) -> PResult<Stmt> {
        let span = self.bump(false).span;
        let (name, _) = self.expect_binding_ident()?;
        let type_params = if self.at(TokKind::Lt) { self.parse_type_params()? } else { Vec::new() };
        let mut extends = Vec::new();
        if self.eat_kw(Kw::Extends) {
            loop { extends.push(self.parse_type_ref()?); if !self.eat(TokKind::Comma) { break; } }
        }
        Ok(Stmt::InterfaceDecl { declare, name, type_params, extends, members: self.parse_type_member_block()?, span })
    }
    fn parse_type_alias(&mut self, declare: bool) -> PResult<Stmt> {
        let span = self.bump(false).span;
        let (name, _) = self.expect_binding_ident()?;
        let type_params = if self.at(TokKind::Lt) { self.parse_type_params()? } else { Vec::new() };
        self.expect(TokKind::Eq, "E_TYPE", "expected `=` in type alias")?;
        let ty = self.parse_type()?;
        self.eat_semi();
        Ok(Stmt::TypeAlias { declare, name, type_params, ty, span })
    }
    fn parse_enum_decl(&mut self, declare: bool, is_const: bool, start: Span) -> PResult<Stmt> {
        self.expect_kw_or_err(Kw::Enum, "expected `enum`")?;
        let (name, _) = self.expect_binding_ident()?;
        self.expect(TokKind::LBrace, "E_ENUM", "expected `{`")?;
        let mut members = Vec::new();
        while !self.at(TokKind::RBrace) && !self.at_eof() {
            let span = self.peek(false).span;
            let mname = if matches!(self.peek(false).kind, TokKind::Str(_)) { self.expect_str()?.0 } else { self.expect_prop_ident()?.0 };
            let init = self.eat(TokKind::Eq).then(|| self.parse_expr_bp(0, true, false)).transpose()?;
            members.push(EnumMember { name: mname, init, span });
            if !self.eat(TokKind::Comma) { break; }
        }
        let end = self.expect(TokKind::RBrace, "E_ENUM", "expected `}`")?;
        Ok(Stmt::EnumDecl { declare, is_const, name, members, span: start.merge(end) })
    }
    fn parse_namespace_decl(&mut self, declare: bool) -> PResult<Stmt> {
        let start = self.bump(false).span;
        let (name, is_mod) = if matches!(self.peek(false).kind, TokKind::Str(_)) { (self.expect_str()?.0, true) } else { (self.parse_qualified_name()?, false) };
        if is_mod && !self.at(TokKind::LBrace) {
            self.eat_semi();
            return Ok(Stmt::NamespaceDecl { declare, name, is_module_literal: true, body: Vec::new(), span: start });
        }
        self.parse_namespace_body(declare, name, is_mod, start)
    }
    fn parse_namespace_body(&mut self, declare: bool, name: String, is_module_literal: bool, start: Span) -> PResult<Stmt> {
        self.expect(TokKind::LBrace, "E_NS", "expected `{`")?;
        let mut body = Vec::new();
        while !self.at(TokKind::RBrace) && !self.at_eof() { body.push(self.parse_module_item()?); }
        let end = self.expect(TokKind::RBrace, "E_NS", "expected `}`")?;
        Ok(Stmt::NamespaceDecl { declare, name, is_module_literal, body, span: start.merge(end) })
    }
    fn parse_switch_stmt(&mut self) -> PResult<Stmt> {
        let start = self.bump(false).span;
        let disc = self.parse_paren_expr()?;
        self.expect(TokKind::LBrace, "E_SW", "expected `{`")?;
        let mut cases = Vec::new();
        while !self.at(TokKind::RBrace) && !self.at_eof() {
            let span = self.peek(false).span;
            let test = if self.eat_kw(Kw::Case) { Some(self.parse_expr_bp(0, true, true)?) }
                else if self.eat_kw(Kw::Default) { None }
                else { self.error(span, "E_SW", "expected `case` or `default`"); return Err(()); };
            self.expect(TokKind::Colon, "E_SW", "expected `:`")?;
            let mut stmts = Vec::new();
            while !self.at(TokKind::RBrace) && !self.at_kw(Kw::Case) && !self.at_kw(Kw::Default) && !self.at_eof() {
                stmts.push(self.parse_stmt()?);
            }
            cases.push(SwitchCase { test, stmts, span });
        }
        let end = self.expect(TokKind::RBrace, "E_SW", "expected `}`")?;
        Ok(Stmt::Switch { disc, cases, span: start.merge(end) })
    }
    fn finish_for_iter(&mut self, is_await: bool, left: ForHead, start: Span) -> PResult<Stmt> {
        let is_of = self.eat_kw(Kw::Of);
        if !is_of { self.expect_kw_or_err(Kw::In, "expected `in` or `of`")?; }
        let right = self.parse_expr_bp(0, true, !is_of)?;
        self.expect(TokKind::RParen, "E_FOR", "expected `)`")?;
        let body = Box::new(self.parse_stmt()?);
        Ok(if is_of { Stmt::ForOf { is_await, left, right, body, span: start } } else { Stmt::ForIn { left, right, body, span: start } })
    }
    fn parse_for_stmt(&mut self) -> PResult<Stmt> {
        let start = self.bump(false).span;
        let is_await = self.eat_kw(Kw::Await);
        self.expect(TokKind::LParen, "E_FOR", "expected `(`")?;
        let init = if self.at(TokKind::Semi) {
            None
        } else if let Some(kind) = self.eat_var_kind() {
            let mut decls = self.parse_var_declarators(false)?;
            if decls.len() == 1 && decls[0].init.is_none() && (self.at_kw(Kw::Of) || self.at_kw(Kw::In)) {
                let d = decls.remove(0);
                return self.finish_for_iter(is_await, ForHead::Var(kind, d.pat, d.ty), start);
            }
            Some(ForInit::Var(kind, decls))
        } else {
            let expr = self.parse_expr_bp(0, false, true)?;
            if self.at_kw(Kw::Of) || self.at_kw(Kw::In) { return self.finish_for_iter(is_await, ForHead::Expr(expr), start); }
            Some(ForInit::Expr(expr))
        };
        self.expect(TokKind::Semi, "E_FOR", "expected `;`")?;
        let cond = (!self.at(TokKind::Semi)).then(|| self.parse_expr_bp(0, true, true)).transpose()?;
        self.expect(TokKind::Semi, "E_FOR", "expected `;`")?;
        let update = (!self.at(TokKind::RParen)).then(|| self.parse_expr_bp(0, true, true)).transpose()?;
        self.expect(TokKind::RParen, "E_FOR", "expected `)`")?;
        Ok(Stmt::For { init, cond, update, body: Box::new(self.parse_stmt()?), span: start })
    }
    fn parse_try_stmt(&mut self) -> PResult<Stmt> {
        let span = self.bump(false).span;
        let block = self.parse_block()?;
        let catch = if self.eat_kw(Kw::Catch) {
            let cs = self.peek(false).span;
            let (param, ty) = if self.eat(TokKind::LParen) {
                let p = self.parse_pattern()?;
                let t = (self.mode.allows_ts() && self.eat(TokKind::Colon)).then(|| self.parse_type()).transpose()?;
                self.expect(TokKind::RParen, "E_TRY", "expected `)`")?;
                (Some(p), t)
            } else { (None, None) };
            Some(CatchClause { param, ty, body: self.parse_block()?, span: cs })
        } else { None };
        let finally = self.eat_kw(Kw::Finally).then(|| self.parse_block()).transpose()?;
        Ok(Stmt::Try { block, catch, finally, span })
    }
    fn parse_param_list(&mut self, ctor_props: bool) -> PResult<Vec<Param>> {
        let mut params = Vec::new();
        while !self.at(TokKind::RParen) && !self.at_eof() {
            let decorators = if self.at(TokKind::At) { self.parse_decorators()? } else { Vec::new() };
            let span = self.peek(false).span;
            let (mut visibility, mut is_readonly) = (None, false);
            if ctor_props && self.mode.allows_ts() {
                loop {
                    if let Some(v) = self.eat_visibility() { visibility = Some(v); }
                    else if self.at_kw(Kw::Readonly) && self.modifier_continues() { is_readonly = true; self.bump(false); }
                    else { break; }
                }
            }
            let is_rest = self.eat(TokKind::DotDotDot);
            let pat = if self.mode.allows_ts() && self.at_kw(Kw::This) && params.is_empty() {
                Pattern::Ident("this".into(), self.bump(false).span)
            } else { self.parse_pattern()? };
            let optional = self.mode.allows_ts() && self.eat(TokKind::Question);
            let ty = (self.mode.allows_ts() && self.eat(TokKind::Colon)).then(|| self.parse_type()).transpose()?;
            let default = self.eat(TokKind::Eq).then(|| self.parse_expr_bp(0, true, false)).transpose()?;
            params.push(Param { decorators, visibility, is_readonly, is_rest, pat, optional, ty, default, span });
            if !self.eat(TokKind::Comma) { break; }
        }
        self.expect(TokKind::RParen, "E_PARAM", "expected `)` closing parameter list")?;
        Ok(params)
    }
    fn parse_pattern(&mut self) -> PResult<Pattern> {
        let tok = self.peek(false).clone();
        self.with_depth(tok.span, |p| match tok.kind {
            TokKind::LBracket => {
                p.bump(false);
                let mut elems = Vec::new();
                while !p.at(TokKind::RBracket) && !p.at_eof() {
                    if p.eat(TokKind::Comma) { elems.push(None); continue; }
                    if p.eat(TokKind::DotDotDot) {
                        elems.push(Some(Pattern::Rest(Box::new(p.parse_pattern()?), tok.span)));
                        let _ = p.eat(TokKind::Comma);
                        break;
                    }
                    elems.push(Some(p.parse_pat_default()?));
                    if !p.eat(TokKind::Comma) { break; }
                }
                Ok(Pattern::Array(elems, tok.span.merge(p.expect(TokKind::RBracket, "E_PAT", "expected `]`")?)))
            }
            TokKind::LBrace => {
                p.bump(false);
                let mut props = Vec::new();
                while !p.at(TokKind::RBrace) && !p.at_eof() {
                    let span = p.peek(false).span;
                    if p.eat(TokKind::DotDotDot) {
                        props.push(ObjPatProp::Rest(p.parse_pattern()?, span));
                        let _ = p.eat(TokKind::Comma);
                        break;
                    }
                    let key = p.parse_prop_key()?;
                    if p.eat(TokKind::Colon) {
                        props.push(ObjPatProp::KeyValue { key, value: p.parse_pat_default()?, shorthand: false, span });
                    } else if let PropKey::Ident(ref name) = key {
                        let mut value = Pattern::Ident(name.clone(), span);
                        if p.eat(TokKind::Eq) { value = Pattern::Assign { left: Box::new(value), default: Box::new(p.parse_expr_bp(0, true, false)?), span }; }
                        props.push(ObjPatProp::KeyValue { key, value, shorthand: true, span });
                    } else { p.error(span, "E_PAT", "expected `:` in object pattern"); return Err(()); }
                    if !p.eat(TokKind::Comma) { break; }
                }
                Ok(Pattern::Object(props, tok.span.merge(p.expect(TokKind::RBrace, "E_PAT", "expected `}`")?)))
            }
            _ => { let (name, span) = p.expect_binding_ident()?; Ok(Pattern::Ident(name, span)) }
        })
    }
    fn parse_pat_default(&mut self) -> PResult<Pattern> {
        let left = self.parse_pattern()?;
        if self.eat(TokKind::Eq) {
            let span = self.peek(false).span;
            Ok(Pattern::Assign { left: Box::new(left), default: Box::new(self.parse_expr_bp(0, true, false)?), span })
        } else { Ok(left) }
    }
    pub(crate) fn parse_expr_bp(&mut self, min_bp: u8, allow_in: bool, allow_comma: bool) -> PResult<Expr> {
        let start = self.peek(true).span;
        self.with_depth(start, |p| {
            let mut lhs = p.parse_prefix_expr(allow_in)?;
            loop {
                let tok = p.peek(false).clone();
                if tok.kind == TokKind::Eof { break; }
                if 33 >= min_bp {
                    if !tok.had_newline_before && matches!(tok.kind, TokKind::PlusPlus | TokKind::MinusMinus) {
                        p.bump(false);
                        let op = if tok.kind == TokKind::PlusPlus { UnaryOp::Inc } else { UnaryOp::Dec };
                        lhs = Expr::Unary { span: lhs.span().merge(tok.span), op, arg: Box::new(lhs), prefix: false };
                        continue;
                    }
                    if p.mode.allows_ts() && !tok.had_newline_before && tok.kind == TokKind::Bang {
                        p.bump(false);
                        lhs = Expr::NonNull { span: lhs.span().merge(tok.span), expr: Box::new(lhs) };
                        continue;
                    }
                    if matches!(tok.kind, TokKind::Dot | TokKind::QuestionDot | TokKind::LBracket | TokKind::LParen) {
                        lhs = p.parse_postfix_op(lhs)?;
                        continue;
                    }
                    if p.mode.allows_ts() && tok.kind == TokKind::Lt && !p.failed_call_targs.contains(&tok.span.start) {
                        let cp = p.checkpoint();
                        if let Ok(targs) = p.parse_type_args() {
                            if p.at(TokKind::LParen) {
                                let (ls, args) = (lhs.span(), p.parse_call_args()?);
                                lhs = p.make_call(lhs, targs, args, false, false, ls);
                                continue;
                            }
                            if matches!(p.peek(false).kind, TokKind::TemplateNoSub(_) | TokKind::TemplateHead(_)) {
                                let (quasis, exprs, ts) = p.parse_template_parts()?;
                                lhs = Expr::TaggedTemplate { span: lhs.span().merge(ts), tag: Box::new(lhs), quasis, exprs };
                                continue;
                            }
                        }
                        if p.hit_depth_limit { return Err(()); }
                        p.restore(cp);
                        p.failed_call_targs.insert(tok.span.start);
                    }
                    if matches!(tok.kind, TokKind::TemplateNoSub(_) | TokKind::TemplateHead(_)) {
                        let (quasis, exprs, ts) = p.parse_template_parts()?;
                        lhs = Expr::TaggedTemplate { span: lhs.span().merge(ts), tag: Box::new(lhs), quasis, exprs };
                        continue;
                    }
                }
                if p.mode.allows_ts() && !tok.had_newline_before && matches!(tok.kind, TokKind::Kw(Kw::As | Kw::Satisfies, _)) && 21 >= min_bp {
                    let is_as = matches!(p.bump(false).kind, TokKind::Kw(Kw::As, _));
                    let (ty, span) = (Box::new(p.parse_type()?), lhs.span().merge(tok.span));
                    lhs = if is_as { Expr::As { expr: Box::new(lhs), ty, span } } else { Expr::Satisfies { expr: Box::new(lhs), ty, span } };
                    continue;
                }
                if let Some(op) = tok_to_assign(&tok.kind) {
                    if 4 < min_bp { break; }
                    p.bump(false);
                    let right = p.parse_expr_bp(3, allow_in, false)?;
                    lhs = Expr::Assign { span: lhs.span().merge(right.span()), op, left: Box::new(lhs), right: Box::new(right) };
                    continue;
                }
                if tok.kind == TokKind::Question {
                    if 6 < min_bp { break; }
                    p.bump(false);
                    let then_expr = p.parse_expr_bp(0, true, false)?;
                    p.expect(TokKind::Colon, "E_TERN", "expected `:`")?;
                    let else_expr = p.parse_expr_bp(5, allow_in, false)?;
                    lhs = Expr::Ternary { span: lhs.span().merge(else_expr.span()), cond: Box::new(lhs), then_expr: Box::new(then_expr), else_expr: Box::new(else_expr) };
                    continue;
                }
                let Some((op, l_bp, r_bp)) = tok_to_binary(&tok.kind, allow_in, allow_comma) else { break };
                if l_bp < min_bp { break; }
                p.bump(false);
                let right = p.parse_expr_bp(r_bp, allow_in, allow_comma && op == BinaryOp::Comma)?;
                lhs = Expr::Binary { span: lhs.span().merge(right.span()), op, left: Box::new(lhs), right: Box::new(right) };
            }
            Ok(lhs)
        })
    }
    fn parse_member_prop(&mut self, optional: bool, lhs: Expr) -> PResult<Expr> {
        let (prop, ps) = match self.peek(false).kind.clone() {
            TokKind::PrivateIdent(s) => (MemberProp::Private(s), self.bump(false).span),
            _ => { let (s, sp) = self.expect_prop_ident()?; (MemberProp::Ident(s), sp) }
        };
        Ok(Expr::Member { span: lhs.span().merge(ps), object: Box::new(lhs), prop, optional })
    }
    fn parse_postfix_op(&mut self, lhs: Expr) -> PResult<Expr> {
        let ls = lhs.span();
        match self.bump(false).kind {
            TokKind::Dot => self.parse_member_prop(false, lhs),
            TokKind::QuestionDot if self.at(TokKind::LParen) => {
                let args = self.parse_call_args()?;
                Ok(self.make_call(lhs, Vec::new(), args, true, false, ls))
            }
            TokKind::QuestionDot if self.mode.allows_ts() && self.at(TokKind::Lt) => {
                let (ta, args) = (self.parse_type_args()?, self.parse_call_args()?);
                Ok(self.make_call(lhs, ta, args, true, false, ls))
            }
            TokKind::QuestionDot if self.eat(TokKind::LBracket) => {
                let idx = self.parse_expr_bp(0, true, true)?;
                let end = self.expect(TokKind::RBracket, "E_MEM", "expected `]`")?;
                Ok(Expr::Member { span: ls.merge(end), object: Box::new(lhs), prop: MemberProp::Computed(Box::new(idx)), optional: true })
            }
            TokKind::QuestionDot => self.parse_member_prop(true, lhs),
            TokKind::LBracket => {
                let idx = self.parse_expr_bp(0, true, true)?;
                let end = self.expect(TokKind::RBracket, "E_MEM", "expected `]`")?;
                Ok(Expr::Member { span: ls.merge(end), object: Box::new(lhs), prop: MemberProp::Computed(Box::new(idx)), optional: false })
            }
            TokKind::LParen => {
                let args = self.parse_expr_list(TokKind::RParen, false)?.0.into_iter().flatten().collect();
                Ok(self.make_call(lhs, Vec::new(), args, false, false, ls))
            }
            _ => unreachable!(),
        }
    }
    fn parse_call_args(&mut self) -> PResult<Vec<Expr>> {
        self.expect(TokKind::LParen, "E_CALL", "expected `(`")?;
        Ok(self.parse_expr_list(TokKind::RParen, false)?.0.into_iter().flatten().collect())
    }
    fn parse_expr_list(&mut self, close: TokKind, allow_holes: bool) -> PResult<(Vec<Option<Expr>>, Span)> {
        let mut items = Vec::new();
        while !self.at(close.clone()) && !self.at_eof() {
            if allow_holes && self.eat(TokKind::Comma) { items.push(None); continue; }
            let expr = if self.at(TokKind::DotDotDot) {
                let s = self.bump(true).span;
                Expr::Spread(Box::new(self.parse_expr_bp(0, true, false)?), s)
            } else { self.parse_expr_bp(0, true, false)? };
            items.push(Some(expr));
            if !self.eat(TokKind::Comma) { break; }
        }
        let end = self.expect(close, "E_LIST", "expected closing delimiter")?;
        Ok((items, end))
    }
    fn parse_prefix_expr(&mut self, allow_in: bool) -> PResult<Expr> {
        let tok = self.peek(true).clone();
        let uop = match tok.kind {
            TokKind::Bang => Some(UnaryOp::Not), TokKind::Tilde => Some(UnaryOp::BitNot),
            TokKind::Plus => Some(UnaryOp::Plus), TokKind::Minus => Some(UnaryOp::Minus),
            TokKind::PlusPlus => Some(UnaryOp::Inc), TokKind::MinusMinus => Some(UnaryOp::Dec),
            TokKind::Kw(Kw::TypeOf, _) => Some(UnaryOp::TypeOf), TokKind::Kw(Kw::Void, _) => Some(UnaryOp::Void),
            TokKind::Kw(Kw::Delete, _) => Some(UnaryOp::Delete), TokKind::Kw(Kw::Await, _) => Some(UnaryOp::Await),
            _ => None,
        };
        if let Some(op) = uop {
            self.bump(false);
            let arg = self.parse_expr_bp(31, allow_in, false)?;
            return Ok(Expr::Unary { span: tok.span.merge(arg.span()), op, arg: Box::new(arg), prefix: true });
        }
        if matches!(tok.kind, TokKind::Kw(Kw::Yield, _)) {
            self.bump(false);
            let n = self.peek(true);
            if n.had_newline_before || matches!(n.kind, TokKind::Semi | TokKind::RBrace | TokKind::RParen | TokKind::RBracket | TokKind::Comma | TokKind::Colon | TokKind::Eof) {
                return Ok(Expr::Unary { op: UnaryOp::Yield, arg: Box::new(Expr::Ident("undefined".into(), tok.span)), prefix: true, span: tok.span });
            }
            let op = if self.eat(TokKind::Star) { UnaryOp::YieldDelegate } else { UnaryOp::Yield };
            let arg = self.parse_expr_bp(3, allow_in, false)?;
            return Ok(Expr::Unary { span: tok.span.merge(arg.span()), op, arg: Box::new(arg), prefix: true });
        }
        if matches!(tok.kind, TokKind::Kw(Kw::New, _)) {
            self.bump(false);
            let mut callee = self.parse_primary(allow_in)?;
            while self.at(TokKind::Dot) || self.at(TokKind::LBracket) { callee = self.parse_postfix_op(callee)?; }
            let targs = if self.mode.allows_ts() && self.at(TokKind::Lt) {
                let cp = self.checkpoint();
                self.parse_type_args().unwrap_or_else(|()| { self.restore(cp); Vec::new() })
            } else { Vec::new() };
            let args = if self.at(TokKind::LParen) { self.parse_call_args()? } else { Vec::new() };
            return Ok(self.make_call(callee, targs, args, false, true, tok.span));
        }
        self.parse_primary(allow_in)
    }
    fn try_parse_arrow(&mut self, is_async: bool, start: Span, allow_in: bool) -> PResult<Expr> {
        let type_params = if self.mode.allows_ts() && self.at(TokKind::Lt) { self.parse_type_params()? } else { Vec::new() };
        self.expect(TokKind::LParen, "E_ARR", "expected `(`")?;
        let params = self.parse_param_list(false)?;
        let ret_type = (self.mode.allows_ts() && self.eat(TokKind::Colon)).then(|| self.parse_return_type().map(Box::new)).transpose()?;
        let arrow = self.peek(false);
        if arrow.kind != TokKind::Arrow || arrow.had_newline_before { return Err(()); }
        self.bump(false);
        self.finish_arrow(is_async, type_params, params, ret_type, start, allow_in)
    }
    fn finish_arrow(&mut self, is_async: bool, type_params: Vec<TypeParamDecl>, params: Vec<Param>, ret_type: Option<Box<TypeAnn>>, start: Span, allow_in: bool) -> PResult<Expr> {
        let body = if self.at(TokKind::LBrace) { ArrowBody::Block(self.parse_block()?) }
            else { ArrowBody::Expr(Box::new(self.parse_expr_bp(0, allow_in, false)?)) };
        let end = match &body { ArrowBody::Block(b) => b.span, ArrowBody::Expr(e) => e.span() };
        Ok(Expr::Arrow { is_async, type_params, params, ret_type, body, span: start.merge(end) })
    }
    fn single_param_arrow(&mut self, is_async: bool, name: String, nspan: Span, start: Span, allow_in: bool) -> PResult<Expr> {
        let param = Param { decorators: Vec::new(), visibility: None, is_readonly: false, is_rest: false, pat: Pattern::Ident(name, nspan), optional: false, ty: None, default: None, span: nspan };
        self.finish_arrow(is_async, Vec::new(), vec![param], None, start, allow_in)
    }
    fn maybe_ident_arrow(&mut self, s: String, span: Span, allow_in: bool) -> PResult<Expr> {
        if self.at(TokKind::Arrow) && !self.peek(false).had_newline_before {
            self.bump(false);
            self.single_param_arrow(false, s, span, span, allow_in)
        } else { Ok(Expr::Ident(s, span)) }
    }
    fn parse_primary(&mut self, allow_in: bool) -> PResult<Expr> {
        let tok = self.peek(true).clone();
        match tok.kind {
            TokKind::Num { raw, value, is_bigint } => { self.bump(true); Ok(Expr::Number { raw, value, is_bigint, span: tok.span }) }
            TokKind::Str(s) => { self.bump(true); Ok(Expr::Str(s, tok.span)) }
            TokKind::Kw(Kw::True, _) => { self.bump(true); Ok(Expr::Bool(true, tok.span)) }
            TokKind::Kw(Kw::False, _) => { self.bump(true); Ok(Expr::Bool(false, tok.span)) }
            TokKind::Kw(Kw::Null, _) => { self.bump(true); Ok(Expr::Null(tok.span)) }
            TokKind::Kw(Kw::This, _) => { self.bump(true); Ok(Expr::This(tok.span)) }
            TokKind::Kw(Kw::Super, _) => { self.bump(true); Ok(Expr::Super(tok.span)) }
            TokKind::PrivateIdent(s) => { self.bump(true); Ok(Expr::PrivateIdent(s, tok.span)) }
            TokKind::Regex { pattern, flags } => { self.bump(true); Ok(Expr::Regex { pattern, flags, span: tok.span }) }
            TokKind::TemplateNoSub(_) | TokKind::TemplateHead(_) => {
                let (quasis, exprs, span) = self.parse_template_parts()?;
                Ok(Expr::Template { quasis, exprs, span })
            }
            TokKind::Kw(Kw::Function, _) => Ok(Expr::FnExpr(Box::new(self.parse_fn_decl(false, true)?))),
            TokKind::Kw(Kw::Class, _) => Ok(Expr::ClassExpr(Box::new(self.parse_class_decl(Vec::new(), false, true)?))),
            TokKind::Kw(Kw::Async, _) => {
                let sec = self.peek_second();
                if !sec.had_newline_before {
                    if matches!(sec.kind, TokKind::Kw(Kw::Function, _)) { return Ok(Expr::FnExpr(Box::new(self.parse_fn_decl(false, true)?))); }
                    if matches!(sec.kind, TokKind::LParen | TokKind::Lt) {
                        let cp = self.checkpoint(); self.bump(false);
                        if let Ok(a) = self.try_parse_arrow(true, tok.span, allow_in) { return Ok(a); }
                        if self.hit_depth_limit { return Err(()); }
                        self.restore(cp);
                    } else if matches!(sec.kind, TokKind::Ident(_)) {
                        let cp = self.checkpoint(); self.bump(false);
                        let (name, nspan) = self.expect_binding_ident()?;
                        if self.at(TokKind::Arrow) && !self.peek(false).had_newline_before {
                            self.bump(false);
                            return self.single_param_arrow(true, name, nspan, tok.span, allow_in);
                        }
                        self.restore(cp);
                    }
                }
                self.bump(false);
                Ok(Expr::Ident("async".into(), tok.span))
            }
            TokKind::Kw(Kw::Import, _) => { self.bump(false); Ok(Expr::Ident("import".into(), tok.span)) }
            TokKind::Ident(s) => { self.bump(true); self.maybe_ident_arrow(s, tok.span, allow_in) }
            TokKind::Kw(kw, s) if kw.is_contextual() => { self.bump(true); self.maybe_ident_arrow(s, tok.span, allow_in) }
            TokKind::LParen => {
                let maybe_params = matches!(self.peek_second_kind(),
                    Some(TokKind::RParen | TokKind::DotDotDot | TokKind::LBrace | TokKind::LBracket | TokKind::Ident(_) | TokKind::Kw(Kw::This, _)))
                    || matches!(self.peek_second_kind(), Some(TokKind::Kw(k, _)) if k.is_contextual());
                if maybe_params && !self.failed_arrows.contains(&tok.span.start) {
                    let cp = self.checkpoint();
                    if let Ok(a) = self.try_parse_arrow(false, tok.span, allow_in) { return Ok(a); }
                    if self.hit_depth_limit { return Err(()); }
                    self.restore(cp);
                    self.failed_arrows.insert(tok.span.start);
                }
                self.bump(false);
                let inner = self.parse_expr_bp(0, true, true)?;
                Ok(Expr::Paren(Box::new(inner), tok.span.merge(self.expect(TokKind::RParen, "E_EXPR", "expected `)`")?)))
            }
            TokKind::Lt => {
                if self.mode.allows_ts() && !self.failed_generics.contains(&tok.span.start) && self.peek_second_kind() != Some(TokKind::Gt) {
                    let cp = self.checkpoint();
                    if let Ok(a) = self.try_parse_arrow(false, tok.span, allow_in) { return Ok(a); }
                    if self.hit_depth_limit { return Err(()); }
                    self.restore(cp);
                    self.failed_generics.insert(tok.span.start);
                }
                if self.mode.allows_jsx() { self.bump(false); self.parse_jsx_after_lt(tok.span) }
                else { self.error(tok.span, "E_EXPR", "unexpected `<` in expression"); Err(()) }
            }
            TokKind::LBracket => {
                self.bump(false);
                let (elems, end) = self.parse_expr_list(TokKind::RBracket, true)?;
                Ok(Expr::Array(elems, tok.span.merge(end)))
            }
            TokKind::LBrace => self.parse_object_lit(),
            _ => { self.error(tok.span, "E_EXPR", "expected expression"); Err(()) }
        }
    }
    fn parse_template_parts(&mut self) -> PResult<(Vec<String>, Vec<Expr>, Span)> {
        let first = self.bump(true);
        let start = first.span;
        match first.kind {
            TokKind::TemplateNoSub(s) => Ok((vec![s], Vec::new(), start)),
            TokKind::TemplateHead(head) => {
                let (mut quasis, mut exprs, mut end) = (vec![head], Vec::new(), start);
                loop {
                    if self.hit_depth_limit || self.lexer.state().template_depth > MAX_DEPTH { self.hit_depth_limit = true; return Err(()); }
                    exprs.push(self.parse_expr_bp(0, true, true)?);
                    if self.at_eof() { self.error(start, "E_TMPL", "unterminated template interpolation"); break; }
                    self.unread_peek();
                    let tail = self.lexer.scan_template_tail(&mut self.diags);
                    end = tail.span;
                    match tail.kind {
                        TokKind::TemplateMiddle(s) => quasis.push(s),
                        TokKind::TemplateTail(s) => { quasis.push(s); break; }
                        _ => break,
                    }
                }
                Ok((quasis, exprs, start.merge(end)))
            }
            _ => Err(()),
        }
    }
    fn parse_object_lit(&mut self) -> PResult<Expr> {
        let start = self.bump(false).span;
        let mut props = Vec::new();
        while !self.at(TokKind::RBrace) && !self.at_eof() {
            let span = self.peek(false).span;
            if self.eat(TokKind::DotDotDot) {
                props.push(ObjProp::Spread(self.parse_expr_bp(0, true, false)?, span));
            } else {
                let mod_ok = !matches!(self.peek_second_kind(), Some(TokKind::Colon | TokKind::Comma | TokKind::RBrace | TokKind::LParen | TokKind::Lt | TokKind::Eq));
                let is_async = mod_ok && self.at_kw(Kw::Async) && !self.peek_second().had_newline_before;
                if is_async { self.bump(false); }
                let kind = if !is_async && mod_ok && self.eat_kw(Kw::Get) { MethodKind::Get }
                    else if !is_async && mod_ok && self.eat_kw(Kw::Set) { MethodKind::Set }
                    else { MethodKind::Method };
                let is_generator = self.eat(TokKind::Star);
                let key = self.parse_prop_key()?;
                if self.at(TokKind::LParen) || (self.mode.allows_ts() && self.at(TokKind::Lt)) {
                    let type_params = if self.mode.allows_ts() && self.at(TokKind::Lt) { self.parse_type_params()? } else { Vec::new() };
                    self.expect(TokKind::LParen, "E_OBJ", "expected `(`")?;
                    let params = self.parse_param_list(false)?;
                    let ret_type = (self.mode.allows_ts() && self.eat(TokKind::Colon)).then(|| self.parse_return_type()).transpose()?;
                    props.push(ObjProp::Method { kind, is_async, is_generator, key, type_params, params, ret_type, body: self.parse_block()?, span });
                } else if self.eat(TokKind::Colon) {
                    props.push(ObjProp::KeyValue { key, value: self.parse_expr_bp(0, true, false)?, shorthand: false, span });
                } else if let PropKey::Ident(ref name) = key {
                    let mut value = Expr::Ident(name.clone(), span);
                    if self.eat(TokKind::Eq) { value = Expr::Assign { op: AssignOp::Assign, left: Box::new(value), right: Box::new(self.parse_expr_bp(0, true, false)?), span }; }
                    props.push(ObjProp::KeyValue { key, value, shorthand: true, span });
                } else { self.error(span, "E_OBJ", "expected `:` in object property"); return Err(()); }
            }
            if !self.eat(TokKind::Comma) { break; }
        }
        Ok(Expr::Object(props, start.merge(self.expect(TokKind::RBrace, "E_OBJ", "expected `}`")?)))
    }
    fn parse_jsx_name(&mut self) -> PResult<String> {
        self.unread_peek();
        let Some((mut name, _)) = self.lexer.scan_jsx_ident(&mut self.diags) else {
            let s = self.peek(false).span; self.error(s, "E_JSX", "expected JSX tag name"); return Err(());
        };
        while self.at(TokKind::Dot) || self.at(TokKind::Colon) {
            let sep = if self.eat(TokKind::Dot) { '.' } else { self.bump(false); ':' };
            self.unread_peek();
            let Some((seg, _)) = self.lexer.scan_jsx_ident(&mut self.diags) else {
                let s = self.peek(false).span; self.error(s, "E_JSX", "expected JSX member identifier"); return Err(());
            };
            name.push(sep); name.push_str(&seg);
        }
        Ok(name)
    }
    fn parse_jsx_after_lt(&mut self, start: Span) -> PResult<Expr> {
        self.with_depth(start, |p| {
            if p.eat(TokKind::Gt) {
                let (children, end) = p.parse_jsx_children(None, start)?;
                return Ok(Expr::JsxFragment { children, span: start.merge(end) });
            }
            let name = p.parse_jsx_name()?;
            let type_args = if p.mode.allows_ts() && p.at(TokKind::Lt) { p.parse_type_args()? } else { Vec::new() };
            let mut attrs = Vec::new();
            let self_closing = loop {
                if p.eat(TokKind::Slash) { p.expect(TokKind::Gt, "E_JSX", "expected `>`")?; break true; }
                if p.eat(TokKind::Gt) { break false; }
                if p.eat(TokKind::LBrace) {
                    let s = p.peek(false).span;
                    p.expect(TokKind::DotDotDot, "E_JSX", "expected `...`")?;
                    let expr = p.parse_expr_bp(0, true, true)?;
                    p.expect(TokKind::RBrace, "E_JSX", "expected `}`")?;
                    attrs.push(JsxAttr::Spread(expr, s));
                    continue;
                }
                p.unread_peek();
                let Some((mut aname, span)) = p.lexer.scan_jsx_ident(&mut p.diags) else {
                    let s = p.peek(false).span; p.error(s, "E_JSX", "expected JSX attribute or `>`"); return Err(());
                };
                if p.eat(TokKind::Colon) {
                    p.unread_peek();
                    if let Some((seg, _)) = p.lexer.scan_jsx_ident(&mut p.diags) { aname.push(':'); aname.push_str(&seg); }
                }
                let value = if p.eat(TokKind::Eq) {
                    p.unread_peek();
                    if let Some((s, _)) = p.lexer.scan_jsx_attr_string(&mut p.diags) { Some(JsxAttrValue::Str(s)) }
                    else if p.eat(TokKind::LBrace) {
                        let e = p.parse_expr_bp(0, true, true)?;
                        p.expect(TokKind::RBrace, "E_JSX", "expected `}`")?;
                        Some(JsxAttrValue::Expr(e))
                    } else if p.at(TokKind::Lt) {
                        let ls = p.bump(false).span;
                        match p.parse_jsx_after_lt(ls)? {
                            Expr::JsxElement(el) => Some(JsxAttrValue::Element(Box::new(el))),
                            Expr::JsxFragment { children, .. } => Some(JsxAttrValue::Fragment(children)),
                            _ => None,
                        }
                    } else { let s = p.peek(false).span; p.error(s, "E_JSX", "expected JSX attribute value"); return Err(()); }
                } else { None };
                attrs.push(JsxAttr::Named { name: aname, value, span });
            };
            let (children, end) = if self_closing {
                (Vec::new(), Span::new(start.start, p.lexer.state().pos, start.line, start.col))
            } else { p.parse_jsx_children(Some(&name), start)? };
            Ok(Expr::JsxElement(JsxElement { name, type_args, attrs, children, self_closing, span: start.merge(end) }))
        })
    }
    fn parse_jsx_children(&mut self, open_name: Option<&str>, open_span: Span) -> PResult<(Vec<JsxChild>, Span)> {
        let mut children = Vec::new();
        loop {
            self.unread_peek();
            let pos = self.lexer.state().pos;
            if let TokKind::JsxText(s) = self.lexer.scan_jsx_text().kind { if !s.is_empty() { children.push(JsxChild::Text(s)); } }
            if self.at_eof() { self.error(open_span, "E_JSX", format!("unclosed JSX {}", open_name.unwrap_or("fragment"))); return Err(()); }
            if self.eat(TokKind::LBrace) {
                if self.eat(TokKind::RBrace) { children.push(JsxChild::Expr(None)); }
                else {
                    let e = if self.eat(TokKind::DotDotDot) { Expr::Spread(Box::new(self.parse_expr_bp(0, true, false)?), self.peek(false).span) }
                        else { self.parse_expr_bp(0, true, true)? };
                    self.expect(TokKind::RBrace, "E_JSX", "expected `}`")?;
                    children.push(JsxChild::Expr(Some(e)));
                }
            } else if self.at(TokKind::Lt) {
                let ls = self.bump(false).span;
                if self.eat(TokKind::Slash) {
                    if let Some(exp) = open_name {
                        let close = self.parse_jsx_name()?;
                        if close != exp { self.error(ls, "E_JSX_CLOSE", format!("mismatched closing tag `</{close}>`, expected `</{exp}>`")); }
                    }
                    return Ok((children, self.expect(TokKind::Gt, "E_JSX", "expected `>`")?));
                }
                match self.parse_jsx_after_lt(ls)? {
                    Expr::JsxElement(el) => children.push(JsxChild::Element(el)),
                    Expr::JsxFragment { children: fc, .. } => children.push(JsxChild::Fragment(fc)),
                    _ => {}
                }
            } else if self.lexer.state().pos == pos { return Err(()); }
        }
    }
}
fn tok_to_assign(k: &TokKind) -> Option<AssignOp> {
    Some(match k {
        TokKind::Eq => AssignOp::Assign, TokKind::PlusEq => AssignOp::Add, TokKind::MinusEq => AssignOp::Sub,
        TokKind::StarEq => AssignOp::Mul, TokKind::SlashEq => AssignOp::Div, TokKind::PercentEq => AssignOp::Rem,
        TokKind::StarStarEq => AssignOp::Pow, TokKind::AmpEq => AssignOp::BitAnd, TokKind::PipeEq => AssignOp::BitOr,
        TokKind::CaretEq => AssignOp::BitXor, TokKind::ShlEq => AssignOp::Shl, TokKind::ShrEq => AssignOp::Shr,
        TokKind::UShrEq => AssignOp::UShr, TokKind::AmpAmpEq => AssignOp::And, TokKind::PipePipeEq => AssignOp::Or,
        TokKind::NullishEq => AssignOp::Nullish, _ => return None,
    })
}
fn tok_to_binary(k: &TokKind, allow_in: bool, allow_comma: bool) -> Option<(BinaryOp, u8, u8)> {
    Some(match k {
        TokKind::Comma if allow_comma => (BinaryOp::Comma, 1, 2), TokKind::Nullish => (BinaryOp::Nullish, 7, 8),
        TokKind::PipePipe => (BinaryOp::Or, 9, 10), TokKind::AmpAmp => (BinaryOp::And, 11, 12),
        TokKind::Pipe => (BinaryOp::BitOr, 13, 14), TokKind::Caret => (BinaryOp::BitXor, 15, 16),
        TokKind::Amp => (BinaryOp::BitAnd, 17, 18), TokKind::EqEq => (BinaryOp::Eq, 19, 20),
        TokKind::BangEq => (BinaryOp::Ne, 19, 20), TokKind::EqEqEq => (BinaryOp::StrictEq, 19, 20),
        TokKind::BangEqEq => (BinaryOp::StrictNe, 19, 20), TokKind::Lt => (BinaryOp::Lt, 21, 22),
        TokKind::Le => (BinaryOp::Le, 21, 22), TokKind::Gt => (BinaryOp::Gt, 21, 22), TokKind::Ge => (BinaryOp::Ge, 21, 22),
        TokKind::Kw(Kw::InstanceOf, _) => (BinaryOp::InstanceOf, 21, 22),
        TokKind::Kw(Kw::In, _) if allow_in => (BinaryOp::In, 21, 22),
        TokKind::Shl => (BinaryOp::Shl, 23, 24), TokKind::Shr => (BinaryOp::Shr, 23, 24), TokKind::UShr => (BinaryOp::UShr, 23, 24),
        TokKind::Plus => (BinaryOp::Add, 25, 26), TokKind::Minus => (BinaryOp::Sub, 25, 26),
        TokKind::Star => (BinaryOp::Mul, 27, 28), TokKind::Slash => (BinaryOp::Div, 27, 28),
        TokKind::Percent => (BinaryOp::Rem, 27, 28), TokKind::StarStar => (BinaryOp::Pow, 30, 29),
        _ => return None,
    })
}
