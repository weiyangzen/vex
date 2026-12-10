//! Recursive-descent parser for VURO v1.0 + v1.1–v1.2.

use vuro_frontend::{Confidence, Diagnostic, Effect, FixHint, Span};

use crate::ast::*;
use crate::lexer::{Lexer, Token, TokenKind};

pub struct Parser { tokens: Vec<Token>, pos: usize, pub diags: Vec<Diagnostic> }

impl Parser {
    pub fn parse_source(file_id: u32, src: &str) -> (Option<ModuleAst>, Vec<Diagnostic>) {
        let (tokens, mut diags) = Lexer::new(file_id, src).tokenize();
        let mut p = Self { tokens, pos: 0, diags: Vec::new() };
        let module = p.parse_module();
        diags.extend(p.diags);
        (module, diags)
    }

    #[inline] fn cur(&self) -> &Token { self.tokens.get(self.pos).unwrap_or_else(|| self.tokens.last().unwrap()) }
    #[inline] fn peek_kind(&self, off: usize) -> &TokenKind { self.tokens.get(self.pos + off).map(|t| &t.kind).unwrap_or(&TokenKind::Eof) }
    #[inline] fn at(&self, k: &TokenKind) -> bool { &self.cur().kind == k }
    #[inline] fn at_eof(&self) -> bool { matches!(self.cur().kind, TokenKind::Eof) }
    fn bump(&mut self) -> Token {
        let tok = self.cur().clone();
        if self.pos + 1 < self.tokens.len() { self.pos += 1; }
        tok
    }

    fn expect(&mut self, expected: TokenKind, label: &str) -> Option<Span> {
        if self.cur().kind == expected { Some(self.bump().span) } else {
            self.diags.push(Diagnostic::err("VURO1001", self.cur().span, format!("expected {label}, found {:?}", self.cur().kind), "vuro_spec_v1#lexical"));
            None
        }
    }

    fn expect_ident(&mut self, label: &str) -> Option<(String, Span)> {
        if let TokenKind::Ident(s) = &self.cur().kind {
            let name = s.clone();
            Some((name, self.bump().span))
        } else {
            self.diags.push(Diagnostic::err("VURO1001", self.cur().span, format!("expected {label} identifier, found {:?}", self.cur().kind), "vuro_spec_v1#lexical"));
            None
        }
    }

    fn expect_contextual(&mut self, expected: &str) -> Option<Span> {
        if matches!(&self.cur().kind, TokenKind::Ident(s) if s == expected) { Some(self.bump().span) } else {
            self.diags.push(Diagnostic::err("VURO1001", self.cur().span, format!("expected '{expected}', found {:?}", self.cur().kind), "vuro_spec_v1#lexical"));
            None
        }
    }

    fn parse_module_path(&mut self) -> Option<(Vec<String>, Span)> {
        let (first, mut span) = self.expect_ident("module path")?;
        let mut segs = vec![first];
        while self.at(&TokenKind::ColonColon) {
            self.bump();
            let (seg, sp) = self.expect_ident("path segment")?;
            span = span.merge(sp);
            segs.push(seg);
        }
        Some((segs, span))
    }

    fn parse_module(&mut self) -> Option<ModuleAst> {
        let start_span = self.cur().span;
        self.expect(TokenKind::KwModule, "'module'")?;
        let (module_path, _) = self.parse_module_path()?;
        self.expect(TokenKind::Semi, "';'")?;

        let mut imports = Vec::new();
        while self.at(&TokenKind::KwImport) {
            self.bump();
            if let Some((path, _)) = self.parse_module_path() { imports.push(path); }
            self.expect(TokenKind::Semi, "';'");
        }

        let (mut externs, mut structs, mut reactives, mut functions) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        while !self.at_eof() {
            match self.cur().kind {
                TokenKind::KwStruct => if let Some(s) = self.parse_struct() { structs.push(s); } else { self.sync_top(); },
                TokenKind::KwExtern => if let Some(e) = self.parse_extern() { externs.push(e); } else { self.sync_top(); },
                TokenKind::KwSignal => if let Some(r) = self.parse_reactive(true) { reactives.push(r); } else { self.sync_top(); },
                TokenKind::KwDerived => if let Some(r) = self.parse_reactive(false) { reactives.push(r); } else { self.sync_top(); },
                TokenKind::At | TokenKind::KwFn => if let Some(f) = self.parse_fn() { functions.push(f); } else { self.sync_top(); },
                _ => {
                    self.diags.push(Diagnostic::err("VURO1001", self.cur().span, format!("unexpected top-level token {:?}", self.cur().kind), "vuro_spec_v1#modules"));
                    self.bump();
                }
            }
        }
        Some(ModuleAst { module_path, imports, externs, structs, reactives, functions, span: start_span.merge(self.cur().span) })
    }

    fn sync_top(&mut self) {
        while !self.at_eof() && !matches!(self.cur().kind, TokenKind::KwStruct | TokenKind::KwFn | TokenKind::KwExtern | TokenKind::KwSignal | TokenKind::KwDerived | TokenKind::At) {
            self.bump();
        }
    }

    fn parse_struct(&mut self) -> Option<StructDecl> {
        let start = self.expect(TokenKind::KwStruct, "'struct'")?;
        let (name, _) = self.expect_ident("struct name")?;
        self.expect(TokenKind::LBrace, "'{'")?;
        let mut fields = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            let (fname, fstart) = self.expect_ident("field name")?;
            self.expect(TokenKind::Colon, "':'")?;
            let ty = self.parse_type()?;
            fields.push(FieldDecl { name: fname, span: fstart.merge(ty.span), ty });
            if self.at(&TokenKind::Comma) { self.bump(); } else { break; }
        }
        let end = self.expect(TokenKind::RBrace, "'}'")?;
        Some(StructDecl { name, fields, span: start.merge(end) })
    }

    fn parse_extern(&mut self) -> Option<ExternDecl> {
        let start = self.expect(TokenKind::KwExtern, "'extern'")?;
        let TokenKind::Ident(kind_word) = self.cur().kind.clone() else {
            self.diags.push(Diagnostic::err("VURO1001", self.cur().span, "expected 'host', 'webidl', or 'wit' after 'extern'", "vuro_spec_v1#v1_2_boundaries")
                .with_fix(FixHint::note("Use `extern host fn ...`, `extern webidl \"...\" as alias;`, or `extern wit \"...\" as alias;`.", Confidence::MachineApplicable, None)));
            return None;
        };
        self.bump();
        match kind_word.as_str() {
            "host" => {
                self.expect(TokenKind::KwFn, "'fn'")?;
                let (name, _) = self.expect_ident("extern host fn name")?;
                let params = self.parse_param_list()?;
                self.expect(TokenKind::Arrow, "'->'")?;
                let ret_type = self.parse_type()?;
                let effect = self.parse_effect_clause()?;
                let end = self.expect(TokenKind::Semi, "';'")?;
                Some(ExternDecl::HostFn { name, params, ret_type, effect, span: start.merge(end) })
            }
            "webidl" | "wit" => {
                let TokenKind::StrLit(path) = self.cur().kind.clone() else {
                    self.diags.push(Diagnostic::err("VURO1001", self.cur().span, "expected quoted path string after extern webidl/wit", "vuro_spec_v1#v1_2_boundaries"));
                    return None;
                };
                self.bump();
                self.expect_contextual("as")?;
                let (alias, _) = self.expect_ident("extern alias")?;
                let end = self.expect(TokenKind::Semi, "';'")?;
                Some(if kind_word == "webidl" { ExternDecl::WebIdl { path, alias, span: start.merge(end) } } else { ExternDecl::Wit { path, alias, span: start.merge(end) } })
            }
            other => {
                self.diags.push(Diagnostic::err("VURO1001", start, format!("unknown extern kind '{other}'"), "vuro_spec_v1#v1_2_boundaries"));
                None
            }
        }
    }

    fn parse_reactive(&mut self, is_signal: bool) -> Option<ReactiveDecl> {
        let start = self.bump().span;
        let (name, _) = self.expect_ident(if is_signal { "signal name" } else { "derived name" })?;
        self.expect(TokenKind::Colon, "':'")?;
        let ty = self.parse_type()?;
        self.expect(TokenKind::Eq, "'='")?;
        let expr = self.parse_expr(true)?;
        let end = self.expect(TokenKind::Semi, "';'")?;
        Some(ReactiveDecl { is_signal, name, ty, expr, span: start.merge(end) })
    }

    fn parse_attrs(&mut self) -> Vec<FnAttr> {
        let mut attrs = Vec::new();
        while self.at(&TokenKind::At) {
            let start = self.bump().span;
            let Some((name, _)) = self.expect_ident("attribute name") else { break; };
            if self.expect(TokenKind::LParen, "'('").is_none() { break; }
            match name.as_str() {
                "export" => if let Some((tname, _)) = self.expect_ident("export target") {
                    let mut batch = false;
                    if self.at(&TokenKind::Comma) {
                        self.bump();
                        if let Some((opt, osp)) = self.expect_ident("export option") {
                            if opt == "batch" { batch = true; }
                            else { self.diags.push(Diagnostic::err("VURO1001", osp, format!("unknown @export option '{opt}'"), "vuro_spec_v1#v1_2_boundaries")); }
                        }
                    }
                    let end = self.expect(TokenKind::RParen, "')'").unwrap_or(start);
                    match tname.as_str() {
                        "napi" => attrs.push(FnAttr::Export { target: ExportTarget::Napi { batch }, span: start.merge(end) }),
                        "web" => attrs.push(FnAttr::Export { target: ExportTarget::Web, span: start.merge(end) }),
                        "faas" => attrs.push(FnAttr::Export { target: ExportTarget::Faas, span: start.merge(end) }),
                        other => self.diags.push(Diagnostic::err("VURO1001", start.merge(end), format!("unknown @export target '{other}'"), "vuro_spec_v1#v1_2_boundaries")),
                    }
                },
                "shader" => {
                    let _ = self.expect_contextual("workgroup");
                    let _ = self.expect(TokenKind::Eq, "'='");
                    let wg = self.parse_attr_u32("workgroup size");
                    let end = self.expect(TokenKind::RParen, "')'").unwrap_or(start);
                    attrs.push(FnAttr::Shader { workgroup: wg, span: start.merge(end) });
                }
                "max_depth" => {
                    let depth = self.parse_attr_u32("@max_depth");
                    let end = self.expect(TokenKind::RParen, "')'").unwrap_or(start);
                    attrs.push(FnAttr::MaxDepth { depth, span: start.merge(end) });
                }
                "fast_math" => {
                    let _ = self.expect_contextual("reassoc");
                    let end = self.expect(TokenKind::RParen, "')'").unwrap_or(start);
                    attrs.push(FnAttr::FastMathReassoc { span: start.merge(end) });
                }
                other => {
                    let mut depth = 1u32;
                    while depth > 0 && !self.at_eof() {
                        match self.bump().kind { TokenKind::LParen => depth += 1, TokenKind::RParen => depth -= 1, _ => {} }
                    }
                    self.diags.push(Diagnostic::err("VURO1001", start, format!("unknown attribute '@{other}'"), "vuro_spec_v1#v1_2_boundaries"));
                }
            }
        }
        attrs
    }

    fn parse_attr_u32(&mut self, label: &str) -> u32 {
        if let TokenKind::IntLit { value, .. } = self.cur().kind { self.bump(); value as u32 } else {
            self.diags.push(Diagnostic::err("VURO1001", self.cur().span, format!("expected integer literal for {label}"), "vuro_spec_v1#v1_2_boundaries"));
            0
        }
    }

    fn parse_fn(&mut self) -> Option<FnDecl> {
        let start = self.cur().span;
        let attrs = self.parse_attrs();
        self.expect(TokenKind::KwFn, "'fn'")?;
        let (name, _) = self.expect_ident("function name")?;
        let params = self.parse_param_list()?;
        self.expect(TokenKind::Arrow, "'->'")?;
        let ret_type = self.parse_type()?;
        let effect = self.parse_effect_clause()?;
        let (mut pre_clauses, mut post_clauses) = (Vec::new(), Vec::new());
        while self.at(&TokenKind::KwPre) {
            let ps = self.bump().span;
            self.expect(TokenKind::LParen, "'('")?;
            let expr = self.parse_expr(true)?;
            let pe = self.expect(TokenKind::RParen, "')'")?;
            pre_clauses.push(PreClause { expr, span: ps.merge(pe) });
        }
        while self.at(&TokenKind::KwPost) {
            let ps = self.bump().span;
            self.expect(TokenKind::LParen, "'('")?;
            let (bind, _) = self.expect_ident("postcondition binding")?;
            self.expect(TokenKind::Arrow, "'->'")?;
            let expr = self.parse_expr(true)?;
            let pe = self.expect(TokenKind::RParen, "')'")?;
            post_clauses.push(PostClause { bind, expr, span: ps.merge(pe) });
        }
        let body = self.parse_block()?;
        Some(FnDecl { attrs, name, params, ret_type, effect, pre_clauses, post_clauses, span: start.merge(body.span), body })
    }

    fn parse_param_list(&mut self) -> Option<Vec<Param>> {
        self.expect(TokenKind::LParen, "'('")?;
        let mut params = Vec::new();
        while !self.at(&TokenKind::RParen) && !self.at_eof() {
            let (name, ps) = self.expect_ident("parameter name")?;
            self.expect(TokenKind::Colon, "':'")?;
            let is_inout = if self.at(&TokenKind::KwInout) { self.bump(); true } else { false };
            let ty = self.parse_type()?;
            params.push(Param { name, is_inout, span: ps.merge(ty.span), ty });
            if self.at(&TokenKind::Comma) { self.bump(); } else { break; }
        }
        self.expect(TokenKind::RParen, "')'")?;
        Some(params)
    }

    fn parse_effect_clause(&mut self) -> Option<EffectSpec> {
        let start = self.expect(TokenKind::KwEffect, "'effect'")?;
        self.expect(TokenKind::LParen, "'('")?;
        let kind = match self.cur().kind {
            TokenKind::KwPure => { self.bump(); Effect::Pure }
            TokenKind::KwIo => { self.bump(); Effect::Io }
            TokenKind::KwAsync => { self.bump(); Effect::Async }
            _ => {
                self.diags.push(Diagnostic::err("VURO1003", self.cur().span, "expected effect kind: pure, io, or async", "vuro_spec_v1#effects"));
                return None;
            }
        };
        let mut noalloc = false;
        if self.at(&TokenKind::Comma) {
            self.bump();
            if self.expect_contextual("noalloc").is_some() { noalloc = true; }
        }
        let end = self.expect(TokenKind::RParen, "')'")?;
        Some(EffectSpec { kind, noalloc, span: start.merge(end) })
    }

    fn parse_type(&mut self) -> Option<TypeExpr> {
        let tok = self.cur().clone();
        let start = tok.span;
        let prim = match tok.kind {
            TokenKind::KwU8 => Some(TypeExprKind::Scalar(ScalarType::U8)),
            TokenKind::KwI8 => Some(TypeExprKind::Scalar(ScalarType::I8)),
            TokenKind::KwU16 => Some(TypeExprKind::Scalar(ScalarType::U16)),
            TokenKind::KwI16 => Some(TypeExprKind::Scalar(ScalarType::I16)),
            TokenKind::KwU32 => Some(TypeExprKind::Scalar(ScalarType::U32)),
            TokenKind::KwI32 => Some(TypeExprKind::Scalar(ScalarType::I32)),
            TokenKind::KwU64 => Some(TypeExprKind::Scalar(ScalarType::U64)),
            TokenKind::KwI64 => Some(TypeExprKind::Scalar(ScalarType::I64)),
            TokenKind::KwF16 => Some(TypeExprKind::Scalar(ScalarType::F16)),
            TokenKind::KwF32 => Some(TypeExprKind::Scalar(ScalarType::F32)),
            TokenKind::KwF64 => Some(TypeExprKind::Scalar(ScalarType::F64)),
            TokenKind::KwU8Clamped => Some(TypeExprKind::Scalar(ScalarType::U8Clamped)),
            TokenKind::KwBool => Some(TypeExprKind::Bool),
            TokenKind::KwStr => Some(TypeExprKind::Str),
            TokenKind::KwVoid => Some(TypeExprKind::Void),
            TokenKind::KwArena => Some(TypeExprKind::Arena),
            _ => None,
        };
        if let Some(kind) = prim { self.bump(); return Some(TypeExpr { kind, span: start }); }
        match tok.kind {
            TokenKind::KwTable | TokenKind::KwPool | TokenKind::KwHandle | TokenKind::KwSlice
            | TokenKind::KwSharedSlice | TokenKind::KwBuffer | TokenKind::KwOption => {
                let k = self.bump().kind;
                self.expect(TokenKind::Lt, "'<'")?;
                let inner = Box::new(self.parse_type()?);
                let end = self.expect(TokenKind::Gt, "'>'")?;
                let kind = match k {
                    TokenKind::KwTable => TypeExprKind::Table(inner), TokenKind::KwPool => TypeExprKind::Pool(inner),
                    TokenKind::KwHandle => TypeExprKind::Handle(inner), TokenKind::KwSlice => TypeExprKind::Slice(inner),
                    TokenKind::KwSharedSlice => TypeExprKind::SharedSlice(inner), TokenKind::KwBuffer => TypeExprKind::Buffer(inner),
                    _ => TypeExprKind::Option(inner),
                };
                Some(TypeExpr { kind, span: start.merge(end) })
            }
            TokenKind::KwResult => {
                self.bump();
                self.expect(TokenKind::Lt, "'<'")?;
                let ok_ty = Box::new(self.parse_type()?);
                self.expect(TokenKind::Comma, "','")?;
                let err_ty = Box::new(self.parse_type()?);
                let end = self.expect(TokenKind::Gt, "'>'")?;
                Some(TypeExpr { kind: TypeExprKind::Result(ok_ty, err_ty), span: start.merge(end) })
            }
            TokenKind::Ident(_) => {
                let (path, sp) = self.parse_module_path()?;
                Some(TypeExpr { kind: TypeExprKind::Named(path), span: sp })
            }
            _ => {
                self.diags.push(Diagnostic::err("VURO1001", start, format!("expected type, found {:?}", tok.kind), "vuro_spec_v1#types"));
                None
            }
        }
    }

    fn parse_block(&mut self) -> Option<Block> {
        let start = self.expect(TokenKind::LBrace, "'{'")?;
        let mut stmts = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            if let Some(st) = self.parse_stmt() { stmts.push(st); } else {
                while !self.at_eof() && !self.at(&TokenKind::Semi) && !self.at(&TokenKind::RBrace) { self.bump(); }
                if self.at(&TokenKind::Semi) { self.bump(); }
            }
        }
        let end = self.expect(TokenKind::RBrace, "'}'")?;
        Some(Block { stmts, span: start.merge(end) })
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        match self.cur().kind {
            TokenKind::KwLet => {
                let start = self.bump().span;
                let is_mut = if self.at(&TokenKind::KwMut) { self.bump(); true } else { false };
                let (name, _) = self.expect_ident("variable name")?;
                if !self.at(&TokenKind::Colon) {
                    self.diags.push(Diagnostic::err("VURO1002", self.cur().span, "explicit ': Type' annotation required on let", "vuro_spec_v1#statements"));
                    return None;
                }
                self.bump();
                let ty = self.parse_type()?;
                self.expect(TokenKind::Eq, "'='")?;
                let init = self.parse_expr(true)?;
                let end = self.expect(TokenKind::Semi, "';'")?;
                Some(Stmt::Let { is_mut, name, ty, init, span: start.merge(end) })
            }
            TokenKind::KwIf => self.parse_if_stmt(),
            TokenKind::KwWhile => {
                let start = self.bump().span;
                let cond = self.parse_expr(false)?;
                let body = self.parse_block()?;
                Some(Stmt::While { cond, span: start.merge(body.span), body })
            }
            TokenKind::KwFor => {
                let start = self.bump().span;
                let (var, _) = self.expect_ident("loop variable")?;
                self.expect(TokenKind::KwIn, "'in'")?;
                let rstart = self.parse_expr(false)?;
                self.expect(TokenKind::DotDot, "'..'")?;
                let rend = self.parse_expr(false)?;
                let body = self.parse_block()?;
                Some(Stmt::For { var, start: rstart, end: rend, span: start.merge(body.span), body })
            }
            TokenKind::KwLease => {
                let start = self.bump().span;
                self.expect(TokenKind::LParen, "'('")?;
                let target = self.parse_expr(true)?;
                self.expect(TokenKind::RParen, "')'")?;
                self.expect(TokenKind::Pipe, "'|'")?;
                let (view_name, _) = self.expect_ident("lease view binding")?;
                self.expect(TokenKind::Pipe, "'|'")?;
                let body = self.parse_block()?;
                Some(Stmt::Lease { target, view_name, span: start.merge(body.span), body })
            }
            TokenKind::KwMatch => self.parse_match_stmt(),
            TokenKind::KwReturn => {
                let start = self.bump().span;
                let value = if self.at(&TokenKind::Semi) { None } else { Some(self.parse_expr(true)?) };
                let end = self.expect(TokenKind::Semi, "';'")?;
                Some(Stmt::Return { value, span: start.merge(end) })
            }
            _ => {
                let lhs = self.parse_expr(true)?;
                let op = match self.cur().kind {
                    TokenKind::Eq => Some(AssignOp::Assign), TokenKind::PlusEq => Some(AssignOp::AddAssign),
                    TokenKind::MinusEq => Some(AssignOp::SubAssign), TokenKind::StarEq => Some(AssignOp::MulAssign),
                    TokenKind::SlashEq => Some(AssignOp::DivAssign), _ => None,
                };
                if let Some(op) = op {
                    self.bump();
                    let rhs = self.parse_expr(true)?;
                    let end = self.expect(TokenKind::Semi, "';'")?;
                    Some(Stmt::Assign { span: lhs.span.merge(end), lhs, op, rhs })
                } else {
                    let end = self.expect(TokenKind::Semi, "';'")?;
                    Some(Stmt::Expr { span: lhs.span.merge(end), expr: lhs })
                }
            }
        }
    }

    fn parse_if_stmt(&mut self) -> Option<Stmt> {
        let start = self.expect(TokenKind::KwIf, "'if'")?;
        let cond = self.parse_expr(false)?;
        let then_block = self.parse_block()?;
        let mut end = then_block.span;
        let else_branch = if self.at(&TokenKind::KwElse) {
            self.bump();
            if self.at(&TokenKind::KwIf) {
                let elif = self.parse_if_stmt()?;
                if let Stmt::If { span, .. } = &elif { end = *span; }
                Some(ElseBranch::ElseIf(Box::new(elif)))
            } else {
                let eb = self.parse_block()?;
                end = eb.span;
                Some(ElseBranch::Block(eb))
            }
        } else { None };
        Some(Stmt::If { cond, then_block, else_branch, span: start.merge(end) })
    }

    fn parse_match_stmt(&mut self) -> Option<Stmt> {
        let start = self.expect(TokenKind::KwMatch, "'match'")?;
        let scrutinee = self.parse_expr(false)?;
        self.expect(TokenKind::LBrace, "'{'")?;
        let arms = if self.at(&TokenKind::KwSome) {
            self.bump();
            self.expect(TokenKind::LParen, "'('")?;
            let (some_var, _) = self.expect_ident("some binding")?;
            self.expect(TokenKind::RParen, "')'")?;
            self.expect(TokenKind::Arrow, "'->'")?;
            let some_body = self.parse_block()?;
            if self.at(&TokenKind::Comma) { self.bump(); }
            self.expect(TokenKind::KwNone, "'none'")?;
            self.expect(TokenKind::Arrow, "'->'")?;
            let none_body = self.parse_block()?;
            if self.at(&TokenKind::Comma) { self.bump(); }
            if let Some(term_span) = self.try_parse_illegal_terminate_arm() { MatchArms::IllegalTerminate { term_span } }
            else { MatchArms::Option { some_var, some_body, none_body } }
        } else if matches!(&self.cur().kind, TokenKind::Ident(s) if s == "ok") {
            self.bump();
            self.expect(TokenKind::LParen, "'('")?;
            let (ok_var, _) = self.expect_ident("ok binding")?;
            self.expect(TokenKind::RParen, "')'")?;
            self.expect(TokenKind::Arrow, "'->'")?;
            let ok_body = self.parse_block()?;
            if self.at(&TokenKind::Comma) { self.bump(); }
            self.expect_contextual("err")?;
            self.expect(TokenKind::LParen, "'('")?;
            let (err_var, _) = self.expect_ident("err binding")?;
            self.expect(TokenKind::RParen, "')'")?;
            self.expect(TokenKind::Arrow, "'->'")?;
            let err_body = self.parse_block()?;
            if self.at(&TokenKind::Comma) { self.bump(); }
            if let Some(term_span) = self.try_parse_illegal_terminate_arm() { MatchArms::IllegalTerminate { term_span } }
            else { MatchArms::Result { ok_var, ok_body, err_var, err_body } }
        } else if let Some(term_span) = self.try_parse_illegal_terminate_arm() {
            while !self.at(&TokenKind::RBrace) && !self.at_eof() { self.bump(); }
            MatchArms::IllegalTerminate { term_span }
        } else {
            self.diags.push(Diagnostic::err("VURO1001", self.cur().span, "match expects some/none or ok/err arms", "vuro_spec_v1#statements"));
            return None;
        };
        let end = self.expect(TokenKind::RBrace, "'}'")?;
        Some(Stmt::Match { scrutinee, arms, span: start.merge(end) })
    }

    fn try_parse_illegal_terminate_arm(&mut self) -> Option<Span> {
        let bang = self.at(&TokenKind::Bang) && matches!(self.peek_kind(1), TokenKind::Ident(s) if s == "Terminate" || s == "terminate");
        let bare = matches!(&self.cur().kind, TokenKind::Ident(s) if s == "Terminate" || s == "terminate");
        if bang || bare {
            let start = self.bump().span;
            if bang { self.bump(); }
            if self.at(&TokenKind::Arrow) { self.bump(); let _ = self.parse_block(); }
            if self.at(&TokenKind::Comma) { self.bump(); }
            Some(start)
        } else { None }
    }

    fn parse_expr(&mut self, allow_struct: bool) -> Option<Expr> { self.parse_binop(1, allow_struct) }

    fn parse_binop(&mut self, min_prec: u8, allow_struct: bool) -> Option<Expr> {
        let mut lhs = self.parse_unary(allow_struct)?;
        while let Some((op, prec)) = self.peek_binop() {
            if prec < min_prec { break; }
            self.bump();
            let rhs = self.parse_binop(prec + 1, allow_struct)?;
            let span = lhs.span.merge(rhs.span);
            lhs = Expr { kind: ExprKind::Binary { op, lhs: Box::new(lhs), rhs: Box::new(rhs) }, span };
        }
        Some(lhs)
    }

    fn peek_binop(&self) -> Option<(BinOp, u8)> {
        Some(match self.cur().kind {
            TokenKind::PipePipe => (BinOp::Or, 1), TokenKind::AmpAmp => (BinOp::And, 2),
            TokenKind::EqEq => (BinOp::Eq, 3), TokenKind::BangEq => (BinOp::Ne, 3),
            TokenKind::Lt => (BinOp::Lt, 4), TokenKind::Le => (BinOp::Le, 4),
            TokenKind::Gt => (BinOp::Gt, 4), TokenKind::Ge => (BinOp::Ge, 4),
            TokenKind::Pipe => (BinOp::BitOr, 5), TokenKind::Caret => (BinOp::BitXor, 6),
            TokenKind::Amp => (BinOp::BitAnd, 7), TokenKind::Shl => (BinOp::Shl, 8), TokenKind::Shr => (BinOp::Shr, 8),
            TokenKind::Plus => (BinOp::Add, 9), TokenKind::Minus => (BinOp::Sub, 9),
            TokenKind::Star => (BinOp::Mul, 10), TokenKind::Slash => (BinOp::Div, 10), TokenKind::Percent => (BinOp::Mod, 10),
            _ => return None,
        })
    }

    fn parse_unary(&mut self, allow_struct: bool) -> Option<Expr> {
        let op = match self.cur().kind { TokenKind::Minus => Some(UnaryOp::Neg), TokenKind::Bang => Some(UnaryOp::Not), TokenKind::Tilde => Some(UnaryOp::BitNot), _ => None };
        if let Some(op) = op {
            let start = self.bump().span;
            let operand = self.parse_unary(allow_struct)?;
            return Some(Expr { span: start.merge(operand.span), kind: ExprKind::Unary { op, operand: Box::new(operand) } });
        }
        self.parse_postfix(allow_struct)
    }

    fn parse_postfix(&mut self, allow_struct: bool) -> Option<Expr> {
        let mut expr = self.parse_primary(allow_struct)?;
        loop {
            match self.cur().kind {
                TokenKind::Question => {
                    let sp = expr.span.merge(self.bump().span);
                    expr = Expr { kind: ExprKind::Try(Box::new(expr)), span: sp };
                }
                TokenKind::Dot => {
                    self.bump();
                    let (member, msp) = self.expect_ident("field or method name")?;
                    if self.at(&TokenKind::LParen) {
                        if let Some(stage) = self.try_parse_pipeline_stage(&member, msp) {
                            let end = match &stage {
                                PipelineStage::Where { span, .. } | PipelineStage::Update { span, .. }
                                | PipelineStage::Map { span, .. } | PipelineStage::Sum { span, .. }
                                | PipelineStage::Count { span } => *span,
                            };
                            let sp = expr.span.merge(end);
                            expr = match expr.kind {
                                ExprKind::Pipeline { base, mut stages } => { stages.push(stage); Expr { kind: ExprKind::Pipeline { base, stages }, span: sp } }
                                _ => Expr { kind: ExprKind::Pipeline { base: Box::new(expr), stages: vec![stage] }, span: sp },
                            };
                        } else {
                            let (args, end) = self.parse_call_args()?;
                            expr = Expr { span: expr.span.merge(end), kind: ExprKind::MethodCall { receiver: Box::new(expr), method: member, args } };
                        }
                    } else {
                        expr = Expr { span: expr.span.merge(msp), kind: ExprKind::Field { base: Box::new(expr), field: member } };
                    }
                }
                TokenKind::LBracket => {
                    self.bump();
                    let index = self.parse_expr(true)?;
                    let end = self.expect(TokenKind::RBracket, "']'")?;
                    expr = Expr { span: expr.span.merge(end), kind: ExprKind::Index { base: Box::new(expr), index: Box::new(index) } };
                }
                TokenKind::LParen => {
                    let (args, end) = self.parse_call_args()?;
                    expr = Expr { span: expr.span.merge(end), kind: ExprKind::Call { callee: Box::new(expr), args } };
                }
                _ => break,
            }
        }
        Some(expr)
    }

    fn try_parse_pipeline_stage(&mut self, member: &str, msp: Span) -> Option<PipelineStage> {
        if member == "count" && self.at(&TokenKind::LParen) && matches!(self.peek_kind(1), TokenKind::RParen) {
            self.bump();
            return Some(PipelineStage::Count { span: msp.merge(self.bump().span) });
        }
        if matches!(member, "where" | "update" | "map" | "sum")
            && self.at(&TokenKind::LParen)
            && matches!(self.peek_kind(1), TokenKind::Ident(_))
            && matches!(self.peek_kind(2), TokenKind::Arrow)
        {
            self.bump();
            let (var, _) = self.expect_ident("closure param")?;
            self.bump();
            return match member {
                "where" => { let pred = self.parse_expr(true)?; let end = self.expect(TokenKind::RParen, "')'")?; Some(PipelineStage::Where { var, pred, span: msp.merge(end) }) }
                "update" => { let body = self.parse_block()?; let end = self.expect(TokenKind::RParen, "')'")?; Some(PipelineStage::Update { var, body, span: msp.merge(end) }) }
                "map" => { let expr = self.parse_expr(true)?; let end = self.expect(TokenKind::RParen, "')'")?; Some(PipelineStage::Map { var, expr, span: msp.merge(end) }) }
                _ => { let expr = self.parse_expr(true)?; let end = self.expect(TokenKind::RParen, "')'")?; Some(PipelineStage::Sum { var, expr, span: msp.merge(end) }) }
            };
        }
        None
    }

    fn parse_call_args(&mut self) -> Option<(Vec<CallArg>, Span)> {
        self.expect(TokenKind::LParen, "'('")?;
        let mut args = Vec::new();
        while !self.at(&TokenKind::RParen) && !self.at_eof() {
            let start = self.cur().span;
            let is_inout = if self.at(&TokenKind::KwInout) { self.bump(); true } else { false };
            let expr = self.parse_expr(true)?;
            args.push(CallArg { is_inout, span: start.merge(expr.span), expr });
            if self.at(&TokenKind::Comma) { self.bump(); } else { break; }
        }
        let end = self.expect(TokenKind::RParen, "')'")?;
        Some((args, end))
    }

    fn parse_primary(&mut self, allow_struct: bool) -> Option<Expr> {
        let tok = self.cur().clone();
        match tok.kind {
            TokenKind::IntLit { value, suffix, .. } => { self.bump(); Some(Expr { kind: ExprKind::IntLit { value, suffix }, span: tok.span }) }
            TokenKind::FloatLit { value, suffix, .. } => { self.bump(); Some(Expr { kind: ExprKind::FloatLit { value, suffix }, span: tok.span }) }
            TokenKind::KwTrue => { self.bump(); Some(Expr { kind: ExprKind::BoolLit(true), span: tok.span }) }
            TokenKind::KwFalse => { self.bump(); Some(Expr { kind: ExprKind::BoolLit(false), span: tok.span }) }
            TokenKind::StrLit(s) => { self.bump(); Some(Expr { kind: ExprKind::StrLit(s), span: tok.span }) }
            TokenKind::KwNone => { self.bump(); Some(Expr { kind: ExprKind::NoneLit, span: tok.span }) }
            TokenKind::KwSome => {
                let start = self.bump().span;
                self.expect(TokenKind::LParen, "'('")?;
                let inner = Box::new(self.parse_expr(true)?);
                let end = self.expect(TokenKind::RParen, "')'")?;
                Some(Expr { kind: ExprKind::SomeExpr(inner), span: start.merge(end) })
            }
            TokenKind::LParen => {
                let start = self.bump().span;
                let inner = self.parse_expr(true)?;
                let end = self.expect(TokenKind::RParen, "')'")?;
                Some(Expr { kind: inner.kind, span: start.merge(end) })
            }
            TokenKind::Ident(ref s) if (s == "ok" || s == "err") && matches!(self.peek_kind(1), TokenKind::LParen) => {
                let is_ok = s == "ok";
                let start = self.bump().span;
                self.bump();
                let inner = Box::new(self.parse_expr(true)?);
                let end = self.expect(TokenKind::RParen, "')'")?;
                let kind = if is_ok { ExprKind::OkExpr(inner) } else { ExprKind::ErrExpr(inner) };
                Some(Expr { kind, span: start.merge(end) })
            }
            TokenKind::Ident(_) => {
                let (segs, mut span) = self.parse_module_path()?;
                if allow_struct && self.at(&TokenKind::LBrace) {
                    self.bump();
                    let mut fields = Vec::new();
                    while !self.at(&TokenKind::RBrace) && !self.at_eof() {
                        let (fname, _) = self.expect_ident("field init")?;
                        self.expect(TokenKind::Colon, "':'")?;
                        fields.push((fname, self.parse_expr(true)?));
                        if self.at(&TokenKind::Comma) { self.bump(); } else { break; }
                    }
                    span = span.merge(self.expect(TokenKind::RBrace, "'}'")?);
                    Some(Expr { kind: ExprKind::StructLit { path: segs, fields }, span })
                } else if segs.len() == 1 {
                    Some(Expr { kind: ExprKind::Ident(segs.into_iter().next().unwrap()), span })
                } else {
                    Some(Expr { kind: ExprKind::Path(segs), span })
                }
            }
            _ => {
                self.diags.push(Diagnostic::err("VURO1001", tok.span, format!("expected expression, found {:?}", tok.kind), "vuro_spec_v1#statements"));
                None
            }
        }
    }
}
