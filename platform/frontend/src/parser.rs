use crate::ast::*;
use crate::diag::{Confidence, Diagnostic, FixHint};
use crate::intern::{ExprId, InternPool, PrimType, SymId};
use crate::lexer::{Token, TokenKind};
use crate::span::Span;

pub struct Parser<'a> {
    file_id: u32,
    tid: usize,
    src: &'a str,
    tokens: &'a [Token],
    pos: usize,
    interner: &'a InternPool,
    diags: Vec<Diagnostic>,
    next_expr_id: u32,
}

impl<'a> Parser<'a> {
    pub fn new(file_id: u32, tid: usize, src: &'a str, tokens: &'a [Token], interner: &'a InternPool) -> Self {
        Self { file_id, tid, src, tokens, pos: 0, interner, diags: Vec::new(), next_expr_id: 0 }
    }

    pub fn parse_module(mut self) -> (ModuleAst, Vec<Diagnostic>) {
        let module_path = self.parse_module_decl();
        let mut imports = Vec::new();
        while self.at(TokenKind::KwImport) {
            if let Some(imp) = self.parse_import_decl() { imports.push(imp); }
        }
        let mut structs = Vec::new();
        let mut functions = Vec::new();
        while !self.at(TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::KwStruct => { if let Some(s) = self.parse_struct_decl() { structs.push(s); } }
                TokenKind::KwFn => { if let Some(f) = self.parse_fn_decl() { functions.push(f); } }
                TokenKind::KwImport => {
                    self.diags.push(Diagnostic::err("VURO1005", self.peek().span, "`import` must precede `struct` and `fn` declarations", "vuro_spec_v1#modules"));
                    if let Some(imp) = self.parse_import_decl() { imports.push(imp); }
                }
                _ => {
                    let tok = self.peek();
                    self.diags.push(Diagnostic::err("VURO1001", tok.span, format!("unexpected {} at top level; expected `struct` or `fn`", tok.kind.describe()), "vuro_spec_v1#modules"));
                    self.sync_top_level();
                }
            }
        }
        (ModuleAst { file_id: self.file_id, module_path, imports, structs, functions, expr_count: self.next_expr_id }, self.diags)
    }

    #[inline] fn mk_expr(&mut self, kind: ExprKind, span: Span) -> Expr {
        let id = ExprId(self.next_expr_id);
        self.next_expr_id += 1;
        Expr { id, kind, span }
    }
    #[inline] fn peek(&self) -> Token { self.tokens.get(self.pos).copied().unwrap_or_else(|| *self.tokens.last().unwrap()) }
    #[inline] fn peek_nth(&self, n: usize) -> Token { self.tokens.get(self.pos + n).copied().unwrap_or_else(|| *self.tokens.last().unwrap()) }
    #[inline] fn peek_kind(&self) -> TokenKind { self.peek().kind }
    #[inline] fn at(&self, k: TokenKind) -> bool { self.peek_kind() == k }
    #[inline] fn advance(&mut self) -> Token { let t = self.peek(); if self.pos + 1 < self.tokens.len() { self.pos += 1; } t }
    #[inline] fn slice(&self, s: Span) -> &'a str { &self.src[s.start as usize..s.end as usize] }
    #[inline] fn intern_span(&self, s: Span) -> SymId { self.interner.intern_on_tid(self.tid, self.slice(s)) }

    fn expect(&mut self, k: TokenKind) -> Option<Token> {
        if self.at(k) { Some(self.advance()) } else {
            let f = self.peek();
            self.diags.push(Diagnostic::err("VURO1001", f.span, format!("expected {}, found {}", k.describe(), f.kind.describe()), "vuro_spec_v1#lexical"));
            None
        }
    }

    fn expect_ident(&mut self) -> Option<(SymId, Span)> {
        if self.at(TokenKind::Ident) {
            let t = self.advance();
            Some((self.intern_span(t.span), t.span))
        } else {
            let f = self.peek();
            self.diags.push(Diagnostic::err("VURO1001", f.span, format!("expected identifier, found {}", f.kind.describe()), "vuro_spec_v1#lexical"));
            None
        }
    }

    fn sync_top_level(&mut self) {
        self.advance();
        while !self.at(TokenKind::Eof) && !matches!(self.peek_kind(), TokenKind::KwStruct | TokenKind::KwFn | TokenKind::KwImport) {
            self.advance();
        }
    }

    fn sync_stmt(&mut self) {
        while !self.at(TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::Semi => { self.advance(); break; }
                TokenKind::RBrace | TokenKind::KwLet | TokenKind::KwIf | TokenKind::KwWhile | TokenKind::KwFor | TokenKind::KwMatch | TokenKind::KwReturn => break,
                _ => { self.advance(); }
            }
        }
    }

    fn parse_module_decl(&mut self) -> ModulePath {
        if !self.at(TokenKind::KwModule) {
            let sp = self.peek().span;
            self.diags.push(
                Diagnostic::err("VURO1005", sp, "VURO files must begin with a canonical `module a::b;` declaration", "vuro_spec_v1#modules")
                    .with_fix(FixHint::edit("Insert a canonical `module` header at the top of the file.", Confidence::Placeholders, self.file_id, 0, 0, "module main;\n\n", Some("module physics::integrator;"))),
            );
            return ModulePath { segments: vec![self.interner.intern_on_tid(self.tid, "<unnamed>")], span: sp };
        }
        self.advance();
        let path = self.parse_module_path().unwrap_or_else(|| ModulePath {
            segments: vec![self.interner.intern_on_tid(self.tid, "<unnamed>")],
            span: self.peek().span,
        });
        let _ = self.expect(TokenKind::Semi);
        path
    }

    fn parse_import_decl(&mut self) -> Option<ImportDecl> {
        let start = self.advance().span;
        let path = self.parse_module_path()?;
        let end = self.expect(TokenKind::Semi).map(|t| t.span).unwrap_or(path.span);
        Some(ImportDecl { span: start.merge(end), path })
    }

    fn parse_module_path(&mut self) -> Option<ModulePath> {
        let (first, mut span) = self.expect_ident()?;
        let mut segments = vec![first];
        while self.at(TokenKind::ColonColon) {
            self.advance();
            let (seg, seg_sp) = self.expect_ident()?;
            segments.push(seg);
            span = span.merge(seg_sp);
        }
        Some(ModulePath { segments, span })
    }

    fn parse_struct_decl(&mut self) -> Option<StructDecl> {
        let start = self.advance().span;
        let (name, name_span) = self.expect_ident()?;
        if self.expect(TokenKind::LBrace).is_none() { self.sync_top_level(); return None; }
        let mut fields = Vec::new();
        while !self.at(TokenKind::RBrace) && !self.at(TokenKind::Eof) {
            let Some((fname, fspan)) = self.expect_ident() else { self.advance(); continue; };
            if self.expect(TokenKind::Colon).is_none() { break; }
            let ty = self.parse_type_expr();
            fields.push(FieldDecl { span: fspan.merge(ty.span), name: fname, name_span: fspan, ty });
            if self.at(TokenKind::Comma) { self.advance(); } else { break; }
        }
        let end = self.expect(TokenKind::RBrace).map(|t| t.span).unwrap_or_else(|| self.peek().span);
        Some(StructDecl { name, name_span, fields, span: start.merge(end) })
    }

    fn parse_type_expr(&mut self) -> TypeExpr {
        let tok = self.peek();
        let prim = match tok.kind {
            TokenKind::KwI32 => Some(PrimType::I32), TokenKind::KwI64 => Some(PrimType::I64),
            TokenKind::KwU32 => Some(PrimType::U32), TokenKind::KwU64 => Some(PrimType::U64),
            TokenKind::KwF32 => Some(PrimType::F32), TokenKind::KwF64 => Some(PrimType::F64),
            TokenKind::KwBool => Some(PrimType::Bool), TokenKind::KwStr => Some(PrimType::Str),
            TokenKind::KwVoid => Some(PrimType::Void), _ => None,
        };
        if let Some(p) = prim { self.advance(); return TypeExpr { kind: TypeExprKind::Prim(p), span: tok.span }; }
        match tok.kind {
            TokenKind::KwArena => { self.advance(); TypeExpr { kind: TypeExprKind::Arena, span: tok.span } }
            TokenKind::KwTable | TokenKind::KwPool | TokenKind::KwHandle | TokenKind::KwSlice | TokenKind::KwOption => {
                self.advance();
                let _ = self.expect(TokenKind::Lt);
                let inner = self.parse_type_expr();
                let end = self.expect(TokenKind::Gt).map(|t| t.span).unwrap_or(inner.span);
                let kind = match tok.kind {
                    TokenKind::KwTable => TypeExprKind::Table(Box::new(inner)),
                    TokenKind::KwPool => TypeExprKind::Pool(Box::new(inner)),
                    TokenKind::KwHandle => TypeExprKind::Handle(Box::new(inner)),
                    TokenKind::KwSlice => TypeExprKind::Slice(Box::new(inner)),
                    _ => TypeExprKind::Option(Box::new(inner)),
                };
                TypeExpr { kind, span: tok.span.merge(end) }
            }
            TokenKind::Ident => {
                if let Some(path) = self.parse_module_path() {
                    let span = path.span;
                    TypeExpr { kind: TypeExprKind::Named(path), span }
                } else {
                    TypeExpr { kind: TypeExprKind::Prim(PrimType::Void), span: tok.span }
                }
            }
            _ => {
                self.diags.push(Diagnostic::err("VURO1001", tok.span, format!("expected type expression, found {}", tok.kind.describe()), "vuro_spec_v1#types"));
                TypeExpr { kind: TypeExprKind::Prim(PrimType::Void), span: tok.span }
            }
        }
    }

    fn parse_fn_decl(&mut self) -> Option<FnDecl> {
        let start = self.advance().span;
        let (name, name_span) = self.expect_ident()?;
        let _ = self.expect(TokenKind::LParen);
        let mut params = Vec::new();
        while !self.at(TokenKind::RParen) && !self.at(TokenKind::Eof) {
            let Some((pname, pspan)) = self.expect_ident() else { self.advance(); continue; };
            let _ = self.expect(TokenKind::Colon);
            let is_inout = if self.at(TokenKind::KwInout) { self.advance(); true } else { false };
            let ty = self.parse_type_expr();
            params.push(Param { span: pspan.merge(ty.span), name: pname, name_span: pspan, is_inout, ty });
            if self.at(TokenKind::Comma) { self.advance(); } else { break; }
        }
        let _ = self.expect(TokenKind::RParen);

        let ret_type = if self.at(TokenKind::Arrow) {
            self.advance();
            self.parse_type_expr()
        } else {
            let sp = self.peek().span;
            self.diags.push(
                Diagnostic::err("VURO1001", sp, "missing explicit `-> ReturnType` in canonical function signature", "vuro_spec_v1#functions")
                    .with_fix(FixHint::edit("Add an explicit `-> void` return type.", Confidence::Placeholders, self.file_id, sp.start, sp.start, " -> void", Some("fn work() -> void effect(pure) {}"))),
            );
            TypeExpr { kind: TypeExprKind::Prim(PrimType::Void), span: sp }
        };

        let (effect, effect_span) = if self.at(TokenKind::KwEffect) {
            self.parse_effect_clause()
        } else {
            let sp = self.peek().span;
            self.diags.push(
                Diagnostic::err("VURO1003", sp, format!("missing mandatory `effect(pure|io|async)` clause on function `{}`", self.interner.resolve(name)), "vuro_spec_v1#effects")
                    .with_fix(FixHint::edit("Insert an explicit `effect(pure)` clause.", Confidence::MachineApplicable, self.file_id, sp.start, sp.start, "effect(pure) ", Some("fn f(x: i64) -> i64 effect(pure) { return x; }"))),
            );
            (Effect::Pure, sp)
        };

        let mut pre_clauses = Vec::new();
        while self.at(TokenKind::KwPre) {
            let ps = self.advance().span;
            let _ = self.expect(TokenKind::LParen);
            let expr = self.parse_expr(true);
            let pe = self.expect(TokenKind::RParen).map(|t| t.span).unwrap_or(expr.span);
            pre_clauses.push(PreClause { span: ps.merge(pe), expr });
        }
        let mut post_clauses = Vec::new();
        while self.at(TokenKind::KwPost) {
            let ps = self.advance().span;
            let _ = self.expect(TokenKind::LParen);
            let (ret_bind, ret_bind_span) = self.expect_ident().unwrap_or_else(|| (self.interner.intern_on_tid(self.tid, "_ret"), self.peek().span));
            let _ = self.expect(TokenKind::Arrow);
            let expr = self.parse_expr(true);
            let pe = self.expect(TokenKind::RParen).map(|t| t.span).unwrap_or(expr.span);
            post_clauses.push(PostClause { ret_bind, ret_bind_span, span: ps.merge(pe), expr });
        }

        let body = self.parse_block();
        Some(FnDecl { span: start.merge(body.span), name, name_span, params, ret_type, effect, effect_span, pre_clauses, post_clauses, body })
    }

    fn parse_effect_clause(&mut self) -> (Effect, Span) {
        let start = self.advance().span;
        let _ = self.expect(TokenKind::LParen);
        let eff = match self.peek_kind() {
            TokenKind::KwPure => { self.advance(); Effect::Pure }
            TokenKind::KwIo => { self.advance(); Effect::Io }
            TokenKind::KwAsync => { self.advance(); Effect::Async }
            _ => {
                let t = self.peek();
                self.diags.push(Diagnostic::err("VURO1003", t.span, format!("expected `pure`, `io`, or `async`, found {}", t.kind.describe()), "vuro_spec_v1#effects"));
                Effect::Pure
            }
        };
        let end = self.expect(TokenKind::RParen).map(|t| t.span).unwrap_or(start);
        (eff, start.merge(end))
    }

    fn parse_block(&mut self) -> Block {
        let Some(start_tok) = self.expect(TokenKind::LBrace) else {
            return Block { stmts: Vec::new(), span: self.peek().span };
        };
        let mut stmts = Vec::new();
        while !self.at(TokenKind::RBrace) && !self.at(TokenKind::Eof) {
            let before = self.pos;
            if let Some(s) = self.parse_stmt() { stmts.push(s); }
            if self.pos == before { self.advance(); }
        }
        let end = self.expect(TokenKind::RBrace).map(|t| t.span).unwrap_or(start_tok.span);
        Block { stmts, span: start_tok.span.merge(end) }
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        match self.peek_kind() {
            TokenKind::KwLet => self.parse_let_stmt(),
            TokenKind::KwIf => self.parse_if_stmt(),
            TokenKind::KwWhile => {
                let start = self.advance().span;
                let cond = self.parse_expr(false);
                let body = self.parse_block();
                Some(Stmt::While { span: start.merge(body.span), cond, body })
            }
            TokenKind::KwFor => {
                let start = self.advance().span;
                let (var, var_span) = self.expect_ident()?;
                let _ = self.expect(TokenKind::KwIn);
                let rs = self.parse_expr(false);
                let _ = self.expect(TokenKind::DotDot);
                let re = self.parse_expr(false);
                let body = self.parse_block();
                Some(Stmt::For { span: start.merge(body.span), var, var_span, start: rs, end: re, body })
            }
            TokenKind::KwMatch => self.parse_match_stmt(),
            TokenKind::KwReturn => {
                let start = self.advance().span;
                let value = if self.at(TokenKind::Semi) { None } else { Some(self.parse_expr(true)) };
                let end = self.expect(TokenKind::Semi).map(|t| t.span).unwrap_or(start);
                Some(Stmt::Return { value, span: start.merge(end) })
            }
            _ => self.parse_assign_or_expr_stmt(),
        }
    }

    fn parse_let_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        let is_mut = if self.at(TokenKind::KwMut) { self.advance(); true } else { false };
        let (name, name_span) = self.expect_ident()?;
        let ty = if self.at(TokenKind::Colon) {
            self.advance();
            self.parse_type_expr()
        } else {
            let sp = self.peek().span;
            self.diags.push(
                Diagnostic::err("VURO1002", sp, format!("missing explicit type annotation on `let` binding `{}`", self.interner.resolve(name)), "vuro_spec_v1#statements")
                    .with_fix(FixHint::edit("Add an explicit `: Type` annotation.", Confidence::Placeholders, self.file_id, name_span.end, name_span.end, ": i64", Some("let x: i64 = 0;"))),
            );
            TypeExpr { kind: TypeExprKind::Prim(PrimType::Void), span: sp }
        };
        if self.expect(TokenKind::Eq).is_none() { self.sync_stmt(); return None; }
        let init = self.parse_expr(true);
        let end = self.expect(TokenKind::Semi).map(|t| t.span).unwrap_or(init.span);
        Some(Stmt::Let { is_mut, name, name_span, ty, init, span: start.merge(end) })
    }

    fn parse_if_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        let cond = self.parse_expr(false);
        let then_block = self.parse_block();
        let mut end = then_block.span;
        let else_branch = if self.at(TokenKind::KwElse) {
            self.advance();
            if self.at(TokenKind::KwIf) {
                let nested = self.parse_if_stmt()?;
                if let Stmt::If { span, .. } = &nested { end = *span; }
                Some(ElseBranch::ElseIf(Box::new(nested)))
            } else {
                let b = self.parse_block();
                end = b.span;
                Some(ElseBranch::ElseBlock(b))
            }
        } else {
            None
        };
        Some(Stmt::If { cond, then_block, else_branch, span: start.merge(end) })
    }

    fn parse_match_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        let scrutinee = self.parse_expr(false);
        let _ = self.expect(TokenKind::LBrace);
        let _ = self.expect(TokenKind::KwSome);
        let _ = self.expect(TokenKind::LParen);
        let (some_var, some_var_span) = self.expect_ident()?;
        let _ = self.expect(TokenKind::RParen);
        let _ = self.expect(TokenKind::Arrow);
        let some_block = self.parse_block();
        let _ = self.expect(TokenKind::Comma);
        let _ = self.expect(TokenKind::KwNone);
        let _ = self.expect(TokenKind::Arrow);
        let none_block = self.parse_block();
        if self.at(TokenKind::Comma) { self.advance(); }
        let end = self.expect(TokenKind::RBrace).map(|t| t.span).unwrap_or(none_block.span);
        Some(Stmt::MatchOption { scrutinee, some_var, some_var_span, some_block, none_block, span: start.merge(end) })
    }

    fn parse_assign_or_expr_stmt(&mut self) -> Option<Stmt> {
        let lhs = self.parse_expr(true);
        let op = match self.peek_kind() {
            TokenKind::Eq => Some(AssignOp::Eq), TokenKind::PlusEq => Some(AssignOp::AddEq),
            TokenKind::MinusEq => Some(AssignOp::SubEq), TokenKind::StarEq => Some(AssignOp::MulEq),
            TokenKind::SlashEq => Some(AssignOp::DivEq), _ => None,
        };
        if let Some(op) = op {
            self.advance();
            let rhs = self.parse_expr(true);
            let end = self.expect(TokenKind::Semi).map(|t| t.span).unwrap_or(rhs.span);
            Some(Stmt::Assign { span: lhs.span.merge(end), target: lhs, op, value: rhs })
        } else {
            let end = self.expect(TokenKind::Semi).map(|t| t.span).unwrap_or(lhs.span);
            Some(Stmt::ExprStmt { span: lhs.span.merge(end), expr: lhs })
        }
    }

    fn parse_expr(&mut self, allow_struct: bool) -> Expr { self.parse_bp(1, allow_struct) }

    fn parse_bp(&mut self, min_bp: u8, allow_struct: bool) -> Expr {
        let mut lhs = self.parse_unary(allow_struct);
        while let Some((op, bp)) = binary_op_bp(self.peek_kind()) {
            if bp < min_bp { break; }
            self.advance();
            let rhs = self.parse_bp(bp + 1, allow_struct);
            let span = lhs.span.merge(rhs.span);
            lhs = self.mk_expr(ExprKind::Binary { op, lhs: Box::new(lhs), rhs: Box::new(rhs) }, span);
        }
        lhs
    }

    fn parse_unary(&mut self, allow_struct: bool) -> Expr {
        let op = match self.peek_kind() {
            TokenKind::Minus => Some(UnaryOp::Neg),
            TokenKind::Bang => Some(UnaryOp::Not),
            TokenKind::Tilde => Some(UnaryOp::BitNot),
            _ => None,
        };
        if let Some(op) = op {
            let start = self.advance().span;
            let operand = self.parse_unary(allow_struct);
            let span = start.merge(operand.span);
            return self.mk_expr(ExprKind::Unary { op, operand: Box::new(operand) }, span);
        }
        self.parse_postfix(allow_struct)
    }

    fn parse_postfix(&mut self, allow_struct: bool) -> Expr {
        let mut expr = self.parse_primary(allow_struct);
        loop {
            match self.peek_kind() {
                TokenKind::Dot => {
                    self.advance();
                    let Some((member, member_span)) = self.expect_ident() else { break; };
                    if let Some(stage) = self.try_parse_pipeline_stage(member_span) {
                        let span = expr.span.merge(self.tokens[self.pos.saturating_sub(1)].span);
                        expr = self.mk_expr(ExprKind::Pipeline { receiver: Box::new(expr), stage }, span);
                    } else if self.at(TokenKind::LParen) {
                        let (args, end) = self.parse_call_args();
                        let span = expr.span.merge(end);
                        expr = self.mk_expr(ExprKind::MethodCall { receiver: Box::new(expr), method: member, method_span: member_span, args }, span);
                    } else {
                        let span = expr.span.merge(member_span);
                        expr = self.mk_expr(ExprKind::Field { base: Box::new(expr), field: member, field_span: member_span }, span);
                    }
                }
                TokenKind::LBracket => {
                    self.advance();
                    let index = self.parse_expr(true);
                    let end = self.expect(TokenKind::RBracket).map(|t| t.span).unwrap_or(index.span);
                    let span = expr.span.merge(end);
                    expr = self.mk_expr(ExprKind::Index { base: Box::new(expr), index: Box::new(index) }, span);
                }
                TokenKind::LParen => {
                    let (args, end) = self.parse_call_args();
                    let span = expr.span.merge(end);
                    expr = self.mk_expr(ExprKind::Call { callee: Box::new(expr), args }, span);
                }
                _ => break,
            }
        }
        expr
    }

    fn try_parse_pipeline_stage(&mut self, member_span: Span) -> Option<PipelineStage> {
        if !self.at(TokenKind::LParen) { return None; }
        let name = self.slice(member_span);
        if name == "count" && self.peek_nth(1).kind == TokenKind::RParen {
            self.advance(); self.advance();
            return Some(PipelineStage::Count);
        }
        if matches!(name, "where" | "update" | "map" | "sum")
            && self.peek_nth(1).kind == TokenKind::Ident
            && self.peek_nth(2).kind == TokenKind::Arrow
        {
            self.advance();
            let btok = self.advance();
            let bind = self.intern_span(btok.span);
            self.advance();
            let stage = match name {
                "where" => PipelineStage::Where { bind, bind_span: btok.span, pred: Box::new(self.parse_expr(true)) },
                "update" => PipelineStage::Update { bind, bind_span: btok.span, body: self.parse_block() },
                "map" => PipelineStage::Map { bind, bind_span: btok.span, expr: Box::new(self.parse_expr(true)) },
                _ => PipelineStage::Sum { bind, bind_span: btok.span, expr: Box::new(self.parse_expr(true)) },
            };
            let _ = self.expect(TokenKind::RParen);
            return Some(stage);
        }
        None
    }

    fn parse_call_args(&mut self) -> (Vec<CallArg>, Span) {
        let start = self.advance().span;
        let mut args = Vec::new();
        while !self.at(TokenKind::RParen) && !self.at(TokenKind::Eof) {
            let arg_start = self.peek().span;
            let is_inout = if self.at(TokenKind::KwInout) { self.advance(); true } else { false };
            let expr = self.parse_expr(true);
            args.push(CallArg { span: arg_start.merge(expr.span), is_inout, expr });
            if self.at(TokenKind::Comma) { self.advance(); } else { break; }
        }
        let end = self.expect(TokenKind::RParen).map(|t| t.span).unwrap_or(start);
        (args, end)
    }

    fn parse_primary(&mut self, allow_struct: bool) -> Expr {
        let tok = self.peek();
        match tok.kind {
            TokenKind::IntLit => {
                self.advance();
                let (value, suffix) = self.decode_int_lit(tok.span);
                self.mk_expr(ExprKind::IntLit { value, suffix }, tok.span)
            }
            TokenKind::FloatLit => {
                self.advance();
                let (value, suffix) = self.decode_float_lit(tok.span);
                self.mk_expr(ExprKind::FloatLit { value, suffix }, tok.span)
            }
            TokenKind::KwTrue => { self.advance(); self.mk_expr(ExprKind::BoolLit(true), tok.span) }
            TokenKind::KwFalse => { self.advance(); self.mk_expr(ExprKind::BoolLit(false), tok.span) }
            TokenKind::StrLit => { self.advance(); let s = self.decode_str_lit(tok.span); self.mk_expr(ExprKind::StrLit(s), tok.span) }
            TokenKind::KwSome => {
                self.advance();
                let _ = self.expect(TokenKind::LParen);
                let inner = self.parse_expr(true);
                let end = self.expect(TokenKind::RParen).map(|t| t.span).unwrap_or(inner.span);
                self.mk_expr(ExprKind::Some(Box::new(inner)), tok.span.merge(end))
            }
            TokenKind::KwNone => { self.advance(); self.mk_expr(ExprKind::None, tok.span) }
            TokenKind::LParen => {
                self.advance();
                let mut inner = self.parse_expr(true);
                let end = self.expect(TokenKind::RParen).map(|t| t.span).unwrap_or(inner.span);
                inner.span = tok.span.merge(end);
                inner
            }
            TokenKind::Ident => {
                let path = self.parse_module_path().unwrap();
                if allow_struct && self.at(TokenKind::LBrace) {
                    self.advance();
                    let mut fields = Vec::new();
                    while !self.at(TokenKind::RBrace) && !self.at(TokenKind::Eof) {
                        let Some((fname, fspan)) = self.expect_ident() else { self.advance(); continue; };
                        let _ = self.expect(TokenKind::Colon);
                        let val = self.parse_expr(true);
                        fields.push((fname, fspan, val));
                        if self.at(TokenKind::Comma) { self.advance(); } else { break; }
                    }
                    let end = self.expect(TokenKind::RBrace).map(|t| t.span).unwrap_or(path.span);
                    let span = path.span.merge(end);
                    self.mk_expr(ExprKind::StructLit { path, fields }, span)
                } else {
                    let span = path.span;
                    self.mk_expr(ExprKind::Path(path), span)
                }
            }
            _ => {
                self.diags.push(Diagnostic::err("VURO1001", tok.span, format!("expected expression, found {}", tok.kind.describe()), "vuro_spec_v1#lexical"));
                if !self.at(TokenKind::Eof) && !matches!(tok.kind, TokenKind::Semi | TokenKind::RBrace | TokenKind::RParen) {
                    self.advance();
                }
                self.mk_expr(ExprKind::Error, tok.span)
            }
        }
    }

    fn decode_int_lit(&mut self, span: Span) -> (u64, Option<IntSuffix>) {
        let raw = self.slice(span);
        let (digits, suffix) = if let Some(s) = raw.strip_suffix("i32") { (s, Some(IntSuffix::I32)) }
            else if let Some(s) = raw.strip_suffix("i64") { (s, Some(IntSuffix::I64)) }
            else if let Some(s) = raw.strip_suffix("u32") { (s, Some(IntSuffix::U32)) }
            else if let Some(s) = raw.strip_suffix("u64") { (s, Some(IntSuffix::U64)) }
            else { (raw, None) };
        let (radix, body) = if let Some(h) = digits.strip_prefix("0x") { (16, h) }
            else if let Some(b) = digits.strip_prefix("0b") { (2, b) } else { (10, digits) };
        let parsed = if !body.contains('_') { u64::from_str_radix(body, radix) }
            else { u64::from_str_radix(&body.replace('_', ""), radix) };
        match parsed {
            Ok(v) => (v, suffix),
            Err(_) => {
                self.diags.push(Diagnostic::err("VURO1004", span, format!("integer literal `{}` overflows 64-bit range", raw), "vuro_spec_v1#lexical"));
                (0, suffix)
            }
        }
    }

    fn decode_float_lit(&mut self, span: Span) -> (f64, Option<FloatSuffix>) {
        let raw = self.slice(span);
        let (body, suffix) = if let Some(s) = raw.strip_suffix("f32") { (s, Some(FloatSuffix::F32)) }
            else if let Some(s) = raw.strip_suffix("f64") { (s, Some(FloatSuffix::F64)) } else { (raw, None) };
        let parsed = if !body.contains('_') { body.parse::<f64>() } else { body.replace('_', "").parse::<f64>() };
        match parsed {
            Ok(v) => (v, suffix),
            Err(_) => {
                self.diags.push(Diagnostic::err("VURO1004", span, format!("invalid float literal `{}`", raw), "vuro_spec_v1#lexical"));
                (0.0, suffix)
            }
        }
    }

    fn decode_str_lit(&self, span: Span) -> SymId {
        let raw = self.slice(span);
        let inner = raw.strip_prefix('"').unwrap_or(raw).strip_suffix('"').unwrap_or(raw);
        if !inner.contains('\\') { return self.interner.intern_on_tid(self.tid, inner); }
        let mut out = String::with_capacity(inner.len());
        let bytes = inner.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
                match bytes[i] {
                    b'n' => out.push('\n'), b'r' => out.push('\r'), b't' => out.push('\t'),
                    b'\\' => out.push('\\'), b'"' => out.push('"'), b'0' => out.push('\0'),
                    b'u' if i + 1 < bytes.len() && bytes[i + 1] == b'{' => {
                        i += 2;
                        let st = i;
                        while i < bytes.len() && bytes[i] != b'}' { i += 1; }
                        if let Some(ch) = std::str::from_utf8(&bytes[st..i]).ok()
                            .and_then(|h| u32::from_str_radix(h, 16).ok()).and_then(char::from_u32) {
                            out.push(ch);
                        }
                    }
                    other => out.push(other as char),
                }
                i += 1;
            } else if let Some(ch) = inner[i..].chars().next() {
                out.push(ch); i += ch.len_utf8();
            } else { break; }
        }
        self.interner.intern_on_tid(self.tid, &out)
    }
}

#[inline]
fn binary_op_bp(k: TokenKind) -> Option<(BinOp, u8)> {
    Some(match k {
        TokenKind::OrOr => (BinOp::Or, 1), TokenKind::AndAnd => (BinOp::And, 2),
        TokenKind::EqEq => (BinOp::Eq, 3), TokenKind::BangEq => (BinOp::Ne, 3),
        TokenKind::Lt => (BinOp::Lt, 4), TokenKind::Le => (BinOp::Le, 4),
        TokenKind::Gt => (BinOp::Gt, 4), TokenKind::Ge => (BinOp::Ge, 4),
        TokenKind::Pipe => (BinOp::BitOr, 5), TokenKind::Caret => (BinOp::BitXor, 6),
        TokenKind::Amp => (BinOp::BitAnd, 7), TokenKind::Shl => (BinOp::Shl, 8),
        TokenKind::Shr => (BinOp::Shr, 8), TokenKind::Plus => (BinOp::Add, 9),
        TokenKind::Minus => (BinOp::Sub, 9), TokenKind::Star => (BinOp::Mul, 10),
        TokenKind::Slash => (BinOp::Div, 10), TokenKind::Percent => (BinOp::Mod, 10),
        _ => return None,
    })
}
