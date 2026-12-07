//! Clean zero-dependency TypeScript / strict-JS lexer, recursive-descent AST parser, and visitor.

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TsSpan { pub line: u32, pub col: u32, pub start: usize, pub end: usize }

#[derive(Debug, Clone)]
pub struct TsModule {
    pub imports: Vec<TsImport>, pub interfaces: Vec<TsInterface>, pub type_aliases: Vec<TsTypeAlias>,
    pub classes: Vec<TsClass>, pub functions: Vec<TsFunction>, pub top_vars: Vec<TsVarDecl>,
    pub top_stmts: Vec<TsStmt>, pub parse_warnings: Vec<String>,
}
#[derive(Debug, Clone)]
pub struct TsImport { pub names: Vec<String>, pub source: String, pub span: TsSpan }
#[derive(Debug, Clone)]
pub struct TsInterface { pub name: String, pub exported: bool, pub fields: Vec<TsField>, pub span: TsSpan }
#[derive(Debug, Clone)]
pub struct TsTypeAlias { pub name: String, pub exported: bool, pub ty: TsType, pub span: TsSpan }
#[derive(Debug, Clone)]
pub struct TsField { pub name: String, pub ty: Option<TsType>, pub optional: bool, pub span: TsSpan }
#[derive(Debug, Clone)]
pub struct TsClass {
    pub name: String, pub exported: bool, pub fields: Vec<TsField>,
    pub ctor_params: Vec<TsParam>, pub ctor_body: Vec<TsStmt>, pub methods: Vec<TsFunction>, pub span: TsSpan,
}
#[derive(Debug, Clone)]
pub struct TsFunction {
    pub name: String, pub exported: bool, pub is_async: bool,
    pub params: Vec<TsParam>, pub ret_ty: Option<TsType>, pub body: Vec<TsStmt>, pub span: TsSpan,
}
#[derive(Debug, Clone)]
pub struct TsParam { pub name: String, pub ty: Option<TsType>, pub optional: bool, pub span: TsSpan }
#[derive(Debug, Clone)]
pub struct TsVarDecl {
    pub is_const: bool, pub exported: bool, pub name: String,
    pub ty: Option<TsType>, pub init: Option<TsExpr>, pub span: TsSpan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypedArrayKind { Float32, Float64, Int32, Uint32 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsType {
    Number, Boolean, String, Void, Any, Null, Undefined,
    Array(Box<TsType>), TypedArray(TypedArrayKind),
    Map(Box<TsType>, Box<TsType>), Promise(Box<TsType>), Nullable(Box<TsType>),
    Named(String), Object(Vec<(String, TsType)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsAssignOp { Eq, AddEq, SubEq, MulEq, DivEq, ModEq }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsUnaryOp { Neg, Not, BitNot, Delete, Typeof }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsBinOp { Or, And, Nullish, BitOr, BitXor, BitAnd, Eq, Ne, Lt, Le, Gt, Ge, Shl, Shr, Add, Sub, Mul, Div, Mod }

#[derive(Debug, Clone)]
pub enum TsStmt {
    VarDecl(TsVarDecl),
    Assign { target: TsExpr, op: TsAssignOp, value: TsExpr, span: TsSpan },
    ExprStmt { expr: TsExpr, span: TsSpan },
    Return { value: Option<TsExpr>, span: TsSpan },
    If { cond: TsExpr, then_body: Vec<TsStmt>, else_body: Vec<TsStmt>, span: TsSpan },
    While { cond: TsExpr, body: Vec<TsStmt>, span: TsSpan },
    ForC { init: Option<Box<TsStmt>>, cond: Option<TsExpr>, step: Option<Box<TsStmt>>, body: Vec<TsStmt>, span: TsSpan },
    ForOf { var: String, iter: TsExpr, body: Vec<TsStmt>, span: TsSpan },
    Continue(TsSpan), Break(TsSpan),
    With { obj: TsExpr, body: Vec<TsStmt>, span: TsSpan },
    TryCatch { try_body: Vec<TsStmt>, catch_body: Vec<TsStmt>, span: TsSpan },
}

#[derive(Debug, Clone)]
pub enum TsArrowBody { Expr(Box<TsExpr>), Block(Vec<TsStmt>) }

#[derive(Debug, Clone)]
pub enum TsExpr {
    NumLit { raw: String, val: f64, is_int_syntax: bool, span: TsSpan },
    BoolLit(bool, TsSpan), StrLit(String, TsSpan), Null(TsSpan), Undefined(TsSpan),
    Ident(String, TsSpan), This(TsSpan),
    Unary { op: TsUnaryOp, operand: Box<TsExpr>, span: TsSpan },
    Binary { op: TsBinOp, lhs: Box<TsExpr>, rhs: Box<TsExpr>, span: TsSpan },
    Ternary { cond: Box<TsExpr>, then_e: Box<TsExpr>, else_e: Box<TsExpr>, span: TsSpan },
    Member { object: Box<TsExpr>, prop: String, span: TsSpan },
    Index { object: Box<TsExpr>, index: Box<TsExpr>, span: TsSpan },
    Call { callee: Box<TsExpr>, args: Vec<TsExpr>, span: TsSpan },
    New { class_name: String, args: Vec<TsExpr>, span: TsSpan },
    Arrow { is_async: bool, params: Vec<TsParam>, body: TsArrowBody, span: TsSpan },
    ObjectLit { fields: Vec<(String, TsExpr)>, span: TsSpan },
    ArrayLit { elems: Vec<TsExpr>, span: TsSpan },
    Await { expr: Box<TsExpr>, span: TsSpan },
    PostIncDec { target: Box<TsExpr>, is_inc: bool, span: TsSpan },
    Cast { expr: Box<TsExpr>, ty: TsType, span: TsSpan },
}

impl TsExpr {
    pub fn span(&self) -> TsSpan {
        match self {
            TsExpr::NumLit { span, .. } | TsExpr::BoolLit(_, span) | TsExpr::StrLit(_, span)
            | TsExpr::Null(span) | TsExpr::Undefined(span) | TsExpr::Ident(_, span) | TsExpr::This(span)
            | TsExpr::Unary { span, .. } | TsExpr::Binary { span, .. } | TsExpr::Ternary { span, .. }
            | TsExpr::Member { span, .. } | TsExpr::Index { span, .. } | TsExpr::Call { span, .. }
            | TsExpr::New { span, .. } | TsExpr::Arrow { span, .. } | TsExpr::ObjectLit { span, .. }
            | TsExpr::ArrayLit { span, .. } | TsExpr::Await { span, .. }
            | TsExpr::PostIncDec { span, .. } | TsExpr::Cast { span, .. } => *span,
        }
    }
}

pub enum TsNode<'a> { Stmt(&'a TsStmt), Expr(&'a TsExpr) }

pub fn visit_stmts(stmts: &[TsStmt], f: &mut impl FnMut(TsNode<'_>)) {
    for s in stmts {
        f(TsNode::Stmt(s));
        match s {
            TsStmt::VarDecl(v) => { if let Some(e) = &v.init { visit_expr(e, f); } }
            TsStmt::Assign { target, value, .. } => { visit_expr(target, f); visit_expr(value, f); }
            TsStmt::ExprStmt { expr, .. } | TsStmt::Return { value: Some(expr), .. } => visit_expr(expr, f),
            TsStmt::If { cond, then_body, else_body, .. } => { visit_expr(cond, f); visit_stmts(then_body, f); visit_stmts(else_body, f); }
            TsStmt::While { cond, body, .. } | TsStmt::With { obj: cond, body, .. } => { visit_expr(cond, f); visit_stmts(body, f); }
            TsStmt::ForC { init, cond, step, body, .. } => {
                if let Some(i) = init { visit_stmts(std::slice::from_ref(i), f); }
                if let Some(c) = cond { visit_expr(c, f); }
                if let Some(st) = step { visit_stmts(std::slice::from_ref(st), f); }
                visit_stmts(body, f);
            }
            TsStmt::ForOf { iter, body, .. } => { visit_expr(iter, f); visit_stmts(body, f); }
            TsStmt::TryCatch { try_body, catch_body, .. } => { visit_stmts(try_body, f); visit_stmts(catch_body, f); }
            _ => {}
        }
    }
}

pub fn visit_expr(expr: &TsExpr, f: &mut impl FnMut(TsNode<'_>)) {
    f(TsNode::Expr(expr));
    match expr {
        TsExpr::Unary { operand, .. } | TsExpr::Await { expr: operand, .. } | TsExpr::Cast { expr: operand, .. }
        | TsExpr::PostIncDec { target: operand, .. } | TsExpr::Member { object: operand, .. } => visit_expr(operand, f),
        TsExpr::Binary { lhs, rhs, .. } | TsExpr::Index { object: lhs, index: rhs, .. } => { visit_expr(lhs, f); visit_expr(rhs, f); }
        TsExpr::Ternary { cond, then_e, else_e, .. } => { visit_expr(cond, f); visit_expr(then_e, f); visit_expr(else_e, f); }
        TsExpr::Call { callee, args, .. } => { visit_expr(callee, f); for a in args { visit_expr(a, f); } }
        TsExpr::New { args, .. } | TsExpr::ArrayLit { elems: args, .. } => { for a in args { visit_expr(a, f); } }
        TsExpr::ObjectLit { fields, .. } => { for (_, v) in fields { visit_expr(v, f); } }
        TsExpr::Arrow { body, .. } => match body { TsArrowBody::Expr(e) => visit_expr(e, f), TsArrowBody::Block(b) => visit_stmts(b, f) },
        _ => {}
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String), Number(String), Str(String),
    LBrace, RBrace, LParen, RParen, LBracket, RBracket, Semi, Comma, Colon, Dot, Question, QuestionQuestion,
    Arrow, Eq, EqEq, EqEqEq, BangEq, BangEqEq, Lt, Le, Gt, Ge, Plus, Minus, Star, Slash, Percent,
    PlusEq, MinusEq, StarEq, SlashEq, PercentEq, PlusPlus, MinusMinus, AndAnd, OrOr, Amp, Pipe, Caret, Bang, Tilde, Shl, Shr, Eof,
}
#[derive(Debug, Clone)]
struct Tok { kind: TokKind, span: TsSpan }

fn lex_ts(src: &str) -> Vec<Tok> {
    let (b, len) = (src.as_bytes(), src.len());
    let (mut i, mut line, mut line_start) = (0usize, 1u32, 0usize);
    let mut out = Vec::with_capacity(len / 4 + 16);
    while i < len {
        match b[i] {
            b' ' | b'\t' | b'\r' => { i += 1; continue; }
            b'\n' => { i += 1; line += 1; line_start = i; continue; }
            b'/' if i + 1 < len && b[i + 1] == b'/' => { i += 2; while i < len && b[i] != b'\n' { i += 1; } continue; }
            b'/' if i + 1 < len && b[i + 1] == b'*' => {
                i += 2;
                while i + 1 < len && !(b[i] == b'*' && b[i + 1] == b'/') {
                    if b[i] == b'\n' { line += 1; line_start = i + 1; }
                    i += 1;
                }
                i = (i + 2).min(len); continue;
            }
            _ => {}
        }
        let (start, col, c) = (i, (i - line_start + 1) as u32, b[i]);
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            i += 1;
            while i < len && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') { i += 1; }
            out.push(Tok { kind: TokKind::Ident(src[start..i].into()), span: TsSpan { line, col, start, end: i } });
            continue;
        }
        if c.is_ascii_digit() || (c == b'.' && i + 1 < len && b[i + 1].is_ascii_digit()) {
            if c == b'0' && i + 1 < len && matches!(b[i + 1], b'x' | b'X' | b'b' | b'B') {
                i += 2; while i < len && (b[i].is_ascii_hexdigit() || b[i] == b'_') { i += 1; }
            } else {
                while i < len && (b[i].is_ascii_digit() || b[i] == b'_') { i += 1; }
                if i < len && b[i] == b'.' && (i + 1 >= len || b[i + 1] != b'.') {
                    i += 1; while i < len && (b[i].is_ascii_digit() || b[i] == b'_') { i += 1; }
                }
                if i < len && matches!(b[i], b'e' | b'E') {
                    i += 1; if i < len && matches!(b[i], b'+' | b'-') { i += 1; }
                    while i < len && (b[i].is_ascii_digit() || b[i] == b'_') { i += 1; }
                }
            }
            out.push(Tok { kind: TokKind::Number(src[start..i].into()), span: TsSpan { line, col, start, end: i } });
            continue;
        }
        if matches!(c, b'"' | b'\'' | b'`') {
            i += 1; let mut buf = String::new();
            while i < len && b[i] != c {
                if b[i] == b'\\' && i + 1 < len {
                    i += 1; buf.push(match b[i] { b'n' => '\n', b'r' => '\r', b't' => '\t', o => o as char }); i += 1;
                } else {
                    if b[i] == b'\n' { line += 1; line_start = i + 1; }
                    let ch = src[i..].chars().next().unwrap(); buf.push(ch); i += ch.len_utf8();
                }
            }
            if i < len { i += 1; }
            out.push(Tok { kind: TokKind::Str(buf), span: TsSpan { line, col, start, end: i } });
            continue;
        }
        let (n1, n2) = (b.get(i + 1).copied().unwrap_or(0), b.get(i + 2).copied().unwrap_or(0));
        let (kind, w) = match (c, n1, n2) {
            (b'=', b'=', b'=') => (TokKind::EqEqEq, 3), (b'!', b'=', b'=') => (TokKind::BangEqEq, 3), (b'>', b'>', b'>') => (TokKind::Shr, 3),
            (b'=', b'>', _) => (TokKind::Arrow, 2), (b'=', b'=', _) => (TokKind::EqEq, 2), (b'!', b'=', _) => (TokKind::BangEq, 2),
            (b'<', b'=', _) => (TokKind::Le, 2), (b'>', b'=', _) => (TokKind::Ge, 2), (b'+', b'=', _) => (TokKind::PlusEq, 2),
            (b'-', b'=', _) => (TokKind::MinusEq, 2), (b'*', b'=', _) => (TokKind::StarEq, 2), (b'/', b'=', _) => (TokKind::SlashEq, 2),
            (b'%', b'=', _) => (TokKind::PercentEq, 2), (b'+', b'+', _) => (TokKind::PlusPlus, 2), (b'-', b'-', _) => (TokKind::MinusMinus, 2),
            (b'&', b'&', _) => (TokKind::AndAnd, 2), (b'|', b'|', _) => (TokKind::OrOr, 2), (b'?', b'?', _) => (TokKind::QuestionQuestion, 2),
            (b'<', b'<', _) => (TokKind::Shl, 2), (b'>', b'>', _) => (TokKind::Shr, 2),
            (b'{', _, _) => (TokKind::LBrace, 1), (b'}', _, _) => (TokKind::RBrace, 1), (b'(', _, _) => (TokKind::LParen, 1),
            (b')', _, _) => (TokKind::RParen, 1), (b'[', _, _) => (TokKind::LBracket, 1), (b']', _, _) => (TokKind::RBracket, 1),
            (b';', _, _) => (TokKind::Semi, 1), (b',', _, _) => (TokKind::Comma, 1), (b':', _, _) => (TokKind::Colon, 1),
            (b'.', _, _) => (TokKind::Dot, 1), (b'?', _, _) => (TokKind::Question, 1), (b'=', _, _) => (TokKind::Eq, 1),
            (b'<', _, _) => (TokKind::Lt, 1), (b'>', _, _) => (TokKind::Gt, 1), (b'+', _, _) => (TokKind::Plus, 1),
            (b'-', _, _) => (TokKind::Minus, 1), (b'*', _, _) => (TokKind::Star, 1), (b'/', _, _) => (TokKind::Slash, 1),
            (b'%', _, _) => (TokKind::Percent, 1), (b'&', _, _) => (TokKind::Amp, 1), (b'|', _, _) => (TokKind::Pipe, 1),
            (b'^', _, _) => (TokKind::Caret, 1), (b'!', _, _) => (TokKind::Bang, 1), (b'~', _, _) => (TokKind::Tilde, 1),
            _ => { i += 1; continue; }
        };
        i += w;
        out.push(Tok { kind, span: TsSpan { line, col, start, end: i } });
    }
    out.push(Tok { kind: TokKind::Eof, span: TsSpan { line, col: (len - line_start + 1) as u32, start: len, end: len } });
    out
}

pub fn parse_ts(src: &str) -> TsModule { TsParser { tokens: lex_ts(src), pos: 0, warnings: Vec::new() }.parse_module() }

struct TsParser { tokens: Vec<Tok>, pos: usize, warnings: Vec<String> }

impl TsParser {
    fn peek(&self) -> &Tok { self.tokens.get(self.pos).unwrap_or_else(|| self.tokens.last().unwrap()) }
    fn peek_nth(&self, n: usize) -> &Tok { self.tokens.get(self.pos + n).unwrap_or_else(|| self.tokens.last().unwrap()) }
    fn advance(&mut self) -> Tok { let t = self.peek().clone(); if self.pos + 1 < self.tokens.len() { self.pos += 1; } t }
    fn at(&self, k: &TokKind) -> bool { &self.peek().kind == k }
    fn at_kw(&self, kw: &str) -> bool { matches!(&self.peek().kind, TokKind::Ident(s) if s == kw) }
    fn eat(&mut self, k: &TokKind) -> bool { if self.at(k) { self.advance(); true } else { false } }
    fn eat_kw(&mut self, kw: &str) -> bool { if self.at_kw(kw) { self.advance(); true } else { false } }
    fn skip_semi(&mut self) { while self.eat(&TokKind::Semi) {} }
    fn expect_ident(&mut self) -> Option<(String, TsSpan)> {
        if let TokKind::Ident(s) = &self.peek().kind { let s = s.clone(); Some((s, self.advance().span)) } else { None }
    }
    fn skip_generics(&mut self) {
        if !self.at(&TokKind::Lt) { return; }
        let mut d = 0i32;
        while !self.at(&TokKind::Eof) {
            match self.peek().kind { TokKind::Lt => d += 1, TokKind::Gt => { d -= 1; if d <= 0 { self.advance(); break; } } _ => {} }
            self.advance();
        }
    }

    fn parse_module(&mut self) -> TsModule {
        let mut m = TsModule {
            imports: Vec::new(), interfaces: Vec::new(), type_aliases: Vec::new(), classes: Vec::new(),
            functions: Vec::new(), top_vars: Vec::new(), top_stmts: Vec::new(), parse_warnings: Vec::new(),
        };
        while !self.at(&TokKind::Eof) {
            self.skip_semi(); if self.at(&TokKind::Eof) { break; }
            let before = self.pos;
            if self.at_kw("import") { if let Some(i) = self.parse_import() { m.imports.push(i); } continue; }
            let exported = self.eat_kw("export"); let _ = self.eat_kw("default");
            if self.at_kw("interface") { if let Some(i) = self.parse_interface(exported) { m.interfaces.push(i); } }
            else if self.at_kw("type") {
                if let Some(ta) = self.parse_type_alias(exported) {
                    if let TsType::Object(fs) = &ta.ty {
                        let fields = fs.iter().map(|(n, t)| TsField { name: n.clone(), ty: Some(t.clone()), optional: matches!(t, TsType::Nullable(_)), span: ta.span }).collect();
                        m.interfaces.push(TsInterface { name: ta.name, exported: ta.exported, fields, span: ta.span });
                    } else { m.type_aliases.push(ta); }
                }
            } else if self.at_kw("class") { if let Some(c) = self.parse_class(exported) { m.classes.push(c); } }
            else if self.at_kw("function") || (self.at_kw("async") && matches!(&self.peek_nth(1).kind, TokKind::Ident(s) if s == "function")) {
                if let Some(f) = self.parse_function(exported) { m.functions.push(f); }
            } else if self.at_kw("const") || self.at_kw("let") || self.at_kw("var") {
                if let Some(vd) = self.parse_var_decl(exported) {
                    if let Some(TsExpr::Arrow { is_async, params, body, span }) = &vd.init {
                        let stmts = match body { TsArrowBody::Block(b) => b.clone(), TsArrowBody::Expr(e) => vec![TsStmt::Return { value: Some((**e).clone()), span: *span }] };
                        m.functions.push(TsFunction { name: vd.name, exported: vd.exported, is_async: *is_async, params: params.clone(), ret_ty: None, body: stmts, span: vd.span });
                    } else { m.top_vars.push(vd.clone()); m.top_stmts.push(TsStmt::VarDecl(vd)); }
                }
            } else if let Some(stmt) = self.parse_stmt() { m.top_stmts.push(stmt); }
            if self.pos == before { self.warnings.push(format!("skipped token at line {}", self.peek().span.line)); self.advance(); }
        }
        m.parse_warnings = std::mem::take(&mut self.warnings);
        m
    }

    fn parse_import(&mut self) -> Option<TsImport> {
        let span = self.advance().span; let (mut names, mut source) = (Vec::new(), String::new());
        while !self.at(&TokKind::Eof) && !self.at(&TokKind::Semi) {
            if self.eat_kw("from") { if let TokKind::Str(s) = &self.peek().kind { source = s.clone(); self.advance(); } break; }
            if let TokKind::Ident(n) = &self.peek().kind { if n != "as" && n != "type" { names.push(n.clone()); } }
            self.advance();
        }
        self.skip_semi(); Some(TsImport { names, source, span })
    }

    fn parse_interface(&mut self, exported: bool) -> Option<TsInterface> {
        let start = self.advance().span; let (name, _) = self.expect_ident()?; self.skip_generics();
        while !self.at(&TokKind::LBrace) && !self.at(&TokKind::Eof) { self.advance(); }
        self.eat(&TokKind::LBrace); let mut fields = Vec::new();
        while !self.at(&TokKind::RBrace) && !self.at(&TokKind::Eof) {
            let _ = self.eat_kw("readonly");
            let Some((fname, fspan)) = self.expect_ident() else { self.advance(); continue; };
            let optional = self.eat(&TokKind::Question);
            fields.push(TsField { name: fname, ty: self.parse_opt_type(optional), optional, span: fspan });
            let _ = self.eat(&TokKind::Semi) || self.eat(&TokKind::Comma);
        }
        self.eat(&TokKind::RBrace); Some(TsInterface { name, exported, fields, span: start })
    }

    fn parse_type_alias(&mut self, exported: bool) -> Option<TsTypeAlias> {
        let start = self.advance().span; let (name, _) = self.expect_ident()?; self.skip_generics();
        self.eat(&TokKind::Eq); let ty = self.parse_type(); self.skip_semi();
        Some(TsTypeAlias { name, exported, ty, span: start })
    }

    fn parse_class(&mut self, exported: bool) -> Option<TsClass> {
        let start = self.advance().span; let (name, _) = self.expect_ident()?; self.skip_generics();
        while !self.at(&TokKind::LBrace) && !self.at(&TokKind::Eof) { self.advance(); }
        self.eat(&TokKind::LBrace);
        let (mut fields, mut ctor_params, mut ctor_body, mut methods) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        while !self.at(&TokKind::RBrace) && !self.at(&TokKind::Eof) {
            self.skip_semi(); if self.at(&TokKind::RBrace) { break; }
            let before = self.pos;
            let _ = self.eat_kw("public") || self.eat_kw("private") || self.eat_kw("protected");
            let _ = self.eat_kw("readonly") || self.eat_kw("static");
            let is_async = self.eat_kw("async");
            if self.eat_kw("constructor") {
                let (ps, pfs) = self.parse_params_inner(true); ctor_params = ps;
                for pf in pfs { if !fields.iter().any(|f: &TsField| f.name == pf.name) { fields.push(pf); } }
                ctor_body = self.parse_block(); continue;
            }
            if let Some((mname, mspan)) = self.expect_ident() {
                if self.at(&TokKind::LParen) || self.at(&TokKind::Lt) {
                    self.skip_generics(); let (params, _) = self.parse_params_inner(false);
                    let ret_ty = if self.eat(&TokKind::Colon) { Some(self.parse_type()) } else { None };
                    methods.push(TsFunction { name: mname, exported: false, is_async, params, ret_ty, body: self.parse_block(), span: mspan });
                } else {
                    let optional = self.eat(&TokKind::Question); let ty = self.parse_opt_type(optional);
                    if self.eat(&TokKind::Eq) { let _ = self.parse_expr(); }
                    fields.push(TsField { name: mname, ty, optional, span: mspan }); self.skip_semi();
                }
            }
            if self.pos == before { self.advance(); }
        }
        self.eat(&TokKind::RBrace);
        Some(TsClass { name, exported, fields, ctor_params, ctor_body, methods, span: start })
    }

    fn parse_function(&mut self, exported: bool) -> Option<TsFunction> {
        let start = self.peek().span; let is_async = self.eat_kw("async"); self.eat_kw("function");
        let (name, _) = self.expect_ident()?; self.skip_generics();
        let (params, _) = self.parse_params_inner(false);
        let ret_ty = if self.eat(&TokKind::Colon) { Some(self.parse_type()) } else { None };
        Some(TsFunction { name, exported, is_async, params, ret_ty, body: self.parse_block(), span: start })
    }

    fn parse_params_inner(&mut self, allow_prop: bool) -> (Vec<TsParam>, Vec<TsField>) {
        let (mut params, mut fields) = (Vec::new(), Vec::new());
        self.eat(&TokKind::LParen);
        while !self.at(&TokKind::RParen) && !self.at(&TokKind::Eof) {
            let is_prop = allow_prop && (self.eat_kw("public") || self.eat_kw("private") || self.eat_kw("protected") || self.eat_kw("readonly"));
            if allow_prop { let _ = self.eat_kw("readonly"); }
            let Some((name, span)) = self.expect_ident() else { self.advance(); continue; };
            let optional = self.eat(&TokKind::Question); let ty = self.parse_opt_type(optional);
            if self.eat(&TokKind::Eq) { let _ = self.parse_expr(); }
            if is_prop { fields.push(TsField { name: name.clone(), ty: ty.clone(), optional, span }); }
            params.push(TsParam { name, ty, optional, span });
            if !self.eat(&TokKind::Comma) { break; }
        }
        self.eat(&TokKind::RParen); (params, fields)
    }

    fn parse_opt_type(&mut self, opt: bool) -> Option<TsType> {
        if !self.eat(&TokKind::Colon) { return None; }
        let t = self.parse_type();
        Some(if opt && !matches!(t, TsType::Nullable(_)) { TsType::Nullable(Box::new(t)) } else { t })
    }

    fn parse_type(&mut self) -> TsType {
        let p0 = self.parse_primary_type();
        let mut base = self.parse_array_suffix(p0);
        if self.at(&TokKind::Pipe) {
            let mut parts = vec![base];
            while self.eat(&TokKind::Pipe) { let p = self.parse_primary_type(); parts.push(self.parse_array_suffix(p)); }
            let has_null = parts.iter().any(|t| matches!(t, TsType::Null | TsType::Undefined));
            let core = parts.into_iter().find(|t| !matches!(t, TsType::Null | TsType::Undefined)).unwrap_or(TsType::Any);
            base = if has_null { TsType::Nullable(Box::new(core)) } else { core };
        }
        base
    }

    fn parse_array_suffix(&mut self, mut t: TsType) -> TsType {
        while self.at(&TokKind::LBracket) && self.peek_nth(1).kind == TokKind::RBracket {
            self.advance(); self.advance(); t = TsType::Array(Box::new(t));
        }
        t
    }

    fn parse_primary_type(&mut self) -> TsType {
        if self.eat(&TokKind::LParen) { let inner = self.parse_type(); self.eat(&TokKind::RParen); return inner; }
        if self.eat(&TokKind::LBrace) {
            let mut fields = Vec::new();
            while !self.at(&TokKind::RBrace) && !self.at(&TokKind::Eof) {
                let _ = self.eat_kw("readonly");
                let Some((fnm, _)) = self.expect_ident() else { self.advance(); continue; };
                let opt = self.eat(&TokKind::Question);
                fields.push((fnm, self.parse_opt_type(opt).unwrap_or(TsType::Any)));
                let _ = self.eat(&TokKind::Semi) || self.eat(&TokKind::Comma);
            }
            self.eat(&TokKind::RBrace); return TsType::Object(fields);
        }
        let Some((name, _)) = self.expect_ident() else { return TsType::Any; };
        match name.as_str() {
            "number" => TsType::Number, "boolean" => TsType::Boolean, "string" => TsType::String,
            "void" => TsType::Void, "any" | "unknown" => TsType::Any, "null" => TsType::Null, "undefined" => TsType::Undefined,
            "Float32Array" => TsType::TypedArray(TypedArrayKind::Float32), "Float64Array" => TsType::TypedArray(TypedArrayKind::Float64),
            "Int32Array" => TsType::TypedArray(TypedArrayKind::Int32), "Uint32Array" => TsType::TypedArray(TypedArrayKind::Uint32),
            "Array" | "ReadonlyArray" => {
                let i = if self.eat(&TokKind::Lt) { let t = self.parse_type(); self.eat(&TokKind::Gt); t } else { TsType::Any };
                TsType::Array(Box::new(i))
            }
            "Map" | "Record" => if self.eat(&TokKind::Lt) {
                let k = self.parse_type(); self.eat(&TokKind::Comma); let v = self.parse_type(); self.eat(&TokKind::Gt);
                TsType::Map(Box::new(k), Box::new(v))
            } else { TsType::Map(Box::new(TsType::Number), Box::new(TsType::Any)) },
            "Promise" => {
                let i = if self.eat(&TokKind::Lt) { let t = self.parse_type(); self.eat(&TokKind::Gt); t } else { TsType::Void };
                TsType::Promise(Box::new(i))
            }
            _ => { self.skip_generics(); TsType::Named(name) }
        }
    }

    fn parse_block(&mut self) -> Vec<TsStmt> {
        if !self.eat(&TokKind::LBrace) { return self.parse_stmt().into_iter().collect(); }
        let mut stmts = Vec::new();
        while !self.at(&TokKind::RBrace) && !self.at(&TokKind::Eof) {
            self.skip_semi(); if self.at(&TokKind::RBrace) { break; }
            let before = self.pos;
            if let Some(s) = self.parse_stmt() { stmts.push(s); }
            if self.pos == before { self.advance(); }
        }
        self.eat(&TokKind::RBrace); stmts
    }

    fn parse_var_decl(&mut self, exported: bool) -> Option<TsVarDecl> {
        let start = self.peek().span; let is_const = self.at_kw("const"); self.advance();
        let (name, _) = self.expect_ident()?;
        let ty = if self.eat(&TokKind::Colon) { Some(self.parse_type()) } else { None };
        let init = if self.eat(&TokKind::Eq) { Some(self.parse_expr()) } else { None };
        self.skip_semi(); Some(TsVarDecl { is_const, exported, name, ty, init, span: start })
    }

    fn parse_stmt(&mut self) -> Option<TsStmt> {
        if self.at_kw("const") || self.at_kw("let") || self.at_kw("var") { return self.parse_var_decl(false).map(TsStmt::VarDecl); }
        if self.at_kw("return") {
            let span = self.advance().span;
            let value = if self.at(&TokKind::Semi) || self.at(&TokKind::RBrace) { None } else { Some(self.parse_expr()) };
            self.skip_semi(); return Some(TsStmt::Return { value, span });
        }
        if self.at_kw("if") {
            let span = self.advance().span; self.eat(&TokKind::LParen); let cond = self.parse_expr(); self.eat(&TokKind::RParen);
            let then_body = self.parse_block();
            let else_body = if self.eat_kw("else") { self.parse_block() } else { Vec::new() };
            return Some(TsStmt::If { cond, then_body, else_body, span });
        }
        if self.at_kw("while") {
            let span = self.advance().span; self.eat(&TokKind::LParen); let cond = self.parse_expr(); self.eat(&TokKind::RParen);
            return Some(TsStmt::While { cond, body: self.parse_block(), span });
        }
        if self.at_kw("for") { return self.parse_for(); }
        if self.at_kw("continue") { let s = self.advance().span; self.skip_semi(); return Some(TsStmt::Continue(s)); }
        if self.at_kw("break") { let s = self.advance().span; self.skip_semi(); return Some(TsStmt::Break(s)); }
        if self.at_kw("with") {
            let span = self.advance().span; self.eat(&TokKind::LParen); let obj = self.parse_expr(); self.eat(&TokKind::RParen);
            return Some(TsStmt::With { obj, body: self.parse_block(), span });
        }
        if self.at_kw("try") {
            let span = self.advance().span; let try_body = self.parse_block(); let mut catch_body = Vec::new();
            if self.eat_kw("catch") {
                if self.eat(&TokKind::LParen) { while !self.at(&TokKind::RParen) && !self.at(&TokKind::Eof) { self.advance(); } self.eat(&TokKind::RParen); }
                catch_body = self.parse_block();
            }
            if self.eat_kw("finally") { let _ = self.parse_block(); }
            return Some(TsStmt::TryCatch { try_body, catch_body, span });
        }
        if self.at_kw("throw") { let span = self.advance().span; let expr = self.parse_expr(); self.skip_semi(); return Some(TsStmt::ExprStmt { expr, span }); }
        let s = self.parse_assign_or_expr(); self.skip_semi(); Some(s)
    }

    fn parse_assign_or_expr(&mut self) -> TsStmt {
        let (span, lhs) = (self.peek().span, self.parse_expr());
        let op = match self.peek().kind {
            TokKind::Eq => Some(TsAssignOp::Eq), TokKind::PlusEq => Some(TsAssignOp::AddEq), TokKind::MinusEq => Some(TsAssignOp::SubEq),
            TokKind::StarEq => Some(TsAssignOp::MulEq), TokKind::SlashEq => Some(TsAssignOp::DivEq), TokKind::PercentEq => Some(TsAssignOp::ModEq),
            _ => None,
        };
        if let Some(op) = op { self.advance(); TsStmt::Assign { target: lhs, op, value: self.parse_expr(), span } }
        else { TsStmt::ExprStmt { expr: lhs, span } }
    }

    fn parse_for(&mut self) -> Option<TsStmt> {
        let span = self.advance().span; self.eat(&TokKind::LParen);
        let save = self.pos;
        if self.at_kw("const") || self.at_kw("let") || self.at_kw("var") {
            self.advance();
            if let Some((var, _)) = self.expect_ident() {
                if self.eat_kw("of") { let iter = self.parse_expr(); self.eat(&TokKind::RParen); return Some(TsStmt::ForOf { var, iter, body: self.parse_block(), span }); }
            }
            self.pos = save;
        }
        let init = if self.eat(&TokKind::Semi) { None }
            else if self.at_kw("let") || self.at_kw("var") || self.at_kw("const") { self.parse_var_decl(false).map(|v| Box::new(TsStmt::VarDecl(v))) }
            else { let s = self.parse_assign_or_expr(); self.eat(&TokKind::Semi); Some(Box::new(s)) };
        let cond = if self.at(&TokKind::Semi) { None } else { Some(self.parse_expr()) };
        self.eat(&TokKind::Semi);
        let step = if self.at(&TokKind::RParen) { None } else { Some(Box::new(self.parse_assign_or_expr())) };
        self.eat(&TokKind::RParen);
        Some(TsStmt::ForC { init, cond, step, body: self.parse_block(), span })
    }

    fn parse_expr(&mut self) -> TsExpr {
        let cond = self.parse_bin(1);
        if self.eat(&TokKind::Question) {
            let span = cond.span(); let then_e = self.parse_expr(); self.eat(&TokKind::Colon); let else_e = self.parse_expr();
            return TsExpr::Ternary { cond: Box::new(cond), then_e: Box::new(then_e), else_e: Box::new(else_e), span };
        }
        cond
    }

    fn bin_op_prec(k: &TokKind) -> Option<(TsBinOp, u8)> {
        Some(match k {
            TokKind::QuestionQuestion => (TsBinOp::Nullish, 1), TokKind::OrOr => (TsBinOp::Or, 2), TokKind::AndAnd => (TsBinOp::And, 3),
            TokKind::Pipe => (TsBinOp::BitOr, 4), TokKind::Caret => (TsBinOp::BitXor, 5), TokKind::Amp => (TsBinOp::BitAnd, 6),
            TokKind::EqEq | TokKind::EqEqEq => (TsBinOp::Eq, 7), TokKind::BangEq | TokKind::BangEqEq => (TsBinOp::Ne, 7),
            TokKind::Lt => (TsBinOp::Lt, 8), TokKind::Le => (TsBinOp::Le, 8), TokKind::Gt => (TsBinOp::Gt, 8), TokKind::Ge => (TsBinOp::Ge, 8),
            TokKind::Shl => (TsBinOp::Shl, 9), TokKind::Shr => (TsBinOp::Shr, 9),
            TokKind::Plus => (TsBinOp::Add, 10), TokKind::Minus => (TsBinOp::Sub, 10),
            TokKind::Star => (TsBinOp::Mul, 11), TokKind::Slash => (TsBinOp::Div, 11), TokKind::Percent => (TsBinOp::Mod, 11),
            _ => return None,
        })
    }

    fn parse_bin(&mut self, min_p: u8) -> TsExpr {
        let mut lhs = self.parse_unary();
        while let Some((op, p)) = Self::bin_op_prec(&self.peek().kind) {
            if p < min_p { break; }
            self.advance(); let rhs = self.parse_bin(p + 1); let span = lhs.span();
            lhs = TsExpr::Binary { op, lhs: Box::new(lhs), rhs: Box::new(rhs), span };
        }
        lhs
    }

    fn parse_unary(&mut self) -> TsExpr {
        let span = self.peek().span;
        if self.eat(&TokKind::Minus) { return TsExpr::Unary { op: TsUnaryOp::Neg, operand: Box::new(self.parse_unary()), span }; }
        if self.eat(&TokKind::Plus) { return self.parse_unary(); }
        if self.eat(&TokKind::Bang) { return TsExpr::Unary { op: TsUnaryOp::Not, operand: Box::new(self.parse_unary()), span }; }
        if self.eat(&TokKind::Tilde) { return TsExpr::Unary { op: TsUnaryOp::BitNot, operand: Box::new(self.parse_unary()), span }; }
        if self.eat(&TokKind::PlusPlus) { return TsExpr::PostIncDec { target: Box::new(self.parse_unary()), is_inc: true, span }; }
        if self.eat(&TokKind::MinusMinus) { return TsExpr::PostIncDec { target: Box::new(self.parse_unary()), is_inc: false, span }; }
        if self.eat_kw("await") { return TsExpr::Await { expr: Box::new(self.parse_unary()), span }; }
        if self.eat_kw("delete") { return TsExpr::Unary { op: TsUnaryOp::Delete, operand: Box::new(self.parse_unary()), span }; }
        if self.eat_kw("typeof") { return TsExpr::Unary { op: TsUnaryOp::Typeof, operand: Box::new(self.parse_unary()), span }; }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> TsExpr {
        let mut expr = self.parse_primary();
        loop {
            let sp = expr.span();
            if self.eat(&TokKind::Dot) {
                let Some((prop, psp)) = self.expect_ident() else { break; };
                expr = TsExpr::Member { object: Box::new(expr), prop, span: psp };
            } else if self.eat(&TokKind::LBracket) {
                let index = self.parse_expr(); self.eat(&TokKind::RBracket);
                expr = TsExpr::Index { object: Box::new(expr), index: Box::new(index), span: sp };
            } else if self.eat(&TokKind::LParen) {
                let mut args = Vec::new();
                while !self.at(&TokKind::RParen) && !self.at(&TokKind::Eof) { args.push(self.parse_expr()); if !self.eat(&TokKind::Comma) { break; } }
                self.eat(&TokKind::RParen);
                expr = TsExpr::Call { callee: Box::new(expr), args, span: sp };
            } else if self.eat(&TokKind::PlusPlus) { expr = TsExpr::PostIncDec { target: Box::new(expr), is_inc: true, span: sp }; }
            else if self.eat(&TokKind::MinusMinus) { expr = TsExpr::PostIncDec { target: Box::new(expr), is_inc: false, span: sp }; }
            else if self.eat_kw("as") { expr = TsExpr::Cast { expr: Box::new(expr), ty: self.parse_type(), span: sp }; }
            else { break; }
        }
        expr
    }

    fn is_arrow_at(&self, mut p: usize) -> bool {
        if matches!(self.tokens.get(p).map(|t| &t.kind), Some(TokKind::Ident(s)) if s == "async") { p += 1; }
        match self.tokens.get(p).map(|t| &t.kind) {
            Some(TokKind::Ident(_)) => matches!(self.tokens.get(p + 1).map(|t| &t.kind), Some(TokKind::Arrow)),
            Some(TokKind::LParen) => {
                let mut d = 0i32;
                while p < self.tokens.len() {
                    match self.tokens[p].kind { TokKind::LParen => d += 1, TokKind::RParen => { d -= 1; if d == 0 { p += 1; break; } } TokKind::Eof => return false, _ => {} }
                    p += 1;
                }
                if matches!(self.tokens.get(p).map(|t| &t.kind), Some(TokKind::Colon)) {
                    while p < self.tokens.len() {
                        match self.tokens[p].kind { TokKind::Arrow => return true, TokKind::Semi | TokKind::LBrace | TokKind::Eof => return false, _ => p += 1 }
                    }
                    return false;
                }
                matches!(self.tokens.get(p).map(|t| &t.kind), Some(TokKind::Arrow))
            }
            _ => false,
        }
    }

    fn parse_arrow(&mut self) -> TsExpr {
        let span = self.peek().span; let is_async = self.eat_kw("async");
        let params = if self.at(&TokKind::LParen) { self.parse_params_inner(false).0 }
            else if let Some((name, sp)) = self.expect_ident() { vec![TsParam { name, ty: None, optional: false, span: sp }] }
            else { Vec::new() };
        if self.eat(&TokKind::Colon) { let _ = self.parse_type(); }
        self.eat(&TokKind::Arrow);
        let body = if self.at(&TokKind::LBrace) { TsArrowBody::Block(self.parse_block()) } else { TsArrowBody::Expr(Box::new(self.parse_expr())) };
        TsExpr::Arrow { is_async, params, body, span }
    }

    fn parse_primary(&mut self) -> TsExpr {
        if self.is_arrow_at(self.pos) { return self.parse_arrow(); }
        let tok = self.peek().clone();
        match tok.kind {
            TokKind::Number(raw) => {
                self.advance();
                let clean: String = raw.chars().filter(|&c| c != '_').collect();
                let is_int_syntax = !clean.contains('.') && !clean.contains('e') && !clean.contains('E');
                let val = if let Some(h) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) { u64::from_str_radix(h, 16).unwrap_or(0) as f64 }
                    else if let Some(b) = clean.strip_prefix("0b").or_else(|| clean.strip_prefix("0B")) { u64::from_str_radix(b, 2).unwrap_or(0) as f64 }
                    else { clean.parse::<f64>().unwrap_or(0.0) };
                TsExpr::NumLit { raw: clean, val, is_int_syntax, span: tok.span }
            }
            TokKind::Str(s) => { self.advance(); TsExpr::StrLit(s, tok.span) }
            TokKind::Ident(s) => {
                self.advance();
                match s.as_str() {
                    "true" => TsExpr::BoolLit(true, tok.span), "false" => TsExpr::BoolLit(false, tok.span),
                    "null" => TsExpr::Null(tok.span), "undefined" => TsExpr::Undefined(tok.span), "this" => TsExpr::This(tok.span),
                    "new" => {
                        let (class_name, _) = self.expect_ident().unwrap_or_else(|| ("Object".into(), tok.span));
                        self.skip_generics(); let mut args = Vec::new();
                        if self.eat(&TokKind::LParen) {
                            while !self.at(&TokKind::RParen) && !self.at(&TokKind::Eof) { args.push(self.parse_expr()); if !self.eat(&TokKind::Comma) { break; } }
                            self.eat(&TokKind::RParen);
                        }
                        TsExpr::New { class_name, args, span: tok.span }
                    }
                    _ => TsExpr::Ident(s, tok.span),
                }
            }
            TokKind::LParen => { self.advance(); let e = self.parse_expr(); self.eat(&TokKind::RParen); e }
            TokKind::LBrace => {
                self.advance(); let mut fields = Vec::new();
                while !self.at(&TokKind::RBrace) && !self.at(&TokKind::Eof) {
                    let fname = match &self.peek().kind { TokKind::Ident(n) | TokKind::Str(n) => { let n = n.clone(); self.advance(); n } _ => { self.advance(); continue; } };
                    let val = if self.eat(&TokKind::Colon) { self.parse_expr() } else { TsExpr::Ident(fname.clone(), tok.span) };
                    fields.push((fname, val)); if !self.eat(&TokKind::Comma) { break; }
                }
                self.eat(&TokKind::RBrace); TsExpr::ObjectLit { fields, span: tok.span }
            }
            TokKind::LBracket => {
                self.advance(); let mut elems = Vec::new();
                while !self.at(&TokKind::RBracket) && !self.at(&TokKind::Eof) { elems.push(self.parse_expr()); if !self.eat(&TokKind::Comma) { break; } }
                self.eat(&TokKind::RBracket); TsExpr::ArrayLit { elems, span: tok.span }
            }
            _ => { self.advance(); TsExpr::Undefined(tok.span) }
        }
    }
}
