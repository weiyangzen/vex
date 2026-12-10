// SPDX-License-Identifier: Apache-2.0
//! Demand-driven, backtrackable lexer for ES2024 + TypeScript 5.x + JSX/TSX.

use crate::ast::{Diagnostic, Span};

/// Hard recursion/nesting ceiling shared by lexer templates, parser, and type resolver.
pub const MAX_DEPTH: usize = 128;
/// Hard token ceiling guarding against pathological multi-megabyte inputs.
pub const MAX_TOKENS: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kw {
    Async, Await, Break, Case, Catch, Class, Const, Continue, Debugger, Default, Delete, Do,
    Else, Enum, Export, Extends, False, Finally, For, Function, If, Import, In, InstanceOf, Let,
    New, Null, Return, Static, Super, Switch, This, Throw, True, Try, TypeOf, Var, Void, While, Yield,
    Abstract, As, Asserts, Declare, From, Get, Implements, Infer, Interface, Is, KeyOf, Module,
    Namespace, Of, Override, Private, Protected, Public, Readonly, Satisfies, Set, Type, Unique,
}

impl Kw {
    pub fn from_ident(s: &str) -> Option<Self> {
        Some(match s {
            "async" => Self::Async, "await" => Self::Await, "break" => Self::Break, "case" => Self::Case,
            "catch" => Self::Catch, "class" => Self::Class, "const" => Self::Const, "continue" => Self::Continue,
            "debugger" => Self::Debugger, "default" => Self::Default, "delete" => Self::Delete, "do" => Self::Do,
            "else" => Self::Else, "enum" => Self::Enum, "export" => Self::Export, "extends" => Self::Extends,
            "false" => Self::False, "finally" => Self::Finally, "for" => Self::For, "function" => Self::Function,
            "if" => Self::If, "import" => Self::Import, "in" => Self::In, "instanceof" => Self::InstanceOf,
            "let" => Self::Let, "new" => Self::New, "null" => Self::Null, "return" => Self::Return,
            "static" => Self::Static, "super" => Self::Super, "switch" => Self::Switch, "this" => Self::This,
            "throw" => Self::Throw, "true" => Self::True, "try" => Self::Try, "typeof" => Self::TypeOf,
            "var" => Self::Var, "void" => Self::Void, "while" => Self::While, "yield" => Self::Yield,
            "abstract" => Self::Abstract, "as" => Self::As, "asserts" => Self::Asserts, "declare" => Self::Declare,
            "from" => Self::From, "get" => Self::Get, "implements" => Self::Implements, "infer" => Self::Infer,
            "interface" => Self::Interface, "is" => Self::Is, "keyof" => Self::KeyOf, "module" => Self::Module,
            "namespace" => Self::Namespace, "of" => Self::Of, "override" => Self::Override, "private" => Self::Private,
            "protected" => Self::Protected, "public" => Self::Public, "readonly" => Self::Readonly,
            "satisfies" => Self::Satisfies, "set" => Self::Set, "type" => Self::Type, "unique" => Self::Unique,
            _ => return None,
        })
    }

    pub const fn is_contextual(self) -> bool {
        matches!(self, Self::Async | Self::Abstract | Self::As | Self::Asserts | Self::Declare | Self::From
            | Self::Get | Self::Implements | Self::Infer | Self::Interface | Self::Is | Self::KeyOf | Self::Let
            | Self::Module | Self::Namespace | Self::Of | Self::Override | Self::Private | Self::Protected
            | Self::Public | Self::Readonly | Self::Satisfies | Self::Set | Self::Static | Self::Type | Self::Unique)
    }

    pub const fn allows_regex_after(self) -> bool {
        matches!(self, Self::Return | Self::Case | Self::Throw | Self::In | Self::Of | Self::InstanceOf
            | Self::TypeOf | Self::Void | Self::Delete | Self::New | Self::Await | Self::Yield | Self::Else | Self::Do)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TokKind {
    Ident(String), PrivateIdent(String), Kw(Kw, String),
    Num { raw: String, value: f64, is_bigint: bool }, Str(String),
    Regex { pattern: String, flags: String },
    TemplateNoSub(String), TemplateHead(String), TemplateMiddle(String), TemplateTail(String), JsxText(String),
    LParen, RParen, LBrace, RBrace, LBracket, RBracket,
    Semi, Comma, Dot, DotDotDot, Colon, Question, QuestionDot, At, Arrow,
    Plus, Minus, Star, StarStar, Slash, Percent, PlusPlus, MinusMinus,
    Bang, Tilde, Amp, Pipe, Caret, AmpAmp, PipePipe, Nullish,
    Eq, EqEq, EqEqEq, BangEq, BangEqEq, Lt, Le, Gt, Ge, Shl, Shr, UShr,
    PlusEq, MinusEq, StarEq, StarStarEq, SlashEq, PercentEq,
    AmpEq, PipeEq, CaretEq, ShlEq, ShrEq, UShrEq, AmpAmpEq, PipePipeEq, NullishEq, Eof,
}

impl TokKind {
    pub const fn is_gt_prefix(&self) -> bool {
        matches!(self, Self::Gt | Self::Ge | Self::Shr | Self::UShr | Self::ShrEq | Self::UShrEq)
    }

    pub const fn allows_regex_after(&self) -> bool {
        match self {
            Self::Kw(kw, _) => kw.allows_regex_after(),
            Self::Ident(_) | Self::PrivateIdent(_) | Self::Num { .. } | Self::Str(_) | Self::Regex { .. }
            | Self::TemplateNoSub(_) | Self::TemplateTail(_) | Self::RParen | Self::RBracket | Self::RBrace
            | Self::PlusPlus | Self::MinusMinus | Self::JsxText(_) | Self::Eof => false,
            _ => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq)] pub struct Token { pub kind: TokKind, pub span: Span, pub had_newline_before: bool }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LexerState { pub pos: usize, pub line: u32, pub col: u32, pub template_depth: usize, pub tokens_emitted: usize }

pub struct Lexer<'a> { src: &'a str, bytes: &'a [u8], state: LexerState, limit_reported: bool }

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str) -> Self {
        let mut lex = Self {
            src, bytes: src.as_bytes(),
            state: LexerState { pos: 0, line: 1, col: 1, template_depth: 0, tokens_emitted: 0 },
            limit_reported: false,
        };
        if lex.bytes.starts_with(b"#!") {
            while let Some(c) = lex.peek_char() { if is_line_term(c) { break; } lex.bump_char(); }
        }
        lex
    }
    pub fn state(&self) -> LexerState { self.state }
    pub fn restore(&mut self, state: LexerState) { self.state = state; }
    /// Rewinds immediately after the single leading `>` byte of a token such as `>>` or `>>>`.
    pub fn consume_single_gt_from(&mut self, span: Span) {
        self.state.pos = span.start + 1; self.state.line = span.line; self.state.col = span.col + 1;
    }
    #[inline] fn peek_byte(&self) -> Option<u8> { self.bytes.get(self.state.pos).copied() }
    #[inline] fn peek_byte_at(&self, off: usize) -> Option<u8> { self.bytes.get(self.state.pos + off).copied() }
    #[inline] fn peek_char(&self) -> Option<char> { self.src[self.state.pos..].chars().next() }
    #[inline] fn bump_ascii(&mut self, n: usize) { self.state.pos += n; self.state.col += n as u32; }
    #[inline] fn mark(&self) -> (usize, u32, u32) { (self.state.pos, self.state.line, self.state.col) }
    #[inline] fn span_from(&self, m: (usize, u32, u32)) -> Span { Span::new(m.0, self.state.pos, m.1, m.2) }
    fn bump_char(&mut self) -> Option<char> {
        let ch = self.peek_char()?;
        self.state.pos += ch.len_utf8();
        if ch == '\r' && self.peek_byte() == Some(b'\n') { self.state.pos += 1; }
        if is_line_term(ch) { self.state.line += 1; self.state.col = 1; } else { self.state.col += 1; }
        Some(ch)
    }
    fn skip_ws_and_comments(&mut self, diags: &mut Vec<Diagnostic>) -> bool {
        let mut saw_nl = false;
        while let Some(ch) = self.peek_char() {
            if is_line_term(ch) { saw_nl = true; self.bump_char(); }
            else if ch == '\u{feff}' || ch.is_whitespace() { self.bump_char(); }
            else if ch == '/' && self.peek_byte_at(1) == Some(b'/') {
                self.bump_ascii(2);
                while let Some(c) = self.peek_char() { if is_line_term(c) { break; } self.bump_char(); }
            } else if ch == '/' && self.peek_byte_at(1) == Some(b'*') {
                let m = self.mark();
                self.bump_ascii(2);
                let mut closed = false;
                while let Some(c) = self.peek_char() {
                    if c == '*' && self.peek_byte_at(1) == Some(b'/') { self.bump_ascii(2); closed = true; break; }
                    if is_line_term(c) { saw_nl = true; }
                    self.bump_char();
                }
                if !closed { diags.push(Diagnostic::new(self.span_from(m), "E_COMMENT", "unterminated block comment")); }
            } else { break; }
        }
        saw_nl
    }
    pub fn next_token(&mut self, allow_regex: bool, diags: &mut Vec<Diagnostic>) -> Token {
        let had_newline_before = self.skip_ws_and_comments(diags);
        let m = self.mark();
        if self.state.tokens_emitted >= MAX_TOKENS {
            if !self.limit_reported {
                self.limit_reported = true;
                diags.push(Diagnostic::new(self.span_from(m), "E_TOK_LIMIT", "token count limit exceeded"));
            }
            return Token { kind: TokKind::Eof, span: self.span_from(m), had_newline_before };
        }
        let Some(ch) = self.peek_char() else {
            return Token { kind: TokKind::Eof, span: self.span_from(m), had_newline_before };
        };
        self.state.tokens_emitted += 1;
        let kind = match ch {
            '\'' | '"' => self.scan_string(ch, false, diags),
            '`' => { self.bump_ascii(1); self.scan_template_body(true, m, diags) }
            '/' if allow_regex => self.scan_regex(m, diags),
            '#' => {
                self.bump_ascii(1);
                let name = self.scan_ident_text(diags);
                if name.is_empty() { diags.push(Diagnostic::new(self.span_from(m), "E_PRIVATE", "expected identifier after `#`")); }
                TokKind::PrivateIdent(name)
            }
            '0'..='9' => self.scan_number(m, diags),
            '.' if matches!(self.peek_byte_at(1), Some(b'0'..=b'9')) => self.scan_number(m, diags),
            c if is_ident_start(c) => {
                let text = self.scan_ident_text(diags);
                match Kw::from_ident(&text) { Some(kw) => TokKind::Kw(kw, text), None => TokKind::Ident(text) }
            }
            _ => self.scan_punct(m, diags),
        };
        Token { kind, span: self.span_from(m), had_newline_before }
    }
    pub fn scan_template_tail(&mut self, diags: &mut Vec<Diagnostic>) -> Token {
        let had_newline_before = self.skip_ws_and_comments(diags);
        let m = self.mark();
        if self.peek_byte() != Some(b'}') {
            diags.push(Diagnostic::new(self.span_from(m), "E_TMPL", "expected `}` closing template expression"));
            return Token { kind: TokKind::TemplateTail(String::new()), span: self.span_from(m), had_newline_before };
        }
        self.bump_ascii(1);
        self.state.template_depth = self.state.template_depth.saturating_sub(1);
        let kind = self.scan_template_body(false, m, diags);
        Token { kind, span: self.span_from(m), had_newline_before }
    }
    pub fn scan_jsx_text(&mut self) -> Token {
        let m = self.mark();
        let mut raw = String::new();
        while let Some(c) = self.peek_char().filter(|c| *c != '<' && *c != '{') { self.bump_char(); raw.push(c); }
        let dec = raw.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&");
        Token { kind: TokKind::JsxText(dec), span: self.span_from(m), had_newline_before: false }
    }
    pub fn scan_jsx_ident(&mut self, diags: &mut Vec<Diagnostic>) -> Option<(String, Span)> {
        self.skip_ws_and_comments(diags);
        let m = self.mark();
        if !is_ident_start(self.peek_char()?) { return None; }
        let mut out = String::new();
        while let Some(c) = self.peek_char().filter(|c| is_ident_continue(*c) || *c == '-') { self.bump_char(); out.push(c); }
        Some((out, self.span_from(m)))
    }
    pub fn scan_jsx_attr_string(&mut self, diags: &mut Vec<Diagnostic>) -> Option<(String, Span)> {
        self.skip_ws_and_comments(diags);
        let m = self.mark();
        let q = self.peek_char().filter(|c| *c == '"' || *c == '\'')?;
        match self.scan_string(q, true, diags) { TokKind::Str(s) => Some((s, self.span_from(m))), _ => None }
    }
    fn scan_ident_text(&mut self, diags: &mut Vec<Diagnostic>) -> String {
        let mut out = String::new();
        while let Some(c) = self.peek_char() {
            if is_ident_continue(c) { self.bump_char(); out.push(c); }
            else if c == '\\' && self.peek_byte_at(1) == Some(b'u') {
                self.bump_ascii(1);
                if let Some(esc) = self.read_escape(diags) { out.push(esc); }
            } else { break; }
        }
        out
    }
    fn scan_string(&mut self, quote: char, allow_nl: bool, diags: &mut Vec<Diagnostic>) -> TokKind {
        let m = self.mark();
        self.bump_ascii(1);
        let mut out = String::new();
        while let Some(c) = self.peek_char() {
            if c == quote { self.bump_ascii(1); return TokKind::Str(out); }
            if !allow_nl && is_line_term(c) { break; }
            if c == '\\' && !allow_nl {
                self.bump_ascii(1);
                if let Some(n) = self.peek_char() {
                    if is_line_term(n) { self.bump_char(); } else if let Some(e) = self.read_escape(diags) { out.push(e); }
                }
            } else { self.bump_char(); out.push(c); }
        }
        diags.push(Diagnostic::new(self.span_from(m), "E_STR", "unterminated string literal"));
        TokKind::Str(out)
    }
    fn read_escape(&mut self, diags: &mut Vec<Diagnostic>) -> Option<char> {
        let m = self.mark();
        Some(match self.bump_char()? {
            'n' => '\n', 'r' => '\r', 't' => '\t', 'b' => '\x08', 'f' => '\x0c', 'v' => '\x0b',
            '0' => '\0', '\\' => '\\', '\'' => '\'', '"' => '"', '`' => '`', '$' => '$',
            'x' => self.read_hex(2, m, diags),
            'u' if self.peek_byte() == Some(b'{') => {
                self.bump_ascii(1);
                let mut hex = String::new();
                while let Some(h) = self.peek_char() {
                    if h == '}' { self.bump_ascii(1); break; }
                    if h.is_ascii_hexdigit() && hex.len() < 8 { hex.push(h); self.bump_ascii(1); }
                    else { diags.push(Diagnostic::new(self.span_from(m), "E_ESC", "invalid unicode escape")); return Some('\u{fffd}'); }
                }
                u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32).unwrap_or_else(|| {
                    diags.push(Diagnostic::new(self.span_from(m), "E_ESC", "unicode code point out of range")); '\u{fffd}'
                })
            }
            'u' => self.read_hex(4, m, diags),
            other => other,
        })
    }
    fn read_hex(&mut self, n: usize, m: (usize, u32, u32), diags: &mut Vec<Diagnostic>) -> char {
        let mut hex = String::with_capacity(n);
        for _ in 0..n {
            if let Some(h) = self.peek_char().filter(char::is_ascii_hexdigit) { hex.push(h); self.bump_ascii(1); }
            else { diags.push(Diagnostic::new(self.span_from(m), "E_ESC", "incomplete hex/unicode escape")); return '\u{fffd}'; }
        }
        u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32).unwrap_or('\u{fffd}')
    }
    fn scan_template_body(&mut self, is_head: bool, m: (usize, u32, u32), diags: &mut Vec<Diagnostic>) -> TokKind {
        let mut out = String::new();
        while let Some(c) = self.peek_char() {
            if c == '`' { self.bump_ascii(1); return if is_head { TokKind::TemplateNoSub(out) } else { TokKind::TemplateTail(out) }; }
            if c == '$' && self.peek_byte_at(1) == Some(b'{') {
                self.bump_ascii(2);
                self.state.template_depth += 1;
                if self.state.template_depth > MAX_DEPTH {
                    diags.push(Diagnostic::new(self.span_from(m), "E_DEPTH", "template interpolation depth limit exceeded"));
                }
                return if is_head { TokKind::TemplateHead(out) } else { TokKind::TemplateMiddle(out) };
            }
            if c == '\\' {
                self.bump_ascii(1);
                if let Some(n) = self.peek_char() {
                    if is_line_term(n) { self.bump_char(); } else if let Some(e) = self.read_escape(diags) { out.push(e); }
                }
            } else { self.bump_char(); out.push(if c == '\r' { '\n' } else { c }); }
        }
        diags.push(Diagnostic::new(self.span_from(m), "E_TMPL", "unterminated template literal"));
        if is_head { TokKind::TemplateNoSub(out) } else { TokKind::TemplateTail(out) }
    }
    fn scan_regex(&mut self, m: (usize, u32, u32), diags: &mut Vec<Diagnostic>) -> TokKind {
        self.bump_ascii(1);
        let (mut pattern, mut in_class, mut closed) = (String::new(), false, false);
        while let Some(c) = self.peek_char().filter(|c| !is_line_term(*c)) {
            self.bump_char();
            match c {
                '\\' => {
                    pattern.push('\\');
                    match self.peek_char().filter(|e| !is_line_term(*e)) {
                        Some(esc) => { self.bump_char(); pattern.push(esc); }
                        None => break,
                    }
                }
                '[' => { in_class = true; pattern.push('['); }
                ']' => { in_class = false; pattern.push(']'); }
                '/' if !in_class => { closed = true; break; }
                other => pattern.push(other),
            }
        }
        if !closed { diags.push(Diagnostic::new(self.span_from(m), "E_REGEX", "unterminated regex literal")); }
        let mut flags = String::new();
        while let Some(c) = self.peek_char().filter(char::is_ascii_alphabetic) {
            self.bump_ascii(1);
            if !"dgimsuvy".contains(c) || flags.contains(c) {
                diags.push(Diagnostic::new(self.span_from(m), "E_REGEX_FLAG", format!("invalid or duplicate regex flag `{c}`")));
            }
            flags.push(c);
        }
        if flags.contains('u') && flags.contains('v') {
            diags.push(Diagnostic::new(self.span_from(m), "E_REGEX_FLAG", "regex flags `u` and `v` are mutually exclusive"));
        }
        TokKind::Regex { pattern, flags }
    }
    fn scan_digits(&mut self, radix: u32, m: (usize, u32, u32), diags: &mut Vec<Diagnostic>) -> String {
        let (mut clean, mut prev_sep) = (String::new(), false);
        while let Some(b) = self.peek_byte() {
            if b == b'_' {
                if clean.is_empty() || prev_sep { diags.push(Diagnostic::new(self.span_from(m), "E_NUM", "invalid numeric separator `_`")); }
                prev_sep = true; self.bump_ascii(1);
            } else if (b as char).is_digit(radix) {
                prev_sep = false; clean.push(b as char); self.bump_ascii(1);
            } else { break; }
        }
        if prev_sep { diags.push(Diagnostic::new(self.span_from(m), "E_NUM", "trailing numeric separator `_`")); }
        clean
    }
    fn scan_number(&mut self, m: (usize, u32, u32), diags: &mut Vec<Diagnostic>) -> TokKind {
        let mut is_float = false;
        let value = if self.peek_byte() == Some(b'0') && matches!(self.peek_byte_at(1), Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O')) {
            let radix = match self.peek_byte_at(1).unwrap() { b'x' | b'X' => 16, b'b' | b'B' => 2, _ => 8 };
            self.bump_ascii(2);
            let digits = self.scan_digits(radix, m, diags);
            if digits.is_empty() { diags.push(Diagnostic::new(self.span_from(m), "E_NUM", "expected digits after radix prefix")); 0.0 }
            else { u128::from_str_radix(&digits, radix).map_or(f64::INFINITY, |v| v as f64) }
        } else {
            let mut clean = self.scan_digits(10, m, diags);
            if self.peek_byte() == Some(b'.') { is_float = true; self.bump_ascii(1); clean.push('.'); clean.push_str(&self.scan_digits(10, m, diags)); }
            if matches!(self.peek_byte(), Some(b'e' | b'E')) {
                is_float = true; self.bump_ascii(1); clean.push('e');
                if let Some(s @ (b'+' | b'-')) = self.peek_byte() { self.bump_ascii(1); clean.push(s as char); }
                let exp = self.scan_digits(10, m, diags);
                if exp.is_empty() { diags.push(Diagnostic::new(self.span_from(m), "E_NUM", "expected exponent digits")); }
                clean.push_str(&exp);
            }
            clean.parse::<f64>().unwrap_or(0.0)
        };
        let is_bigint = self.peek_byte() == Some(b'n');
        if is_bigint {
            self.bump_ascii(1);
            if is_float { diags.push(Diagnostic::new(self.span_from(m), "E_NUM", "BigInt literal cannot include decimal point or exponent")); }
        }
        TokKind::Num { raw: self.src[m.0..self.state.pos].to_string(), value, is_bigint }
    }
    fn scan_punct(&mut self, m: (usize, u32, u32), diags: &mut Vec<Diagnostic>) -> TokKind {
        let rest = &self.bytes[self.state.pos..];
        const MULTI: &[(&[u8], TokKind)] = &[
            (b">>>=", TokKind::UShrEq), (b"...", TokKind::DotDotDot), (b"===", TokKind::EqEqEq), (b"!==", TokKind::BangEqEq),
            (b">>>", TokKind::UShr), (b"<<=", TokKind::ShlEq), (b">>=", TokKind::ShrEq), (b"**=", TokKind::StarStarEq),
            (b"&&=", TokKind::AmpAmpEq), (b"||=", TokKind::PipePipeEq), (b"??=", TokKind::NullishEq), (b"=>", TokKind::Arrow),
            (b"==", TokKind::EqEq), (b"!=", TokKind::BangEq), (b"<=", TokKind::Le), (b">=", TokKind::Ge),
            (b"<<", TokKind::Shl), (b">>", TokKind::Shr), (b"&&", TokKind::AmpAmp), (b"||", TokKind::PipePipe),
            (b"??", TokKind::Nullish), (b"**", TokKind::StarStar), (b"++", TokKind::PlusPlus), (b"--", TokKind::MinusMinus),
            (b"+=", TokKind::PlusEq), (b"-=", TokKind::MinusEq), (b"*=", TokKind::StarEq), (b"/=", TokKind::SlashEq),
            (b"%=", TokKind::PercentEq), (b"&=", TokKind::AmpEq), (b"|=", TokKind::PipeEq), (b"^=", TokKind::CaretEq),
        ];
        if rest.starts_with(b"?.") && !matches!(rest.get(2), Some(b'0'..=b'9')) { self.bump_ascii(2); return TokKind::QuestionDot; }
        for (pat, tok) in MULTI {
            if rest.starts_with(pat) { self.bump_ascii(pat.len()); return tok.clone(); }
        }
        match self.bump_char().unwrap() {
            '(' => TokKind::LParen, ')' => TokKind::RParen, '{' => TokKind::LBrace, '}' => TokKind::RBrace,
            '[' => TokKind::LBracket, ']' => TokKind::RBracket, ';' => TokKind::Semi, ',' => TokKind::Comma,
            '.' => TokKind::Dot, ':' => TokKind::Colon, '?' => TokKind::Question, '@' => TokKind::At,
            '+' => TokKind::Plus, '-' => TokKind::Minus, '*' => TokKind::Star, '/' => TokKind::Slash,
            '%' => TokKind::Percent, '!' => TokKind::Bang, '~' => TokKind::Tilde, '&' => TokKind::Amp,
            '|' => TokKind::Pipe, '^' => TokKind::Caret, '=' => TokKind::Eq, '<' => TokKind::Lt, '>' => TokKind::Gt,
            other => { diags.push(Diagnostic::new(self.span_from(m), "E_CHAR", format!("unexpected character `{other}`"))); TokKind::Semi }
        }
    }
}

/// Standalone tokenizer using ECMAScript previous-token regex disambiguation.
pub fn tokenize(src: &str) -> (Vec<Token>, Vec<Diagnostic>) {
    let (mut lex, mut tokens, mut diags, mut allow_regex) = (Lexer::new(src), Vec::new(), Vec::new(), true);
    loop {
        let tok = lex.next_token(allow_regex, &mut diags);
        let done = tok.kind == TokKind::Eof;
        allow_regex = tok.kind.allows_regex_after();
        tokens.push(tok);
        if done { break; }
    }
    (tokens, diags)
}
#[inline] fn is_line_term(c: char) -> bool { matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}') }
#[inline] fn is_ident_start(c: char) -> bool { c.is_ascii_alphabetic() || c == '_' || c == '$' || (!c.is_ascii() && c.is_alphabetic()) }
#[inline] fn is_ident_continue(c: char) -> bool { c.is_ascii_alphanumeric() || c == '_' || c == '$' || (!c.is_ascii() && c.is_alphanumeric()) }
