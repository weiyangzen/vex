//! Zero-copy lexer for VURO v1.0 + v1.1–v1.2 source files.

use vuro_frontend::{Confidence, Diagnostic, FixHint, Span};

/// 12-width scalar numeric suffixes supported by VURO v1.1–v1.2 literals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NumSuffix { U8, I8, U16, I16, U32, I32, U64, I64, U8Clamped, F16, F32, F64 }

impl NumSuffix {
    pub fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "u8" => Self::U8, "i8" => Self::I8, "u16" => Self::U16, "i16" => Self::I16,
            "u32" => Self::U32, "i32" => Self::I32, "u64" => Self::U64, "i64" => Self::I64,
            "u8_clamped" => Self::U8Clamped, "f16" => Self::F16, "f32" => Self::F32, "f64" => Self::F64,
            _ => return None,
        })
    }
    pub const fn is_float(self) -> bool { matches!(self, Self::F16 | Self::F32 | Self::F64) }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    KwModule, KwImport, KwStruct, KwFn, KwInout, KwEffect, KwPure, KwIo, KwAsync,
    KwPre, KwPost, KwLet, KwMut, KwIf, KwElse, KwWhile, KwFor, KwIn, KwMatch,
    KwSome, KwNone, KwReturn, KwTrue, KwFalse, KwLease, KwExtern, KwSignal, KwDerived,
    KwU8, KwI8, KwU16, KwI16, KwU32, KwI32, KwU64, KwI64, KwF16, KwF32, KwF64, KwU8Clamped,
    KwBool, KwStr, KwVoid, KwTable, KwPool, KwHandle, KwSlice, KwSharedSlice, KwBuffer,
    KwOption, KwResult, KwArena,
    Ident(String),
    IntLit { raw: String, value: u64, suffix: Option<NumSuffix> },
    FloatLit { raw: String, value: f64, suffix: Option<NumSuffix> },
    StrLit(String),
    At, Question, LParen, RParen, LBrace, RBrace, LBracket, RBracket,
    Comma, Semi, Colon, ColonColon, Dot, DotDot, Arrow,
    Eq, EqEq, Bang, BangEq, Lt, Le, Shl, Gt, Ge, Shr,
    Plus, PlusEq, Minus, MinusEq, Star, StarEq, Slash, SlashEq, Percent,
    Amp, AmpAmp, Pipe, PipePipe, Caret, Tilde, Eof,
}

#[derive(Debug, Clone)]
pub struct Token { pub kind: TokenKind, pub span: Span }

pub struct Lexer<'a> {
    file_id: u32, src: &'a str, bytes: &'a [u8], pos: usize, line: u32, col: u32,
    pub diags: Vec<Diagnostic>,
}

impl<'a> Lexer<'a> {
    pub fn new(file_id: u32, src: &'a str) -> Self {
        Self { file_id, src, bytes: src.as_bytes(), pos: 0, line: 1, col: 1, diags: Vec::new() }
    }

    pub fn tokenize(mut self) -> (Vec<Token>, Vec<Diagnostic>) {
        let mut tokens = Vec::with_capacity(self.bytes.len() / 5 + 16);
        loop {
            self.skip_ws_and_comments();
            let (start, line, col) = (self.pos as u32, self.line, self.col);
            if self.pos >= self.bytes.len() {
                tokens.push(Token { kind: TokenKind::Eof, span: Span::new(self.file_id, start, start, line, col) });
                break;
            }
            let kind = match self.bytes[self.pos] {
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.lex_ident(),
                b'0'..=b'9' => self.lex_number(start, line, col),
                b'"' => self.lex_string(start, line, col),
                _ => self.lex_punct(start, line, col),
            };
            tokens.push(Token { kind, span: Span::new(self.file_id, start, self.pos as u32, line, col) });
        }
        (tokens, self.diags)
    }

    #[inline] fn peek(&self) -> Option<u8> { self.bytes.get(self.pos).copied() }
    #[inline] fn peek_at(&self, off: usize) -> Option<u8> { self.bytes.get(self.pos + off).copied() }
    #[inline] fn bump(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' { self.line += 1; self.col = 1; } else { self.col += 1; }
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while self.peek().map_or(false, |b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) { self.bump(); }
            if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'/') {
                while let Some(b) = self.bump() { if b == b'\n' { break; } }
                continue;
            }
            if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'*') {
                let (start, line, col) = (self.pos as u32, self.line, self.col);
                self.bump(); self.bump();
                let mut depth = 1u32;
                while depth > 0 && self.pos < self.bytes.len() {
                    if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'*') { self.bump(); self.bump(); depth += 1; }
                    else if self.peek() == Some(b'*') && self.peek_at(1) == Some(b'/') { self.bump(); self.bump(); depth -= 1; }
                    else { self.bump(); }
                }
                if depth > 0 {
                    let span = Span::new(self.file_id, start, self.pos as u32, line, col);
                    self.diags.push(Diagnostic::err("VURO1001", span, "unterminated block comment", "vuro_spec_v1#lexical")
                        .with_fix(FixHint::note("Close every nested /* comment with */.", Confidence::MachineApplicable, None)));
                }
                continue;
            }
            break;
        }
    }

    fn lex_ident(&mut self) -> TokenKind {
        let start = self.pos;
        while self.peek().map_or(false, |b| b.is_ascii_alphanumeric() || b == b'_') { self.bump(); }
        match &self.src[start..self.pos] {
            "module" => TokenKind::KwModule, "import" => TokenKind::KwImport, "struct" => TokenKind::KwStruct,
            "fn" => TokenKind::KwFn, "inout" => TokenKind::KwInout, "effect" => TokenKind::KwEffect,
            "pure" => TokenKind::KwPure, "io" => TokenKind::KwIo, "async" => TokenKind::KwAsync,
            "pre" => TokenKind::KwPre, "post" => TokenKind::KwPost, "let" => TokenKind::KwLet,
            "mut" => TokenKind::KwMut, "if" => TokenKind::KwIf, "else" => TokenKind::KwElse,
            "while" => TokenKind::KwWhile, "for" => TokenKind::KwFor, "in" => TokenKind::KwIn,
            "match" => TokenKind::KwMatch, "some" => TokenKind::KwSome, "none" => TokenKind::KwNone,
            "return" => TokenKind::KwReturn, "true" => TokenKind::KwTrue, "false" => TokenKind::KwFalse,
            "lease" => TokenKind::KwLease, "extern" => TokenKind::KwExtern, "signal" => TokenKind::KwSignal,
            "derived" => TokenKind::KwDerived, "u8" => TokenKind::KwU8, "i8" => TokenKind::KwI8,
            "u16" => TokenKind::KwU16, "i16" => TokenKind::KwI16, "u32" => TokenKind::KwU32,
            "i32" => TokenKind::KwI32, "u64" => TokenKind::KwU64, "i64" => TokenKind::KwI64,
            "f16" => TokenKind::KwF16, "f32" => TokenKind::KwF32, "f64" => TokenKind::KwF64,
            "u8_clamped" => TokenKind::KwU8Clamped, "bool" => TokenKind::KwBool, "str" => TokenKind::KwStr,
            "void" => TokenKind::KwVoid, "Table" => TokenKind::KwTable, "Pool" => TokenKind::KwPool,
            "Handle" => TokenKind::KwHandle, "Slice" => TokenKind::KwSlice, "SharedSlice" => TokenKind::KwSharedSlice,
            "Buffer" => TokenKind::KwBuffer, "Option" => TokenKind::KwOption, "Result" => TokenKind::KwResult,
            "Arena" => TokenKind::KwArena,
            other => TokenKind::Ident(other.to_string()),
        }
    }

    fn lex_number(&mut self, start_u32: u32, line: u32, col: u32) -> TokenKind {
        let start = self.pos;
        let (mut radix, mut is_float) = (10u32, false);
        if self.peek() == Some(b'0') && matches!(self.peek_at(1), Some(b'x' | b'X' | b'b' | b'B')) {
            self.bump();
            radix = if matches!(self.bump(), Some(b'x' | b'X')) { 16 } else { 2 };
            while self.peek().map_or(false, |b| if radix == 16 { b.is_ascii_hexdigit() || b == b'_' } else { b == b'0' || b == b'1' || b == b'_' }) {
                self.bump();
            }
        } else {
            while self.peek().map_or(false, |b| b.is_ascii_digit() || b == b'_') { self.bump(); }
            if self.peek() == Some(b'.') && self.peek_at(1).map_or(false, |c| c.is_ascii_digit()) {
                is_float = true; self.bump();
                while self.peek().map_or(false, |b| b.is_ascii_digit() || b == b'_') { self.bump(); }
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                is_float = true; self.bump();
                if matches!(self.peek(), Some(b'+' | b'-')) { self.bump(); }
                while self.peek().map_or(false, |b| b.is_ascii_digit() || b == b'_') { self.bump(); }
            }
        }
        let num_end = self.pos;
        if self.peek().map_or(false, |b| b.is_ascii_alphabetic() || b == b'_') {
            while self.peek().map_or(false, |b| b.is_ascii_alphanumeric() || b == b'_') { self.bump(); }
        }
        let sfx = &self.src[num_end..self.pos];
        let suffix = if sfx.is_empty() { None } else {
            NumSuffix::from_str(sfx).or_else(|| {
                let sp = Span::new(self.file_id, start_u32, self.pos as u32, line, col);
                self.diags.push(Diagnostic::err("VURO1001", sp, format!("unknown numeric suffix '{sfx}'"), "vuro_spec_v1#lexical"));
                None
            })
        };
        let raw = self.src[start..self.pos].to_string();
        let digits: String = self.src[start..num_end].chars().filter(|&c| c != '_').collect();
        if is_float || suffix.map_or(false, NumSuffix::is_float) {
            TokenKind::FloatLit { raw, value: digits.parse::<f64>().unwrap_or(0.0), suffix }
        } else {
            let body = if radix != 10 { &digits[2..] } else { digits.as_str() };
            TokenKind::IntLit { raw, value: u64::from_str_radix(body, radix).unwrap_or(0), suffix }
        }
    }

    fn lex_string(&mut self, start: u32, line: u32, col: u32) -> TokenKind {
        self.bump();
        let mut out = String::new();
        let mut closed = false;
        while let Some(b) = self.bump() {
            match b {
                b'"' => { closed = true; break; }
                b'\\' => match self.bump() {
                    Some(b'n') => out.push('\n'), Some(b'r') => out.push('\r'), Some(b't') => out.push('\t'),
                    Some(b'\\') => out.push('\\'), Some(b'"') => out.push('"'), Some(b'0') => out.push('\0'),
                    Some(c) => out.push(c as char), None => break,
                },
                c => out.push(c as char),
            }
        }
        if !closed {
            self.diags.push(Diagnostic::err("VURO1001", Span::new(self.file_id, start, self.pos as u32, line, col), "unterminated string literal", "vuro_spec_v1#lexical"));
        }
        TokenKind::StrLit(out)
    }

    fn lex_punct(&mut self, start: u32, line: u32, col: u32) -> TokenKind {
        let b = self.bump().unwrap();
        let eat = |s: &mut Self, ch: u8, yes: TokenKind, no: TokenKind| if s.peek() == Some(ch) { s.bump(); yes } else { no };
        match b {
            b'@' => TokenKind::At, b'?' => TokenKind::Question, b'(' => TokenKind::LParen, b')' => TokenKind::RParen,
            b'{' => TokenKind::LBrace, b'}' => TokenKind::RBrace, b'[' => TokenKind::LBracket, b']' => TokenKind::RBracket,
            b',' => TokenKind::Comma, b';' => TokenKind::Semi, b'%' => TokenKind::Percent, b'^' => TokenKind::Caret, b'~' => TokenKind::Tilde,
            b':' => eat(self, b':', TokenKind::ColonColon, TokenKind::Colon),
            b'.' => eat(self, b'.', TokenKind::DotDot, TokenKind::Dot),
            b'=' => eat(self, b'=', TokenKind::EqEq, TokenKind::Eq),
            b'!' => eat(self, b'=', TokenKind::BangEq, TokenKind::Bang),
            b'+' => eat(self, b'=', TokenKind::PlusEq, TokenKind::Plus),
            b'*' => eat(self, b'=', TokenKind::StarEq, TokenKind::Star),
            b'/' => eat(self, b'=', TokenKind::SlashEq, TokenKind::Slash),
            b'&' => eat(self, b'&', TokenKind::AmpAmp, TokenKind::Amp),
            b'|' => eat(self, b'|', TokenKind::PipePipe, TokenKind::Pipe),
            b'-' => match self.peek() { Some(b'>') => { self.bump(); TokenKind::Arrow } Some(b'=') => { self.bump(); TokenKind::MinusEq } _ => TokenKind::Minus },
            b'<' => match self.peek() { Some(b'=') => { self.bump(); TokenKind::Le } Some(b'<') => { self.bump(); TokenKind::Shl } _ => TokenKind::Lt },
            b'>' => match self.peek() { Some(b'=') => { self.bump(); TokenKind::Ge } Some(b'>') => { self.bump(); TokenKind::Shr } _ => TokenKind::Gt },
            other => {
                self.diags.push(Diagnostic::err("VURO1001", Span::new(self.file_id, start, self.pos as u32, line, col), format!("unexpected char '{}'", other as char), "vuro_spec_v1#lexical"));
                TokenKind::Semi
            }
        }
    }
}
