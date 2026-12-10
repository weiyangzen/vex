use crate::diag::{Confidence, Diagnostic, FixHint};
use crate::span::Span;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TokenKind {
    KwModule, KwImport, KwStruct, KwFn, KwInout, KwEffect, KwPure, KwIo, KwAsync,
    KwPre, KwPost, KwLet, KwMut, KwIf, KwElse, KwWhile, KwFor, KwIn, KwMatch,
    KwSome, KwNone, KwReturn, KwTrue, KwFalse,
    KwI32, KwI64, KwU32, KwU64, KwF32, KwF64, KwBool, KwStr, KwVoid,
    KwTable, KwPool, KwHandle, KwSlice, KwOption, KwArena,
    Ident, IntLit, FloatLit, StrLit,
    ColonColon, Arrow, DotDot, PlusEq, MinusEq, StarEq, SlashEq,
    AndAnd, OrOr, EqEq, BangEq, Le, Ge, Shl, Shr,
    LBrace, RBrace, LParen, RParen, LBracket, RBracket, Lt, Gt,
    Comma, Colon, Semi, Dot, Eq, Plus, Minus, Star, Slash, Percent,
    Bang, Tilde, Amp, Pipe, Caret, Eof,
}

impl TokenKind {
    pub const fn describe(self) -> &'static str {
        match self {
            TokenKind::KwModule => "`module`", TokenKind::KwImport => "`import`", TokenKind::KwStruct => "`struct`",
            TokenKind::KwFn => "`fn`", TokenKind::KwInout => "`inout`", TokenKind::KwEffect => "`effect`",
            TokenKind::KwPure => "`pure`", TokenKind::KwIo => "`io`", TokenKind::KwAsync => "`async`",
            TokenKind::KwPre => "`pre`", TokenKind::KwPost => "`post`", TokenKind::KwLet => "`let`",
            TokenKind::KwMut => "`mut`", TokenKind::KwIf => "`if`", TokenKind::KwElse => "`else`",
            TokenKind::KwWhile => "`while`", TokenKind::KwFor => "`for`", TokenKind::KwIn => "`in`",
            TokenKind::KwMatch => "`match`", TokenKind::KwSome => "`some`", TokenKind::KwNone => "`none`",
            TokenKind::KwReturn => "`return`", TokenKind::KwTrue => "`true`", TokenKind::KwFalse => "`false`",
            TokenKind::KwI32 => "`i32`", TokenKind::KwI64 => "`i64`", TokenKind::KwU32 => "`u32`",
            TokenKind::KwU64 => "`u64`", TokenKind::KwF32 => "`f32`", TokenKind::KwF64 => "`f64`",
            TokenKind::KwBool => "`bool`", TokenKind::KwStr => "`str`", TokenKind::KwVoid => "`void`",
            TokenKind::KwTable => "`Table`", TokenKind::KwPool => "`Pool`", TokenKind::KwHandle => "`Handle`",
            TokenKind::KwSlice => "`Slice`", TokenKind::KwOption => "`Option`", TokenKind::KwArena => "`Arena`",
            TokenKind::Ident => "identifier", TokenKind::IntLit => "integer literal",
            TokenKind::FloatLit => "float literal", TokenKind::StrLit => "string literal",
            TokenKind::ColonColon => "`::`", TokenKind::Arrow => "`->`", TokenKind::DotDot => "`..`",
            TokenKind::PlusEq => "`+=`", TokenKind::MinusEq => "`-=`", TokenKind::StarEq => "`*=`",
            TokenKind::SlashEq => "`/=`", TokenKind::AndAnd => "`&&`", TokenKind::OrOr => "`||`",
            TokenKind::EqEq => "`==`", TokenKind::BangEq => "`!=`", TokenKind::Le => "`<=`",
            TokenKind::Ge => "`>=`", TokenKind::Shl => "`<<`", TokenKind::Shr => "`>>`",
            TokenKind::LBrace => "`{`", TokenKind::RBrace => "`}`", TokenKind::LParen => "`(`",
            TokenKind::RParen => "`)`", TokenKind::LBracket => "`[`", TokenKind::RBracket => "`]`",
            TokenKind::Lt => "`<`", TokenKind::Gt => "`>`", TokenKind::Comma => "`,`",
            TokenKind::Colon => "`:`", TokenKind::Semi => "`;`", TokenKind::Dot => "`.`",
            TokenKind::Eq => "`=`", TokenKind::Plus => "`+`", TokenKind::Minus => "`-`",
            TokenKind::Star => "`*`", TokenKind::Slash => "`/`", TokenKind::Percent => "`%`",
            TokenKind::Bang => "`!`", TokenKind::Tilde => "`~`", TokenKind::Amp => "`&`",
            TokenKind::Pipe => "`|`", TokenKind::Caret => "`^`", TokenKind::Eof => "end of file",
        }
    }
}

/// Compact 24-byte zero-copy token referencing bytes in the source buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token { pub kind: TokenKind, pub span: Span }

#[inline]
fn match_keyword(bytes: &[u8]) -> TokenKind {
    match bytes {
        b"module" => TokenKind::KwModule, b"import" => TokenKind::KwImport, b"struct" => TokenKind::KwStruct,
        b"fn" => TokenKind::KwFn, b"inout" => TokenKind::KwInout, b"effect" => TokenKind::KwEffect,
        b"pure" => TokenKind::KwPure, b"io" => TokenKind::KwIo, b"async" => TokenKind::KwAsync,
        b"pre" => TokenKind::KwPre, b"post" => TokenKind::KwPost, b"let" => TokenKind::KwLet,
        b"mut" => TokenKind::KwMut, b"if" => TokenKind::KwIf, b"else" => TokenKind::KwElse,
        b"while" => TokenKind::KwWhile, b"for" => TokenKind::KwFor, b"in" => TokenKind::KwIn,
        b"match" => TokenKind::KwMatch, b"some" => TokenKind::KwSome, b"none" => TokenKind::KwNone,
        b"return" => TokenKind::KwReturn, b"true" => TokenKind::KwTrue, b"false" => TokenKind::KwFalse,
        b"i32" => TokenKind::KwI32, b"i64" => TokenKind::KwI64, b"u32" => TokenKind::KwU32,
        b"u64" => TokenKind::KwU64, b"f32" => TokenKind::KwF32, b"f64" => TokenKind::KwF64,
        b"bool" => TokenKind::KwBool, b"str" => TokenKind::KwStr, b"void" => TokenKind::KwVoid,
        b"Table" => TokenKind::KwTable, b"Pool" => TokenKind::KwPool, b"Handle" => TokenKind::KwHandle,
        b"Slice" => TokenKind::KwSlice, b"Option" => TokenKind::KwOption, b"Arena" => TokenKind::KwArena,
        _ => TokenKind::Ident,
    }
}

#[inline] fn is_ident_start(b: u8) -> bool { b.is_ascii_alphabetic() || b == b'_' }
#[inline] fn is_ident_continue(b: u8) -> bool { b.is_ascii_alphanumeric() || b == b'_' }

/// Zero-copy byte-slice lexer for VURO v1.
pub struct Lexer<'a> {
    file_id: u32,
    bytes: &'a [u8],
    pos: usize,
    line: u32,
    line_start: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(file_id: u32, src: &'a str) -> Self {
        Self { file_id, bytes: src.as_bytes(), pos: 0, line: 1, line_start: 0 }
    }

    pub fn tokenize(mut self) -> (Vec<Token>, Vec<Diagnostic>) {
        let mut tokens = Vec::with_capacity(self.bytes.len() / 5 + 16);
        let mut diags = Vec::new();
        let len = self.bytes.len();

        while self.pos < len {
            self.skip_ws_and_comments(&mut diags);
            if self.pos >= len { break; }
            let start = self.pos;
            let line = self.line;
            let col = (start - self.line_start + 1) as u32;
            let b = self.bytes[self.pos];

            if is_ident_start(b) {
                self.pos += 1;
                while self.pos < len && is_ident_continue(self.bytes[self.pos]) { self.pos += 1; }
                let kind = match_keyword(&self.bytes[start..self.pos]);
                tokens.push(Token { kind, span: Span::new(self.file_id, start as u32, self.pos as u32, line, col) });
                continue;
            }
            if b.is_ascii_digit() {
                let kind = self.lex_number(start, line, col, &mut diags);
                tokens.push(Token { kind, span: Span::new(self.file_id, start as u32, self.pos as u32, line, col) });
                continue;
            }
            if b == b'"' {
                self.lex_string(start, line, col, &mut diags);
                tokens.push(Token { kind: TokenKind::StrLit, span: Span::new(self.file_id, start as u32, self.pos as u32, line, col) });
                continue;
            }

            let next = if self.pos + 1 < len { self.bytes[self.pos + 1] } else { 0 };
            let (kind, width) = match (b, next) {
                (b':', b':') => (TokenKind::ColonColon, 2), (b'-', b'>') => (TokenKind::Arrow, 2),
                (b'.', b'.') => (TokenKind::DotDot, 2), (b'+', b'=') => (TokenKind::PlusEq, 2),
                (b'-', b'=') => (TokenKind::MinusEq, 2), (b'*', b'=') => (TokenKind::StarEq, 2),
                (b'/', b'=') => (TokenKind::SlashEq, 2), (b'&', b'&') => (TokenKind::AndAnd, 2),
                (b'|', b'|') => (TokenKind::OrOr, 2), (b'=', b'=') => (TokenKind::EqEq, 2),
                (b'!', b'=') => (TokenKind::BangEq, 2), (b'<', b'=') => (TokenKind::Le, 2),
                (b'>', b'=') => (TokenKind::Ge, 2), (b'<', b'<') => (TokenKind::Shl, 2),
                (b'>', b'>') => (TokenKind::Shr, 2),
                (b'{', _) => (TokenKind::LBrace, 1), (b'}', _) => (TokenKind::RBrace, 1),
                (b'(', _) => (TokenKind::LParen, 1), (b')', _) => (TokenKind::RParen, 1),
                (b'[', _) => (TokenKind::LBracket, 1), (b']', _) => (TokenKind::RBracket, 1),
                (b'<', _) => (TokenKind::Lt, 1), (b'>', _) => (TokenKind::Gt, 1),
                (b',', _) => (TokenKind::Comma, 1), (b':', _) => (TokenKind::Colon, 1),
                (b';', _) => (TokenKind::Semi, 1), (b'.', _) => (TokenKind::Dot, 1),
                (b'=', _) => (TokenKind::Eq, 1), (b'+', _) => (TokenKind::Plus, 1),
                (b'-', _) => (TokenKind::Minus, 1), (b'*', _) => (TokenKind::Star, 1),
                (b'/', _) => (TokenKind::Slash, 1), (b'%', _) => (TokenKind::Percent, 1),
                (b'!', _) => (TokenKind::Bang, 1), (b'~', _) => (TokenKind::Tilde, 1),
                (b'&', _) => (TokenKind::Amp, 1), (b'|', _) => (TokenKind::Pipe, 1),
                (b'^', _) => (TokenKind::Caret, 1),
                _ => {
                    let step = if b < 0x80 { 1 } else if b < 0xE0 { 2 } else if b < 0xF0 { 3 } else { 4 };
                    self.pos = (self.pos + step).min(len);
                    diags.push(Diagnostic::err(
                        "VURO1004", Span::new(self.file_id, start as u32, self.pos as u32, line, col),
                        format!("unexpected character byte 0x{:02x}", b), "vuro_spec_v1#lexical",
                    ));
                    continue;
                }
            };
            self.pos += width;
            tokens.push(Token { kind, span: Span::new(self.file_id, start as u32, self.pos as u32, line, col) });
        }

        let eof_col = (self.pos - self.line_start + 1) as u32;
        tokens.push(Token { kind: TokenKind::Eof, span: Span::new(self.file_id, self.pos as u32, self.pos as u32, self.line, eof_col) });
        (tokens, diags)
    }

    fn skip_ws_and_comments(&mut self, diags: &mut Vec<Diagnostic>) {
        let len = self.bytes.len();
        loop {
            while self.pos < len {
                match self.bytes[self.pos] {
                    b' ' | b'\t' | b'\r' => self.pos += 1,
                    b'\n' => { self.pos += 1; self.line += 1; self.line_start = self.pos; }
                    _ => break,
                }
            }
            if self.pos + 1 < len && self.bytes[self.pos] == b'/' {
                match self.bytes[self.pos + 1] {
                    b'/' => {
                        self.pos += 2;
                        while self.pos < len && self.bytes[self.pos] != b'\n' { self.pos += 1; }
                        continue;
                    }
                    b'*' => {
                        let (start, line, col) = (self.pos, self.line, (self.pos - self.line_start + 1) as u32);
                        self.pos += 2;
                        let mut depth = 1u32;
                        while self.pos < len && depth > 0 {
                            let b = self.bytes[self.pos];
                            if b == b'/' && self.pos + 1 < len && self.bytes[self.pos + 1] == b'*' {
                                depth += 1; self.pos += 2;
                            } else if b == b'*' && self.pos + 1 < len && self.bytes[self.pos + 1] == b'/' {
                                depth -= 1; self.pos += 2;
                            } else {
                                if b == b'\n' { self.line += 1; self.line_start = self.pos + 1; }
                                self.pos += 1;
                            }
                        }
                        if depth > 0 {
                            diags.push(
                                Diagnostic::err("VURO1004", Span::new(self.file_id, start as u32, self.pos as u32, line, col), "unterminated block comment", "vuro_spec_v1#lexical")
                                    .with_fix(FixHint::note("Close all nested `/* ... */` block comments.", Confidence::Placeholders, Some("/* comment */"))),
                            );
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            break;
        }
    }

    fn lex_number(&mut self, start: usize, line: u32, col: u32, diags: &mut Vec<Diagnostic>) -> TokenKind {
        let len = self.bytes.len();
        let mut is_float = false;

        if self.bytes[self.pos] == b'0' && self.pos + 1 < len {
            match self.bytes[self.pos + 1] {
                b'x' => {
                    self.pos += 2;
                    let d = self.pos;
                    while self.pos < len && (self.bytes[self.pos].is_ascii_hexdigit() || self.bytes[self.pos] == b'_') { self.pos += 1; }
                    if self.pos == d {
                        diags.push(Diagnostic::err("VURO1004", Span::new(self.file_id, start as u32, self.pos as u32, line, col), "hex literal requires at least one hex digit after `0x`", "vuro_spec_v1#lexical"));
                    }
                    self.lex_numeric_suffix(start, line, col, false, diags);
                    return TokenKind::IntLit;
                }
                b'b' => {
                    self.pos += 2;
                    let d = self.pos;
                    while self.pos < len && matches!(self.bytes[self.pos], b'0' | b'1' | b'_') { self.pos += 1; }
                    if self.pos == d {
                        diags.push(Diagnostic::err("VURO1004", Span::new(self.file_id, start as u32, self.pos as u32, line, col), "binary literal requires at least one binary digit after `0b`", "vuro_spec_v1#lexical"));
                    }
                    self.lex_numeric_suffix(start, line, col, false, diags);
                    return TokenKind::IntLit;
                }
                _ => {}
            }
        }

        while self.pos < len && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_') { self.pos += 1; }
        if self.pos + 1 < len && self.bytes[self.pos] == b'.' && self.bytes[self.pos + 1].is_ascii_digit() {
            is_float = true;
            self.pos += 1;
            while self.pos < len && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_') { self.pos += 1; }
            if self.pos < len && matches!(self.bytes[self.pos], b'e' | b'E') {
                self.pos += 1;
                if self.pos < len && matches!(self.bytes[self.pos], b'+' | b'-') { self.pos += 1; }
                let e = self.pos;
                while self.pos < len && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_') { self.pos += 1; }
                if self.pos == e {
                    diags.push(Diagnostic::err("VURO1004", Span::new(self.file_id, start as u32, self.pos as u32, line, col), "floating-point exponent requires at least one digit", "vuro_spec_v1#lexical"));
                }
            }
        }
        self.lex_numeric_suffix(start, line, col, is_float, diags);
        if is_float { TokenKind::FloatLit } else { TokenKind::IntLit }
    }

    fn lex_numeric_suffix(&mut self, lit_start: usize, line: u32, col: u32, is_float: bool, diags: &mut Vec<Diagnostic>) {
        let len = self.bytes.len();
        if self.pos < len && is_ident_start(self.bytes[self.pos]) {
            let s = self.pos;
            while self.pos < len && is_ident_continue(self.bytes[self.pos]) { self.pos += 1; }
            let suf = &self.bytes[s..self.pos];
            let ok = if is_float { matches!(suf, b"f32" | b"f64") } else { matches!(suf, b"i32" | b"i64" | b"u32" | b"u64") };
            if !ok {
                let expected = if is_float { "f32 or f64" } else { "i32, i64, u32, or u64" };
                diags.push(Diagnostic::err(
                    "VURO1004", Span::new(self.file_id, lit_start as u32, self.pos as u32, line, col),
                    format!("invalid numeric suffix `{}`; expected {}", std::str::from_utf8(suf).unwrap_or("?"), expected),
                    "vuro_spec_v1#lexical",
                ));
            }
        }
    }

    fn lex_string(&mut self, start: usize, line: u32, col: u32, diags: &mut Vec<Diagnostic>) {
        let len = self.bytes.len();
        self.pos += 1;
        while self.pos < len {
            match self.bytes[self.pos] {
                b'"' => { self.pos += 1; return; }
                b'\\' => {
                    self.pos += 1;
                    if self.pos >= len { break; }
                    match self.bytes[self.pos] {
                        b'n' | b'r' | b't' | b'\\' | b'"' | b'0' => self.pos += 1,
                        b'u' if self.pos + 1 < len && self.bytes[self.pos + 1] == b'{' => {
                            self.pos += 2;
                            let h = self.pos;
                            while self.pos < len && self.bytes[self.pos].is_ascii_hexdigit() { self.pos += 1; }
                            if self.pos == h || self.pos >= len || self.bytes[self.pos] != b'}' {
                                diags.push(Diagnostic::err("VURO1004", Span::new(self.file_id, start as u32, self.pos as u32, line, col), "malformed unicode escape; expected `\\u{HEX}`", "vuro_spec_v1#lexical"));
                            } else {
                                self.pos += 1;
                            }
                        }
                        other => {
                            let esc = self.pos;
                            self.pos += 1;
                            diags.push(Diagnostic::err("VURO1004", Span::new(self.file_id, (esc - 1) as u32, self.pos as u32, self.line, (esc - self.line_start) as u32), format!("unknown string escape `\\{}`", other as char), "vuro_spec_v1#lexical"));
                        }
                    }
                }
                b'\n' => { self.line += 1; self.pos += 1; self.line_start = self.pos; }
                _ => self.pos += 1,
            }
        }
        diags.push(Diagnostic::err("VURO1004", Span::new(self.file_id, start as u32, self.pos as u32, line, col), "unterminated string literal", "vuro_spec_v1#lexical"));
    }
}
