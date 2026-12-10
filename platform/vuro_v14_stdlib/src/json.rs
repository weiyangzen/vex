// SPDX-License-Identifier: Apache-2.0
//! Strict RFC 8259 JSON parser, RFC 6901 pointer resolver, and canonical serializer (RFC 8785 key order).

use std::collections::BTreeMap;
use std::fmt;

/// Default maximum container (`[` / `{`) nesting depth accepted by [`parse_json`].
pub const MAX_DEPTH: usize = 64;

/// Configurable parsing policy (strict RFC 8259 defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonOptions {
    pub reject_duplicate_keys: bool,
    pub max_depth: usize,
}

impl Default for JsonOptions {
    fn default() -> Self { Self { reject_duplicate_keys: true, max_depth: MAX_DEPTH } }
}

/// Diagnostic emitted on strict JSON parse or canonical serialization failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    UnexpectedEof { offset: usize },
    UnexpectedByte { byte: u8, offset: usize },
    TrailingData { offset: usize },
    InvalidNumber { offset: usize },
    NumberOverflow { offset: usize },
    UnescapedControlChar { byte: u8, offset: usize },
    InvalidEscape { offset: usize },
    LoneSurrogate { code_unit: u16, offset: usize },
    DuplicateKey { key: String, offset: usize },
    MaxDepthExceeded { limit: usize, offset: usize },
    NonFiniteNumber,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { offset } => write!(f, "unexpected EOF at byte {offset}"),
            Self::UnexpectedByte { byte, offset } => write!(f, "unexpected byte 0x{byte:02x} at byte {offset}"),
            Self::TrailingData { offset } => write!(f, "trailing data at byte {offset}"),
            Self::InvalidNumber { offset } => write!(f, "invalid JSON number at byte {offset}"),
            Self::NumberOverflow { offset } => write!(f, "JSON number overflow at byte {offset}"),
            Self::UnescapedControlChar { byte, offset } => write!(f, "unescaped control byte 0x{byte:02x} at byte {offset}"),
            Self::InvalidEscape { offset } => write!(f, "invalid string escape at byte {offset}"),
            Self::LoneSurrogate { code_unit, offset } => write!(f, "lone UTF-16 surrogate 0x{code_unit:04X} at byte {offset}"),
            Self::DuplicateKey { key, offset } => write!(f, "duplicate object key `{key}` at byte {offset}"),
            Self::MaxDepthExceeded { limit, offset } => write!(f, "nesting depth exceeds limit {limit} at byte {offset}"),
            Self::NonFiniteNumber => f.write_str("cannot serialize NaN or infinite float as JSON"),
        }
    }
}

impl std::error::Error for JsonError {}

/// Strict RFC 8259 DOM value preserving exact signed 64-bit integers.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn is_null(&self) -> bool { matches!(self, Self::Null) }
    pub fn as_bool(&self) -> Option<bool> { match *self { Self::Bool(b) => Some(b), _ => None } }
    pub fn as_i64(&self) -> Option<i64> { match *self { Self::Int(n) => Some(n), _ => None } }
    pub fn as_f64(&self) -> Option<f64> { match *self { Self::Float(v) => Some(v), Self::Int(n) => Some(n as f64), _ => None } }
    pub fn as_str(&self) -> Option<&str> { match self { Self::String(s) => Some(s), _ => None } }
    pub fn as_array(&self) -> Option<&[JsonValue]> { match self { Self::Array(v) => Some(v), _ => None } }
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> { match self { Self::Object(m) => Some(m), _ => None } }
    pub fn get(&self, key: &str) -> Option<&JsonValue> { self.as_object()?.get(key) }

    /// Resolves an RFC 6901 JSON Pointer (`""` resolves to `self`).
    pub fn pointer(&self, ptr: &str) -> Option<&JsonValue> {
        if ptr.is_empty() { return Some(self); }
        let mut cur = self;
        for raw in ptr.strip_prefix('/')?.split('/') {
            let token = unescape_pointer_token(raw)?;
            cur = match cur {
                Self::Object(map) => map.get(&token)?,
                Self::Array(items) if !(token.len() > 1 && token.starts_with('0')) => items.get(token.parse::<usize>().ok()?)?,
                _ => return None,
            };
        }
        Some(cur)
    }

    /// Serializes compact deterministic JSON with keys ordered by UTF-16 code units.
    pub fn to_canonical_string(&self) -> Result<String, JsonError> {
        let mut out = String::new();
        self.write_canonical(&mut out)?;
        Ok(out)
    }

    fn write_canonical(&self, out: &mut String) -> Result<(), JsonError> {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => out.push_str(&n.to_string()),
            Self::Float(v) if !v.is_finite() => return Err(JsonError::NonFiniteNumber),
            Self::Float(v) => out.push_str(&if *v == 0.0 { "0".to_owned() } else { v.to_string() }),
            Self::String(s) => write_json_string(out, s),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    item.write_canonical(out)?;
                }
                out.push(']');
            }
            Self::Object(map) => {
                let mut entries: Vec<(&String, &JsonValue)> = map.iter().collect();
                entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                out.push('{');
                for (i, (k, v)) in entries.into_iter().enumerate() {
                    if i > 0 { out.push(','); }
                    write_json_string(out, k);
                    out.push(':');
                    v.write_canonical(out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
}

fn unescape_pointer_token(raw: &str) -> Option<String> {
    if !raw.contains('~') { return Some(raw.to_owned()); }
    let (mut out, mut chars) = (String::with_capacity(raw.len()), raw.chars());
    while let Some(c) = chars.next() {
        if c == '~' {
            out.push(match chars.next() { Some('0') => '~', Some('1') => '/', _ => return None });
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Appends a quoted, RFC 8259-escaped JSON string literal into `out`.
pub fn write_json_string(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as usize;
                out.push_str("\\u00");
                out.push(HEX[(code >> 4) & 0x0f] as char);
                out.push(HEX[code & 0x0f] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parses a single JSON value using strict RFC 8259 defaults.
pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    parse_json_with_options(input, JsonOptions::default())
}

/// Parses a single JSON value using explicit [`JsonOptions`].
pub fn parse_json_with_options(input: &str, opts: JsonOptions) -> Result<JsonValue, JsonError> {
    let mut p = JsonParser { src: input, bytes: input.as_bytes(), pos: 0, depth: 0, opts };
    p.skip_ws();
    let value = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() { return Err(JsonError::TrailingData { offset: p.pos }); }
    Ok(value)
}

struct JsonParser<'a> { src: &'a str, bytes: &'a [u8], pos: usize, depth: usize, opts: JsonOptions }

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> { self.bytes.get(self.pos).copied() }
    fn next_byte(&mut self) -> Result<u8, JsonError> {
        let b = self.peek().ok_or(JsonError::UnexpectedEof { offset: self.pos })?;
        self.pos += 1;
        Ok(b)
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) { self.pos += 1; }
    }
    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), JsonError> {
        for &exp in lit {
            let (off, got) = (self.pos, self.next_byte()?);
            if got != exp { return Err(JsonError::UnexpectedByte { byte: got, offset: off }); }
        }
        Ok(())
    }
    fn enter(&mut self, offset: usize) -> Result<(), JsonError> {
        self.depth += 1;
        if self.depth > self.opts.max_depth {
            return Err(JsonError::MaxDepthExceeded { limit: self.opts.max_depth, offset });
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<JsonValue, JsonError> {
        let off = self.pos;
        match self.peek().ok_or(JsonError::UnexpectedEof { offset: off })? {
            b'n' => { self.expect_lit(b"null")?; Ok(JsonValue::Null) }
            b't' => { self.expect_lit(b"true")?; Ok(JsonValue::Bool(true)) }
            b'f' => { self.expect_lit(b"false")?; Ok(JsonValue::Bool(false)) }
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            byte => Err(JsonError::UnexpectedByte { byte, offset: off }),
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, JsonError> {
        self.enter(self.pos)?;
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') { self.pos += 1; self.depth -= 1; return Ok(JsonValue::Array(items)); }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            let off = self.pos;
            match self.next_byte()? {
                b',' => self.skip_ws(),
                b']' => { self.depth -= 1; return Ok(JsonValue::Array(items)); }
                byte => return Err(JsonError::UnexpectedByte { byte, offset: off }),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, JsonError> {
        self.enter(self.pos)?;
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') { self.pos += 1; self.depth -= 1; return Ok(JsonValue::Object(map)); }
        loop {
            let key_off = self.pos;
            match self.peek() {
                Some(b'"') => {}
                Some(byte) => return Err(JsonError::UnexpectedByte { byte, offset: key_off }),
                None => return Err(JsonError::UnexpectedEof { offset: key_off }),
            }
            let key = self.parse_string()?;
            self.skip_ws();
            let (colon_off, colon) = (self.pos, self.next_byte()?);
            if colon != b':' { return Err(JsonError::UnexpectedByte { byte: colon, offset: colon_off }); }
            self.skip_ws();
            let val = self.parse_value()?;
            if self.opts.reject_duplicate_keys && map.contains_key(&key) {
                return Err(JsonError::DuplicateKey { key, offset: key_off });
            }
            map.insert(key, val);
            self.skip_ws();
            let off = self.pos;
            match self.next_byte()? {
                b',' => self.skip_ws(),
                b'}' => { self.depth -= 1; return Ok(JsonValue::Object(map)); }
                byte => return Err(JsonError::UnexpectedByte { byte, offset: off }),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.pos += 1;
        let (mut out, mut seg) = (String::new(), self.pos);
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                out.push_str(&self.src[seg..self.pos]);
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 { return Err(JsonError::UnescapedControlChar { byte: b, offset: self.pos }); }
            if b == b'\\' {
                out.push_str(&self.src[seg..self.pos]);
                self.pos += 1;
                let esc_off = self.pos;
                let ch = match self.next_byte()? {
                    b'"' => '"', b'\\' => '\\', b'/' => '/', b'b' => '\x08',
                    b'f' => '\x0c', b'n' => '\n', b'r' => '\r', b't' => '\t',
                    b'u' => self.parse_unicode_escape(esc_off)?,
                    _ => return Err(JsonError::InvalidEscape { offset: esc_off }),
                };
                out.push(ch);
                seg = self.pos;
            } else {
                self.pos += 1;
            }
        }
        Err(JsonError::UnexpectedEof { offset: self.pos })
    }

    fn parse_unicode_escape(&mut self, off: usize) -> Result<char, JsonError> {
        let hi = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&hi) {
            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                return Err(JsonError::LoneSurrogate { code_unit: hi, offset: off });
            }
            self.pos += 2;
            let lo = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&lo) {
                return Err(JsonError::LoneSurrogate { code_unit: hi, offset: off });
            }
            let cp = 0x10000 + (((u32::from(hi) - 0xD800) << 10) | (u32::from(lo) - 0xDC00));
            char::from_u32(cp).ok_or(JsonError::InvalidEscape { offset: off })
        } else if (0xDC00..=0xDFFF).contains(&hi) {
            Err(JsonError::LoneSurrogate { code_unit: hi, offset: off })
        } else {
            char::from_u32(u32::from(hi)).ok_or(JsonError::InvalidEscape { offset: off })
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let start = self.pos;
        if start + 4 > self.bytes.len() { return Err(JsonError::UnexpectedEof { offset: self.bytes.len() }); }
        let mut acc = 0u16;
        for i in 0..4 {
            let d = match self.bytes[start + i] {
                b @ b'0'..=b'9' => b - b'0',
                b @ b'a'..=b'f' => b - b'a' + 10,
                b @ b'A'..=b'F' => b - b'A' + 10,
                _ => return Err(JsonError::InvalidEscape { offset: start + i }),
            };
            acc = (acc << 4) | u16::from(d);
        }
        self.pos += 4;
        Ok(acc)
    }

    fn consume_digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
        self.pos - start
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') { self.pos += 1; }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) { return Err(JsonError::InvalidNumber { offset: start }); }
            }
            Some(b'1'..=b'9') => { self.consume_digits(); }
            _ => return Err(JsonError::InvalidNumber { offset: start }),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if self.consume_digits() == 0 { return Err(JsonError::InvalidNumber { offset: start }); }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) { self.pos += 1; }
            if self.consume_digits() == 0 { return Err(JsonError::InvalidNumber { offset: start }); }
        }
        let raw = &self.src[start..self.pos];
        if !is_float {
            if raw == "-0" { return Ok(JsonValue::Int(0)); }
            if let Ok(n) = raw.parse::<i64>() { return Ok(JsonValue::Int(n)); }
        }
        let v = raw.parse::<f64>().map_err(|_| JsonError::InvalidNumber { offset: start })?;
        if !v.is_finite() { return Err(JsonError::NumberOverflow { offset: start }); }
        Ok(JsonValue::Float(if v == 0.0 { 0.0 } else { v }))
    }
}
