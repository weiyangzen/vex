//! Zero-dependency minimal RFC 8259 JSON parser & emitter for NDJSON oracle IPC and receipts.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self { Self::Obj(m) => Some(m), _ => None }
    }
    pub fn as_arr(&self) -> Option<&[JsonVal]> {
        match self { Self::Arr(v) => Some(v), _ => None }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self { Self::Str(s) => Some(s), _ => None }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self { Self::Bool(b) => Some(*b), _ => None }
    }
    pub fn as_i128(&self) -> Option<i128> {
        match self { Self::Int(v) => Some(*v), _ => None }
    }
    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj()?.get(key)
    }
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }
    pub fn get_i128(&self, key: &str) -> Option<i128> {
        self.get(key)?.as_i128()
    }
    pub fn get_u64(&self, key: &str) -> Option<u64> {
        u64::try_from(self.get_i128(key)?).ok()
    }
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        i64::try_from(self.get_i128(key)?).ok()
    }
    pub fn get_i32(&self, key: &str) -> Option<i32> {
        i32::try_from(self.get_i128(key)?).ok()
    }
    pub fn get_usize(&self, key: &str) -> Option<usize> {
        usize::try_from(self.get_i128(key)?).ok()
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_num(),
            Some(c) => Err(format!("unexpected byte 0x{c:02x} at {}", self.i)),
            None => Err("unexpected EOF".into()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.b[self.i..].starts_with(lit) {
            self.i += lit.len();
            Ok(val)
        } else {
            Err(format!("expected literal at {}", self.i))
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') { return Err("expected '\"'".into()); }
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' { return Ok(out); }
            if c == b'\\' {
                if self.i >= self.b.len() { return Err("unterminated escape".into()); }
                let e = self.b[self.i];
                self.i += 1;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.i + 4 > self.b.len() { return Err("short \\u escape".into()); }
                        let hex = std::str::from_utf8(&self.b[self.i..self.i + 4])
                            .map_err(|_| "bad utf8 in \\u".to_string())?;
                        let code = u32::from_str_radix(hex, 16).map_err(|_| "bad hex in \\u".to_string())?;
                        self.i += 4;
                        if let Some(ch) = char::from_u32(code) { out.push(ch); }
                    }
                    _ => return Err(format!("bad escape \\{}", e as char)),
                }
            } else {
                let start = self.i - 1;
                while self.i < self.b.len() && self.b[self.i] != b'"' && self.b[self.i] != b'\\' {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "invalid utf8".to_string())?;
                out.push_str(s);
            }
        }
        Err("unterminated string".into())
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.i;
        if self.peek() == Some(b'-') { self.i += 1; }
        while matches!(self.peek(), Some(b'0'..=b'9')) { self.i += 1; }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "bad num".to_string())?;
        let v: i128 = s.parse().map_err(|e| format!("int parse error '{s}': {e}"))?;
        Ok(JsonVal::Int(v))
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.i += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') { self.i += 1; return Ok(JsonVal::Arr(items)); }
        loop {
            items.push(self.parse_val()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => { self.i += 1; }
                Some(b']') => { self.i += 1; return Ok(JsonVal::Arr(items)); }
                _ => return Err(format!("expected ',' or ']' at {}", self.i)),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.i += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') { self.i += 1; return Ok(JsonVal::Obj(map)); }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            if self.peek() != Some(b':') { return Err(format!("expected ':' at {}", self.i)); }
            self.i += 1;
            let v = self.parse_val()?;
            map.insert(k, v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => { self.i += 1; }
                Some(b'}') => { self.i += 1; return Ok(JsonVal::Obj(map)); }
                _ => return Err(format!("expected ',' or '}}' at {}", self.i)),
            }
        }
    }
}

pub fn parse_json(s: &str) -> Result<JsonVal, String> {
    let mut p = Parser { b: s.as_bytes(), i: 0 };
    let v = p.parse_val()?;
    p.skip_ws();
    if p.i != p.b.len() { return Err(format!("trailing bytes at {}", p.i)); }
    Ok(v)
}

pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
