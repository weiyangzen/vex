//! Hardened iterative RFC 8259 JSON security validator & scalar/object scanner (`G09`).
//!
//! Uses an explicit heap stack (`Vec<Container>`) with **zero recursion** to defeat deep-nesting
//! stack-overflow DoS, while strictly enforcing UTF-8, control chars, escapes, UTF-16 surrogates,
//! strict numbers, integer overflow checks, and exact `EOS`.

use std::ops::Range;

/// Default maximum container nesting depth (`128`).
pub const DEFAULT_MAX_DEPTH: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonSecError {
    InvalidUtf8,
    EmptyInput,
    MaxDepthExceeded,
    UnexpectedEof,
    UnexpectedToken { pos: usize },
    UnescapedControlChar { pos: usize },
    InvalidEscape { pos: usize },
    InvalidHexEscape { pos: usize },
    LoneSurrogate { pos: usize },
    InvalidNumber { pos: usize },
    IntegerOverflow,
    ExpectedColon { pos: usize },
    ExpectedCommaOrEnd { pos: usize },
    ExpectedObjectKey { pos: usize },
    TrailingBytes { pos: usize },
    NotAnObject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonValueKind { Null, Bool, Number, String, Array, Object }

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JsonScanStats {
    pub max_depth_seen: usize,
    pub value_count: usize,
    pub string_count: usize,
    pub number_count: usize,
    pub object_count: usize,
    pub array_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedField {
    pub key_span: Range<usize>,
    pub value_kind: JsonValueKind,
    pub value_span: Range<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Container { Object, Array }

#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect { Value, Key, AfterValue }

#[inline]
const fn is_json_ws(b: u8) -> bool { matches!(b, b' ' | b'\t' | b'\n' | b'\r') }

#[inline]
fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while matches!(bytes.get(*pos), Some(&b) if is_json_ws(b)) { *pos += 1; }
}

#[inline]
fn hex_nibble(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u16),
        b'a'..=b'f' => Some((b - b'a' + 10) as u16),
        b'A'..=b'F' => Some((b - b'A' + 10) as u16),
        _ => None,
    }
}

fn parse_hex4(bytes: &[u8], pos: usize) -> Result<u16, JsonSecError> {
    if pos + 4 > bytes.len() { return Err(JsonSecError::InvalidHexEscape { pos }); }
    let d0 = hex_nibble(bytes[pos]).ok_or(JsonSecError::InvalidHexEscape { pos })?;
    let d1 = hex_nibble(bytes[pos + 1]).ok_or(JsonSecError::InvalidHexEscape { pos })?;
    let d2 = hex_nibble(bytes[pos + 2]).ok_or(JsonSecError::InvalidHexEscape { pos })?;
    let d3 = hex_nibble(bytes[pos + 3]).ok_or(JsonSecError::InvalidHexEscape { pos })?;
    Ok((d0 << 12) | (d1 << 8) | (d2 << 4) | d3)
}

fn scan_string_strict(bytes: &[u8], pos: &mut usize) -> Result<Range<usize>, JsonSecError> {
    let start = *pos;
    if bytes.get(start) != Some(&b'"') { return Err(JsonSecError::UnexpectedToken { pos: start }); }
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' { *pos = i + 1; return Ok((start + 1)..i); }
        if b < 0x20 { return Err(JsonSecError::UnescapedControlChar { pos: i }); }
        if b == b'\\' {
            i += 1;
            let Some(&esc) = bytes.get(i) else { return Err(JsonSecError::UnexpectedEof); };
            match esc {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
                b'u' => {
                    let code = parse_hex4(bytes, i + 1)?;
                    i += 5;
                    if (0xDC00..=0xDFFF).contains(&code) {
                        return Err(JsonSecError::LoneSurrogate { pos: i - 6 });
                    }
                    if (0xD800..=0xDBFF).contains(&code) {
                        if bytes.get(i) != Some(&b'\\') || bytes.get(i + 1) != Some(&b'u') {
                            return Err(JsonSecError::LoneSurrogate { pos: i - 6 });
                        }
                        let low = parse_hex4(bytes, i + 2)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(JsonSecError::LoneSurrogate { pos: i - 6 });
                        }
                        i += 6;
                    }
                }
                _ => return Err(JsonSecError::InvalidEscape { pos: i - 1 }),
            }
        } else {
            i += 1;
        }
    }
    Err(JsonSecError::UnexpectedEof)
}

fn scan_number_strict(bytes: &[u8], pos: &mut usize) -> Result<Range<usize>, JsonSecError> {
    let start = *pos;
    let mut i = start + usize::from(bytes.get(start) == Some(&b'-'));
    match bytes.get(i) {
        Some(&b'0') => {
            i += 1;
            if matches!(bytes.get(i), Some(b'0'..=b'9')) {
                return Err(JsonSecError::InvalidNumber { pos: start });
            }
        }
        Some(b'1'..=b'9') => {
            i += 1;
            while matches!(bytes.get(i), Some(b'0'..=b'9')) { i += 1; }
        }
        _ => return Err(JsonSecError::InvalidNumber { pos: start }),
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if !matches!(bytes.get(i), Some(b'0'..=b'9')) {
            return Err(JsonSecError::InvalidNumber { pos: start });
        }
        while matches!(bytes.get(i), Some(b'0'..=b'9')) { i += 1; }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        i += usize::from(matches!(bytes.get(i), Some(b'+' | b'-')));
        if !matches!(bytes.get(i), Some(b'0'..=b'9')) {
            return Err(JsonSecError::InvalidNumber { pos: start });
        }
        while matches!(bytes.get(i), Some(b'0'..=b'9')) { i += 1; }
    }
    *pos = i;
    Ok(start..i)
}

#[inline]
fn expect_literal(bytes: &[u8], pos: &mut usize, lit: &[u8]) -> Result<(), JsonSecError> {
    if bytes[*pos..].starts_with(lit) { *pos += lit.len(); Ok(()) }
    else { Err(JsonSecError::UnexpectedToken { pos: *pos }) }
}

/// Core non-recursive iterative value scanner shared by [`validate_json_strict`] and [`scan_object_fields`].
fn scan_one_value(
    input: &[u8],
    pos: &mut usize,
    max_depth: usize,
    base_depth: usize,
    stack: &mut Vec<Container>,
    stats: &mut JsonScanStats,
) -> Result<JsonValueKind, JsonSecError> {
    stack.clear();
    skip_ws(input, pos);
    let Some(&first) = input.get(*pos) else { return Err(JsonSecError::UnexpectedEof); };
    let root_kind = match first {
        b'{' => JsonValueKind::Object,
        b'[' => JsonValueKind::Array,
        b'"' => JsonValueKind::String,
        b'-' | b'0'..=b'9' => JsonValueKind::Number,
        b't' | b'f' => JsonValueKind::Bool,
        b'n' => JsonValueKind::Null,
        _ => return Err(JsonSecError::UnexpectedToken { pos: *pos }),
    };

    let mut expect = Expect::Value;
    loop {
        skip_ws(input, pos);
        match expect {
            Expect::Value => {
                let Some(&b) = input.get(*pos) else { return Err(JsonSecError::UnexpectedEof); };
                match b {
                    b'{' => {
                        if base_depth + stack.len() >= max_depth { return Err(JsonSecError::MaxDepthExceeded); }
                        *pos += 1;
                        stack.push(Container::Object);
                        stats.max_depth_seen = stats.max_depth_seen.max(base_depth + stack.len());
                        stats.object_count += 1;
                        stats.value_count += 1;
                        skip_ws(input, pos);
                        if input.get(*pos) == Some(&b'}') { *pos += 1; stack.pop(); expect = Expect::AfterValue; }
                        else { expect = Expect::Key; }
                    }
                    b'[' => {
                        if base_depth + stack.len() >= max_depth { return Err(JsonSecError::MaxDepthExceeded); }
                        *pos += 1;
                        stack.push(Container::Array);
                        stats.max_depth_seen = stats.max_depth_seen.max(base_depth + stack.len());
                        stats.array_count += 1;
                        stats.value_count += 1;
                        skip_ws(input, pos);
                        if input.get(*pos) == Some(&b']') { *pos += 1; stack.pop(); expect = Expect::AfterValue; }
                        else { expect = Expect::Value; }
                    }
                    b'"' => { scan_string_strict(input, pos)?; stats.string_count += 1; stats.value_count += 1; expect = Expect::AfterValue; }
                    b'-' | b'0'..=b'9' => { scan_number_strict(input, pos)?; stats.number_count += 1; stats.value_count += 1; expect = Expect::AfterValue; }
                    b't' => { expect_literal(input, pos, b"true")?; stats.value_count += 1; expect = Expect::AfterValue; }
                    b'f' => { expect_literal(input, pos, b"false")?; stats.value_count += 1; expect = Expect::AfterValue; }
                    b'n' => { expect_literal(input, pos, b"null")?; stats.value_count += 1; expect = Expect::AfterValue; }
                    _ => return Err(JsonSecError::UnexpectedToken { pos: *pos }),
                }
            }
            Expect::Key => {
                if input.get(*pos) != Some(&b'"') {
                    return Err(if *pos >= input.len() { JsonSecError::UnexpectedEof } else { JsonSecError::ExpectedObjectKey { pos: *pos } });
                }
                scan_string_strict(input, pos)?;
                stats.string_count += 1;
                skip_ws(input, pos);
                if input.get(*pos) != Some(&b':') {
                    return Err(if *pos >= input.len() { JsonSecError::UnexpectedEof } else { JsonSecError::ExpectedColon { pos: *pos } });
                }
                *pos += 1;
                expect = Expect::Value;
            }
            Expect::AfterValue => match stack.last().copied() {
                None => break,
                Some(Container::Array) => match input.get(*pos) {
                    Some(&b',') => { *pos += 1; expect = Expect::Value; }
                    Some(&b']') => { *pos += 1; stack.pop(); }
                    None => return Err(JsonSecError::UnexpectedEof),
                    Some(_) => return Err(JsonSecError::ExpectedCommaOrEnd { pos: *pos }),
                },
                Some(Container::Object) => match input.get(*pos) {
                    Some(&b',') => { *pos += 1; expect = Expect::Key; }
                    Some(&b'}') => { *pos += 1; stack.pop(); }
                    None => return Err(JsonSecError::UnexpectedEof),
                    Some(_) => return Err(JsonSecError::ExpectedCommaOrEnd { pos: *pos }),
                },
            },
        }
    }
    Ok(root_kind)
}

/// Strictly validates a JSON document iteratively (zero recursion) against RFC 8259.
pub fn validate_json_strict(input: &[u8], max_depth: usize) -> Result<JsonScanStats, JsonSecError> {
    if std::str::from_utf8(input).is_err() { return Err(JsonSecError::InvalidUtf8); }
    let mut pos = 0usize;
    skip_ws(input, &mut pos);
    if pos == input.len() { return Err(JsonSecError::EmptyInput); }
    let mut stack = Vec::with_capacity(max_depth.min(64));
    let mut stats = JsonScanStats::default();
    scan_one_value(input, &mut pos, max_depth, 0, &mut stack, &mut stats)?;
    skip_ws(input, &mut pos);
    if pos != input.len() { return Err(JsonSecError::TrailingBytes { pos }); }
    Ok(stats)
}

/// Strictly validates a JSON object iteratively and returns all top-level field spans & value kinds.
pub fn scan_object_fields(input: &[u8], max_depth: usize) -> Result<Vec<ScannedField>, JsonSecError> {
    if std::str::from_utf8(input).is_err() { return Err(JsonSecError::InvalidUtf8); }
    let mut pos = 0usize;
    skip_ws(input, &mut pos);
    if pos == input.len() { return Err(JsonSecError::EmptyInput); }
    if input[pos] != b'{' { return Err(JsonSecError::NotAnObject); }
    if max_depth == 0 { return Err(JsonSecError::MaxDepthExceeded); }
    pos += 1;

    let mut fields = Vec::new();
    skip_ws(input, &mut pos);
    if input.get(pos) == Some(&b'}') {
        pos += 1;
        skip_ws(input, &mut pos);
        return if pos != input.len() { Err(JsonSecError::TrailingBytes { pos }) } else { Ok(fields) };
    }

    let mut stack = Vec::with_capacity(max_depth.min(64));
    let mut stats = JsonScanStats::default();
    loop {
        skip_ws(input, &mut pos);
        if input.get(pos) != Some(&b'"') { return Err(JsonSecError::ExpectedObjectKey { pos }); }
        let key_span = scan_string_strict(input, &mut pos)?;
        skip_ws(input, &mut pos);
        if input.get(pos) != Some(&b':') { return Err(JsonSecError::ExpectedColon { pos }); }
        pos += 1;
        skip_ws(input, &mut pos);
        let val_start = pos;
        let value_kind = scan_one_value(input, &mut pos, max_depth, 1, &mut stack, &mut stats)?;
        fields.push(ScannedField { key_span, value_kind, value_span: val_start..pos });
        skip_ws(input, &mut pos);
        match input.get(pos) {
            Some(&b',') => pos += 1,
            Some(&b'}') => { pos += 1; break; }
            None => return Err(JsonSecError::UnexpectedEof),
            Some(_) => return Err(JsonSecError::ExpectedCommaOrEnd { pos }),
        }
    }
    skip_ws(input, &mut pos);
    if pos != input.len() { return Err(JsonSecError::TrailingBytes { pos }); }
    Ok(fields)
}

fn scan_unsigned_digits(input: &[u8], pos: &mut usize, start: usize) -> Result<u64, JsonSecError> {
    let mut acc = 0u64;
    match input.get(*pos) {
        Some(&b'0') => {
            *pos += 1;
            if matches!(input.get(*pos), Some(b'0'..=b'9')) { return Err(JsonSecError::InvalidNumber { pos: start }); }
        }
        Some(b'1'..=b'9') => {
            while let Some(&b) = input.get(*pos) {
                if !b.is_ascii_digit() { break; }
                acc = acc.checked_mul(10).and_then(|v| v.checked_add((b - b'0') as u64)).ok_or(JsonSecError::IntegerOverflow)?;
                *pos += 1;
            }
        }
        _ => return Err(JsonSecError::InvalidNumber { pos: start }),
    }
    Ok(acc)
}

/// Strict overflow-checked RFC 8259 `u64` integer parser (rejects leading zeros & trailing bytes).
pub fn parse_u64_strict(input: &[u8]) -> Result<u64, JsonSecError> {
    let mut pos = 0;
    skip_ws(input, &mut pos);
    if pos >= input.len() { return Err(JsonSecError::EmptyInput); }
    let start = pos;
    let acc = scan_unsigned_digits(input, &mut pos, start)?;
    skip_ws(input, &mut pos);
    if pos != input.len() { return Err(JsonSecError::TrailingBytes { pos }); }
    Ok(acc)
}

/// Strict overflow-checked RFC 8259 `i64` integer parser (handles `i64::MIN`, rejects leading zeros & trailing bytes).
pub fn parse_i64_strict(input: &[u8]) -> Result<i64, JsonSecError> {
    let mut pos = 0;
    skip_ws(input, &mut pos);
    if pos >= input.len() { return Err(JsonSecError::EmptyInput); }
    let start = pos;
    let neg = if input.get(pos) == Some(&b'-') { pos += 1; true } else { false };
    let mag = scan_unsigned_digits(input, &mut pos, start)?;
    skip_ws(input, &mut pos);
    if pos != input.len() { return Err(JsonSecError::TrailingBytes { pos }); }
    if neg {
        const I64_MIN_MAG: u64 = (i64::MAX as u64) + 1;
        if mag > I64_MIN_MAG { Err(JsonSecError::IntegerOverflow) }
        else if mag == I64_MIN_MAG { Ok(i64::MIN) }
        else { Ok(-(mag as i64)) }
    } else if mag > i64::MAX as u64 { Err(JsonSecError::IntegerOverflow) }
    else { Ok(mag as i64) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defeats_10000_deep_nesting_dos_without_recursion() {
        let mut deep_arr = vec![b'['; 10_000];
        deep_arr.extend(std::iter::repeat_n(b']', 10_000));
        assert_eq!(validate_json_strict(&deep_arr, DEFAULT_MAX_DEPTH), Err(JsonSecError::MaxDepthExceeded));
        let stats = validate_json_strict(&deep_arr, 10_000).expect("iterative stack handles 10,000 depth");
        assert_eq!((stats.max_depth_seen, stats.array_count), (10_000, 10_000));

        let mut deep_obj = String::new();
        for _ in 0..500 { deep_obj.push_str("{\"a\":"); }
        deep_obj.push('0');
        for _ in 0..500 { deep_obj.push('}'); }
        assert_eq!(validate_json_strict(deep_obj.as_bytes(), 128), Err(JsonSecError::MaxDepthExceeded));
        assert!(validate_json_strict(deep_obj.as_bytes(), 500).is_ok());
    }

    #[test]
    fn enforces_utf8_controls_escapes_surrogates_numbers_and_eos() {
        let ok = br#"{"emoji":"\uD83D\uDE00","esc":"\"\\\/\b\f\n\r\t","nums":[0,-0,123,0.5,-1e+10,true,false,null]}"#;
        let stats = validate_json_strict(ok, DEFAULT_MAX_DEPTH).unwrap();
        assert_eq!((stats.object_count, stats.array_count, stats.number_count), (1, 1, 5));

        assert_eq!(validate_json_strict(&[b'"', 0xFF, b'"'], 16), Err(JsonSecError::InvalidUtf8));
        assert_eq!(validate_json_strict(&[b'"', 0xED, 0xA0, 0x80, b'"'], 16), Err(JsonSecError::InvalidUtf8));
        assert_eq!(validate_json_strict(b"\"hi\x00there\"", 16), Err(JsonSecError::UnescapedControlChar { pos: 3 }));
        assert_eq!(validate_json_strict(b"\"line\nbreak\"", 16), Err(JsonSecError::UnescapedControlChar { pos: 5 }));
        assert_eq!(validate_json_strict(b"\"ctrl\x1F\"", 16), Err(JsonSecError::UnescapedControlChar { pos: 5 }));
        assert_eq!(validate_json_strict(br#""\a""#, 16), Err(JsonSecError::InvalidEscape { pos: 1 }));
        assert_eq!(validate_json_strict(br#""\x41""#, 16), Err(JsonSecError::InvalidEscape { pos: 1 }));
        assert_eq!(validate_json_strict(br#""\'""#, 16), Err(JsonSecError::InvalidEscape { pos: 1 }));
        assert_eq!(validate_json_strict(br#""\uD800""#, 16), Err(JsonSecError::LoneSurrogate { pos: 1 }));
        assert_eq!(validate_json_strict(br#""\uD83D\u0041""#, 16), Err(JsonSecError::LoneSurrogate { pos: 1 }));
        assert_eq!(validate_json_strict(br#""\uDFFF""#, 16), Err(JsonSecError::LoneSurrogate { pos: 1 }));
        assert!(validate_json_strict(br#""\uD83D\uDE00""#, 16).is_ok());

        for bad in [b"007".as_slice(), b"-01", b"1.", b".5", b"1e", b"1e+", b"1E-", b"+1"] {
            assert!(validate_json_strict(bad, 16).is_err(), "must reject {:?}", std::str::from_utf8(bad));
        }
        assert_eq!(validate_json_strict(b"{} []", 16), Err(JsonSecError::TrailingBytes { pos: 3 }));
        assert_eq!(validate_json_strict(b"true false", 16), Err(JsonSecError::TrailingBytes { pos: 5 }));
        assert!(validate_json_strict(b"[1,]", 16).is_err());
        assert!(validate_json_strict(b"{\"a\":1,}", 16).is_err());
    }

    #[test]
    fn strict_integer_parsers_and_object_scanner() {
        assert_eq!(parse_u64_strict(b"0"), Ok(0));
        assert_eq!(parse_u64_strict(b"18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_u64_strict(b"18446744073709551616"), Err(JsonSecError::IntegerOverflow));
        assert_eq!(parse_u64_strict(b"007"), Err(JsonSecError::InvalidNumber { pos: 0 }));
        assert_eq!(parse_u64_strict(b"42 extra"), Err(JsonSecError::TrailingBytes { pos: 3 }));

        assert_eq!(parse_i64_strict(b"-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(parse_i64_strict(b"9223372036854775807"), Ok(i64::MAX));
        assert_eq!(parse_i64_strict(b"-9223372036854775809"), Err(JsonSecError::IntegerOverflow));
        assert_eq!(parse_i64_strict(b"9223372036854775808"), Err(JsonSecError::IntegerOverflow));
        assert_eq!(parse_i64_strict(b"-01"), Err(JsonSecError::InvalidNumber { pos: 0 }));

        let doc = br#"{"id": 42, "tags": ["a", "b"], "ok": true}"#;
        let fields = scan_object_fields(doc, DEFAULT_MAX_DEPTH).unwrap();
        assert_eq!(fields.len(), 3);
        assert_eq!((&doc[fields[0].key_span.clone()], fields[0].value_kind, &doc[fields[0].value_span.clone()]), (b"id".as_slice(), JsonValueKind::Number, b"42".as_slice()));
        assert_eq!((&doc[fields[1].key_span.clone()], fields[1].value_kind), (b"tags".as_slice(), JsonValueKind::Array));
        assert_eq!((&doc[fields[2].key_span.clone()], fields[2].value_kind), (b"ok".as_slice(), JsonValueKind::Bool));
        assert_eq!(scan_object_fields(br#"{"a":[]}"#, 1), Err(JsonSecError::MaxDepthExceeded));
    }
}
