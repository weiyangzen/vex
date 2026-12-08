//! Zero-allocation RFC 2047 encoded-word (`=?charset?B|Q?text?=`) scanner & decoder.

use crate::cursor::{ScanError, ScanLimits};
use crate::simd::{self, SimdEngine};
use crate::utf8::validate_utf8_slice;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rfc2047Encoding { Literal, Base64, QuotedPrintable }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rfc2047Token<'a> {
    pub encoding: Rfc2047Encoding,
    pub charset: &'a [u8],
    pub dst_range: (usize, usize),
    pub src_range: (usize, usize),
}

impl<'a> Rfc2047Token<'a> {
    pub const EMPTY: Self = Self { encoding: Rfc2047Encoding::Literal, charset: b"", dst_range: (0, 0), src_range: (0, 0) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rfc2047DecodeReport {
    pub bytes_written: usize,
    pub token_count: usize,
    pub encoded_word_count: usize,
    pub utf8_valid: bool,
}

#[inline]
fn is_especials(b: u8) -> bool {
    matches!(b, b'(' | b')' | b'<' | b'>' | b'@' | b',' | b';' | b':' | b'/' | b'[' | b']' | b'?' | b'.' | b'=' | b'"' | b'\\')
}

#[inline]
fn is_valid_charset_token(s: &[u8]) -> bool { !s.is_empty() && s.iter().all(|&b| (33..=126).contains(&b) && !is_especials(b)) }

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
}

#[inline]
fn b64_val(b: u8) -> Option<u8> {
    match b { b'A'..=b'Z' => Some(b - b'A'), b'a'..=b'z' => Some(b - b'a' + 26), b'0'..=b'9' => Some(b - b'0' + 52), b'+' => Some(62), b'/' => Some(63), _ => None }
}

#[inline]
fn push_byte(dst: &mut [u8], pos: &mut usize, b: u8) -> Result<(), ScanError> {
    if *pos >= dst.len() { return Err(ScanError::OutputBufferTooSmall { capacity: dst.len(), needed: *pos + 1 }); }
    dst[*pos] = b;
    *pos += 1;
    Ok(())
}

#[inline]
fn is_latin1(cs: &[u8]) -> bool {
    cs.eq_ignore_ascii_case(b"iso-8859-1") || cs.eq_ignore_ascii_case(b"latin1") || cs.eq_ignore_ascii_case(b"iso_8859-1")
}

#[inline]
fn emit_byte(dst: &mut [u8], pos: &mut usize, b: u8, latin1: bool, strict_ascii: bool, err_off: usize) -> Result<(), ScanError> {
    if strict_ascii && b >= 0x80 { return Err(ScanError::MalformedRfc2047 { offset: err_off }); }
    if latin1 && b >= 0x80 {
        push_byte(dst, pos, 0xC0 | (b >> 6))?;
        return push_byte(dst, pos, 0x80 | (b & 0x3F));
    }
    push_byte(dst, pos, b)
}

fn decode_q(payload: &[u8], dst: &mut [u8], pos: &mut usize, latin1: bool, ascii: bool, eoff: usize) -> Result<(), ScanError> {
    let mut i = 0usize;
    while i < payload.len() {
        let b = payload[i];
        if b == b'_' { push_byte(dst, pos, b' ')?; i += 1; }
        else if b == b'=' {
            if i + 2 >= payload.len() { return Err(ScanError::MalformedRfc2047 { offset: eoff + i }); }
            let hi = hex_nibble(payload[i + 1]).ok_or(ScanError::MalformedRfc2047 { offset: eoff + i + 1 })?;
            let lo = hex_nibble(payload[i + 2]).ok_or(ScanError::MalformedRfc2047 { offset: eoff + i + 2 })?;
            emit_byte(dst, pos, (hi << 4) | lo, latin1, ascii, eoff + i)?;
            i += 3;
        } else if (33..=126).contains(&b) && b != b'?' {
            emit_byte(dst, pos, b, latin1, ascii, eoff + i)?;
            i += 1;
        } else { return Err(ScanError::MalformedRfc2047 { offset: eoff + i }); }
    }
    Ok(())
}

fn decode_b(payload: &[u8], dst: &mut [u8], pos: &mut usize, latin1: bool, ascii: bool, eoff: usize) -> Result<(), ScanError> {
    if payload.is_empty() || payload.len() % 4 != 0 { return Err(ScanError::MalformedRfc2047 { offset: eoff }); }
    let mut i = 0usize;
    while i < payload.len() {
        let last = i + 4 == payload.len();
        let c0 = b64_val(payload[i]).ok_or(ScanError::MalformedRfc2047 { offset: eoff + i })?;
        let c1 = b64_val(payload[i + 1]).ok_or(ScanError::MalformedRfc2047 { offset: eoff + i + 1 })?;
        emit_byte(dst, pos, (c0 << 2) | (c1 >> 4), latin1, ascii, eoff + i)?;
        if payload[i + 2] == b'=' {
            if !last || payload[i + 3] != b'=' { return Err(ScanError::MalformedRfc2047 { offset: eoff + i + 2 }); }
        } else {
            let c2 = b64_val(payload[i + 2]).ok_or(ScanError::MalformedRfc2047 { offset: eoff + i + 2 })?;
            emit_byte(dst, pos, ((c1 & 0x0F) << 4) | (c2 >> 2), latin1, ascii, eoff + i + 1)?;
            if payload[i + 3] == b'=' {
                if !last { return Err(ScanError::MalformedRfc2047 { offset: eoff + i + 3 }); }
            } else {
                let c3 = b64_val(payload[i + 3]).ok_or(ScanError::MalformedRfc2047 { offset: eoff + i + 3 })?;
                emit_byte(dst, pos, ((c2 & 0x03) << 6) | c3, latin1, ascii, eoff + i + 2)?;
            }
        }
        i += 4;
    }
    Ok(())
}

struct ParsedWord<'a> { charset: &'a [u8], encoding: Rfc2047Encoding, payload: &'a [u8], payload_off: usize, total_len: usize }

fn try_parse_word<'a>(input: &'a [u8], start: usize, engine: SimdEngine) -> Result<Option<ParsedWord<'a>>, ScanError> {
    let rem = &input[start..];
    if rem.len() < 8 || &rem[..2] != b"=?" { return Ok(None); }
    let after = &rem[2..];
    let Some(q1) = simd::find_byte(after, b'?', engine) else { return Ok(None); };
    let raw_cs = &after[..q1];
    let charset = match simd::find_byte_swar(raw_cs, b'*') {
        Some(st) if st + 1 < raw_cs.len() => &raw_cs[..st],
        Some(_) => return Err(ScanError::MalformedRfc2047 { offset: start + 2 }),
        None => raw_cs,
    };
    if !is_valid_charset_token(charset) { return Err(ScanError::MalformedRfc2047 { offset: start + 2 }); }
    let after_cs = &after[q1 + 1..];
    if after_cs.len() < 4 || after_cs[1] != b'?' { return Err(ScanError::MalformedRfc2047 { offset: start + 3 + q1 }); }
    let encoding = match after_cs[0] {
        b'B' | b'b' => Rfc2047Encoding::Base64,
        b'Q' | b'q' => Rfc2047Encoding::QuotedPrintable,
        _ => return Err(ScanError::MalformedRfc2047 { offset: start + 3 + q1 }),
    };
    let (pslice, poff) = (&after_cs[2..], start + 5 + q1);
    let Some(end_rel) = simd::find_delimiter(pslice, b"?=", engine) else { return Err(ScanError::MalformedRfc2047 { offset: poff }); };
    let payload = &pslice[..end_rel];
    if payload.iter().any(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'?')) {
        return Err(ScanError::MalformedRfc2047 { offset: poff });
    }
    Ok(Some(ParsedWord { charset, encoding, payload, payload_off: poff, total_len: 7 + q1 + end_rel }))
}

#[inline]
fn is_only_lwsp(s: &[u8]) -> bool {
    let mut i = 0usize;
    while i < s.len() {
        match s[i] {
            b' ' | b'\t' => i += 1,
            b'\r' if i + 2 < s.len() && s[i + 1] == b'\n' && matches!(s[i + 2], b' ' | b'\t') => i += 3,
            _ => return false,
        }
    }
    true
}

fn push_literal_unfolded<'a>(
    src: &[u8], src_range: (usize, usize), dst: &mut [u8], dst_pos: &mut usize,
    toks: &mut [Rfc2047Token<'a>], tok_cnt: &mut usize,
) -> Result<(), ScanError> {
    let d0 = *dst_pos;
    let mut i = 0usize;
    while i < src.len() {
        if i + 2 < src.len() && src[i] == b'\r' && src[i + 1] == b'\n' && matches!(src[i + 2], b' ' | b'\t') { i += 2; continue; }
        push_byte(dst, dst_pos, src[i])?;
        i += 1;
    }
    if *tok_cnt >= toks.len() { return Err(ScanError::OutputBufferTooSmall { capacity: toks.len(), needed: *tok_cnt + 1 }); }
    toks[*tok_cnt] = Rfc2047Token { encoding: Rfc2047Encoding::Literal, charset: b"us-ascii", dst_range: (d0, *dst_pos), src_range };
    *tok_cnt += 1;
    Ok(())
}

pub fn decode_rfc2047_words<'a>(
    input: &'a [u8], limits: &ScanLimits, dst_bytes: &mut [u8], out_tokens: &mut [Rfc2047Token<'a>],
) -> Result<Rfc2047DecodeReport, ScanError> {
    decode_rfc2047_words_with_engine(input, limits, dst_bytes, out_tokens, SimdEngine::Auto)
}

pub fn decode_rfc2047_words_with_engine<'a>(
    input: &'a [u8], limits: &ScanLimits, dst_bytes: &mut [u8], out_tokens: &mut [Rfc2047Token<'a>], engine: SimdEngine,
) -> Result<Rfc2047DecodeReport, ScanError> {
    let (mut pos, mut dst_pos, mut tok_cnt, mut ew_cnt, mut prev_ew) = (0usize, 0usize, 0usize, 0usize, false);
    while pos < input.len() {
        let Some(rel) = simd::find_delimiter(&input[pos..], b"=?", engine) else {
            push_literal_unfolded(&input[pos..], (pos, input.len()), dst_bytes, &mut dst_pos, out_tokens, &mut tok_cnt)?;
            break;
        };
        let ew_start = pos + rel;
        let Some(w) = try_parse_word(input, ew_start, engine)? else {
            push_literal_unfolded(&input[pos..ew_start + 2], (pos, ew_start + 2), dst_bytes, &mut dst_pos, out_tokens, &mut tok_cnt)?;
            prev_ew = false;
            pos = ew_start + 2;
            continue;
        };
        let between = &input[pos..ew_start];
        if !between.is_empty() && !(prev_ew && is_only_lwsp(between)) {
            push_literal_unfolded(between, (pos, ew_start), dst_bytes, &mut dst_pos, out_tokens, &mut tok_cnt)?;
        }
        ew_cnt += 1;
        if ew_cnt > limits.max_encoded_words { return Err(ScanError::EncodedWordLimitExceeded { limit: limits.max_encoded_words }); }
        let d0 = dst_pos;
        let (latin1, ascii) = (is_latin1(w.charset), w.charset.eq_ignore_ascii_case(b"us-ascii") || w.charset.eq_ignore_ascii_case(b"ascii"));
        match w.encoding {
            Rfc2047Encoding::QuotedPrintable => decode_q(w.payload, dst_bytes, &mut dst_pos, latin1, ascii, w.payload_off)?,
            Rfc2047Encoding::Base64 => decode_b(w.payload, dst_bytes, &mut dst_pos, latin1, ascii, w.payload_off)?,
            Rfc2047Encoding::Literal => unreachable!(),
        }
        if tok_cnt >= out_tokens.len() { return Err(ScanError::OutputBufferTooSmall { capacity: out_tokens.len(), needed: tok_cnt + 1 }); }
        out_tokens[tok_cnt] = Rfc2047Token { encoding: w.encoding, charset: w.charset, dst_range: (d0, dst_pos), src_range: (ew_start, ew_start + w.total_len) };
        tok_cnt += 1;
        prev_ew = true;
        pos = ew_start + w.total_len;
    }
    let utf8_valid = validate_utf8_slice(&dst_bytes[..dst_pos], engine).is_ok();
    Ok(Rfc2047DecodeReport { bytes_written: dst_pos, token_count: tok_cnt, encoded_word_count: ew_cnt, utf8_valid })
}
