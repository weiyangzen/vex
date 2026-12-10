//! Compile-time schema-specialized zero-copy JSON parser/serializer, compact binary
//! codec (`VUROB`), and SIMD-accelerated HTTP/1.1 framing backed by `vuro_runtime_mem::Arena`.

use std::mem::{align_of, size_of};
use std::slice;

use vuro_io_runtime::tcp::{HttpRequestRef, HttpResponseRef, ParseStatus};
use vuro_runtime_mem::Arena;

use crate::simd_scan::{
    count_byte_simd, find_crlfcrlf, parse_i64_fast, parse_u64_fast, write_i64_fast, write_u64_fast,
};
use crate::{CodecError, Fnv1a64};

pub const REGION_LABELS: [&[u8; 2]; 8] = [b"r0", b"r1", b"r2", b"r3", b"r4", b"r5", b"r6", b"r7"];

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SchemaRecord {
    pub id: u64,
    pub user_id: u32,
    pub amount_cents: i32,
    pub region_idx: u8,
    pub active: bool,
    pub tier: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RegionAgg {
    pub region_idx: u8,
    pub count: i32,
    pub sum_cents: i64,
    pub max_cents: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchSummary { pub matched: i32, pub agg: [RegionAgg; 8] }

impl Default for BatchSummary {
    fn default() -> Self {
        Self { matched: 0, agg: core::array::from_fn(|k| RegionAgg { region_idx: k as u8, count: 0, sum_cents: 0, max_cents: 0 }) }
    }
}

#[inline(always)]
fn skip_ws(b: &[u8], mut p: usize) -> usize {
    while p < b.len() && matches!(b[p], b' ' | b'\t' | b'\n' | b'\r') { p += 1; }
    p
}

#[inline(always)] unsafe fn rd64(ptr: *const u8) -> u64 { (ptr as *const u64).read_unaligned() }
#[inline(always)] unsafe fn rd32(ptr: *const u8) -> u32 { (ptr as *const u32).read_unaligned() }
#[inline(always)] unsafe fn rd16(ptr: *const u8) -> u16 { (ptr as *const u16).read_unaligned() }

#[inline(always)]
fn parse_u64_inline(b: &[u8], mut p: usize) -> Option<(u64, usize)> {
    let (n, ptr) = (b.len(), b.as_ptr());
    if p >= n { return None; }
    let d0 = unsafe { *ptr.add(p) }.wrapping_sub(b'0');
    if d0 >= 10 { return None; }
    let mut val = d0 as u64;
    p += 1;
    while p < n {
        let d = unsafe { *ptr.add(p) }.wrapping_sub(b'0');
        if d >= 10 { break; }
        val = val * 10 + d as u64;
        p += 1;
    }
    Some((val, p))
}

/// Compile-time schema-specialized fast path for canonical compact `SchemaRecord` JSON;
/// verifies every key byte, delimiter, digit, and bool, falling back to `parse_record_general`
/// on whitespace, reordered keys, or unknown fields.
#[inline(always)]
fn try_parse_record_canonical(b: &[u8], start: usize) -> Option<(SchemaRecord, usize)> {
    let (n, ptr) = (b.len(), b.as_ptr());
    if start + 64 > n { return None; }
    let mut p = start;
    unsafe {
        if rd32(ptr.add(p)) != u32::from_le_bytes(*b"{\"id") || rd16(ptr.add(p + 4)) != u16::from_le_bytes(*b"\":") { return None; }
        let (id, np) = parse_u64_inline(b, p + 6)?; p = np;
        if p + 12 > n || rd64(ptr.add(p)) != u64::from_le_bytes(*b",\"user_i") || rd16(ptr.add(p + 8)) != u16::from_le_bytes(*b"d\"") || *ptr.add(p + 10) != b':' { return None; }
        let (user_id, np) = parse_u64_inline(b, p + 11)?; p = np;
        if p + 14 > n || rd64(ptr.add(p)) != u64::from_le_bytes(*b",\"region") || rd32(ptr.add(p + 8)) != u32::from_le_bytes(*b"\":\"r") { return None; }
        let rdig = *ptr.add(p + 12);
        if !(b'0'..=b'7').contains(&rdig) || *ptr.add(p + 13) != b'"' { return None; }
        let region_idx = rdig - b'0'; p += 14;
        if p + 17 > n || rd64(ptr.add(p)) != u64::from_le_bytes(*b",\"amount") || rd64(ptr.add(p + 8)) != u64::from_le_bytes(*b"_cents\":") { return None; }
        let (amount_u64, np) = parse_u64_inline(b, p + 16)?; p = np;
        if p + 15 > n || rd64(ptr.add(p)) != u64::from_le_bytes(*b",\"active") || rd16(ptr.add(p + 8)) != u16::from_le_bytes(*b"\":") { return None; }
        p += 10;
        let active = if rd32(ptr.add(p)) == u32::from_le_bytes(*b"true") { p += 4; true }
            else if p + 5 <= n && rd32(ptr.add(p)) == u32::from_le_bytes(*b"fals") && *ptr.add(p + 4) == b'e' { p += 5; false }
            else { return None; };
        if p + 10 > n || rd64(ptr.add(p)) != u64::from_le_bytes(*b",\"tier\":") { return None; }
        let (tier_u64, np) = parse_u64_inline(b, p + 8)?; p = np;
        if p >= n || *ptr.add(p) != b'}' { return None; }
        Some((SchemaRecord { id, user_id: user_id as u32, amount_cents: amount_u64 as i32, region_idx, active, tier: tier_u64 as u8, _pad: 0 }, p + 1))
    }
}

fn parse_json_str(b: &[u8], start: usize) -> Result<(&[u8], usize), CodecError> {
    if start >= b.len() || b[start] != b'"' { return Err(CodecError::InvalidJson(start)); }
    let mut p = start + 1;
    while p < b.len() {
        match b[p] {
            b'"' => return Ok((&b[start + 1..p], p + 1)),
            b'\\' => { p += 2; if p > b.len() { return Err(CodecError::InvalidJson(start)); } }
            0..=0x1f => return Err(CodecError::InvalidJson(p)),
            _ => p += 1,
        }
    }
    Err(CodecError::InvalidJson(start))
}

fn skip_json_value(b: &[u8], start: usize) -> Result<usize, CodecError> {
    let p = skip_ws(b, start);
    if p >= b.len() { return Err(CodecError::InvalidJson(p)); }
    match b[p] {
        b'"' => Ok(parse_json_str(b, p)?.1),
        b'{' => {
            let mut cur = skip_ws(b, p + 1);
            if cur < b.len() && b[cur] == b'}' { return Ok(cur + 1); }
            loop {
                cur = skip_ws(b, parse_json_str(b, cur)?.1);
                if cur >= b.len() || b[cur] != b':' { return Err(CodecError::InvalidJson(cur)); }
                cur = skip_ws(b, skip_json_value(b, cur + 1)?);
                if cur >= b.len() { return Err(CodecError::InvalidJson(cur)); }
                if b[cur] == b',' { cur = skip_ws(b, cur + 1); }
                else if b[cur] == b'}' { return Ok(cur + 1); }
                else { return Err(CodecError::InvalidJson(cur)); }
            }
        }
        b'[' => {
            let mut cur = skip_ws(b, p + 1);
            if cur < b.len() && b[cur] == b']' { return Ok(cur + 1); }
            loop {
                cur = skip_ws(b, skip_json_value(b, cur)?);
                if cur >= b.len() { return Err(CodecError::InvalidJson(cur)); }
                if b[cur] == b',' { cur = skip_ws(b, cur + 1); }
                else if b[cur] == b']' { return Ok(cur + 1); }
                else { return Err(CodecError::InvalidJson(cur)); }
            }
        }
        b't' if b.get(p..p + 4) == Some(b"true") => Ok(p + 4),
        b'f' if b.get(p..p + 5) == Some(b"false") => Ok(p + 5),
        b'n' if b.get(p..p + 4) == Some(b"null") => Ok(p + 4),
        b'-' | b'0'..=b'9' => {
            let mut cur = p + 1;
            while cur < b.len() && matches!(b[cur], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') { cur += 1; }
            Ok(cur)
        }
        _ => Err(CodecError::InvalidJson(p)),
    }
}

fn parse_record_general(b: &[u8], start: usize) -> Result<(SchemaRecord, usize), CodecError> {
    let mut p = skip_ws(b, start);
    if p >= b.len() || b[p] != b'{' { return Err(CodecError::InvalidJson(p)); }
    p = skip_ws(b, p + 1);
    let mut rec = SchemaRecord::default();
    if p < b.len() && b[p] == b'}' { return Ok((rec, p + 1)); }
    loop {
        let (key, np) = parse_json_str(b, p)?;
        p = skip_ws(b, np);
        if p >= b.len() || b[p] != b':' { return Err(CodecError::InvalidJson(p)); }
        p = skip_ws(b, p + 1);
        match key {
            b"id" => { let (v, n) = parse_u64_fast(&b[p..]).ok_or(CodecError::InvalidJson(p))?; rec.id = v; p += n; }
            b"user_id" => { let (v, n) = parse_u64_fast(&b[p..]).ok_or(CodecError::InvalidJson(p))?; rec.user_id = v as u32; p += n; }
            b"region" => {
                let (s, ns) = parse_json_str(b, p)?;
                if s.len() != 2 || s[0] != b'r' || !(b'0'..=b'7').contains(&s[1]) { return Err(CodecError::InvalidJson(p)); }
                rec.region_idx = s[1] - b'0'; p = ns;
            }
            b"amount_cents" => { let (v, n) = parse_i64_fast(&b[p..]).ok_or(CodecError::InvalidJson(p))?; rec.amount_cents = v as i32; p += n; }
            b"active" => {
                if b.get(p..p + 4) == Some(b"true") { rec.active = true; p += 4; }
                else if b.get(p..p + 5) == Some(b"false") { rec.active = false; p += 5; }
                else { return Err(CodecError::InvalidJson(p)); }
            }
            b"tier" => { let (v, n) = parse_u64_fast(&b[p..]).ok_or(CodecError::InvalidJson(p))?; rec.tier = v as u8; p += n; }
            _ => p = skip_json_value(b, p)?,
        }
        p = skip_ws(b, p);
        if p >= b.len() { return Err(CodecError::InvalidJson(p)); }
        if b[p] == b',' { p = skip_ws(b, p + 1); }
        else if b[p] == b'}' { return Ok((rec, p + 1)); }
        else { return Err(CodecError::InvalidJson(p)); }
    }
}

/// Parses a UTF-8 JSON array of [`SchemaRecord`] directly into `arena` (zero heap allocations, no DOM).
pub fn parse_records_json_into_arena<'a>(input: &[u8], arena: &'a mut Arena) -> Result<&'a [SchemaRecord], CodecError> {
    let mut p = skip_ws(input, 0);
    if p >= input.len() || input[p] != b'[' { return Err(CodecError::InvalidJson(p)); }
    p = skip_ws(input, p + 1);
    if p < input.len() && input[p] == b']' {
        let tail = skip_ws(input, p + 1);
        return if tail == input.len() { Ok(&[]) } else { Err(CodecError::InvalidJson(tail)) };
    }
    let cap = count_byte_simd(input, b'{').max(1);
    let ptr = arena.alloc_layout(cap * size_of::<SchemaRecord>(), align_of::<SchemaRecord>())
        .map_err(|_| CodecError::BufferTooSmall)?.as_ptr() as *mut SchemaRecord;
    let out = unsafe { slice::from_raw_parts_mut(ptr, cap) };
    let mut count = 0usize;
    loop {
        let (rec, np) = try_parse_record_canonical(input, p).map(Ok).unwrap_or_else(|| parse_record_general(input, p))?;
        if count >= out.len() { return Err(CodecError::InvalidJson(p)); }
        out[count] = rec; count += 1; p = np;
        if p < input.len() && input[p] == b',' {
            p += 1;
            if p < input.len() && input[p] != b'{' { p = skip_ws(input, p); }
            continue;
        }
        p = skip_ws(input, p);
        if p < input.len() && input[p] == b',' { p = skip_ws(input, p + 1); continue; }
        if p < input.len() && input[p] == b']' {
            p = skip_ws(input, p + 1);
            return if p == input.len() { Ok(&out[..count]) } else { Err(CodecError::InvalidJson(p)) };
        }
        return Err(CodecError::InvalidJson(p));
    }
}

#[inline]
pub fn aggregate_records(records: &[SchemaRecord]) -> BatchSummary {
    let (mut summary, mut matched) = (BatchSummary::default(), 0i32);
    for r in records {
        if r.active && r.amount_cents >= 1000 {
            let slot = &mut summary.agg[(r.region_idx & 7) as usize];
            slot.count += 1;
            slot.sum_cents += r.amount_cents as i64;
            if r.amount_cents > slot.max_cents { slot.max_cents = r.amount_cents; }
            matched += 1;
        }
    }
    summary.matched = matched;
    summary
}

#[inline]
pub fn parse_and_aggregate_records_json(input: &[u8], arena: &mut Arena) -> Result<BatchSummary, CodecError> {
    Ok(aggregate_records(parse_records_json_into_arena(input, arena)?))
}

#[inline(always)]
fn push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) -> Result<(), CodecError> {
    let end = *pos + src.len();
    if end > out.len() { return Err(CodecError::BufferTooSmall); }
    out[*pos..end].copy_from_slice(src);
    *pos = end;
    Ok(())
}

pub fn encode_batch_summary_json(summary: &BatchSummary, out: &mut [u8]) -> Result<usize, CodecError> {
    let mut pos = 0usize;
    push_bytes(out, &mut pos, br#"{"matched":"#)?;
    pos += write_i64_fast(summary.matched as i64, &mut out[pos..])?;
    push_bytes(out, &mut pos, br#","agg":["#)?;
    for k in 0..8usize {
        if k > 0 { push_bytes(out, &mut pos, b",")?; }
        let a = &summary.agg[k];
        push_bytes(out, &mut pos, br#"{"region":""#)?;
        push_bytes(out, &mut pos, REGION_LABELS[k])?;
        push_bytes(out, &mut pos, br#"","count":"#)?;
        pos += write_i64_fast(a.count as i64, &mut out[pos..])?;
        push_bytes(out, &mut pos, br#","sum_cents":"#)?;
        pos += write_i64_fast(a.sum_cents, &mut out[pos..])?;
        push_bytes(out, &mut pos, br#","max_cents":"#)?;
        pos += write_i64_fast(a.max_cents as i64, &mut out[pos..])?;
        push_bytes(out, &mut pos, b"}")?;
    }
    push_bytes(out, &mut pos, b"]}")?;
    Ok(pos)
}

pub fn parse_batch_summary_json(input: &[u8]) -> Result<BatchSummary, CodecError> {
    let mut summary = BatchSummary::default();
    let mut p = skip_ws(input, 0);
    if p >= input.len() || input[p] != b'{' { return Err(CodecError::InvalidJson(p)); }
    p = skip_ws(input, p + 1);
    loop {
        let (key, np) = parse_json_str(input, p)?;
        p = skip_ws(input, np);
        if p >= input.len() || input[p] != b':' { return Err(CodecError::InvalidJson(p)); }
        p = skip_ws(input, p + 1);
        match key {
            b"matched" => { let (v, n) = parse_i64_fast(&input[p..]).ok_or(CodecError::InvalidJson(p))?; summary.matched = v as i32; p += n; }
            b"agg" => {
                if p >= input.len() || input[p] != b'[' { return Err(CodecError::InvalidJson(p)); }
                p = skip_ws(input, p + 1);
                let mut idx = 0usize;
                while p < input.len() && input[p] != b']' {
                    if input[p] != b'{' { return Err(CodecError::InvalidJson(p)); }
                    p = skip_ws(input, p + 1);
                    let mut item = RegionAgg::default();
                    while p < input.len() && input[p] != b'}' {
                        let (fk, nf) = parse_json_str(input, p)?;
                        p = skip_ws(input, nf);
                        if p >= input.len() || input[p] != b':' { return Err(CodecError::InvalidJson(p)); }
                        p = skip_ws(input, p + 1);
                        match fk {
                            b"region" => {
                                let (s, ns) = parse_json_str(input, p)?;
                                if s.len() != 2 || s[0] != b'r' || !(b'0'..=b'7').contains(&s[1]) { return Err(CodecError::InvalidJson(p)); }
                                item.region_idx = s[1] - b'0'; p = ns;
                            }
                            b"count" => { let (v, n) = parse_i64_fast(&input[p..]).ok_or(CodecError::InvalidJson(p))?; item.count = v as i32; p += n; }
                            b"sum_cents" => { let (v, n) = parse_i64_fast(&input[p..]).ok_or(CodecError::InvalidJson(p))?; item.sum_cents = v; p += n; }
                            b"max_cents" => { let (v, n) = parse_i64_fast(&input[p..]).ok_or(CodecError::InvalidJson(p))?; item.max_cents = v as i32; p += n; }
                            _ => p = skip_json_value(input, p)?,
                        }
                        p = skip_ws(input, p);
                        if p < input.len() && input[p] == b',' { p = skip_ws(input, p + 1); }
                    }
                    if p >= input.len() || input[p] != b'}' { return Err(CodecError::InvalidJson(p)); }
                    p = skip_ws(input, p + 1);
                    if idx < 8 { summary.agg[idx] = item; }
                    idx += 1;
                    if p < input.len() && input[p] == b',' { p = skip_ws(input, p + 1); }
                }
                if p >= input.len() || input[p] != b']' { return Err(CodecError::InvalidJson(p)); }
                p += 1;
            }
            _ => p = skip_json_value(input, p)?,
        }
        p = skip_ws(input, p);
        if p < input.len() && input[p] == b',' { p = skip_ws(input, p + 1); }
        else if p < input.len() && input[p] == b'}' { return Ok(summary); }
        else { return Err(CodecError::InvalidJson(p)); }
    }
}

pub fn encode_records_json(records: &[SchemaRecord], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(records.len() * 96 + 2);
    out.push(b'[');
    let mut num = [0u8; 24];
    for (i, r) in records.iter().enumerate() {
        if i > 0 { out.push(b','); }
        out.extend_from_slice(br#"{"id":"#);
        let n = write_u64_fast(r.id, &mut num).unwrap(); out.extend_from_slice(&num[..n]);
        out.extend_from_slice(br#","user_id":"#);
        let n = write_u64_fast(r.user_id as u64, &mut num).unwrap(); out.extend_from_slice(&num[..n]);
        out.extend_from_slice(br#","region":""#);
        out.extend_from_slice(REGION_LABELS[(r.region_idx & 7) as usize]);
        out.extend_from_slice(br#"","amount_cents":"#);
        let n = write_i64_fast(r.amount_cents as i64, &mut num).unwrap(); out.extend_from_slice(&num[..n]);
        out.extend_from_slice(if r.active { br#","active":true,"tier":"# } else { br#","active":false,"tier":"# });
        let n = write_u64_fast(r.tier as u64, &mut num).unwrap(); out.extend_from_slice(&num[..n]);
        out.push(b'}');
    }
    out.push(b']');
}

// ---------------------------------------------------------------------------
// Compact VURO Binary Codec (`VUROB` framed zero-copy Arena decode)
// ---------------------------------------------------------------------------

const BIN_MAGIC: [u8; 4] = *b"VURB";
const BIN_HDR: usize = 16;
const BIN_REC: usize = 20;

pub fn encode_records_binary(records: &[SchemaRecord], out: &mut [u8]) -> Result<usize, CodecError> {
    let total = BIN_HDR.checked_add(records.len().checked_mul(BIN_REC).ok_or(CodecError::BufferTooSmall)?).ok_or(CodecError::BufferTooSmall)?;
    if out.len() < total { return Err(CodecError::BufferTooSmall); }
    let mut off = BIN_HDR;
    for r in records {
        out[off..off + 8].copy_from_slice(&r.id.to_le_bytes());
        out[off + 8..off + 12].copy_from_slice(&r.user_id.to_le_bytes());
        out[off + 12..off + 16].copy_from_slice(&r.amount_cents.to_le_bytes());
        out[off + 16] = r.region_idx; out[off + 17] = r.active as u8; out[off + 18] = r.tier; out[off + 19] = 0;
        off += BIN_REC;
    }
    let mut h = Fnv1a64::new(); h.update_bytes(&out[BIN_HDR..total]);
    let tag32 = (h.finish() ^ (h.finish() >> 32)) as u32;
    out[0..4].copy_from_slice(&BIN_MAGIC);
    out[4..6].copy_from_slice(&1u16.to_le_bytes());
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..12].copy_from_slice(&(records.len() as u32).to_le_bytes());
    out[12..16].copy_from_slice(&tag32.to_le_bytes());
    Ok(total)
}

pub fn decode_records_binary_into_arena<'a>(bytes: &[u8], arena: &'a mut Arena) -> Result<&'a [SchemaRecord], CodecError> {
    if bytes.len() < BIN_HDR || bytes[0..4] != BIN_MAGIC || u16::from_le_bytes([bytes[4], bytes[5]]) != 1 {
        return Err(CodecError::InvalidBinaryFrame);
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let exp_tag = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let total = BIN_HDR.checked_add(count.checked_mul(BIN_REC).ok_or(CodecError::InvalidBinaryFrame)?).ok_or(CodecError::InvalidBinaryFrame)?;
    if bytes.len() < total { return Err(CodecError::InvalidBinaryFrame); }
    let mut h = Fnv1a64::new(); h.update_bytes(&bytes[BIN_HDR..total]);
    if ((h.finish() ^ (h.finish() >> 32)) as u32) != exp_tag { return Err(CodecError::InvalidBinaryFrame); }
    if count == 0 { return Ok(&[]); }
    let ptr = arena.alloc_layout(count * size_of::<SchemaRecord>(), align_of::<SchemaRecord>())
        .map_err(|_| CodecError::BufferTooSmall)?.as_ptr() as *mut SchemaRecord;
    let out = unsafe { slice::from_raw_parts_mut(ptr, count) };
    let mut off = BIN_HDR;
    for slot in out.iter_mut() {
        let (ridx, act) = (bytes[off + 16], bytes[off + 17]);
        if ridx >= 8 || act > 1 { return Err(CodecError::InvalidBinaryFrame); }
        *slot = SchemaRecord {
            id: u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()),
            user_id: u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap()),
            amount_cents: i32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap()),
            region_idx: ridx, active: act != 0, tier: bytes[off + 18], _pad: 0,
        };
        off += BIN_REC;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// SIMD-Accelerated Zero-Copy HTTP/1.1 Request/Response Codecs
// ---------------------------------------------------------------------------

#[inline] fn eq_ci(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y)) }
#[inline] fn trim_ows(mut s: &[u8]) -> &[u8] {
    while matches!(s.first(), Some(b' ' | b'\t')) { s = &s[1..]; }
    while matches!(s.last(), Some(b' ' | b'\t')) { s = &s[..s.len() - 1]; }
    s
}

fn parse_headers_fast(head: &[u8], mut cur: usize, default_ka: bool) -> Option<(usize, bool)> {
    let (mut cl, mut ka) = (0usize, default_ka);
    while cur < head.len() {
        let rem = &head[cur..];
        let ll = rem.windows(2).position(|w| w == b"\r\n").unwrap_or(rem.len());
        let line = &rem[..ll];
        if let Some(col) = line.iter().position(|&b| b == b':') {
            let (name, val) = (trim_ows(&line[..col]), trim_ows(&line[col + 1..]));
            if name.len() == 14 && eq_ci(name, b"content-length") {
                let (v, n) = parse_u64_fast(val)?;
                if n != val.len() { return None; }
                cl = v as usize;
            } else if name.len() == 10 && eq_ci(name, b"connection") {
                if eq_ci(val, b"close") { ka = false; } else if eq_ci(val, b"keep-alive") { ka = true; }
            }
        }
        cur = (cur + ll + 2).min(head.len());
    }
    Some((cl, ka))
}

pub fn parse_http1_request_fast(buf: &[u8]) -> ParseStatus<HttpRequestRef<'_>> {
    let Some(hdr_end) = find_crlfcrlf(buf) else {
        return if buf.len() > 16 * 1024 { ParseStatus::Malformed } else { ParseStatus::Incomplete };
    };
    let (head, body_start) = (&buf[..hdr_end], hdr_end + 4);
    let le = head.windows(2).position(|w| w == b"\r\n").unwrap_or(head.len());
    let rl = &head[..le];
    let Some(sp1) = rl.iter().position(|&b| b == b' ') else { return ParseStatus::Malformed; };
    let rest = &rl[sp1 + 1..];
    let Some(sp2) = rest.iter().position(|&b| b == b' ') else { return ParseStatus::Malformed; };
    let (method, path, ver) = (&rl[..sp1], &rest[..sp2], &rest[sp2 + 1..]);
    if method.is_empty() || path.is_empty() || ver.len() != 8 || !ver.starts_with(b"HTTP/1.") { return ParseStatus::Malformed; }
    let Some((cl, keep_alive)) = parse_headers_fast(head, (le + 2).min(head.len()), ver[7] == b'1') else { return ParseStatus::Malformed; };
    let Some(total) = body_start.checked_add(cl) else { return ParseStatus::Malformed; };
    if buf.len() < total { return ParseStatus::Incomplete; }
    ParseStatus::Complete(HttpRequestRef { method, path, body: &buf[body_start..total], keep_alive, consumed: total })
}

pub fn parse_http1_response_fast(buf: &[u8]) -> ParseStatus<HttpResponseRef<'_>> {
    let Some(hdr_end) = find_crlfcrlf(buf) else {
        return if buf.len() > 16 * 1024 { ParseStatus::Malformed } else { ParseStatus::Incomplete };
    };
    let (head, body_start) = (&buf[..hdr_end], hdr_end + 4);
    let le = head.windows(2).position(|w| w == b"\r\n").unwrap_or(head.len());
    let st = &head[..le];
    if st.len() < 12 || !st.starts_with(b"HTTP/1.") { return ParseStatus::Malformed; }
    let Some((code, 3)) = parse_u64_fast(&st[9..12]) else { return ParseStatus::Malformed; };
    let Some((cl, keep_alive)) = parse_headers_fast(head, (le + 2).min(head.len()), st[7] == b'1') else { return ParseStatus::Malformed; };
    let Some(total) = body_start.checked_add(cl) else { return ParseStatus::Malformed; };
    if buf.len() < total { return ParseStatus::Incomplete; }
    ParseStatus::Complete(HttpResponseRef { status_code: code as u16, body: &buf[body_start..total], keep_alive, consumed: total })
}

#[inline]
pub fn write_http1_post_header(out: &mut [u8], port: u16, body_len: usize) -> Result<usize, CodecError> {
    let mut pos = 0usize;
    push_bytes(out, &mut pos, b"POST /ingest HTTP/1.1\r\nHost: 127.0.0.1:")?;
    pos += write_u64_fast(port as u64, &mut out[pos..])?;
    push_bytes(out, &mut pos, b"\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: ")?;
    pos += write_u64_fast(body_len as u64, &mut out[pos..])?;
    push_bytes(out, &mut pos, b"\r\n\r\n")?;
    Ok(pos)
}

#[inline]
pub fn write_http1_json_response(out: &mut [u8], body: &[u8], keep_alive: bool) -> Result<usize, CodecError> {
    let mut pos = 0usize;
    push_bytes(out, &mut pos, b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ")?;
    pos += write_u64_fast(body.len() as u64, &mut out[pos..])?;
    push_bytes(out, &mut pos, if keep_alive { b"\r\nConnection: keep-alive\r\n\r\n" } else { b"\r\nConnection: close\r\n\r\n" })?;
    push_bytes(out, &mut pos, body)?;
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SplitMix32;

    fn sample_records(n: usize) -> Vec<SchemaRecord> {
        let mut rng = SplitMix32::new(1337);
        (0..n).map(|id| {
            let (r1, r2) = (rng.next_u32(), rng.next_u32());
            SchemaRecord { id: id as u64, user_id: r1 & 0x3ffff, region_idx: (r1 >> 29) as u8, amount_cents: ((r2 % 25000) + 100) as i32, active: (r2 & 3) != 0, tier: (r2 & 7) as u8, _pad: 0 }
        }).collect()
    }

    #[test]
    fn schema_json_fast_and_general_paths_roundtrip_zero_dom() {
        let recs = sample_records(200);
        let mut json = Vec::new();
        encode_records_json(&recs, &mut json);
        let mut arena = Arena::with_capacity(64 * 1024);
        assert_eq!(parse_records_json_into_arena(&json, &mut arena).unwrap(), recs.as_slice());
        assert_eq!(arena.slab_count(), 1);
        let messy = br#"[
            { "tier": 5, "extra": {"nested": [1, "x\"y", null, false]}, "active": true, "amount_cents": 4200, "region": "r3", "user_id": 99, "id": 7 },
            { "id": 8, "region": "r0", "amount_cents": 500, "active": true, "user_id": 12, "tier": 1 }
        ]"#;
        arena.reset();
        let pm = parse_records_json_into_arena(messy, &mut arena).unwrap();
        let sum = aggregate_records(pm);
        assert_eq!((sum.matched, sum.agg[3].count, sum.agg[3].sum_cents), (1, 1, 4200));
        let mut enc = [0u8; 1024];
        let n = encode_batch_summary_json(&sum, &mut enc).unwrap();
        assert_eq!(parse_batch_summary_json(&enc[..n]).unwrap(), sum);
    }

    #[test]
    fn binary_codec_roundtrip_and_corruption_detection() {
        let recs = sample_records(128);
        let mut buf = vec![0u8; 16 + recs.len() * 20];
        let n = encode_records_binary(&recs, &mut buf).unwrap();
        let mut arena = Arena::with_capacity(16 * 1024);
        assert_eq!(decode_records_binary_into_arena(&buf[..n], &mut arena).unwrap(), recs.as_slice());
        buf[24] ^= 0x01;
        arena.reset();
        assert_eq!(decode_records_binary_into_arena(&buf[..n], &mut arena), Err(CodecError::InvalidBinaryFrame));
    }

    #[test]
    fn simd_http1_request_and_response_roundtrip() {
        let body = br#"[{"id":0}]"#;
        let mut req = vec![0u8; 256];
        let hn = write_http1_post_header(&mut req, 8080, body.len()).unwrap();
        req[hn..hn + body.len()].copy_from_slice(body);
        let ParseStatus::Complete(pr) = parse_http1_request_fast(&req[..hn + body.len()]) else { panic!("req"); };
        assert_eq!((pr.method, pr.path, pr.body, pr.keep_alive), (b"POST".as_slice(), b"/ingest".as_slice(), body.as_slice(), true));
        let mut resp = [0u8; 256];
        let rn = write_http1_json_response(&mut resp, br#"{"matched":1}"#, true).unwrap();
        let ParseStatus::Complete(ps) = parse_http1_response_fast(&resp[..rn]) else { panic!("resp"); };
        assert_eq!((ps.status_code, ps.body, ps.keep_alive), (200, br#"{"matched":1}"#.as_slice(), true));
    }
}
