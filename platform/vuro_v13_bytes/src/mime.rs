//! Zero-copy vectorized RFC 2046 MIME boundary scanner with iterative zero-heap
//! nested `multipart/*` traversal and zip-bomb nesting / part-count DoS caps.

use crate::cursor::{ScanError, ScanLimits};
use crate::headers::{scan_rfc5322_headers_with_engine, validate_rfc5322_headers, HeaderField};
use crate::simd::{self, fnv1a64_bytes, SimdEngine};

const MAX_STACK_FRAMES: usize = 32;
const MAX_RFC2046_BOUNDARY: usize = 70;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MimePartSpan<'a> {
    pub depth: u16,
    pub part_offset: usize,
    pub raw_part: &'a [u8],
    pub headers_raw: &'a [u8],
    pub body: &'a [u8],
    pub header_count: usize,
    pub is_multipart_container: bool,
}

impl<'a> MimePartSpan<'a> {
    pub const EMPTY: Self = Self {
        depth: 0, part_offset: 0, raw_part: b"", headers_raw: b"",
        body: b"", header_count: 0, is_multipart_container: false,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MimeScanReport {
    pub part_count: usize,
    pub max_depth_observed: usize,
    pub close_boundaries: usize,
    pub total_part_headers: usize,
    pub total_body_bytes: usize,
    pub structural_digest: u64,
}

pub fn validate_mime_boundary(boundary: &[u8], limits: &ScanLimits) -> Result<(), ScanError> {
    let cap = limits.max_boundary_len.min(MAX_RFC2046_BOUNDARY);
    if boundary.is_empty() { return Err(ScanError::InvalidBoundary { reason: "boundary must be non-empty" }); }
    if boundary.len() > cap { return Err(ScanError::InvalidBoundary { reason: "boundary exceeds RFC 2046 max length" }); }
    if boundary.last() == Some(&b' ') { return Err(ScanError::InvalidBoundary { reason: "boundary must not end with space" }); }
    if boundary.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
        return Err(ScanError::InvalidBoundary { reason: "boundary contains control or non-ASCII byte" });
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum DelimKind { NextPart { after_line: usize }, Close }

#[inline]
fn classify_boundary_tail(slice: &[u8], after_bnd: usize, global_base: usize) -> Result<Option<DelimKind>, ScanError> {
    let rem = &slice[after_bnd..];
    if rem.len() >= 2 && rem[0] == b'-' && rem[1] == b'-' {
        let mut p = after_bnd + 2;
        while p < slice.len() && matches!(slice[p], b' ' | b'\t') { p += 1; }
        if p == slice.len() { return Ok(Some(DelimKind::Close)); }
        if slice[p] == b'\r' {
            if p + 1 < slice.len() && slice[p + 1] == b'\n' { return Ok(Some(DelimKind::Close)); }
            return Err(ScanError::TruncatedCrlf { offset: global_base + p });
        }
        return Ok(None);
    }
    let mut p = after_bnd;
    while p < slice.len() && matches!(slice[p], b' ' | b'\t') { p += 1; }
    if p < slice.len() && slice[p] == b'\r' {
        if p + 1 < slice.len() && slice[p + 1] == b'\n' { return Ok(Some(DelimKind::NextPart { after_line: p + 2 })); }
        return Err(ScanError::TruncatedCrlf { offset: global_base + p });
    }
    if p == slice.len() { return Err(ScanError::TruncatedCrlf { offset: global_base + after_bnd }); }
    Ok(None)
}

fn find_next_valid_boundary(
    slice: &[u8], global_base: usize, boundary: &[u8], search_from: usize, allow_lead: bool, engine: SimdEngine,
) -> Result<Option<(usize, DelimKind)>, ScanError> {
    let mut pos = search_from;
    if allow_lead && pos == 0 && slice.len() >= 2 + boundary.len() && &slice[..2] == b"--" && &slice[2..2 + boundary.len()] == boundary {
        if let Some(kind) = classify_boundary_tail(slice, 2 + boundary.len(), global_base)? { return Ok(Some((0, kind))); }
        pos = 2 + boundary.len();
    }
    let mut needle = [0u8; 4 + MAX_RFC2046_BOUNDARY];
    needle[..4].copy_from_slice(b"\r\n--");
    needle[4..4 + boundary.len()].copy_from_slice(boundary);
    let nslice = &needle[..4 + boundary.len()];

    while pos + nslice.len() <= slice.len() {
        let Some(rel) = simd::find_delimiter(&slice[pos..], nslice, engine) else { return Ok(None); };
        let hit = pos + rel;
        if let Some(kind) = classify_boundary_tail(slice, hit + nslice.len(), global_base)? { return Ok(Some((hit, kind))); }
        pos = hit + 2;
    }
    Ok(None)
}

#[inline]
fn skip_folded_ws(mut s: &[u8]) -> &[u8] {
    loop {
        if matches!(s.first(), Some(b' ' | b'\t')) { s = &s[1..]; continue; }
        if s.len() >= 3 && s[0] == b'\r' && s[1] == b'\n' && matches!(s[2], b' ' | b'\t') { s = &s[3..]; continue; }
        return s;
    }
}

fn extract_nested_multipart_boundary<'a>(headers: &[HeaderField<'a>]) -> Option<&'a [u8]> {
    for h in headers {
        if !h.name_eq_ignore_ascii_case(b"Content-Type") { continue; }
        let v = skip_folded_ws(h.raw_value);
        if v.len() < 10 || !v[..10].eq_ignore_ascii_case(b"multipart/") { continue; }
        let mut rest = &v[10..];
        while let Some(semi) = simd::find_byte_swar(rest, b';') {
            rest = skip_folded_ws(&rest[semi + 1..]);
            if rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"boundary") {
                let after_k = skip_folded_ws(&rest[8..]);
                if after_k.first() == Some(&b'=') {
                    let val = skip_folded_ws(&after_k[1..]);
                    if val.first() == Some(&b'"') {
                        let inner = &val[1..];
                        return simd::find_byte_swar(inner, b'"').map(|e| &inner[..e]);
                    }
                    let end = val.iter().position(|&b| matches!(b, b';' | b' ' | b'\t' | b'\r' | b'\n')).unwrap_or(val.len());
                    if end > 0 { return Some(&val[..end]); }
                }
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
struct MimeFrame<'a> {
    slice: &'a [u8], global_base: usize, boundary_buf: [u8; MAX_RFC2046_BOUNDARY],
    boundary_len: u8, depth: u16, part_start: usize,
}

impl<'a> MimeFrame<'a> {
    const EMPTY: Self = Self { slice: b"", global_base: 0, boundary_buf: [0u8; MAX_RFC2046_BOUNDARY], boundary_len: 0, depth: 0, part_start: 0 };
    #[inline] fn boundary(&self) -> &[u8] { &self.boundary_buf[..self.boundary_len as usize] }
}

pub fn scan_mime_boundaries<'a>(
    input: &'a [u8], boundary: &[u8], limits: &ScanLimits, out_parts: &mut [MimePartSpan<'a>],
) -> Result<MimeScanReport, ScanError> {
    scan_mime_core(input, boundary, limits, Some(out_parts), SimdEngine::Auto)
}

pub fn scan_mime_boundaries_with_engine<'a>(
    input: &'a [u8], boundary: &[u8], limits: &ScanLimits, out_parts: &mut [MimePartSpan<'a>], engine: SimdEngine,
) -> Result<MimeScanReport, ScanError> {
    scan_mime_core(input, boundary, limits, Some(out_parts), engine)
}

pub fn validate_mime_boundaries(
    input: &[u8], boundary: &[u8], limits: &ScanLimits, engine: SimdEngine,
) -> Result<MimeScanReport, ScanError> {
    scan_mime_core(input, boundary, limits, None, engine)
}

fn make_opened_frame<'a>(
    slice: &'a [u8], global_base: usize, boundary: &[u8], depth: u16, limits: &ScanLimits, engine: SimdEngine,
) -> Result<MimeFrame<'a>, ScanError> {
    validate_mime_boundary(boundary, limits)?;
    let Some((_, DelimKind::NextPart { after_line })) = find_next_valid_boundary(slice, global_base, boundary, 0, true, engine)? else {
        return Err(ScanError::MalformedMimeFraming { offset: global_base });
    };
    let mut bbuf = [0u8; MAX_RFC2046_BOUNDARY];
    bbuf[..boundary.len()].copy_from_slice(boundary);
    Ok(MimeFrame { slice, global_base, boundary_buf: bbuf, boundary_len: boundary.len() as u8, depth, part_start: after_line })
}

fn scan_mime_core<'a>(
    input: &'a [u8], boundary: &[u8], limits: &ScanLimits, mut out_parts: Option<&mut [MimePartSpan<'a>]>, engine: SimdEngine,
) -> Result<MimeScanReport, ScanError> {
    let mut stack = [MimeFrame::EMPTY; MAX_STACK_FRAMES];
    stack[0] = make_opened_frame(input, 0, boundary, 0, limits, engine)?;
    let (mut sp, mut part_count, mut max_depth_observed, mut close_boundaries) = (1usize, 0usize, 0usize, 0usize);
    let (mut total_part_headers, mut total_body_bytes, mut digest) = (0usize, 0usize, 0xcbf2_9ce4_8422_2325u64);
    let mut hdr_scratch = [HeaderField::EMPTY; 32];

    while sp > 0 {
        let top = sp - 1;
        let frame = stack[top];
        let bnd = frame.boundary();

        let immediate = if frame.slice.len() >= frame.part_start + 2 + bnd.len()
            && &frame.slice[frame.part_start..frame.part_start + 2] == b"--"
            && &frame.slice[frame.part_start + 2..frame.part_start + 2 + bnd.len()] == bnd
        {
            classify_boundary_tail(frame.slice, frame.part_start + 2 + bnd.len(), frame.global_base)?.map(|k| (frame.part_start, k))
        } else { None };

        let (delim_off, delim_kind) = match immediate {
            Some(pair) => pair,
            None => find_next_valid_boundary(frame.slice, frame.global_base, bnd, frame.part_start, false, engine)?
                .ok_or(ScanError::MalformedMimeFraming { offset: frame.global_base + frame.part_start })?,
        };

        let raw_part = &frame.slice[frame.part_start..delim_off];
        let part_global_off = frame.global_base + frame.part_start;
        part_count += 1;
        if part_count > limits.max_mime_parts {
            return Err(ScanError::MimePartLimitExceeded { limit: limits.max_mime_parts });
        }

        let (hdr_rep, child_bnd) = match scan_rfc5322_headers_with_engine(raw_part, limits, &mut hdr_scratch, engine) {
            Ok(rep) => (rep, extract_nested_multipart_boundary(&hdr_scratch[..rep.header_count])),
            Err(ScanError::OutputBufferTooSmall { .. }) => (validate_rfc5322_headers(raw_part, limits, engine)?, None),
            Err(e) => return Err(e),
        };

        let (headers_raw, body) = (&raw_part[..hdr_rep.body_offset], &raw_part[hdr_rep.body_offset..]);
        let depth_usize = frame.depth as usize;
        max_depth_observed = max_depth_observed.max(depth_usize);
        total_part_headers += hdr_rep.header_count;
        total_body_bytes += body.len();
        digest = (digest ^ (part_global_off as u64)).wrapping_mul(0x0100_0000_01b3);
        digest = (digest ^ hdr_rep.header_checksum).wrapping_mul(0x0100_0000_01b3);
        digest = fnv1a64_bytes(&body.len().to_le_bytes(), digest);

        if let Some(ref mut dst) = out_parts {
            let idx = part_count - 1;
            if idx >= dst.len() { return Err(ScanError::OutputBufferTooSmall { capacity: dst.len(), needed: part_count }); }
            dst[idx] = MimePartSpan {
                depth: frame.depth, part_offset: part_global_off, raw_part, headers_raw, body,
                header_count: hdr_rep.header_count, is_multipart_container: child_bnd.is_some(),
            };
        }

        match delim_kind {
            DelimKind::NextPart { after_line } => stack[top].part_start = after_line,
            DelimKind::Close => { close_boundaries += 1; sp -= 1; }
        }

        if let Some(nested_bnd) = child_bnd {
            let next_depth = depth_usize + 1;
            if next_depth > limits.max_mime_nesting || sp >= MAX_STACK_FRAMES {
                return Err(ScanError::MimeNestingExceeded { limit: limits.max_mime_nesting, observed: next_depth });
            }
            stack[sp] = make_opened_frame(body, part_global_off + hdr_rep.body_offset, nested_bnd, next_depth as u16, limits, engine)?;
            sp += 1;
        }
    }

    Ok(MimeScanReport { part_count, max_depth_observed, close_boundaries, total_part_headers, total_body_bytes, structural_digest: digest })
}
