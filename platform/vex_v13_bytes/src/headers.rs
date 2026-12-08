//! Zero-copy, zero-allocation RFC 5322 header scanner with folding & smuggling hardening.

use crate::cursor::{ByteCursor, HeaderErrorKind, ScanError, ScanLimits};
use crate::simd::{self, fnv1a64_ascii_ci, SimdEngine};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderField<'a> {
    pub name: &'a [u8],
    pub raw_value: &'a [u8],
    pub line_span: (usize, usize),
    pub fold_count: u16,
    pub name_hash_ci: u64,
}

impl<'a> HeaderField<'a> {
    pub const EMPTY: Self = Self { name: b"", raw_value: b"", line_span: (0, 0), fold_count: 0, name_hash_ci: 0 };

    #[inline]
    pub fn name_eq_ignore_ascii_case(&self, expected: &[u8]) -> bool { self.name.eq_ignore_ascii_case(expected) }

    pub fn unfold_into(&self, dst: &mut [u8]) -> Result<usize, ScanError> {
        if self.fold_count == 0 {
            if dst.len() < self.raw_value.len() {
                return Err(ScanError::OutputBufferTooSmall { capacity: dst.len(), needed: self.raw_value.len() });
            }
            dst[..self.raw_value.len()].copy_from_slice(self.raw_value);
            return Ok(self.raw_value.len());
        }
        let (src, mut r, mut w) = (self.raw_value, 0usize, 0usize);
        while r < src.len() {
            if r + 2 < src.len() && src[r] == b'\r' && src[r + 1] == b'\n' && matches!(src[r + 2], b' ' | b'\t') {
                r += 2;
                continue;
            }
            if w >= dst.len() {
                return Err(ScanError::OutputBufferTooSmall { capacity: dst.len(), needed: w + (src.len() - r) });
            }
            dst[w] = src[r];
            w += 1;
            r += 1;
        }
        Ok(w)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderScanReport {
    pub header_count: usize,
    pub body_offset: usize,
    pub total_folds: usize,
    pub header_checksum: u64,
}

#[inline]
fn is_valid_ftext(b: u8) -> bool { (33..=126).contains(&b) && b != b':' }

#[inline]
fn validate_physical_line(line: &[u8], off: usize, limits: &ScanLimits, engine: SimdEngine) -> Result<(), ScanError> {
    if line.len() > limits.max_line_len {
        return Err(ScanError::LineTooLong { offset: off, limit: limits.max_line_len, observed: line.len() });
    }
    if let Some(rel) = simd::find_byte2(line, b'\r', b'\n', engine) {
        return if line[rel] == b'\r' {
            Err(ScanError::BareCrInStream { offset: off + rel })
        } else {
            Err(ScanError::BareLfInHeader { offset: off + rel })
        };
    }
    if let Some(rel) = simd::find_byte(line, 0x00, engine) {
        return Err(ScanError::MalformedHeader { offset: off + rel, kind: HeaderErrorKind::InvalidControlByte(0x00) });
    }
    Ok(())
}

#[inline]
fn trim_ascii_lwsp(mut s: &[u8]) -> &[u8] {
    while matches!(s.first(), Some(b' ' | b'\t')) { s = &s[1..]; }
    while matches!(s.last(), Some(b' ' | b'\t')) { s = &s[..s.len() - 1]; }
    s
}

pub fn scan_rfc5322_headers<'a>(
    input: &'a [u8], limits: &ScanLimits, out: &mut [HeaderField<'a>],
) -> Result<HeaderScanReport, ScanError> {
    scan_headers_core(input, limits, Some(out), SimdEngine::Auto)
}

pub fn scan_rfc5322_headers_with_engine<'a>(
    input: &'a [u8], limits: &ScanLimits, out: &mut [HeaderField<'a>], engine: SimdEngine,
) -> Result<HeaderScanReport, ScanError> {
    scan_headers_core(input, limits, Some(out), engine)
}

pub fn validate_rfc5322_headers(
    input: &[u8], limits: &ScanLimits, engine: SimdEngine,
) -> Result<HeaderScanReport, ScanError> {
    scan_headers_core(input, limits, None, engine)
}

fn scan_headers_core<'a>(
    input: &'a [u8], limits: &ScanLimits, mut out: Option<&mut [HeaderField<'a>]>, engine: SimdEngine,
) -> Result<HeaderScanReport, ScanError> {
    let mut cursor = ByteCursor::with_engine(input, engine);
    let (mut header_count, mut total_folds, mut checksum) = (0usize, 0usize, 0xcbf2_9ce4_8422_2325u64);

    loop {
        let line_start = cursor.position();
        let Some(first_line) = cursor.take_crlf_line() else {
            if let Some(lf_rel) = cursor.find_byte(b'\n') {
                return Err(ScanError::BareLfInHeader { offset: line_start + lf_rel });
            }
            return Err(ScanError::TruncatedCrlf { offset: line_start });
        };
        if cursor.position() > limits.max_header_bytes {
            return Err(ScanError::HeaderBlockTooLarge { limit: limits.max_header_bytes, observed: cursor.position() });
        }
        if first_line.is_empty() {
            return Ok(HeaderScanReport { header_count, body_offset: cursor.position(), total_folds, header_checksum: checksum });
        }

        validate_physical_line(first_line, line_start, limits, engine)?;
        if matches!(first_line[0], b' ' | b'\t') {
            return Err(ScanError::MalformedHeader { offset: line_start, kind: HeaderErrorKind::OrphanContinuationFold });
        }
        let Some(colon_rel) = simd::find_byte(first_line, b':', engine) else {
            return Err(ScanError::MalformedHeader { offset: line_start, kind: HeaderErrorKind::MissingColon });
        };
        if colon_rel == 0 {
            return Err(ScanError::MalformedHeader { offset: line_start, kind: HeaderErrorKind::EmptyFieldName });
        }
        let name = &first_line[..colon_rel];
        for (idx, &b) in name.iter().enumerate() {
            if !is_valid_ftext(b) {
                return Err(ScanError::MalformedHeader { offset: line_start + idx, kind: HeaderErrorKind::InvalidFieldNameByte(b) });
            }
        }

        let (mut logical_end, mut folds_for_field) = (line_start + first_line.len(), 0usize);
        while matches!(cursor.peek(), Some(b' ' | b'\t')) {
            let cont_start = cursor.position();
            let Some(cont_line) = cursor.take_crlf_line() else {
                if let Some(lf_rel) = cursor.find_byte(b'\n') {
                    return Err(ScanError::BareLfInHeader { offset: cont_start + lf_rel });
                }
                return Err(ScanError::TruncatedCrlf { offset: cont_start });
            };
            if cursor.position() > limits.max_header_bytes {
                return Err(ScanError::HeaderBlockTooLarge { limit: limits.max_header_bytes, observed: cursor.position() });
            }
            validate_physical_line(cont_line, cont_start, limits, engine)?;
            folds_for_field += 1;
            if folds_for_field > limits.max_folds_per_header {
                return Err(ScanError::FoldLimitExceeded { offset: cont_start, limit: limits.max_folds_per_header });
            }
            logical_end = cont_start + cont_line.len();
        }

        header_count += 1;
        if header_count > limits.max_headers {
            return Err(ScanError::HeaderCountExceeded { limit: limits.max_headers });
        }

        let raw_value = trim_ascii_lwsp(&input[line_start + colon_rel + 1..logical_end]);
        let name_hash_ci = fnv1a64_ascii_ci(name);
        checksum = (checksum ^ name_hash_ci).wrapping_mul(0x0100_0000_01b3);
        checksum = (checksum ^ (raw_value.len() as u64)).wrapping_mul(0x0100_0000_01b3);
        total_folds += folds_for_field;

        if let Some(ref mut slot_slice) = out {
            let idx = header_count - 1;
            if idx >= slot_slice.len() {
                return Err(ScanError::OutputBufferTooSmall { capacity: slot_slice.len(), needed: header_count });
            }
            slot_slice[idx] = HeaderField {
                name, raw_value, line_span: (line_start, logical_end),
                fold_count: folds_for_field.min(u16::MAX as usize) as u16, name_hash_ci,
            };
        }
    }
}
