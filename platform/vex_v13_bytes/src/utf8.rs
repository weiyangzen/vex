//! Streaming & SIMD-accelerated RFC 3629 UTF-8 validator (`Utf8StreamValidator`).

use crate::cursor::ScanError;
use crate::simd::{self, SimdEngine};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Utf8ValidationReport { pub total_bytes: usize, pub codepoints: usize }

#[derive(Debug, Clone, Copy)]
pub struct Utf8StreamValidator {
    engine: SimdEngine,
    total_bytes: usize,
    codepoints: usize,
    pending: [u8; 4],
    pending_len: u8,
    pending_expected: u8,
    seq_start_offset: usize,
}

impl Default for Utf8StreamValidator { fn default() -> Self { Self::new() } }

impl Utf8StreamValidator {
    #[inline] pub const fn new() -> Self { Self::with_engine(SimdEngine::Auto) }
    #[inline]
    pub const fn with_engine(engine: SimdEngine) -> Self {
        Self { engine, total_bytes: 0, codepoints: 0, pending: [0u8; 4], pending_len: 0, pending_expected: 0, seq_start_offset: 0 }
    }
    #[inline] pub const fn total_bytes(&self) -> usize { self.total_bytes }
    #[inline] pub const fn codepoints(&self) -> usize { self.codepoints }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), ScanError> {
        let (mut i, len, chunk_base) = (0usize, chunk.len(), self.total_bytes);

        if self.pending_len > 0 {
            while i < len && self.pending_len < self.pending_expected {
                let (b, idx) = (chunk[i], self.pending_len as usize);
                if !is_valid_continuation(&self.pending, idx, b) {
                    return Err(ScanError::InvalidUtf8 { offset: self.seq_start_offset, seq_len: self.pending_len });
                }
                self.pending[idx] = b;
                self.pending_len += 1;
                i += 1;
            }
            if self.pending_len < self.pending_expected {
                self.total_bytes += len;
                return Ok(());
            }
            self.codepoints += 1;
            self.pending_len = 0;
            self.pending_expected = 0;
        }

        while i < len {
            let ascii_run = simd::ascii_prefix_len(&chunk[i..], self.engine);
            if ascii_run > 0 {
                self.codepoints += ascii_run;
                i += ascii_run;
                if i >= len { break; }
            }
            let (b0, off) = (chunk[i], chunk_base + i);
            let Some(expected) = expected_utf8_len(b0) else {
                return Err(ScanError::InvalidUtf8 { offset: off, seq_len: 1 });
            };
            let avail = len - i;
            if avail >= expected as usize {
                match expected {
                    2 => if (chunk[i + 1] & 0xC0) != 0x80 { return Err(ScanError::InvalidUtf8 { offset: off, seq_len: 1 }); },
                    3 => {
                        if !valid_b1_len3(b0, chunk[i + 1]) { return Err(ScanError::InvalidUtf8 { offset: off, seq_len: 1 }); }
                        if (chunk[i + 2] & 0xC0) != 0x80 { return Err(ScanError::InvalidUtf8 { offset: off, seq_len: 2 }); }
                    }
                    4 => {
                        if !valid_b1_len4(b0, chunk[i + 1]) { return Err(ScanError::InvalidUtf8 { offset: off, seq_len: 1 }); }
                        if (chunk[i + 2] & 0xC0) != 0x80 { return Err(ScanError::InvalidUtf8 { offset: off, seq_len: 2 }); }
                        if (chunk[i + 3] & 0xC0) != 0x80 { return Err(ScanError::InvalidUtf8 { offset: off, seq_len: 3 }); }
                    }
                    _ => unreachable!(),
                }
                self.codepoints += 1;
                i += expected as usize;
            } else {
                self.pending[0] = b0;
                self.pending_len = 1;
                self.pending_expected = expected;
                self.seq_start_offset = off;
                for k in 1..avail {
                    let bk = chunk[i + k];
                    if !is_valid_continuation(&self.pending, k, bk) {
                        return Err(ScanError::InvalidUtf8 { offset: off, seq_len: k as u8 });
                    }
                    self.pending[k] = bk;
                    self.pending_len += 1;
                }
                i = len;
            }
        }
        self.total_bytes += len;
        Ok(())
    }

    pub fn finish(self) -> Result<Utf8ValidationReport, ScanError> {
        if self.pending_len > 0 {
            return Err(ScanError::InvalidUtf8 { offset: self.seq_start_offset, seq_len: self.pending_len });
        }
        Ok(Utf8ValidationReport { total_bytes: self.total_bytes, codepoints: self.codepoints })
    }
}

#[inline(always)]
const fn expected_utf8_len(b0: u8) -> Option<u8> {
    match b0 { 0x00..=0x7F => Some(1), 0xC2..=0xDF => Some(2), 0xE0..=0xEF => Some(3), 0xF0..=0xF4 => Some(4), _ => None }
}
#[inline(always)]
const fn valid_b1_len3(b0: u8, b1: u8) -> bool {
    match b0 { 0xE0 => b1 >= 0xA0 && b1 <= 0xBF, 0xED => b1 >= 0x80 && b1 <= 0x9F, _ => (b1 & 0xC0) == 0x80 }
}
#[inline(always)]
const fn valid_b1_len4(b0: u8, b1: u8) -> bool {
    match b0 { 0xF0 => b1 >= 0x90 && b1 <= 0xBF, 0xF4 => b1 >= 0x80 && b1 <= 0x8F, _ => (b1 & 0xC0) == 0x80 }
}
#[inline(always)]
fn is_valid_continuation(pending: &[u8; 4], idx: usize, b: u8) -> bool {
    if idx == 1 {
        let b0 = pending[0];
        if (0xE0..=0xEF).contains(&b0) { return valid_b1_len3(b0, b); }
        if (0xF0..=0xF4).contains(&b0) { return valid_b1_len4(b0, b); }
    }
    (b & 0xC0) == 0x80
}

pub fn validate_utf8_stream(chunks: &[&[u8]]) -> Result<Utf8ValidationReport, ScanError> {
    validate_utf8_stream_with_engine(chunks, SimdEngine::Auto)
}

pub fn validate_utf8_stream_with_engine(chunks: &[&[u8]], engine: SimdEngine) -> Result<Utf8ValidationReport, ScanError> {
    let mut v = Utf8StreamValidator::with_engine(engine);
    for ch in chunks { v.push_chunk(ch)?; }
    v.finish()
}

#[inline]
pub fn validate_utf8_slice(input: &[u8], engine: SimdEngine) -> Result<Utf8ValidationReport, ScanError> {
    let mut v = Utf8StreamValidator::with_engine(engine);
    v.push_chunk(input)?;
    v.finish()
}
