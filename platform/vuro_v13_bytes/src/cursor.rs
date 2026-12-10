//! Zero-copy streaming `ByteCursor<'a>`, DoS caps (`ScanLimits`), and error taxonomy (`ScanError`).

use vuro_hardening::{validate_typed_array_view, TypedArrayKind};
use crate::simd::{self, SimdEngine};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderErrorKind {
    EmptyFieldName,
    MissingColon,
    InvalidFieldNameByte(u8),
    OrphanContinuationFold,
    InvalidControlByte(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanError {
    UnexpectedEof { needed: usize, remaining: usize },
    OutOfBounds { offset: usize, count: usize, len: usize },
    TruncatedCrlf { offset: usize },
    BareCrInStream { offset: usize },
    BareLfInHeader { offset: usize },
    MalformedHeader { offset: usize, kind: HeaderErrorKind },
    HeaderCountExceeded { limit: usize },
    HeaderBlockTooLarge { limit: usize, observed: usize },
    LineTooLong { offset: usize, limit: usize, observed: usize },
    FoldLimitExceeded { offset: usize, limit: usize },
    InvalidBoundary { reason: &'static str },
    MalformedMimeFraming { offset: usize },
    MimePartLimitExceeded { limit: usize },
    MimeNestingExceeded { limit: usize, observed: usize },
    MalformedRfc2047 { offset: usize },
    EncodedWordLimitExceeded { limit: usize },
    OutputBufferTooSmall { capacity: usize, needed: usize },
    InvalidUtf8 { offset: usize, seq_len: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_line_len: usize,
    pub max_folds_per_header: usize,
    pub max_mime_parts: usize,
    pub max_mime_nesting: usize,
    pub max_boundary_len: usize,
    pub max_encoded_words: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_headers: 256, max_header_bytes: 64 * 1024, max_line_len: 4096,
            max_folds_per_header: 64, max_mime_parts: 512, max_mime_nesting: 16,
            max_boundary_len: 70, max_encoded_words: 128,
        }
    }
}

impl ScanLimits {
    pub const fn strict_rfc5322() -> Self {
        Self {
            max_headers: 128, max_header_bytes: 32 * 1024, max_line_len: 998,
            max_folds_per_header: 32, max_mime_parts: 128, max_mime_nesting: 8,
            max_boundary_len: 70, max_encoded_words: 64,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ByteCursor<'a> {
    buf: &'a [u8],
    pos: usize,
    engine: SimdEngine,
}

impl<'a> ByteCursor<'a> {
    #[inline] pub const fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0, engine: SimdEngine::Auto } }
    #[inline] pub const fn with_engine(buf: &'a [u8], engine: SimdEngine) -> Self { Self { buf, pos: 0, engine } }
    #[inline] pub const fn engine(&self) -> SimdEngine { self.engine }
    #[inline] pub const fn as_bytes(&self) -> &'a [u8] { self.buf }
    #[inline] pub const fn position(&self) -> usize { self.pos }
    #[inline] pub const fn len(&self) -> usize { self.buf.len() }
    #[inline] pub const fn remaining(&self) -> usize { self.buf.len().saturating_sub(self.pos) }
    #[inline] pub const fn is_empty(&self) -> bool { self.pos >= self.buf.len() }
    #[inline] pub fn remaining_slice(&self) -> &'a [u8] { &self.buf[self.pos..] }
    #[inline] pub fn reset(&mut self) { self.pos = 0; }
    #[inline] pub const fn fork(&self) -> Self { *self }

    #[inline]
    pub fn seek(&mut self, pos: usize) -> Result<(), ScanError> {
        if pos > self.buf.len() {
            return Err(ScanError::OutOfBounds { offset: pos, count: 0, len: self.buf.len() });
        }
        self.pos = pos;
        Ok(())
    }

    #[inline]
    pub fn subslice(&self, offset: usize, count: usize) -> Result<&'a [u8], ScanError> {
        if validate_typed_array_view(TypedArrayKind::U8, offset as u64, count as u64, self.buf.len() as u64).is_err() {
            return Err(ScanError::OutOfBounds { offset, count, len: self.buf.len() });
        }
        Ok(&self.buf[offset..offset + count])
    }

    #[inline]
    pub fn peek(&self) -> Option<u8> {
        if self.pos < self.buf.len() { Some(self.buf[self.pos]) } else { None }
    }

    #[inline]
    pub fn peek_at(&self, rel_offset: usize) -> Option<u8> {
        if rel_offset < self.remaining() { Some(self.buf[self.pos + rel_offset]) } else { None }
    }

    #[inline]
    pub fn peek_slice(&self, count: usize) -> Result<&'a [u8], ScanError> {
        let rem = self.remaining();
        if count > rem { return Err(ScanError::UnexpectedEof { needed: count, remaining: rem }); }
        Ok(&self.buf[self.pos..self.pos + count])
    }

    #[inline]
    pub fn advance(&mut self, count: usize) -> Result<&'a [u8], ScanError> {
        let rem = self.remaining();
        if count > rem { return Err(ScanError::UnexpectedEof { needed: count, remaining: rem }); }
        let start = self.pos;
        self.pos = start + count;
        Ok(&self.buf[start..self.pos])
    }

    #[inline]
    pub fn next_byte(&mut self) -> Option<u8> {
        if self.pos < self.buf.len() { let b = self.buf[self.pos]; self.pos += 1; Some(b) } else { None }
    }

    #[inline]
    pub fn starts_with(&self, prefix: &[u8]) -> bool {
        let rem = self.remaining_slice();
        rem.len() >= prefix.len() && &rem[..prefix.len()] == prefix
    }

    #[inline]
    pub fn consume_prefix(&mut self, prefix: &[u8]) -> bool {
        if self.starts_with(prefix) { self.pos += prefix.len(); true } else { false }
    }

    #[inline] pub fn find_byte(&self, needle: u8) -> Option<usize> { simd::find_byte(self.remaining_slice(), needle, self.engine) }
    #[inline] pub fn find_byte2(&self, b0: u8, b1: u8) -> Option<usize> { simd::find_byte2(self.remaining_slice(), b0, b1, self.engine) }
    #[inline] pub fn find_crlf(&self) -> Option<usize> { simd::find_crlf(self.remaining_slice(), self.engine) }
    #[inline] pub fn find_double_crlf(&self) -> Option<usize> { simd::find_delimiter(self.remaining_slice(), b"\r\n\r\n", self.engine) }
    #[inline] pub fn find_delimiter(&self, delimiter: &[u8]) -> Option<usize> { simd::find_delimiter(self.remaining_slice(), delimiter, self.engine) }

    #[inline]
    pub fn take_until_byte(&mut self, needle: u8) -> Option<&'a [u8]> {
        let rel = self.find_byte(needle)?;
        let start = self.pos;
        self.pos = start + rel;
        Some(&self.buf[start..self.pos])
    }

    #[inline]
    pub fn take_until_delimiter(&mut self, delimiter: &[u8]) -> Option<&'a [u8]> {
        let rel = self.find_delimiter(delimiter)?;
        let start = self.pos;
        self.pos = start + rel;
        Some(&self.buf[start..self.pos])
    }

    #[inline]
    pub fn take_crlf_line(&mut self) -> Option<&'a [u8]> {
        let rel = self.find_crlf()?;
        let start = self.pos;
        self.pos = start + rel + 2;
        Some(&self.buf[start..start + rel])
    }

    #[inline]
    pub fn skip_lwsp(&mut self) -> usize {
        let start = self.pos;
        while self.pos < self.buf.len() && matches!(self.buf[self.pos], b' ' | b'\t') { self.pos += 1; }
        self.pos - start
    }
}
