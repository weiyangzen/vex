//! ISO C11 FFI exports (`include/vuro_v13_bytes.h`).

use core::slice;
use crate::cursor::{ScanError, ScanLimits};
use crate::headers::validate_rfc5322_headers;
use crate::mime::validate_mime_boundaries;
use crate::rfc2047::{decode_rfc2047_words, Rfc2047Token};
use crate::simd::{self, SimdEngine};
use crate::utf8::validate_utf8_slice;

pub const VURO_BYTES_OK: i32 = 0;
pub const VURO_BYTES_NOT_FOUND: i32 = 1;
pub const VURO_BYTES_ERR_NULL: i32 = -1;
pub const VURO_BYTES_ERR_SYNTAX: i32 = -2;
pub const VURO_BYTES_ERR_LIMIT: i32 = -3;
pub const VURO_BYTES_ERR_UTF8: i32 = -4;
pub const VURO_BYTES_ERR_BUF_SMALL: i32 = -5;

#[inline]
unsafe fn borrow_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 { return Ok(&[]); }
    if ptr.is_null() { return Err(VURO_BYTES_ERR_NULL); }
    Ok(slice::from_raw_parts(ptr, len))
}

#[inline]
fn map_scan_error(err: ScanError) -> i32 {
    match err {
        ScanError::HeaderCountExceeded { .. }
        | ScanError::HeaderBlockTooLarge { .. }
        | ScanError::LineTooLong { .. }
        | ScanError::FoldLimitExceeded { .. }
        | ScanError::MimePartLimitExceeded { .. }
        | ScanError::MimeNestingExceeded { .. }
        | ScanError::EncodedWordLimitExceeded { .. } => VURO_BYTES_ERR_LIMIT,
        ScanError::InvalidUtf8 { .. } => VURO_BYTES_ERR_UTF8,
        ScanError::OutputBufferTooSmall { .. } => VURO_BYTES_ERR_BUF_SMALL,
        _ => VURO_BYTES_ERR_SYNTAX,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_bytes_find_crlf(ptr: *const u8, len: usize, out_offset: *mut usize) -> i32 {
    if out_offset.is_null() { return VURO_BYTES_ERR_NULL; }
    let buf = match borrow_raw(ptr, len) { Ok(s) => s, Err(rc) => return rc };
    match simd::find_crlf(buf, SimdEngine::Auto) {
        Some(off) => { *out_offset = off; VURO_BYTES_OK }
        None => VURO_BYTES_NOT_FOUND,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_bytes_find_delimiter(
    ptr: *const u8, len: usize, delim_ptr: *const u8, delim_len: usize, out_offset: *mut usize,
) -> i32 {
    if out_offset.is_null() { return VURO_BYTES_ERR_NULL; }
    let buf = match borrow_raw(ptr, len) { Ok(s) => s, Err(rc) => return rc };
    let delim = match borrow_raw(delim_ptr, delim_len) { Ok(s) => s, Err(rc) => return rc };
    match simd::find_delimiter(buf, delim, SimdEngine::Auto) {
        Some(off) => { *out_offset = off; VURO_BYTES_OK }
        None => VURO_BYTES_NOT_FOUND,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_bytes_scan_headers(
    ptr: *const u8, len: usize, max_headers: usize, max_line_len: usize,
    out_header_count: *mut usize, out_body_offset: *mut usize, out_checksum: *mut u64,
) -> i32 {
    if out_header_count.is_null() || out_body_offset.is_null() || out_checksum.is_null() { return VURO_BYTES_ERR_NULL; }
    let buf = match borrow_raw(ptr, len) { Ok(s) => s, Err(rc) => return rc };
    let mut limits = ScanLimits::default();
    if max_headers > 0 { limits.max_headers = max_headers; }
    if max_line_len > 0 { limits.max_line_len = max_line_len; }
    match validate_rfc5322_headers(buf, &limits, SimdEngine::Auto) {
        Ok(rep) => {
            *out_header_count = rep.header_count;
            *out_body_offset = rep.body_offset;
            *out_checksum = rep.header_checksum;
            VURO_BYTES_OK
        }
        Err(e) => map_scan_error(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_bytes_scan_mime(
    ptr: *const u8, len: usize, bnd_ptr: *const u8, bnd_len: usize, max_parts: usize, max_nesting: usize,
    out_part_count: *mut usize, out_max_depth: *mut usize, out_digest: *mut u64,
) -> i32 {
    if out_part_count.is_null() || out_max_depth.is_null() || out_digest.is_null() { return VURO_BYTES_ERR_NULL; }
    let buf = match borrow_raw(ptr, len) { Ok(s) => s, Err(rc) => return rc };
    let bnd = match borrow_raw(bnd_ptr, bnd_len) { Ok(s) => s, Err(rc) => return rc };
    let mut limits = ScanLimits::default();
    if max_parts > 0 { limits.max_mime_parts = max_parts; }
    limits.max_mime_nesting = max_nesting;
    match validate_mime_boundaries(buf, bnd, &limits, SimdEngine::Auto) {
        Ok(rep) => {
            *out_part_count = rep.part_count;
            *out_max_depth = rep.max_depth_observed;
            *out_digest = rep.structural_digest;
            VURO_BYTES_OK
        }
        Err(e) => map_scan_error(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_bytes_decode_rfc2047(
    ptr: *const u8, len: usize, dst_ptr: *mut u8, dst_cap: usize, out_written: *mut usize, out_words: *mut usize,
) -> i32 {
    if out_written.is_null() || out_words.is_null() || (dst_cap > 0 && dst_ptr.is_null()) { return VURO_BYTES_ERR_NULL; }
    let src = match borrow_raw(ptr, len) { Ok(s) => s, Err(rc) => return rc };
    let dst = if dst_cap == 0 { &mut [][..] } else { slice::from_raw_parts_mut(dst_ptr, dst_cap) };
    let mut tok_scratch = [Rfc2047Token::EMPTY; 128];
    match decode_rfc2047_words(src, &ScanLimits::default(), dst, &mut tok_scratch) {
        Ok(rep) => {
            *out_written = rep.bytes_written;
            *out_words = rep.encoded_word_count;
            if rep.utf8_valid { VURO_BYTES_OK } else { VURO_BYTES_ERR_UTF8 }
        }
        Err(e) => map_scan_error(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_bytes_validate_utf8(
    ptr: *const u8, len: usize, out_codepoints: *mut usize, out_err_offset: *mut usize,
) -> i32 {
    if out_codepoints.is_null() || out_err_offset.is_null() { return VURO_BYTES_ERR_NULL; }
    let buf = match borrow_raw(ptr, len) { Ok(s) => s, Err(rc) => return rc };
    match validate_utf8_slice(buf, SimdEngine::Auto) {
        Ok(rep) => { *out_codepoints = rep.codepoints; *out_err_offset = len; VURO_BYTES_OK }
        Err(ScanError::InvalidUtf8 { offset, .. }) => { *out_codepoints = 0; *out_err_offset = offset; VURO_BYTES_ERR_UTF8 }
        Err(e) => map_scan_error(e),
    }
}
