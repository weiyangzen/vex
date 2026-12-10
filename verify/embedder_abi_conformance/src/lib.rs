// SPDX-License-Identifier: Apache-2.0
//! VURO Embedder Runtime C11 ABI Conformance Bundle (`v1.3.1`, `top#M-011`).

#![deny(unsafe_op_in_unsafe_fn)]

pub mod net_pinned;
pub mod tls13_pki;
pub mod worker;
#[doc(hidden)]
pub mod x509_builder;

use std::ffi::{CStr, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};

pub const VURO_EMBEDDER_ABI_VERSION: u32 = 0x0001_0301;
pub const VURO_OK: i32 = 0;
pub const VURO_ERR_NULL_PTR: i32 = -1;
pub const VURO_ERR_INVALID_ARG: i32 = -2;
pub const VURO_ERR_BUFFER_TOO_SMALL: i32 = -3;
pub const VURO_ERR_UNSUPPORTED_PLATFORM: i32 = -4;
pub const VURO_ERR_SANDBOX_UNAVAILABLE: i32 = -5;
pub const VURO_ERR_INVALID_POLICY: i32 = -6;
pub const VURO_ERR_INVALID_FD: i32 = -7;
pub const VURO_ERR_SPAWN_FAILED: i32 = -8;
pub const VURO_ERR_OS_FAILURE: i32 = -9;
pub const VURO_ERR_SSRF_BLOCKED: i32 = -10;
pub const VURO_ERR_DNS_FAILED: i32 = -11;
pub const VURO_ERR_CONNECT_FAILED: i32 = -12;
pub const VURO_ERR_IO_FAILED: i32 = -13;
pub const VURO_ERR_TLS_VERSION_REJECTED: i32 = -14;
pub const VURO_ERR_TLS_DECODE: i32 = -15;
pub const VURO_ERR_TLS_HOSTNAME_MISMATCH: i32 = -16;
pub const VURO_ERR_TLS_CERT_EXPIRED: i32 = -17;
pub const VURO_ERR_TLS_CERT_NOT_YET_VALID: i32 = -18;
pub const VURO_ERR_TLS_CA_CONSTRAINT: i32 = -19;
pub const VURO_ERR_TLS_UNTRUSTED_ROOT: i32 = -20;
pub const VURO_ERR_TLS_BAD_SIGNATURE: i32 = -21;
pub const VURO_ERR_TLS_UNSUPPORTED_SIG_ALG: i32 = -22;
pub const VURO_ERR_CAPACITY_EXCEEDED: i32 = -23;
pub const VURO_ERR_INTERNAL_PANIC: i32 = -99;

pub(crate) fn ffi_try<F: FnOnce() -> Result<(), i32>>(f: F) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => VURO_OK,
        Ok(Err(code)) => code,
        Err(_) => VURO_ERR_INTERNAL_PANIC,
    }
}

pub(crate) unsafe fn read_c_str<'a>(ptr: *const c_char) -> Result<&'a str, i32> {
    if ptr.is_null() { return Err(VURO_ERR_NULL_PTR); }
    unsafe { CStr::from_ptr(ptr) }.to_str().map_err(|_| VURO_ERR_INVALID_ARG)
}

pub(crate) unsafe fn read_c_str_array(
    ptr: *const *const c_char,
    count: usize,
    max_count: usize,
) -> Result<Vec<String>, i32> {
    if count == 0 { return Ok(Vec::new()); }
    if count > max_count { return Err(VURO_ERR_CAPACITY_EXCEEDED); }
    if ptr.is_null() { return Err(VURO_ERR_NULL_PTR); }
    unsafe { std::slice::from_raw_parts(ptr, count) }
        .iter()
        .map(|&p| unsafe { read_c_str(p) }.map(str::to_owned))
        .collect()
}

pub(crate) fn copy_str_to_c_buf(src: &str, dst: &mut [c_char]) {
    dst.fill(0);
    if dst.is_empty() { return; }
    let bytes = src.as_bytes();
    let cap = dst.len() - 1;
    for (slot, &b) in dst[..cap].iter_mut().zip(bytes) {
        *slot = b as c_char;
    }
}

#[no_mangle]
pub extern "C" fn vuro_embedder_abi_version() -> u32 { VURO_EMBEDDER_ABI_VERSION }

#[no_mangle]
pub extern "C" fn vuro_embedder_strerror(status: i32) -> *const c_char {
    let s: &'static [u8] = match status {
        VURO_OK => b"ok\0",
        VURO_ERR_NULL_PTR => b"null pointer argument\0",
        VURO_ERR_INVALID_ARG => b"invalid argument\0",
        VURO_ERR_BUFFER_TOO_SMALL => b"output buffer too small\0",
        VURO_ERR_UNSUPPORTED_PLATFORM => b"unsupported on current host platform\0",
        VURO_ERR_SANDBOX_UNAVAILABLE => b"kernel sandbox isolation unavailable\0",
        VURO_ERR_INVALID_POLICY => b"invalid sandbox policy\0",
        VURO_ERR_INVALID_FD => b"invalid or closed file descriptor\0",
        VURO_ERR_SPAWN_FAILED => b"persistent worker spawn failed\0",
        VURO_ERR_OS_FAILURE => b"operating system call failed\0",
        VURO_ERR_SSRF_BLOCKED => b"egress target blocked by SSRF policy\0",
        VURO_ERR_DNS_FAILED => b"DNS resolution failed or empty\0",
        VURO_ERR_CONNECT_FAILED => b"TCP connection failed\0",
        VURO_ERR_IO_FAILED => b"socket I/O failed\0",
        VURO_ERR_TLS_VERSION_REJECTED => b"TLS version below 1.3 rejected\0",
        VURO_ERR_TLS_DECODE => b"malformed ASN.1 DER certificate\0",
        VURO_ERR_TLS_HOSTNAME_MISMATCH => b"certificate SAN does not match SNI\0",
        VURO_ERR_TLS_CERT_EXPIRED => b"certificate has expired\0",
        VURO_ERR_TLS_CERT_NOT_YET_VALID => b"certificate is not yet valid\0",
        VURO_ERR_TLS_CA_CONSTRAINT => b"certificate CA or pathLen constraint violated\0",
        VURO_ERR_TLS_UNTRUSTED_ROOT => b"certificate chain root anchor is untrusted\0",
        VURO_ERR_TLS_BAD_SIGNATURE => b"certificate Ed25519 signature verification failed\0",
        VURO_ERR_TLS_UNSUPPORTED_SIG_ALG => b"unsupported certificate signature algorithm\0",
        VURO_ERR_CAPACITY_EXCEEDED => b"configured item limit exceeded\0",
        VURO_ERR_INTERNAL_PANIC => b"internal panic trapped at FFI boundary\0",
        _ => b"unknown embedder ABI status\0",
    };
    s.as_ptr().cast::<c_char>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_and_strerror_are_valid() {
        assert_eq!(vuro_embedder_abi_version(), 0x0001_0301);
        for code in [VURO_OK, VURO_ERR_NULL_PTR, VURO_ERR_UNSUPPORTED_PLATFORM, VURO_ERR_SSRF_BLOCKED, VURO_ERR_TLS_BAD_SIGNATURE, VURO_ERR_INTERNAL_PANIC, -777] {
            assert!(!unsafe { CStr::from_ptr(vuro_embedder_strerror(code)) }.to_str().unwrap().is_empty());
        }
    }
}
