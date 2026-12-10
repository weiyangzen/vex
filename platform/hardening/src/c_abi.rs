//! C11 ABI entry points exported into `libvuro_hardening.a` and declared in `include/vuro_hardening.h`.

use std::{ptr, slice};

use crate::buffer_lease::{AtomicOrder, ExternalBufferLease, LeaseError, LeaseToken, TypedArrayKind, validate_typed_array_view};
use crate::json_sec::{JsonSecError, DEFAULT_MAX_DEPTH, validate_json_strict};
use crate::numerics::{NumericError, checked_div_i64, checked_rem_i64, double_to_i32, double_to_u32, f16_to_f64, f64_to_f16, to_uint8_clamp};
use crate::quota::{QuotaError, SandboxQuota};
use crate::seeded_hash::{SeededHasher, process_seed};
use crate::stack_guard::{InterruptLevel, VuroStackGuard};

pub const VURO_HARDENING_OK: i32 = 0;
pub const VURO_HARDENING_SOFT_LIMIT: i32 = 1;
pub const VURO_ERR_NULL_PTR: i32 = -1;
pub const VURO_ERR_INVALID_ARG: i32 = -2;
pub const VURO_ERR_OVERFLOW: i32 = -3;
pub const VURO_ERR_DIV_BY_ZERO: i32 = -4;
pub const VURO_ERR_QUOTA_EXCEEDED: i32 = -5;
pub const VURO_ERR_INJECTED_OOM: i32 = -6;
pub const VURO_ERR_LEASE_BUSY: i32 = -7;
pub const VURO_ERR_DETACHED: i32 = -8;
pub const VURO_ERR_OUT_OF_BOUNDS: i32 = -9;
pub const VURO_ERR_UNALIGNED: i32 = -10;
pub const VURO_ERR_SHARED_REQUIRES_ATOMIC: i32 = -11;
pub const VURO_ERR_IMMUTABLE: i32 = -12;
pub const VURO_ERR_WASM_PAGE_LIMIT: i32 = -13;
pub const VURO_ERR_JSON_INVALID: i32 = -14;
pub const VURO_ERR_JSON_MAX_DEPTH: i32 = -15;
pub const VURO_ERR_JSON_LONE_SURROGATE: i32 = -16;
pub const VURO_ERR_JSON_INVALID_UTF8: i32 = -17;
pub const VURO_ERR_JSON_TRAILING_BYTES: i32 = -18;

fn map_lease_err(e: LeaseError) -> i32 {
    match e {
        LeaseError::LeaseBusy { .. } => VURO_ERR_LEASE_BUSY,
        LeaseError::Detached => VURO_ERR_DETACHED,
        LeaseError::OutOfBounds => VURO_ERR_OUT_OF_BOUNDS,
        LeaseError::UnalignedOffset { .. } => VURO_ERR_UNALIGNED,
        LeaseError::ByteLengthOverflow | LeaseError::LeaseOverflow => VURO_ERR_OVERFLOW,
        LeaseError::SharedRequiresAtomic | LeaseError::SharedCannotDetach => VURO_ERR_SHARED_REQUIRES_ATOMIC,
        LeaseError::ImmutableBuffer => VURO_ERR_IMMUTABLE,
        LeaseError::WasmPageLimitExceeded => VURO_ERR_WASM_PAGE_LIMIT,
        _ => VURO_ERR_INVALID_ARG,
    }
}

fn map_json_err(e: JsonSecError) -> i32 {
    match e {
        JsonSecError::MaxDepthExceeded => VURO_ERR_JSON_MAX_DEPTH,
        JsonSecError::LoneSurrogate { .. } => VURO_ERR_JSON_LONE_SURROGATE,
        JsonSecError::InvalidUtf8 => VURO_ERR_JSON_INVALID_UTF8,
        JsonSecError::TrailingBytes { .. } => VURO_ERR_JSON_TRAILING_BYTES,
        _ => VURO_ERR_JSON_INVALID,
    }
}

// --- VuroHardeningQuota ---

#[no_mangle] pub extern "C" fn vuro_quota_create(soft_limit: usize, hard_limit: usize) -> *mut SandboxQuota {
    SandboxQuota::new(soft_limit, hard_limit).map_or(ptr::null_mut(), |q| Box::into_raw(Box::new(q)))
}
#[no_mangle] pub unsafe extern "C" fn vuro_quota_destroy(q: *mut SandboxQuota) { if !q.is_null() { drop(Box::from_raw(q)); } }
#[no_mangle] pub unsafe extern "C" fn vuro_quota_release(q: *mut SandboxQuota, bytes: usize) -> usize { q.as_ref().map_or(0, |x| x.release(bytes)) }
#[no_mangle] pub unsafe extern "C" fn vuro_quota_used_bytes(q: *const SandboxQuota) -> usize { q.as_ref().map_or(0, SandboxQuota::used_bytes) }
#[no_mangle] pub unsafe extern "C" fn vuro_quota_arm_oom_countdown(q: *mut SandboxQuota, n: u64) { if let Some(x) = q.as_ref() { x.arm_oom_countdown(n); } }

#[no_mangle]
pub unsafe extern "C" fn vuro_quota_reserve(q: *mut SandboxQuota, bytes: usize) -> i32 {
    let Some(quota) = q.as_ref() else { return VURO_ERR_NULL_PTR; };
    match quota.try_reserve(bytes) {
        Ok(res) => if res.soft_limit_crossed { VURO_HARDENING_SOFT_LIMIT } else { VURO_HARDENING_OK },
        Err(QuotaError::QuotaExceeded { .. }) => VURO_ERR_QUOTA_EXCEEDED,
        Err(QuotaError::InjectedOom) => VURO_ERR_INJECTED_OOM,
        Err(QuotaError::Overflow) => VURO_ERR_OVERFLOW,
        Err(QuotaError::InvalidLimits) => VURO_ERR_INVALID_ARG,
    }
}

// --- VuroStackGuard ---

#[no_mangle] pub extern "C" fn vuro_stack_guard_create(real_limit: usize) -> *mut VuroStackGuard { Box::into_raw(Box::new(VuroStackGuard::new(real_limit))) }
#[no_mangle] pub unsafe extern "C" fn vuro_stack_guard_destroy(g: *mut VuroStackGuard) { if !g.is_null() { drop(Box::from_raw(g)); } }
#[no_mangle] pub unsafe extern "C" fn vuro_stack_guard_request_interrupt(g: *mut VuroStackGuard, flag: u32) { if let Some(x) = g.as_ref() { x.request_interrupt(flag); } }
#[no_mangle] pub unsafe extern "C" fn vuro_stack_guard_clear_interrupt(g: *mut VuroStackGuard, flag: u32) { if let Some(x) = g.as_ref() { x.clear_interrupt(flag); } }
#[no_mangle] pub unsafe extern "C" fn vuro_stack_guard_active_limit(g: *const VuroStackGuard) -> usize { g.as_ref().map_or(0, VuroStackGuard::active_limit) }

#[no_mangle]
pub unsafe extern "C" fn vuro_stack_guard_poll(g: *const VuroStackGuard, effect_level: u8, stack_ptr: usize) -> i32 {
    let Some(guard) = g.as_ref() else { return VURO_ERR_NULL_PTR; };
    let Some(level) = InterruptLevel::from_u8(effect_level) else { return VURO_ERR_INVALID_ARG; };
    guard.poll_watchdog(level, stack_ptr) as i32
}

// --- VuroBufferLease ---

#[no_mangle] pub extern "C" fn vuro_buffer_create_attached(len: usize) -> *mut ExternalBufferLease { Box::into_raw(Box::new(ExternalBufferLease::new_attached(len))) }
#[no_mangle] pub extern "C" fn vuro_buffer_create_resizable(initial_len: usize, max_len: usize) -> *mut ExternalBufferLease { ExternalBufferLease::new_resizable(initial_len, max_len).map_or(ptr::null_mut(), |b| Box::into_raw(Box::new(b))) }
#[no_mangle] pub extern "C" fn vuro_buffer_create_wasm(initial_pages: u32, max_pages: u32) -> *mut ExternalBufferLease { ExternalBufferLease::new_wasm_memory(initial_pages, max_pages).map_or(ptr::null_mut(), |b| Box::into_raw(Box::new(b))) }
#[no_mangle] pub extern "C" fn vuro_buffer_create_shared(len: usize) -> *mut ExternalBufferLease { Box::into_raw(Box::new(ExternalBufferLease::new_shared(len))) }
#[no_mangle] pub unsafe extern "C" fn vuro_buffer_destroy(b: *mut ExternalBufferLease) { if !b.is_null() { drop(Box::from_raw(b)); } }
#[no_mangle] pub unsafe extern "C" fn vuro_buffer_epoch(b: *const ExternalBufferLease) -> u64 { b.as_ref().map_or(0, ExternalBufferLease::epoch) }
#[no_mangle] pub unsafe extern "C" fn vuro_buffer_byte_len(b: *const ExternalBufferLease) -> usize { b.as_ref().map_or(0, ExternalBufferLease::byte_len) }
#[no_mangle] pub unsafe extern "C" fn vuro_buffer_state(b: *const ExternalBufferLease) -> u8 { b.as_ref().map_or(u8::MAX, |x| x.state() as u8) }

#[no_mangle]
pub unsafe extern "C" fn vuro_buffer_acquire_lease(b: *mut ExternalBufferLease, out_epoch: *mut u64) -> i32 {
    let Some(buf) = b.as_mut() else { return VURO_ERR_NULL_PTR; };
    match buf.acquire_lease() {
        Ok(tok) => { if !out_epoch.is_null() { *out_epoch = tok.epoch; } VURO_HARDENING_OK }
        Err(e) => map_lease_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_buffer_release_lease(b: *mut ExternalBufferLease, epoch: u64) -> i32 {
    let Some(buf) = b.as_mut() else { return VURO_ERR_NULL_PTR; };
    buf.release_lease(LeaseToken { epoch }).map_or_else(map_lease_err, |_| VURO_HARDENING_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_buffer_detach(b: *mut ExternalBufferLease) -> i32 {
    let Some(buf) = b.as_mut() else { return VURO_ERR_NULL_PTR; };
    buf.detach().map_or_else(map_lease_err, |_| VURO_HARDENING_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_buffer_resize(b: *mut ExternalBufferLease, new_len: usize) -> i32 {
    let Some(buf) = b.as_mut() else { return VURO_ERR_NULL_PTR; };
    buf.resize(new_len).map_or_else(map_lease_err, |_| VURO_HARDENING_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_buffer_wasm_grow(b: *mut ExternalBufferLease, delta_pages: u32, out_old_pages: *mut u32) -> i32 {
    let Some(buf) = b.as_mut() else { return VURO_ERR_NULL_PTR; };
    match buf.wasm_grow(delta_pages) {
        Ok(old) => { if !out_old_pages.is_null() { *out_old_pages = old; } VURO_HARDENING_OK }
        Err(e) => map_lease_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_buffer_atomic_load_u8(b: *const ExternalBufferLease, offset: usize, order: u8, out_val: *mut u8) -> i32 {
    let Some(buf) = b.as_ref() else { return VURO_ERR_NULL_PTR; };
    if out_val.is_null() { return VURO_ERR_NULL_PTR; }
    let Some(ord) = AtomicOrder::from_u8(order) else { return VURO_ERR_INVALID_ARG; };
    match buf.atomic_load_u8(offset, ord) { Ok(v) => { *out_val = v; VURO_HARDENING_OK } Err(e) => map_lease_err(e) }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_buffer_atomic_store_u8(b: *const ExternalBufferLease, offset: usize, val: u8, order: u8) -> i32 {
    let Some(buf) = b.as_ref() else { return VURO_ERR_NULL_PTR; };
    let Some(ord) = AtomicOrder::from_u8(order) else { return VURO_ERR_INVALID_ARG; };
    buf.atomic_store_u8(offset, val, ord).map_or_else(map_lease_err, |_| VURO_HARDENING_OK)
}

// --- Numerics, JSON Security, TypedArray Validation & Seeded Hash ---

#[no_mangle] pub extern "C" fn vuro_double_to_i32(x: f64) -> i32 { double_to_i32(x) }
#[no_mangle] pub extern "C" fn vuro_double_to_u32(x: f64) -> u32 { double_to_u32(x) }
#[no_mangle] pub extern "C" fn vuro_to_uint8_clamp(x: f64) -> u8 { to_uint8_clamp(x) }
#[no_mangle] pub extern "C" fn vuro_f64_to_f16(x: f64) -> u16 { f64_to_f16(x) }
#[no_mangle] pub extern "C" fn vuro_f16_to_f64(bits: u16) -> f64 { f16_to_f64(bits) }

#[no_mangle]
pub unsafe extern "C" fn vuro_checked_div_i64(a: i64, b: i64, out_quot: *mut i64) -> i32 {
    if out_quot.is_null() { return VURO_ERR_NULL_PTR; }
    match checked_div_i64(a, b) {
        Ok(q) => { *out_quot = q; VURO_HARDENING_OK }
        Err(NumericError::DivByZero) => VURO_ERR_DIV_BY_ZERO,
        Err(NumericError::Overflow) => VURO_ERR_OVERFLOW,
        Err(_) => VURO_ERR_INVALID_ARG,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_checked_rem_i64(a: i64, b: i64, out_rem: *mut i64) -> i32 {
    if out_rem.is_null() { return VURO_ERR_NULL_PTR; }
    match checked_rem_i64(a, b) {
        Ok(r) => { *out_rem = r; VURO_HARDENING_OK }
        Err(NumericError::DivByZero) => VURO_ERR_DIV_BY_ZERO,
        Err(NumericError::Overflow) => VURO_ERR_OVERFLOW,
        Err(_) => VURO_ERR_INVALID_ARG,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_json_validate_strict(ptr: *const u8, len: usize, max_depth: usize) -> i32 {
    if len > 0 && ptr.is_null() { return VURO_ERR_NULL_PTR; }
    let bytes = if len == 0 { &[] } else { slice::from_raw_parts(ptr, len) };
    let depth = if max_depth == 0 { DEFAULT_MAX_DEPTH } else { max_depth };
    validate_json_strict(bytes, depth).map_or_else(map_json_err, |_| VURO_HARDENING_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_validate_typed_array(kind: u8, byte_offset: u64, length: u64, buf_len: u64, out_byte_len: *mut u64) -> i32 {
    let Some(ta_kind) = TypedArrayKind::from_u8(kind) else { return VURO_ERR_INVALID_ARG; };
    match validate_typed_array_view(ta_kind, byte_offset, length, buf_len) {
        Ok(v) => { if !out_byte_len.is_null() { *out_byte_len = v.byte_length; } VURO_HARDENING_OK }
        Err(e) => map_lease_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_seeded_hash64(ptr: *const u8, len: usize, k0: u64, k1: u64) -> u64 {
    let bytes = if len == 0 || ptr.is_null() { &[] } else { slice::from_raw_parts(ptr, len) };
    SeededHasher::hash_bytes_with_seed(bytes, k0, k1)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_process_hash64(ptr: *const u8, len: usize) -> u64 {
    let bytes = if len == 0 || ptr.is_null() { &[] } else { slice::from_raw_parts(ptr, len) };
    let (k0, k1) = process_seed();
    SeededHasher::hash_bytes_with_seed(bytes, k0, k1)
}
