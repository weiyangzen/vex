//! C11 ABI entry points exported into `libvex_hardening.a` and declared in `include/vex_hardening.h`.

use std::{ptr, slice};

use crate::buffer_lease::{AtomicOrder, ExternalBufferLease, LeaseError, LeaseToken, TypedArrayKind, validate_typed_array_view};
use crate::json_sec::{JsonSecError, DEFAULT_MAX_DEPTH, validate_json_strict};
use crate::numerics::{NumericError, checked_div_i64, checked_rem_i64, double_to_i32, double_to_u32, f16_to_f64, f64_to_f16, to_uint8_clamp};
use crate::quota::{QuotaError, SandboxQuota};
use crate::seeded_hash::{SeededHasher, process_seed};
use crate::stack_guard::{InterruptLevel, VexStackGuard};

pub const VEX_HARDENING_OK: i32 = 0;
pub const VEX_HARDENING_SOFT_LIMIT: i32 = 1;
pub const VEX_ERR_NULL_PTR: i32 = -1;
pub const VEX_ERR_INVALID_ARG: i32 = -2;
pub const VEX_ERR_OVERFLOW: i32 = -3;
pub const VEX_ERR_DIV_BY_ZERO: i32 = -4;
pub const VEX_ERR_QUOTA_EXCEEDED: i32 = -5;
pub const VEX_ERR_INJECTED_OOM: i32 = -6;
pub const VEX_ERR_LEASE_BUSY: i32 = -7;
pub const VEX_ERR_DETACHED: i32 = -8;
pub const VEX_ERR_OUT_OF_BOUNDS: i32 = -9;
pub const VEX_ERR_UNALIGNED: i32 = -10;
pub const VEX_ERR_SHARED_REQUIRES_ATOMIC: i32 = -11;
pub const VEX_ERR_IMMUTABLE: i32 = -12;
pub const VEX_ERR_WASM_PAGE_LIMIT: i32 = -13;
pub const VEX_ERR_JSON_INVALID: i32 = -14;
pub const VEX_ERR_JSON_MAX_DEPTH: i32 = -15;
pub const VEX_ERR_JSON_LONE_SURROGATE: i32 = -16;
pub const VEX_ERR_JSON_INVALID_UTF8: i32 = -17;
pub const VEX_ERR_JSON_TRAILING_BYTES: i32 = -18;

fn map_lease_err(e: LeaseError) -> i32 {
    match e {
        LeaseError::LeaseBusy { .. } => VEX_ERR_LEASE_BUSY,
        LeaseError::Detached => VEX_ERR_DETACHED,
        LeaseError::OutOfBounds => VEX_ERR_OUT_OF_BOUNDS,
        LeaseError::UnalignedOffset { .. } => VEX_ERR_UNALIGNED,
        LeaseError::ByteLengthOverflow | LeaseError::LeaseOverflow => VEX_ERR_OVERFLOW,
        LeaseError::SharedRequiresAtomic | LeaseError::SharedCannotDetach => VEX_ERR_SHARED_REQUIRES_ATOMIC,
        LeaseError::ImmutableBuffer => VEX_ERR_IMMUTABLE,
        LeaseError::WasmPageLimitExceeded => VEX_ERR_WASM_PAGE_LIMIT,
        _ => VEX_ERR_INVALID_ARG,
    }
}

fn map_json_err(e: JsonSecError) -> i32 {
    match e {
        JsonSecError::MaxDepthExceeded => VEX_ERR_JSON_MAX_DEPTH,
        JsonSecError::LoneSurrogate { .. } => VEX_ERR_JSON_LONE_SURROGATE,
        JsonSecError::InvalidUtf8 => VEX_ERR_JSON_INVALID_UTF8,
        JsonSecError::TrailingBytes { .. } => VEX_ERR_JSON_TRAILING_BYTES,
        _ => VEX_ERR_JSON_INVALID,
    }
}

// --- VexHardeningQuota ---

#[no_mangle] pub extern "C" fn vex_quota_create(soft_limit: usize, hard_limit: usize) -> *mut SandboxQuota {
    SandboxQuota::new(soft_limit, hard_limit).map_or(ptr::null_mut(), |q| Box::into_raw(Box::new(q)))
}
#[no_mangle] pub unsafe extern "C" fn vex_quota_destroy(q: *mut SandboxQuota) { if !q.is_null() { drop(Box::from_raw(q)); } }
#[no_mangle] pub unsafe extern "C" fn vex_quota_release(q: *mut SandboxQuota, bytes: usize) -> usize { q.as_ref().map_or(0, |x| x.release(bytes)) }
#[no_mangle] pub unsafe extern "C" fn vex_quota_used_bytes(q: *const SandboxQuota) -> usize { q.as_ref().map_or(0, SandboxQuota::used_bytes) }
#[no_mangle] pub unsafe extern "C" fn vex_quota_arm_oom_countdown(q: *mut SandboxQuota, n: u64) { if let Some(x) = q.as_ref() { x.arm_oom_countdown(n); } }

#[no_mangle]
pub unsafe extern "C" fn vex_quota_reserve(q: *mut SandboxQuota, bytes: usize) -> i32 {
    let Some(quota) = q.as_ref() else { return VEX_ERR_NULL_PTR; };
    match quota.try_reserve(bytes) {
        Ok(res) => if res.soft_limit_crossed { VEX_HARDENING_SOFT_LIMIT } else { VEX_HARDENING_OK },
        Err(QuotaError::QuotaExceeded { .. }) => VEX_ERR_QUOTA_EXCEEDED,
        Err(QuotaError::InjectedOom) => VEX_ERR_INJECTED_OOM,
        Err(QuotaError::Overflow) => VEX_ERR_OVERFLOW,
        Err(QuotaError::InvalidLimits) => VEX_ERR_INVALID_ARG,
    }
}

// --- VexStackGuard ---

#[no_mangle] pub extern "C" fn vex_stack_guard_create(real_limit: usize) -> *mut VexStackGuard { Box::into_raw(Box::new(VexStackGuard::new(real_limit))) }
#[no_mangle] pub unsafe extern "C" fn vex_stack_guard_destroy(g: *mut VexStackGuard) { if !g.is_null() { drop(Box::from_raw(g)); } }
#[no_mangle] pub unsafe extern "C" fn vex_stack_guard_request_interrupt(g: *mut VexStackGuard, flag: u32) { if let Some(x) = g.as_ref() { x.request_interrupt(flag); } }
#[no_mangle] pub unsafe extern "C" fn vex_stack_guard_clear_interrupt(g: *mut VexStackGuard, flag: u32) { if let Some(x) = g.as_ref() { x.clear_interrupt(flag); } }
#[no_mangle] pub unsafe extern "C" fn vex_stack_guard_active_limit(g: *const VexStackGuard) -> usize { g.as_ref().map_or(0, VexStackGuard::active_limit) }

#[no_mangle]
pub unsafe extern "C" fn vex_stack_guard_poll(g: *const VexStackGuard, effect_level: u8, stack_ptr: usize) -> i32 {
    let Some(guard) = g.as_ref() else { return VEX_ERR_NULL_PTR; };
    let Some(level) = InterruptLevel::from_u8(effect_level) else { return VEX_ERR_INVALID_ARG; };
    guard.poll_watchdog(level, stack_ptr) as i32
}

// --- VexBufferLease ---

#[no_mangle] pub extern "C" fn vex_buffer_create_attached(len: usize) -> *mut ExternalBufferLease { Box::into_raw(Box::new(ExternalBufferLease::new_attached(len))) }
#[no_mangle] pub extern "C" fn vex_buffer_create_resizable(initial_len: usize, max_len: usize) -> *mut ExternalBufferLease { ExternalBufferLease::new_resizable(initial_len, max_len).map_or(ptr::null_mut(), |b| Box::into_raw(Box::new(b))) }
#[no_mangle] pub extern "C" fn vex_buffer_create_wasm(initial_pages: u32, max_pages: u32) -> *mut ExternalBufferLease { ExternalBufferLease::new_wasm_memory(initial_pages, max_pages).map_or(ptr::null_mut(), |b| Box::into_raw(Box::new(b))) }
#[no_mangle] pub extern "C" fn vex_buffer_create_shared(len: usize) -> *mut ExternalBufferLease { Box::into_raw(Box::new(ExternalBufferLease::new_shared(len))) }
#[no_mangle] pub unsafe extern "C" fn vex_buffer_destroy(b: *mut ExternalBufferLease) { if !b.is_null() { drop(Box::from_raw(b)); } }
#[no_mangle] pub unsafe extern "C" fn vex_buffer_epoch(b: *const ExternalBufferLease) -> u64 { b.as_ref().map_or(0, ExternalBufferLease::epoch) }
#[no_mangle] pub unsafe extern "C" fn vex_buffer_byte_len(b: *const ExternalBufferLease) -> usize { b.as_ref().map_or(0, ExternalBufferLease::byte_len) }
#[no_mangle] pub unsafe extern "C" fn vex_buffer_state(b: *const ExternalBufferLease) -> u8 { b.as_ref().map_or(u8::MAX, |x| x.state() as u8) }

#[no_mangle]
pub unsafe extern "C" fn vex_buffer_acquire_lease(b: *mut ExternalBufferLease, out_epoch: *mut u64) -> i32 {
    let Some(buf) = b.as_mut() else { return VEX_ERR_NULL_PTR; };
    match buf.acquire_lease() {
        Ok(tok) => { if !out_epoch.is_null() { *out_epoch = tok.epoch; } VEX_HARDENING_OK }
        Err(e) => map_lease_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vex_buffer_release_lease(b: *mut ExternalBufferLease, epoch: u64) -> i32 {
    let Some(buf) = b.as_mut() else { return VEX_ERR_NULL_PTR; };
    buf.release_lease(LeaseToken { epoch }).map_or_else(map_lease_err, |_| VEX_HARDENING_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vex_buffer_detach(b: *mut ExternalBufferLease) -> i32 {
    let Some(buf) = b.as_mut() else { return VEX_ERR_NULL_PTR; };
    buf.detach().map_or_else(map_lease_err, |_| VEX_HARDENING_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vex_buffer_resize(b: *mut ExternalBufferLease, new_len: usize) -> i32 {
    let Some(buf) = b.as_mut() else { return VEX_ERR_NULL_PTR; };
    buf.resize(new_len).map_or_else(map_lease_err, |_| VEX_HARDENING_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vex_buffer_wasm_grow(b: *mut ExternalBufferLease, delta_pages: u32, out_old_pages: *mut u32) -> i32 {
    let Some(buf) = b.as_mut() else { return VEX_ERR_NULL_PTR; };
    match buf.wasm_grow(delta_pages) {
        Ok(old) => { if !out_old_pages.is_null() { *out_old_pages = old; } VEX_HARDENING_OK }
        Err(e) => map_lease_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vex_buffer_atomic_load_u8(b: *const ExternalBufferLease, offset: usize, order: u8, out_val: *mut u8) -> i32 {
    let Some(buf) = b.as_ref() else { return VEX_ERR_NULL_PTR; };
    if out_val.is_null() { return VEX_ERR_NULL_PTR; }
    let Some(ord) = AtomicOrder::from_u8(order) else { return VEX_ERR_INVALID_ARG; };
    match buf.atomic_load_u8(offset, ord) { Ok(v) => { *out_val = v; VEX_HARDENING_OK } Err(e) => map_lease_err(e) }
}

#[no_mangle]
pub unsafe extern "C" fn vex_buffer_atomic_store_u8(b: *const ExternalBufferLease, offset: usize, val: u8, order: u8) -> i32 {
    let Some(buf) = b.as_ref() else { return VEX_ERR_NULL_PTR; };
    let Some(ord) = AtomicOrder::from_u8(order) else { return VEX_ERR_INVALID_ARG; };
    buf.atomic_store_u8(offset, val, ord).map_or_else(map_lease_err, |_| VEX_HARDENING_OK)
}

// --- Numerics, JSON Security, TypedArray Validation & Seeded Hash ---

#[no_mangle] pub extern "C" fn vex_double_to_i32(x: f64) -> i32 { double_to_i32(x) }
#[no_mangle] pub extern "C" fn vex_double_to_u32(x: f64) -> u32 { double_to_u32(x) }
#[no_mangle] pub extern "C" fn vex_to_uint8_clamp(x: f64) -> u8 { to_uint8_clamp(x) }
#[no_mangle] pub extern "C" fn vex_f64_to_f16(x: f64) -> u16 { f64_to_f16(x) }
#[no_mangle] pub extern "C" fn vex_f16_to_f64(bits: u16) -> f64 { f16_to_f64(bits) }

#[no_mangle]
pub unsafe extern "C" fn vex_checked_div_i64(a: i64, b: i64, out_quot: *mut i64) -> i32 {
    if out_quot.is_null() { return VEX_ERR_NULL_PTR; }
    match checked_div_i64(a, b) {
        Ok(q) => { *out_quot = q; VEX_HARDENING_OK }
        Err(NumericError::DivByZero) => VEX_ERR_DIV_BY_ZERO,
        Err(NumericError::Overflow) => VEX_ERR_OVERFLOW,
        Err(_) => VEX_ERR_INVALID_ARG,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vex_checked_rem_i64(a: i64, b: i64, out_rem: *mut i64) -> i32 {
    if out_rem.is_null() { return VEX_ERR_NULL_PTR; }
    match checked_rem_i64(a, b) {
        Ok(r) => { *out_rem = r; VEX_HARDENING_OK }
        Err(NumericError::DivByZero) => VEX_ERR_DIV_BY_ZERO,
        Err(NumericError::Overflow) => VEX_ERR_OVERFLOW,
        Err(_) => VEX_ERR_INVALID_ARG,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vex_json_validate_strict(ptr: *const u8, len: usize, max_depth: usize) -> i32 {
    if len > 0 && ptr.is_null() { return VEX_ERR_NULL_PTR; }
    let bytes = if len == 0 { &[] } else { slice::from_raw_parts(ptr, len) };
    let depth = if max_depth == 0 { DEFAULT_MAX_DEPTH } else { max_depth };
    validate_json_strict(bytes, depth).map_or_else(map_json_err, |_| VEX_HARDENING_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vex_validate_typed_array(kind: u8, byte_offset: u64, length: u64, buf_len: u64, out_byte_len: *mut u64) -> i32 {
    let Some(ta_kind) = TypedArrayKind::from_u8(kind) else { return VEX_ERR_INVALID_ARG; };
    match validate_typed_array_view(ta_kind, byte_offset, length, buf_len) {
        Ok(v) => { if !out_byte_len.is_null() { *out_byte_len = v.byte_length; } VEX_HARDENING_OK }
        Err(e) => map_lease_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vex_seeded_hash64(ptr: *const u8, len: usize, k0: u64, k1: u64) -> u64 {
    let bytes = if len == 0 || ptr.is_null() { &[] } else { slice::from_raw_parts(ptr, len) };
    SeededHasher::hash_bytes_with_seed(bytes, k0, k1)
}

#[no_mangle]
pub unsafe extern "C" fn vex_process_hash64(ptr: *const u8, len: usize) -> u64 {
    let bytes = if len == 0 || ptr.is_null() { &[] } else { slice::from_raw_parts(ptr, len) };
    let (k0, k1) = process_seed();
    SeededHasher::hash_bytes_with_seed(bytes, k0, k1)
}
