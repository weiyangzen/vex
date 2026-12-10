//! C11 ABI exports (`libvuro_host_abi_v2.a`) matching `include/vuro_host_abi_v2.h`.

use std::ffi::{c_char, CStr};
use std::mem::size_of;
use std::{ptr, slice};

use vuro_hardening::AtomicOrder;

use crate::arena_slab::SlabError;
use crate::crc32::crc32_ieee;
use crate::lease_v2::{ExternalBufferLeaseV2, LeaseV2Error};
use crate::ring::{compute_ring_layout, RingConfig, RingError, RingMode, ShmRing};
use crate::shm::{ShmError, ShmRegion};
use crate::{
    VuroBufferLeaseV2, VuroFrameDesc, VuroLeaseTokenV2, VuroShmRingHdr, VURO_BUF_V2_ATTACHED,
    VURO_BUF_V2_SHARED, VURO_CAP_ALL, VURO_LEASE_FLAG_SHARED_ARRAY, VURO_RING_FLAG_CRC32,
};

pub const VURO_ABI_V2_OK: i32 = 0;
pub const VURO_ABI_V2_ERR_NULL_PTR: i32 = -1;
pub const VURO_ABI_V2_ERR_INVALID_ARG: i32 = -2;
pub const VURO_ABI_V2_ERR_OS_MMAP: i32 = -3;
pub const VURO_ABI_V2_ERR_BAD_MAGIC: i32 = -4;
pub const VURO_ABI_V2_ERR_CAP_DENIED: i32 = -5;
pub const VURO_ABI_V2_ERR_RING_FULL: i32 = -6;
pub const VURO_ABI_V2_ERR_RING_EMPTY: i32 = -7;
pub const VURO_ABI_V2_ERR_RING_CLOSED: i32 = -8;
pub const VURO_ABI_V2_ERR_SLAB_EXHAUSTED: i32 = -9;
pub const VURO_ABI_V2_ERR_STALE_ABA_GEN: i32 = -10;
pub const VURO_ABI_V2_ERR_CRC_MISMATCH: i32 = -11;
pub const VURO_ABI_V2_ERR_PAYLOAD_TOO_BIG: i32 = -12;
pub const VURO_ABI_V2_ERR_LEASE_BUSY: i32 = -13;
pub const VURO_ABI_V2_ERR_DETACHED: i32 = -14;
pub const VURO_ABI_V2_ERR_OUT_OF_BOUNDS: i32 = -15;
pub const VURO_ABI_V2_ERR_STALE_EPOCH: i32 = -16;
pub const VURO_ABI_V2_ERR_IMMUTABLE: i32 = -17;
pub const VURO_ABI_V2_ERR_NOT_RESIZABLE: i32 = -18;
pub const VURO_ABI_V2_ERR_WASM_PAGE_LIMIT: i32 = -19;
pub const VURO_ABI_V2_ERR_SAB_MUT_PROHIBITED: i32 = -20;
pub const VURO_ABI_V2_ERR_SAB_REQUIRES_ATOMIC: i32 = -21;
pub const VURO_ABI_V2_ERR_UNALIGNED: i32 = -22;

pub struct VuroShmHandle { pub inner: ShmRegion }

fn map_shm_err(e: ShmError) -> i32 {
    match e {
        ShmError::OutOfBounds { .. } => VURO_ABI_V2_ERR_OUT_OF_BOUNDS,
        ShmError::UnalignedAccess { .. } => VURO_ABI_V2_ERR_UNALIGNED,
        ShmError::OsError { .. } => VURO_ABI_V2_ERR_OS_MMAP,
        _ => VURO_ABI_V2_ERR_INVALID_ARG,
    }
}

fn map_ring_err(e: RingError) -> i32 {
    match e {
        RingError::Shm(s) => map_shm_err(s),
        RingError::BadMagic { .. } => VURO_ABI_V2_ERR_BAD_MAGIC,
        RingError::CapabilityDenied { .. } => VURO_ABI_V2_ERR_CAP_DENIED,
        RingError::RingFull => VURO_ABI_V2_ERR_RING_FULL,
        RingError::RingEmpty => VURO_ABI_V2_ERR_RING_EMPTY,
        RingError::RingClosed => VURO_ABI_V2_ERR_RING_CLOSED,
        RingError::PayloadTooLarge { .. } | RingError::BufferTooSmall { .. } => VURO_ABI_V2_ERR_PAYLOAD_TOO_BIG,
        RingError::Slab(SlabError::SlabExhausted) => VURO_ABI_V2_ERR_SLAB_EXHAUSTED,
        RingError::Slab(SlabError::StaleAbaGeneration { .. }) => VURO_ABI_V2_ERR_STALE_ABA_GEN,
        RingError::CrcMismatch { .. } => VURO_ABI_V2_ERR_CRC_MISMATCH,
        _ => VURO_ABI_V2_ERR_INVALID_ARG,
    }
}

fn map_lease_err(e: LeaseV2Error) -> i32 {
    match e {
        LeaseV2Error::Shm(s) => map_shm_err(s),
        LeaseV2Error::BadMagic { .. } => VURO_ABI_V2_ERR_BAD_MAGIC,
        LeaseV2Error::CapabilityDenied { .. } => VURO_ABI_V2_ERR_CAP_DENIED,
        LeaseV2Error::LeaseBusy { .. } => VURO_ABI_V2_ERR_LEASE_BUSY,
        LeaseV2Error::Detached => VURO_ABI_V2_ERR_DETACHED,
        LeaseV2Error::OutOfBounds => VURO_ABI_V2_ERR_OUT_OF_BOUNDS,
        LeaseV2Error::UnalignedOffset { .. } => VURO_ABI_V2_ERR_UNALIGNED,
        LeaseV2Error::StaleEpoch { .. } => VURO_ABI_V2_ERR_STALE_EPOCH,
        LeaseV2Error::StaleAbaGeneration { .. } => VURO_ABI_V2_ERR_STALE_ABA_GEN,
        LeaseV2Error::ImmutableBuffer => VURO_ABI_V2_ERR_IMMUTABLE,
        LeaseV2Error::NotResizable => VURO_ABI_V2_ERR_NOT_RESIZABLE,
        LeaseV2Error::WasmPageLimitExceeded => VURO_ABI_V2_ERR_WASM_PAGE_LIMIT,
        LeaseV2Error::SharedMutLeaseProhibited => VURO_ABI_V2_ERR_SAB_MUT_PROHIBITED,
        LeaseV2Error::SharedRequiresAtomic | LeaseV2Error::SharedCannotDetach => VURO_ABI_V2_ERR_SAB_REQUIRES_ATOMIC,
        _ => VURO_ABI_V2_ERR_INVALID_ARG,
    }
}

#[no_mangle] pub extern "C" fn vuro_abi_v2_sizeof_ring_hdr() -> usize { size_of::<VuroShmRingHdr>() }
#[no_mangle] pub extern "C" fn vuro_abi_v2_sizeof_frame_desc() -> usize { size_of::<VuroFrameDesc>() }
#[no_mangle] pub extern "C" fn vuro_abi_v2_sizeof_lease_v2() -> usize { size_of::<VuroBufferLeaseV2>() }
#[no_mangle] pub extern "C" fn vuro_abi_v2_ring_required_bytes(cap: u32, slots: u32, slot_sz: u32) -> usize {
    compute_ring_layout(cap, slots, slot_sz).map_or(0, |l| l.total_bytes)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_abi_v2_crc32_ieee(data: *const u8, len: usize) -> u32 {
    crc32_ieee(if len == 0 || data.is_null() { &[] } else { slice::from_raw_parts(data, len) })
}

#[no_mangle]
pub extern "C" fn vuro_shm_create_anon(byte_len: usize) -> *mut VuroShmHandle {
    ShmRegion::new_anonymous(byte_len).map_or(ptr::null_mut(), |inner| Box::into_raw(Box::new(VuroShmHandle { inner })))
}

#[no_mangle]
pub unsafe extern "C" fn vuro_shm_open_file(path: *const c_char, byte_len: usize, create_and_truncate: bool, unlink_on_close: bool) -> *mut VuroShmHandle {
    if path.is_null() { return ptr::null_mut(); }
    let Ok(p) = CStr::from_ptr(path).to_str() else { return ptr::null_mut(); };
    ShmRegion::open_file(p, byte_len, create_and_truncate, unlink_on_close)
        .map_or(ptr::null_mut(), |inner| Box::into_raw(Box::new(VuroShmHandle { inner })))
}

#[no_mangle] pub unsafe extern "C" fn vuro_shm_destroy(shm: *mut VuroShmHandle) { if !shm.is_null() { drop(Box::from_raw(shm)); } }
#[no_mangle] pub unsafe extern "C" fn vuro_shm_base_ptr(shm: *const VuroShmHandle) -> *mut u8 { shm.as_ref().map_or(ptr::null_mut(), |h| h.inner.as_ptr()) }
#[no_mangle] pub unsafe extern "C" fn vuro_shm_byte_len(shm: *const VuroShmHandle) -> usize { shm.as_ref().map_or(0, |h| h.inner.mapped_len()) }

#[no_mangle]
pub unsafe extern "C" fn vuro_ring_init_in_shm(
    shm: *mut VuroShmHandle, ring_offset: usize, mode: u16, ring_capacity: u32,
    slab_slot_count: u32, slab_slot_size: u32, init_flags: u32, capabilities: u32,
) -> i32 {
    let Some(h) = shm.as_ref() else { return VURO_ABI_V2_ERR_NULL_PTR; };
    let Some(ring_mode) = RingMode::from_u16(mode) else { return VURO_ABI_V2_ERR_INVALID_ARG; };
    let cfg = RingConfig { mode: ring_mode, ring_capacity, slab_slot_count, slab_slot_size, enable_crc32: (init_flags & VURO_RING_FLAG_CRC32) != 0, capabilities };
    ShmRing::init_in_shm(&h.inner, ring_offset, cfg).map_or_else(map_ring_err, |_| VURO_ABI_V2_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_ring_try_send(
    shm: *const VuroShmHandle, ring_offset: usize, caller_caps: u32, msg_type: u32, payload: *const u8, payload_len: u32,
) -> i32 {
    let Some(h) = shm.as_ref() else { return VURO_ABI_V2_ERR_NULL_PTR; };
    if payload_len > 0 && payload.is_null() { return VURO_ABI_V2_ERR_NULL_PTR; }
    let ring = match ShmRing::attach_in_shm(&h.inner, ring_offset, caller_caps) { Ok(r) => r, Err(e) => return map_ring_err(e) };
    let bytes = if payload_len == 0 { &[] } else { slice::from_raw_parts(payload, payload_len as usize) };
    ring.try_send(msg_type, bytes).map_or_else(map_ring_err, |_| VURO_ABI_V2_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_ring_try_recv(
    shm: *const VuroShmHandle, ring_offset: usize, caller_caps: u32,
    out_msg_type: *mut u32, out_buf: *mut u8, out_buf_cap: u32, out_payload_len: *mut u32,
) -> i32 {
    let Some(h) = shm.as_ref() else { return VURO_ABI_V2_ERR_NULL_PTR; };
    let ring = match ShmRing::attach_in_shm(&h.inner, ring_offset, caller_caps) { Ok(r) => r, Err(e) => return map_ring_err(e) };
    let frame = match ring.try_recv_zero_copy() { Ok(f) => f, Err(e) => return map_ring_err(e) };
    let data = frame.as_bytes();
    if data.len() > out_buf_cap as usize { return VURO_ABI_V2_ERR_PAYLOAD_TOO_BIG; }
    if !data.is_empty() {
        if out_buf.is_null() { return VURO_ABI_V2_ERR_NULL_PTR; }
        ptr::copy_nonoverlapping(data.as_ptr(), out_buf, data.len());
    }
    if !out_msg_type.is_null() { *out_msg_type = frame.msg_type(); }
    if !out_payload_len.is_null() { *out_payload_len = data.len() as u32; }
    VURO_ABI_V2_OK
}

fn attach_lease_c<'a>(shm: *const VuroShmHandle, ctrl_offset: usize, caps: u32) -> Result<ExternalBufferLeaseV2<'a>, i32> {
    let h = unsafe { shm.as_ref() }.ok_or(VURO_ABI_V2_ERR_NULL_PTR)?;
    ExternalBufferLeaseV2::attach(&h.inner, ctrl_offset, caps).map_err(map_lease_err)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_lease_v2_init_in_shm(
    shm: *mut VuroShmHandle, ctrl_offset: usize, data_offset: usize, initial_len: u64, max_len: u64, flags: u32, capabilities: u32,
) -> i32 {
    let Some(h) = shm.as_ref() else { return VURO_ABI_V2_ERR_NULL_PTR; };
    let st = if (flags & VURO_LEASE_FLAG_SHARED_ARRAY) != 0 { VURO_BUF_V2_SHARED } else { VURO_BUF_V2_ATTACHED };
    ExternalBufferLeaseV2::init_raw(&h.inner, ctrl_offset, data_offset, initial_len, max_len, st, flags, capabilities)
        .map_or_else(map_lease_err, |_| VURO_ABI_V2_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_lease_v2_acquire_read(
    shm: *const VuroShmHandle, ctrl_offset: usize, caller_caps: u32,
    out_ptr: *mut *const u8, out_len: *mut u64, out_token: *mut VuroLeaseTokenV2,
) -> i32 {
    if out_token.is_null() { return VURO_ABI_V2_ERR_NULL_PTR; }
    let lease = match attach_lease_c(shm, ctrl_offset, caller_caps) { Ok(l) => l, Err(c) => return c };
    match lease.acquire_read_token() {
        Ok((tok, p, len)) => {
            if !out_ptr.is_null() { *out_ptr = p; }
            if !out_len.is_null() { *out_len = len as u64; }
            *out_token = tok;
            VURO_ABI_V2_OK
        }
        Err(e) => map_lease_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_lease_v2_acquire_write(
    shm: *const VuroShmHandle, ctrl_offset: usize, caller_caps: u32,
    out_ptr: *mut *mut u8, out_len: *mut u64, out_token: *mut VuroLeaseTokenV2,
) -> i32 {
    if out_token.is_null() { return VURO_ABI_V2_ERR_NULL_PTR; }
    let lease = match attach_lease_c(shm, ctrl_offset, caller_caps) { Ok(l) => l, Err(c) => return c };
    match lease.acquire_write_token() {
        Ok((tok, p, len)) => {
            if !out_ptr.is_null() { *out_ptr = p; }
            if !out_len.is_null() { *out_len = len as u64; }
            *out_token = tok;
            VURO_ABI_V2_OK
        }
        Err(e) => map_lease_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_lease_v2_release(shm: *const VuroShmHandle, ctrl_offset: usize, token: VuroLeaseTokenV2) -> i32 {
    match attach_lease_c(shm, ctrl_offset, VURO_CAP_ALL) {
        Ok(l) => l.release_token(token).map_or_else(map_lease_err, |_| VURO_ABI_V2_OK),
        Err(c) => c,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_lease_v2_resize(shm: *const VuroShmHandle, ctrl_offset: usize, caller_caps: u32, new_len: u64) -> i32 {
    match attach_lease_c(shm, ctrl_offset, caller_caps) {
        Ok(l) => l.resize(new_len as usize).map_or_else(map_lease_err, |_| VURO_ABI_V2_OK),
        Err(c) => c,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_lease_v2_wasm_grow(shm: *const VuroShmHandle, ctrl_offset: usize, caller_caps: u32, delta_pages: u32, out_old_pages: *mut u32) -> i32 {
    let lease = match attach_lease_c(shm, ctrl_offset, caller_caps) { Ok(l) => l, Err(c) => return c };
    match lease.wasm_grow(delta_pages) {
        Ok(old) => { if !out_old_pages.is_null() { *out_old_pages = old; } VURO_ABI_V2_OK }
        Err(e) => map_lease_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_lease_v2_detach(shm: *const VuroShmHandle, ctrl_offset: usize, caller_caps: u32) -> i32 {
    match attach_lease_c(shm, ctrl_offset, caller_caps) {
        Ok(l) => l.detach().map_or_else(map_lease_err, |_| VURO_ABI_V2_OK),
        Err(c) => c,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_lease_v2_sab_atomic_load_u32(shm: *const VuroShmHandle, ctrl_offset: usize, caller_caps: u32, byte_offset: u64, out_val: *mut u32) -> i32 {
    if out_val.is_null() { return VURO_ABI_V2_ERR_NULL_PTR; }
    let lease = match attach_lease_c(shm, ctrl_offset, caller_caps) { Ok(l) => l, Err(c) => return c };
    match lease.sab_atomic_load_u32(byte_offset as usize, AtomicOrder::Acquire) {
        Ok(v) => { *out_val = v; VURO_ABI_V2_OK }
        Err(e) => map_lease_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_lease_v2_sab_atomic_store_u32(shm: *const VuroShmHandle, ctrl_offset: usize, caller_caps: u32, byte_offset: u64, val: u32) -> i32 {
    match attach_lease_c(shm, ctrl_offset, caller_caps) {
        Ok(l) => l.sab_atomic_store_u32(byte_offset as usize, val, AtomicOrder::Release).map_or_else(map_lease_err, |_| VURO_ABI_V2_OK),
        Err(c) => c,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_lease_v2_sab_atomic_add_u32(shm: *const VuroShmHandle, ctrl_offset: usize, caller_caps: u32, byte_offset: u64, delta: u32, out_old: *mut u32) -> i32 {
    let lease = match attach_lease_c(shm, ctrl_offset, caller_caps) { Ok(l) => l, Err(c) => return c };
    match lease.sab_atomic_fetch_add_u32(byte_offset as usize, delta, AtomicOrder::AcqRel) {
        Ok(old) => { if !out_old.is_null() { *out_old = old; } VURO_ABI_V2_OK }
        Err(e) => map_lease_err(e),
    }
}
