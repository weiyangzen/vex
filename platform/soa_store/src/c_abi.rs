//! Strict ISO C11 ABI exports (`libvex_soa_store.a`) matching `include/vex_soa_store.h`.

use std::ffi::{c_char, c_void, CStr};
use std::mem::size_of;
use std::{ptr, slice};

use crate::crc32c::crc32c;
use crate::mmap_seg::PinnedColumnView;
use crate::store::{HybridQuery, SoaStore};
use crate::vector::dot_i8_simd;
use crate::{BlobRef, SoaError, StandardDoc32};

pub const VEX_SOA_OK: i32 = 0;
pub const VEX_SOA_ERR_NULL_PTR: i32 = -1;
pub const VEX_SOA_ERR_INVALID_ARG: i32 = -2;
pub const VEX_SOA_ERR_IO_MMAP: i32 = -3;
pub const VEX_SOA_ERR_CORRUPT_CRC: i32 = -4;
pub const VEX_SOA_ERR_STORE_PINNED: i32 = -5;
pub const VEX_SOA_ERR_TYPE_MISMATCH: i32 = -6;
pub const VEX_SOA_ERR_OUT_OF_BOUNDS: i32 = -7;

pub struct VexSoaHandle { pub inner: SoaStore<StandardDoc32> }

#[repr(C)]
pub struct VexPinnedSlice {
    pub ptr: *const c_void,
    pub len: usize,
    pub elem_size: usize,
    pub perceus_rc: i32,
    pub active_pins: u32,
    pub _guard: *mut c_void,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VexHybridHit {
    pub row_id: u32,
    pub rrf_score: f32,
    pub bm25_score: f32,
    pub vector_score: f32,
    pub fts_rank: u32,
    pub vec_rank: u32,
}

const _: () = { assert!(size_of::<VexHybridHit>() == 24); };

enum ErasedPinGuard {
    U64(PinnedColumnView<'static, u64>),
    I64(PinnedColumnView<'static, i64>),
    F32(PinnedColumnView<'static, f32>),
    U32(PinnedColumnView<'static, u32>),
    Blob(PinnedColumnView<'static, BlobRef>),
    I8(PinnedColumnView<'static, i8>),
    U8(PinnedColumnView<'static, u8>),
}

fn map_err(e: SoaError) -> i32 {
    match e {
        SoaError::StorePinned { .. } | SoaError::WriterActive => VEX_SOA_ERR_STORE_PINNED,
        SoaError::TypeMismatch { .. } => VEX_SOA_ERR_TYPE_MISMATCH,
        SoaError::OutOfBounds { .. } | SoaError::InvalidColumn { .. } => VEX_SOA_ERR_OUT_OF_BOUNDS,
        SoaError::Crc32cMismatch { .. } | SoaError::CorruptHeader(_) | SoaError::SchemaMismatch => VEX_SOA_ERR_CORRUPT_CRC,
        SoaError::IoOs { .. } => VEX_SOA_ERR_IO_MMAP,
        _ => VEX_SOA_ERR_INVALID_ARG,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_crc32c(data: *const u8, len: usize) -> u32 {
    crc32c(if len == 0 || data.is_null() { &[] } else { slice::from_raw_parts(data, len) })
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_dot_i8_simd(a: *const i8, b: *const i8, dim: usize) -> i32 {
    if dim == 0 || a.is_null() || b.is_null() { return 0; }
    dot_i8_simd(slice::from_raw_parts(a, dim), slice::from_raw_parts(b, dim))
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_open(dir_path: *const c_char) -> *mut VexSoaHandle {
    if dir_path.is_null() { return ptr::null_mut(); }
    let Ok(p) = CStr::from_ptr(dir_path).to_str() else { return ptr::null_mut(); };
    SoaStore::<StandardDoc32>::open(p).map_or(ptr::null_mut(), |inner| Box::into_raw(Box::new(VexSoaHandle { inner })))
}

#[no_mangle] pub unsafe extern "C" fn vex_soa_close(handle: *mut VexSoaHandle) { if !handle.is_null() { drop(Box::from_raw(handle)); } }
#[no_mangle] pub unsafe extern "C" fn vex_soa_row_count(handle: *const VexSoaHandle) -> usize { handle.as_ref().map_or(0, |h| h.inner.len()) }
#[no_mangle] pub unsafe extern "C" fn vex_soa_active_pins(handle: *const VexSoaHandle) -> u32 { handle.as_ref().map_or(0, |h| h.inner.active_pins()) }

#[no_mangle]
pub unsafe extern "C" fn vex_soa_state_crc32c(handle: *const VexSoaHandle, out_crc32c: *mut u32) -> i32 {
    let (Some(h), false) = (handle.as_ref(), out_crc32c.is_null()) else { return VEX_SOA_ERR_NULL_PTR; };
    match h.inner.compute_state_crc32c() {
        Ok(c) => { *out_crc32c = c; VEX_SOA_OK }
        Err(e) => map_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_append_doc32(
    handle: *const VexSoaHandle, doc_id: u64, timestamp: i64, weight: f32, flags: u32,
    body_utf8: *const u8, body_len: usize, vec32_i8: *const i8, vec_scale: f32, out_row_id: *mut u32,
) -> i32 {
    let Some(h) = handle.as_ref() else { return VEX_SOA_ERR_NULL_PTR; };
    if (body_len > 0 && body_utf8.is_null()) || vec32_i8.is_null() { return VEX_SOA_ERR_NULL_PTR; }
    let raw_body = if body_len == 0 { &[] } else { slice::from_raw_parts(body_utf8, body_len) };
    let Ok(body_str) = std::str::from_utf8(raw_body) else { return VEX_SOA_ERR_INVALID_ARG; };
    let mut emb = [0i8; 32];
    emb.copy_from_slice(slice::from_raw_parts(vec32_i8, 32));
    let doc = StandardDoc32 { doc_id, timestamp, weight, flags, body: body_str.to_owned(), embedding_i8: emb, embedding_scale: vec_scale };
    match h.inner.append(&doc) {
        Ok(rid) => { if !out_row_id.is_null() { *out_row_id = rid; } VEX_SOA_OK }
        Err(e) => map_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_truncate(handle: *const VexSoaHandle, new_row_count: usize) -> i32 {
    let Some(h) = handle.as_ref() else { return VEX_SOA_ERR_NULL_PTR; };
    h.inner.truncate(new_row_count).map_or_else(map_err, |_| VEX_SOA_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_checkpoint(handle: *const VexSoaHandle, out_lsn: *mut u64) -> i32 {
    let Some(h) = handle.as_ref() else { return VEX_SOA_ERR_NULL_PTR; };
    match h.inner.checkpoint() {
        Ok(lsn) => { if !out_lsn.is_null() { *out_lsn = lsn; } VEX_SOA_OK }
        Err(e) => map_err(e),
    }
}

unsafe fn export_pin<T: Copy + 'static>(
    pin: PinnedColumnView<'_, T>, wrap: fn(PinnedColumnView<'static, T>) -> ErasedPinGuard, out_slice: *mut VexPinnedSlice,
) -> i32 {
    let (ptr_void, len, perceus_rc, active_pins) = (pin.as_ptr() as *const c_void, pin.len(), pin.perceus_rc(), pin.store_active_pins());
    let static_pin: PinnedColumnView<'static, T> = std::mem::transmute(pin);
    *out_slice = VexPinnedSlice {
        ptr: ptr_void, len, elem_size: size_of::<T>(), perceus_rc, active_pins,
        _guard: Box::into_raw(Box::new(wrap(static_pin))) as *mut c_void,
    };
    VEX_SOA_OK
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_pin_column(handle: *const VexSoaHandle, col_idx: u32, out_slice: *mut VexPinnedSlice) -> i32 {
    let (Some(h), false) = (handle.as_ref(), out_slice.is_null()) else { return VEX_SOA_ERR_NULL_PTR; };
    match col_idx {
        0 => h.inner.pin_column::<u64>(0).map_or_else(map_err, |p| export_pin(p, ErasedPinGuard::U64, out_slice)),
        1 => h.inner.pin_column::<i64>(1).map_or_else(map_err, |p| export_pin(p, ErasedPinGuard::I64, out_slice)),
        2 => h.inner.pin_column::<f32>(2).map_or_else(map_err, |p| export_pin(p, ErasedPinGuard::F32, out_slice)),
        3 => h.inner.pin_column::<u32>(3).map_or_else(map_err, |p| export_pin(p, ErasedPinGuard::U32, out_slice)),
        4 => h.inner.pin_column::<BlobRef>(4).map_or_else(map_err, |p| export_pin(p, ErasedPinGuard::Blob, out_slice)),
        _ => VEX_SOA_ERR_OUT_OF_BOUNDS,
    }
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_pin_vectors(handle: *const VexSoaHandle, out_slice: *mut VexPinnedSlice) -> i32 {
    let (Some(h), false) = (handle.as_ref(), out_slice.is_null()) else { return VEX_SOA_ERR_NULL_PTR; };
    h.inner.pin_vector_block().map_or_else(map_err, |p| export_pin(p, ErasedPinGuard::I8, out_slice))
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_pin_fts_postings(handle: *const VexSoaHandle, out_slice: *mut VexPinnedSlice) -> i32 {
    let (Some(h), false) = (handle.as_ref(), out_slice.is_null()) else { return VEX_SOA_ERR_NULL_PTR; };
    h.inner.pin_fts_postings_block().map_or_else(map_err, |p| export_pin(p, ErasedPinGuard::U32, out_slice))
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_pin_wal(handle: *const VexSoaHandle, out_slice: *mut VexPinnedSlice) -> i32 {
    let (Some(h), false) = (handle.as_ref(), out_slice.is_null()) else { return VEX_SOA_ERR_NULL_PTR; };
    h.inner.pin_wal_block().map_or_else(map_err, |p| export_pin(p, ErasedPinGuard::U8, out_slice))
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_unpin_slice(slice_ptr: *mut VexPinnedSlice) -> i32 {
    let Some(s) = slice_ptr.as_mut() else { return VEX_SOA_ERR_NULL_PTR; };
    if s._guard.is_null() { return VEX_SOA_ERR_INVALID_ARG; }
    match *Box::from_raw(s._guard as *mut ErasedPinGuard) {
        ErasedPinGuard::U64(p) => drop(p), ErasedPinGuard::I64(p) => drop(p),
        ErasedPinGuard::F32(p) => drop(p), ErasedPinGuard::U32(p) => drop(p),
        ErasedPinGuard::Blob(p) => drop(p), ErasedPinGuard::I8(p) => drop(p),
        ErasedPinGuard::U8(p) => drop(p),
    }
    s.ptr = ptr::null(); s.len = 0; s._guard = ptr::null_mut();
    VEX_SOA_OK
}

#[no_mangle]
pub unsafe extern "C" fn vex_soa_query_hybrid_rrf32(
    handle: *const VexSoaHandle, query_utf8: *const c_char, query_vec32_i8: *const i8,
    query_vec_scale: f32, top_k: usize, out_hits: *mut VexHybridHit, out_count: *mut usize,
) -> i32 {
    let Some(h) = handle.as_ref() else { return VEX_SOA_ERR_NULL_PTR; };
    if out_count.is_null() || (top_k > 0 && out_hits.is_null()) { return VEX_SOA_ERR_NULL_PTR; }
    let text = if query_utf8.is_null() { "" } else {
        let Ok(s) = CStr::from_ptr(query_utf8).to_str() else { return VEX_SOA_ERR_INVALID_ARG; };
        s
    };
    let qvec: &[i8] = if query_vec32_i8.is_null() { &[] } else { slice::from_raw_parts(query_vec32_i8, 32) };
    let mut q = HybridQuery::new(text, qvec, top_k);
    q.query_vec_scale = query_vec_scale;
    match h.inner.query_hybrid_rrf(q) {
        Ok(hits) => {
            for (i, hit) in hits.iter().enumerate() {
                *out_hits.add(i) = VexHybridHit {
                    row_id: hit.row_id, rrf_score: hit.rrf_score, bm25_score: hit.bm25_score,
                    vector_score: hit.vector_score, fts_rank: hit.fts_rank.unwrap_or(0), vec_rank: hit.vec_rank.unwrap_or(0),
                };
            }
            *out_count = hits.len();
            VEX_SOA_OK
        }
        Err(e) => map_err(e),
    }
}
