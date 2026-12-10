//! C-ABI entry points exported into `libvuro_runtime_mem.a` and declared in `include/vuro_rt.h`.

use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::atomic::Ordering;

use crate::arena::{Arena, ArenaMark, DEFAULT_SLAB_BYTES};
use crate::perceus::{
    header_from_payload, raw_alloc_at, raw_alloc_block, raw_dealloc_block, raw_dec_should_free,
    raw_dup, raw_is_unique, raw_make_shared, HEADER_ALIGN,
};
use crate::pool::{Handle, RawPool};
use crate::table::{alloc_c_column, c_column_len, free_c_column, ColType, SoaTable};
use crate::utf8::VuroStr;
use crate::CACHE_LINE_ALIGN;

// --- Lexical Bump Arena C-ABI ---

#[no_mangle]
pub extern "C" fn vuro_arena_create(initial_bytes: usize) -> *mut Arena {
    Box::into_raw(Box::new(Arena::with_capacity(if initial_bytes == 0 { DEFAULT_SLAB_BYTES } else { initial_bytes })))
}

#[no_mangle]
pub unsafe extern "C" fn vuro_arena_alloc(arena: *mut Arena, size: usize, align: usize) -> *mut u8 {
    let Some(a) = arena.as_mut() else { return ptr::null_mut(); };
    a.alloc_layout(size, if align == 0 { CACHE_LINE_ALIGN } else { align }).map_or(ptr::null_mut(), NonNull::as_ptr)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_arena_alloc_zeroed(arena: *mut Arena, size: usize, align: usize) -> *mut u8 {
    let Some(a) = arena.as_mut() else { return ptr::null_mut(); };
    a.alloc_zeroed(size, if align == 0 { CACHE_LINE_ALIGN } else { align }).map_or(ptr::null_mut(), NonNull::as_ptr)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_arena_mark(arena: *const Arena) -> ArenaMark {
    arena.as_ref().map_or(ArenaMark { slab_idx: 0, offset: 0, total_allocated: 0, epoch: u64::MAX }, Arena::mark)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_arena_rewind(arena: *mut Arena, mark: ArenaMark) -> bool {
    arena.as_mut().map_or(false, |a| a.rewind(mark))
}

#[no_mangle]
pub unsafe extern "C" fn vuro_arena_reset(arena: *mut Arena) {
    if let Some(a) = arena.as_mut() { a.reset(); }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_arena_bytes_used(arena: *const Arena) -> usize {
    arena.as_ref().map_or(0, Arena::bytes_used)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_arena_destroy(arena: *mut Arena) {
    if !arena.is_null() { drop(Box::from_raw(arena)); }
}

// --- Columnar SoA Slab & Table C-ABI ---

#[no_mangle] pub extern "C" fn vuro_soa_alloc_col_f32(count: usize) -> *mut f32 { alloc_c_column(count, 4) as *mut f32 }
#[no_mangle] pub extern "C" fn vuro_soa_alloc_col_f64(count: usize) -> *mut f64 { alloc_c_column(count, 8) as *mut f64 }
#[no_mangle] pub extern "C" fn vuro_soa_alloc_col_i64(count: usize) -> *mut i64 { alloc_c_column(count, 8) as *mut i64 }
#[no_mangle] pub extern "C" fn vuro_soa_alloc_col_i32(count: usize) -> *mut i32 { alloc_c_column(count, 4) as *mut i32 }
#[no_mangle] pub extern "C" fn vuro_soa_alloc_col_u64(count: usize) -> *mut u64 { alloc_c_column(count, 8) as *mut u64 }
#[no_mangle] pub extern "C" fn vuro_soa_alloc_col_u32(count: usize) -> *mut u32 { alloc_c_column(count, 4) as *mut u32 }
#[no_mangle] pub extern "C" fn vuro_soa_alloc_col_u8(count: usize) -> *mut u8 { alloc_c_column(count, 1) }
#[no_mangle] pub unsafe extern "C" fn vuro_soa_col_len(col_ptr: *const c_void) -> usize { c_column_len(col_ptr as *const u8) }
#[no_mangle] pub unsafe extern "C" fn vuro_soa_free_col(col_ptr: *mut c_void) { free_c_column(col_ptr as *mut u8); }

#[no_mangle]
pub unsafe extern "C" fn vuro_soa_table_create(col_types: *const u32, num_cols: usize, initial_cap: usize) -> *mut SoaTable {
    if num_cols > 0 && col_types.is_null() { return ptr::null_mut(); }
    let raw = if num_cols == 0 { &[] } else { slice::from_raw_parts(col_types, num_cols) };
    let mut schema = Vec::with_capacity(num_cols);
    for &t in raw {
        let Some(ct) = ColType::from_u32(t) else { return ptr::null_mut(); };
        schema.push(ct);
    }
    SoaTable::new(&schema, initial_cap).map_or(ptr::null_mut(), |t| Box::into_raw(Box::new(t)))
}

#[no_mangle] pub unsafe extern "C" fn vuro_soa_table_destroy(tbl: *mut SoaTable) { if !tbl.is_null() { drop(Box::from_raw(tbl)); } }
#[no_mangle] pub unsafe extern "C" fn vuro_soa_table_resize(tbl: *mut SoaTable, new_len: usize) -> bool { tbl.as_mut().map_or(false, |t| t.resize(new_len).is_ok()) }
#[no_mangle] pub unsafe extern "C" fn vuro_soa_table_len(tbl: *const SoaTable) -> usize { tbl.as_ref().map_or(0, SoaTable::len) }
#[no_mangle] pub unsafe extern "C" fn vuro_soa_table_col_count(tbl: *const SoaTable) -> usize { tbl.as_ref().map_or(0, SoaTable::col_count) }
#[no_mangle] pub unsafe extern "C" fn vuro_soa_table_col_ptr(tbl: *mut SoaTable, col_idx: usize) -> *mut c_void { tbl.as_mut().and_then(|t| t.col_ptr_mut(col_idx)).map_or(ptr::null_mut(), |p| p as *mut c_void) }
#[no_mangle] pub unsafe extern "C" fn vuro_soa_table_active_count(tbl: *const SoaTable) -> usize { tbl.as_ref().map_or(0, |t| t.active_mask().count_ones()) }

#[no_mangle]
pub unsafe extern "C" fn vuro_soa_table_mask_words(tbl: *mut SoaTable, out_word_count: *mut usize) -> *mut u64 {
    let Some(t) = tbl.as_mut() else {
        if !out_word_count.is_null() { *out_word_count = 0; }
        return ptr::null_mut();
    };
    let words = t.active_mask_mut().words_mut();
    if !out_word_count.is_null() { *out_word_count = words.len(); }
    words.as_mut_ptr()
}

// --- Generational RawPool C-ABI ---

#[no_mangle]
pub extern "C" fn vuro_pool_create(elem_size: usize, elem_align: usize, initial_cap: usize) -> *mut RawPool {
    RawPool::new(elem_size, elem_align, initial_cap).map_or(ptr::null_mut(), |p| Box::into_raw(Box::new(p)))
}

#[no_mangle] pub unsafe extern "C" fn vuro_pool_destroy(pool: *mut RawPool) { if !pool.is_null() { drop(Box::from_raw(pool)); } }
#[no_mangle] pub unsafe extern "C" fn vuro_pool_alloc(pool: *mut RawPool, src_val: *const c_void) -> Handle<()> { pool.as_mut().map_or(Handle::INVALID, |p| p.alloc_raw(src_val as *const u8)) }
#[no_mangle] pub unsafe extern "C" fn vuro_pool_get(pool: *mut RawPool, h: Handle<()>) -> *mut c_void { pool.as_mut().map_or(ptr::null_mut(), |p| p.get_ptr(h) as *mut c_void) }
#[no_mangle] pub unsafe extern "C" fn vuro_pool_free(pool: *mut RawPool, h: Handle<()>) -> bool { pool.as_mut().map_or(false, |p| p.free(h)) }
#[no_mangle] pub unsafe extern "C" fn vuro_pool_len(pool: *const RawPool) -> usize { pool.as_ref().map_or(0, RawPool::len) }

// --- Perceus FBIP Refcount & Reuse Token C-ABI ---

#[no_mangle]
pub unsafe extern "C" fn vuro_perceus_alloc(payload_size: usize, tag: u16, scan_fsize: u16) -> *mut c_void {
    raw_alloc_block(payload_size, HEADER_ALIGN, tag, scan_fsize).map_or(ptr::null_mut(), |p| p.as_ptr() as *mut c_void)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_perceus_alloc_at(reuse_token: *mut c_void, payload_size: usize, tag: u16, scan_fsize: u16) -> *mut c_void {
    raw_alloc_at(reuse_token as *mut u8, payload_size, HEADER_ALIGN, tag, scan_fsize).map_or(ptr::null_mut(), |p| p.as_ptr() as *mut c_void)
}

#[no_mangle] pub unsafe extern "C" fn vuro_perceus_dup(payload: *mut c_void) { if !payload.is_null() { raw_dup(payload as *const u8); } }
#[no_mangle] pub unsafe extern "C" fn vuro_perceus_is_unique(payload: *const c_void) -> bool { !payload.is_null() && raw_is_unique(payload as *const u8) }
#[no_mangle] pub unsafe extern "C" fn vuro_perceus_make_shared(payload: *mut c_void) { if !payload.is_null() { raw_make_shared(payload as *const u8); } }
#[no_mangle] pub unsafe extern "C" fn vuro_perceus_rc(payload: *const c_void) -> i32 { if payload.is_null() { 0 } else { header_from_payload(payload as *const u8).rc.load(Ordering::Relaxed) } }

#[no_mangle]
pub unsafe extern "C" fn vuro_perceus_drop_reuse(payload: *mut c_void) -> *mut c_void {
    if !payload.is_null() && raw_dec_should_free(payload as *const u8) { payload } else { ptr::null_mut() }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_perceus_drop(payload: *mut c_void) -> bool {
    if !payload.is_null() && raw_dec_should_free(payload as *const u8) {
        raw_dealloc_block(NonNull::new_unchecked(payload as *mut u8));
        true
    } else { false }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_perceus_free_token(reuse_token: *mut c_void) {
    if !reuse_token.is_null() { raw_dealloc_block(NonNull::new_unchecked(reuse_token as *mut u8)); }
}

// --- Native UTF-8 VuroStr C-ABI ---

#[no_mangle]
pub unsafe extern "C" fn vuro_str_from_utf8(ptr: *const u8, len: usize) -> VuroStr {
    VuroStr::from_raw_parts(ptr, len).unwrap_or(VuroStr { ptr: ptr::null(), len: 0 })
}

#[no_mangle] pub unsafe extern "C" fn vuro_str_is_valid_utf8(ptr: *const u8, len: usize) -> bool { VuroStr::from_raw_parts(ptr, len).is_ok() }
#[no_mangle] pub unsafe extern "C" fn vuro_str_eq(a: VuroStr, b: VuroStr) -> bool { a.eq_bytes(b) }
#[no_mangle] pub unsafe extern "C" fn vuro_str_char_count(s: VuroStr) -> usize { s.char_count() }

#[no_mangle]
pub unsafe extern "C" fn vuro_str_arena_copy(arena: *mut Arena, s: VuroStr) -> VuroStr {
    let Some(a) = arena.as_mut() else { return VuroStr { ptr: ptr::null(), len: 0 }; };
    if s.is_empty() { return VuroStr::EMPTY; }
    let copied = a.alloc_slice_copy(s.as_bytes());
    VuroStr { ptr: copied.as_ptr(), len: copied.len() }
}
