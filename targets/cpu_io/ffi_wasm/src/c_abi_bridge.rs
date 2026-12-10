//! Zero-Copy C-ABI Interop Bridge (`#[repr(C)]` descriptors + exported `vuro_ffi_*` symbols).
//! Compile-time `size_of`/`align_of`/`offset_of` parity with `include/vuro_ffi.h`.

use std::ffi::c_void;
use std::mem::{align_of, offset_of, size_of};
use std::{ptr, slice};

use vuro_io_runtime::{BufferLease, FixedBufferSlab};
use vuro_pal::clock;
use vuro_runtime_mem::{ColType, ColumnSlab, Handle, SoaTable, VuroStr, CACHE_LINE_ALIGN};

pub const VURO_TABLE_VIEW_MAX_COLS: usize = 16;
pub const VURO_SLICE_FLAG_ALIGNED_64: u32 = 1 << 0;
pub const VURO_SLICE_FLAG_MUTABLE: u32 = 1 << 1;
pub const VURO_SLICE_FLAG_BORROWED: u32 = 1 << 2;
pub const VURO_SLICE_FLAG_UTF8: u32 = 1 << 3;
pub const VURO_SLICE_FLAG_IO_FIXED: u32 = 1 << 4;

pub const VURO_FFI_OK: i32 = 0;
pub const VURO_FFI_ERR_NULL_PTR: i32 = -1;
pub const VURO_FFI_ERR_MISALIGNED: i32 = -2;
pub const VURO_FFI_ERR_BOUNDS: i32 = -3;
pub const VURO_FFI_ERR_INVALID_UTF8: i32 = -4;
pub const VURO_FFI_ERR_COL_TYPE: i32 = -5;
pub const VURO_FFI_ERR_READONLY: i32 = -6;
pub const VURO_FFI_ERR_IO: i32 = -7;

pub const VURO_DOMAIN_NONE: u32 = 0;
pub const VURO_DOMAIN_FFI: u32 = 1;
pub const VURO_DOMAIN_MEM: u32 = 2;
pub const VURO_DOMAIN_IO: u32 = 3;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VuroSliceF64 {
    pub ptr: *mut f64,
    pub len: u64,
    pub cap: u64,
    pub align_bytes: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VuroSliceU8 {
    pub ptr: *mut u8,
    pub len: u64,
    pub cap: u64,
    pub align_bytes: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VuroStrC {
    pub ptr: *const u8,
    pub len: usize,
}

#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VuroHandleC {
    pub idx: u32,
    pub gen: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VuroErrorC {
    pub code: i32,
    pub domain: u32,
    pub msg_ptr: *const u8,
    pub msg_len: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VuroTableView {
    pub row_count: u64,
    pub row_cap: u64,
    pub col_count: u32,
    pub flags: u32,
    pub mask_words: *mut u64,
    pub mask_word_count: u64,
    pub col_ptrs: [*mut c_void; VURO_TABLE_VIEW_MAX_COLS],
    pub col_types: [u32; VURO_TABLE_VIEW_MAX_COLS],
}

// Compile-time ABI layout parity assertions mirroring C11 _Static_assert in include/vuro_ffi.h.
const _: () = {
    assert!(size_of::<VuroHandleC>() == 8 && align_of::<VuroHandleC>() == 8);
    assert!(offset_of!(VuroHandleC, idx) == 0 && offset_of!(VuroHandleC, gen) == 4);
    assert!(size_of::<VuroHandleC>() == size_of::<Handle<()>>() && align_of::<VuroHandleC>() == align_of::<Handle<()>>());
    assert!(size_of::<VuroStrC>() == size_of::<VuroStr>() && align_of::<VuroStrC>() == align_of::<VuroStr>());

    #[cfg(target_pointer_width = "64")]
    {
        assert!(size_of::<VuroSliceF64>() == 32 && align_of::<VuroSliceF64>() == 8);
        assert!(offset_of!(VuroSliceF64, ptr) == 0 && offset_of!(VuroSliceF64, len) == 8);
        assert!(offset_of!(VuroSliceF64, cap) == 16 && offset_of!(VuroSliceF64, align_bytes) == 24 && offset_of!(VuroSliceF64, flags) == 28);
        assert!(size_of::<VuroSliceU8>() == 32 && align_of::<VuroSliceU8>() == 8);
        assert!(offset_of!(VuroSliceU8, ptr) == 0 && offset_of!(VuroSliceU8, len) == 8);
        assert!(offset_of!(VuroSliceU8, cap) == 16 && offset_of!(VuroSliceU8, align_bytes) == 24 && offset_of!(VuroSliceU8, flags) == 28);
        assert!(size_of::<VuroStrC>() == 16 && align_of::<VuroStrC>() == 8);
        assert!(offset_of!(VuroStrC, ptr) == 0 && offset_of!(VuroStrC, len) == 8);
        assert!(size_of::<VuroErrorC>() == 24 && align_of::<VuroErrorC>() == 8);
        assert!(offset_of!(VuroErrorC, code) == 0 && offset_of!(VuroErrorC, domain) == 4);
        assert!(offset_of!(VuroErrorC, msg_ptr) == 8 && offset_of!(VuroErrorC, msg_len) == 16);
        assert!(size_of::<VuroTableView>() == 232 && align_of::<VuroTableView>() == 8);
        assert!(offset_of!(VuroTableView, row_count) == 0 && offset_of!(VuroTableView, row_cap) == 8);
        assert!(offset_of!(VuroTableView, col_count) == 16 && offset_of!(VuroTableView, flags) == 20);
        assert!(offset_of!(VuroTableView, mask_words) == 24 && offset_of!(VuroTableView, mask_word_count) == 32);
        assert!(offset_of!(VuroTableView, col_ptrs) == 40 && offset_of!(VuroTableView, col_types) == 168);
    }
};

impl VuroErrorC {
    #[inline] pub const fn ok() -> Self { Self { code: VURO_FFI_OK, domain: VURO_DOMAIN_NONE, msg_ptr: ptr::null(), msg_len: 0 } }
    #[inline] pub const fn err(code: i32, domain: u32, msg: &'static str) -> Self { Self { code, domain, msg_ptr: msg.as_ptr(), msg_len: msg.len() as u64 } }
    #[inline] pub const fn is_ok(self) -> bool { self.code == VURO_FFI_OK }
    #[inline] pub unsafe fn message<'a>(self) -> &'a str {
        if self.msg_ptr.is_null() || self.msg_len == 0 { "" }
        else { std::str::from_utf8(slice::from_raw_parts(self.msg_ptr, self.msg_len as usize)).unwrap_or("<non-utf8>") }
    }
}

impl VuroHandleC {
    #[inline] pub const fn from_handle<T>(h: Handle<T>) -> Self { Self { idx: h.idx, gen: h.gen } }
    #[inline] pub const fn to_handle<T>(self) -> Handle<T> { Handle::new(self.idx, self.gen) }
    #[inline] pub const fn pack_u64(self) -> u64 { ((self.gen as u64) << 32) | (self.idx as u64) }
}

impl VuroStrC {
    #[inline] pub const fn from_vuro_str(s: VuroStr) -> Self { Self { ptr: s.ptr, len: s.len } }
    #[inline] pub const fn to_vuro_str(self) -> VuroStr { unsafe { VuroStr::from_raw_parts_unchecked(self.ptr, self.len) } }
}

impl VuroSliceF64 {
    #[inline]
    pub fn from_column_slab(slab: &ColumnSlab<f64>) -> Self {
        let flags = VURO_SLICE_FLAG_BORROWED | if slab.is_aligned_64() { VURO_SLICE_FLAG_ALIGNED_64 } else { 0 };
        Self { ptr: slab.as_ptr() as *mut f64, len: slab.len() as u64, cap: slab.capacity() as u64, align_bytes: CACHE_LINE_ALIGN as u32, flags }
    }

    #[inline]
    pub fn from_column_slab_mut(slab: &mut ColumnSlab<f64>) -> Self {
        let mut s = Self::from_column_slab(slab);
        s.ptr = slab.as_mut_ptr();
        s.flags |= VURO_SLICE_FLAG_MUTABLE;
        s
    }

    #[inline]
    pub fn from_slice(s: &[f64]) -> Self {
        let flags = VURO_SLICE_FLAG_BORROWED | if (s.as_ptr() as usize) % CACHE_LINE_ALIGN == 0 { VURO_SLICE_FLAG_ALIGNED_64 } else { 0 };
        Self { ptr: s.as_ptr() as *mut f64, len: s.len() as u64, cap: s.len() as u64, align_bytes: align_of::<f64>() as u32, flags }
    }

    #[inline]
    pub fn validate(&self) -> VuroErrorC {
        if self.len > self.cap { return VuroErrorC::err(VURO_FFI_ERR_BOUNDS, VURO_DOMAIN_FFI, "VuroSliceF64 len > cap"); }
        if self.len > 0 && self.ptr.is_null() { return VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "VuroSliceF64 null ptr"); }
        let req = if (self.flags & VURO_SLICE_FLAG_ALIGNED_64) != 0 { CACHE_LINE_ALIGN } else { (self.align_bytes as usize).max(align_of::<f64>()) };
        if !req.is_power_of_two() || ((self.ptr as usize) & (req - 1)) != 0 {
            return VuroErrorC::err(VURO_FFI_ERR_MISALIGNED, VURO_DOMAIN_FFI, "VuroSliceF64 misaligned");
        }
        VuroErrorC::ok()
    }

    #[inline] pub unsafe fn as_slice<'a>(&self) -> &'a [f64] { if self.len == 0 || self.ptr.is_null() { &[] } else { slice::from_raw_parts(self.ptr, self.len as usize) } }
    #[inline] pub unsafe fn as_mut_slice<'a>(&mut self) -> &'a mut [f64] { if self.len == 0 || self.ptr.is_null() { &mut [] } else { slice::from_raw_parts_mut(self.ptr, self.len as usize) } }
}

impl VuroSliceU8 {
    #[inline]
    pub fn from_vuro_str(s: VuroStr) -> Self {
        let flags = VURO_SLICE_FLAG_BORROWED | VURO_SLICE_FLAG_UTF8 | if (s.ptr as usize) % CACHE_LINE_ALIGN == 0 { VURO_SLICE_FLAG_ALIGNED_64 } else { 0 };
        Self { ptr: s.ptr as *mut u8, len: s.len as u64, cap: s.len as u64, align_bytes: 1, flags }
    }

    #[inline] pub fn from_str(s: &str) -> Self { Self::from_vuro_str(VuroStr::from_str(s)) }

    /// Borrows a 64B-aligned fixed I/O buffer from `vuro-io-runtime` with zero copies.
    #[inline]
    pub fn from_io_buffer_lease(slab: &mut FixedBufferSlab, lease: BufferLease) -> Option<Self> {
        let buf = slab.slice_mut(lease).ok()?;
        Some(Self {
            ptr: buf.as_mut_ptr(), len: buf.len() as u64, cap: buf.len() as u64,
            align_bytes: CACHE_LINE_ALIGN as u32,
            flags: VURO_SLICE_FLAG_BORROWED | VURO_SLICE_FLAG_MUTABLE | VURO_SLICE_FLAG_ALIGNED_64 | VURO_SLICE_FLAG_IO_FIXED,
        })
    }

    #[inline]
    pub fn validate(&self) -> VuroErrorC {
        if self.len > self.cap { return VuroErrorC::err(VURO_FFI_ERR_BOUNDS, VURO_DOMAIN_FFI, "VuroSliceU8 len > cap"); }
        if self.len > 0 && self.ptr.is_null() { return VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "VuroSliceU8 null ptr"); }
        if (self.flags & VURO_SLICE_FLAG_ALIGNED_64) != 0 && ((self.ptr as usize) % CACHE_LINE_ALIGN) != 0 {
            return VuroErrorC::err(VURO_FFI_ERR_MISALIGNED, VURO_DOMAIN_FFI, "VuroSliceU8 not 64B aligned");
        }
        VuroErrorC::ok()
    }

    #[inline] pub unsafe fn as_bytes<'a>(&self) -> &'a [u8] { if self.len == 0 || self.ptr.is_null() { &[] } else { slice::from_raw_parts(self.ptr, self.len as usize) } }
}

impl VuroTableView {
    pub fn from_soa_table(tbl: &mut SoaTable) -> Result<Self, VuroErrorC> {
        let col_count = tbl.col_count();
        if col_count > VURO_TABLE_VIEW_MAX_COLS { return Err(VuroErrorC::err(VURO_FFI_ERR_BOUNDS, VURO_DOMAIN_MEM, "too many cols")); }
        let (mut col_ptrs, mut col_types) = ([ptr::null_mut(); VURO_TABLE_VIEW_MAX_COLS], [0u32; VURO_TABLE_VIEW_MAX_COLS]);
        for i in 0..col_count {
            col_types[i] = tbl.col_type(i).unwrap() as u32;
            col_ptrs[i] = tbl.col_ptr_mut(i).unwrap() as *mut c_void;
        }
        let aligned = tbl.all_columns_aligned_64();
        let (row_count, row_cap) = (tbl.len() as u64, tbl.capacity() as u64);
        let mask_slice = tbl.active_mask_mut().words_mut();
        let flags = VURO_SLICE_FLAG_BORROWED | VURO_SLICE_FLAG_MUTABLE | if aligned { VURO_SLICE_FLAG_ALIGNED_64 } else { 0 };
        Ok(Self {
            row_count, row_cap, col_count: col_count as u32, flags,
            mask_words: mask_slice.as_mut_ptr(), mask_word_count: mask_slice.len() as u64, col_ptrs, col_types,
        })
    }

    pub fn validate(&self) -> VuroErrorC {
        if self.row_count > self.row_cap || (self.col_count as usize) > VURO_TABLE_VIEW_MAX_COLS {
            return VuroErrorC::err(VURO_FFI_ERR_BOUNDS, VURO_DOMAIN_FFI, "VuroTableView bounds");
        }
        let need_words = (self.row_count as usize).div_ceil(64) as u64;
        if self.mask_word_count < need_words || (need_words > 0 && self.mask_words.is_null()) {
            return VuroErrorC::err(VURO_FFI_ERR_BOUNDS, VURO_DOMAIN_FFI, "VuroTableView mask bounds");
        }
        let check_64 = (self.flags & VURO_SLICE_FLAG_ALIGNED_64) != 0;
        if check_64 && need_words > 0 && ((self.mask_words as usize) % CACHE_LINE_ALIGN) != 0 {
            return VuroErrorC::err(VURO_FFI_ERR_MISALIGNED, VURO_DOMAIN_FFI, "VuroTableView mask align");
        }
        for i in 0..(self.col_count as usize) {
            if ColType::from_u32(self.col_types[i]).is_none() { return VuroErrorC::err(VURO_FFI_ERR_COL_TYPE, VURO_DOMAIN_FFI, "bad col_type"); }
            if self.row_count > 0 && self.col_ptrs[i].is_null() { return VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "null col ptr"); }
            if check_64 && self.row_count > 0 && ((self.col_ptrs[i] as usize) % CACHE_LINE_ALIGN) != 0 {
                return VuroErrorC::err(VURO_FFI_ERR_MISALIGNED, VURO_DOMAIN_FFI, "col misaligned");
            }
        }
        VuroErrorC::ok()
    }

    pub fn column_f64(&self, col_idx: u32) -> Result<VuroSliceF64, VuroErrorC> {
        let e = self.validate();
        if !e.is_ok() { return Err(e); }
        let idx = col_idx as usize;
        if idx >= self.col_count as usize { return Err(VuroErrorC::err(VURO_FFI_ERR_BOUNDS, VURO_DOMAIN_FFI, "col_idx OOB")); }
        if self.col_types[idx] != ColType::F64 as u32 { return Err(VuroErrorC::err(VURO_FFI_ERR_COL_TYPE, VURO_DOMAIN_FFI, "col not f64")); }
        Ok(VuroSliceF64 { ptr: self.col_ptrs[idx] as *mut f64, len: self.row_count, cap: self.row_cap, align_bytes: CACHE_LINE_ALIGN as u32, flags: self.flags })
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_ffi_abi_layout_check(out_sizes: *mut u64, out_aligns: *mut u64) -> VuroErrorC {
    if out_sizes.is_null() || out_aligns.is_null() { return VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "null out"); }
    let sizes = [size_of::<VuroSliceF64>() as u64, size_of::<VuroSliceU8>() as u64, size_of::<VuroTableView>() as u64, size_of::<VuroHandleC>() as u64, size_of::<VuroErrorC>() as u64];
    let aligns = [align_of::<VuroSliceF64>() as u64, align_of::<VuroSliceU8>() as u64, align_of::<VuroTableView>() as u64, align_of::<VuroHandleC>() as u64, align_of::<VuroErrorC>() as u64];
    ptr::copy_nonoverlapping(sizes.as_ptr(), out_sizes, 5);
    ptr::copy_nonoverlapping(aligns.as_ptr(), out_aligns, 5);
    VuroErrorC::ok()
}

#[no_mangle] pub unsafe extern "C" fn vuro_ffi_slice_f64_validate(p: *const VuroSliceF64) -> VuroErrorC { p.as_ref().map_or_else(|| VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "null"), VuroSliceF64::validate) }
#[no_mangle] pub unsafe extern "C" fn vuro_ffi_slice_u8_validate(p: *const VuroSliceU8) -> VuroErrorC { p.as_ref().map_or_else(|| VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "null"), VuroSliceU8::validate) }
#[no_mangle] pub unsafe extern "C" fn vuro_ffi_table_view_validate(p: *const VuroTableView) -> VuroErrorC { p.as_ref().map_or_else(|| VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "null"), VuroTableView::validate) }

#[no_mangle]
pub unsafe extern "C" fn vuro_ffi_str_validate_zero_copy(p: *const VuroSliceU8, out_chars: *mut u64, out_addr: *mut usize) -> VuroErrorC {
    let Some(s) = p.as_ref() else { return VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "null"); };
    let e = s.validate();
    if !e.is_ok() { return e; }
    let Ok(vstr) = VuroStr::from_raw_parts(s.ptr as *const u8, s.len as usize) else {
        return VuroErrorC::err(VURO_FFI_ERR_INVALID_UTF8, VURO_DOMAIN_MEM, "invalid UTF-8");
    };
    if !out_chars.is_null() { *out_chars = vstr.char_count() as u64; }
    if !out_addr.is_null() { *out_addr = s.ptr as usize; }
    VuroErrorC::ok()
}

#[no_mangle]
pub unsafe extern "C" fn vuro_ffi_table_column_f64(v: *const VuroTableView, col_idx: u32, out: *mut VuroSliceF64) -> VuroErrorC {
    let (Some(view), Some(dst)) = (v.as_ref(), out.as_mut()) else { return VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "null"); };
    match view.column_f64(col_idx) { Ok(s) => { *dst = s; VuroErrorC::ok() } Err(e) => e }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_ffi_f64_axpy_zero_copy(dst_p: *mut VuroSliceF64, src_p: *const VuroSliceF64, alpha: f64, out_sum: *mut f64, out_addr: *mut usize) -> VuroErrorC {
    let (Some(dst), Some(src)) = (dst_p.as_mut(), src_p.as_ref()) else { return VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "null"); };
    for e in [dst.validate(), src.validate()] { if !e.is_ok() { return e; } }
    if (dst.flags & VURO_SLICE_FLAG_MUTABLE) == 0 { return VuroErrorC::err(VURO_FFI_ERR_READONLY, VURO_DOMAIN_FFI, "readonly"); }
    if dst.len != src.len { return VuroErrorC::err(VURO_FFI_ERR_BOUNDS, VURO_DOMAIN_FFI, "len mismatch"); }
    let (ds, ss) = (dst.as_mut_slice(), src.as_slice());
    let mut sum = 0.0f64;
    for i in 0..ds.len() { ds[i] += alpha * ss[i]; sum += ds[i]; }
    if !out_sum.is_null() { *out_sum = sum; }
    if !out_addr.is_null() { *out_addr = dst.ptr as usize; }
    VuroErrorC::ok()
}

#[no_mangle]
pub unsafe extern "C" fn vuro_ffi_table_masked_sum_f64(v: *const VuroTableView, col_idx: u32, out_sum: *mut f64, out_addr: *mut usize) -> VuroErrorC {
    let Some(view) = v.as_ref() else { return VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_FFI, "null"); };
    let col = match view.column_f64(col_idx) { Ok(c) => c, Err(e) => return e };
    let data = col.as_slice();
    let words = if view.mask_word_count == 0 || view.mask_words.is_null() { &[] }
        else { slice::from_raw_parts(view.mask_words as *const u64, view.mask_word_count as usize) };
    let mut sum = 0.0f64;
    for (wi, &word) in words.iter().enumerate() {
        let mut w = word;
        while w != 0 {
            let idx = (wi << 6) + (w.trailing_zeros() as usize);
            if idx < data.len() { sum += data[idx]; }
            w &= w - 1;
        }
    }
    if !out_sum.is_null() { *out_sum = sum; }
    if !out_addr.is_null() { *out_addr = col.ptr as usize; }
    VuroErrorC::ok()
}

#[no_mangle]
pub unsafe extern "C" fn vuro_ffi_handle_pack_roundtrip(idx: u32, gen: u32, out_packed: *mut u64) -> VuroHandleC {
    let h = Handle::<()>::new(idx, gen);
    if !out_packed.is_null() { *out_packed = h.pack_u64(); }
    VuroHandleC::from_handle(h)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_ffi_io_fixed_slice_roundtrip(p: *mut VuroSliceU8, out_csum: *mut u32) -> VuroErrorC {
    let Some(buf) = p.as_mut() else { return VuroErrorC::err(VURO_FFI_ERR_NULL_PTR, VURO_DOMAIN_IO, "null"); };
    let e = buf.validate();
    if !e.is_ok() { return e; }
    let mut h = 0x811C_9DC5u32;
    for &b in buf.as_bytes() { h = (h ^ b as u32).wrapping_mul(0x0100_0193); }
    if !out_csum.is_null() { *out_csum = h; }
    VuroErrorC::ok()
}

#[no_mangle] pub extern "C" fn vuro_ffi_monotonic_now_ns() -> u64 { clock::now_ns() }

#[cfg(test)]
mod tests {
    use super::*;
    use vuro_runtime_mem::Pool;

    #[test]
    fn zero_copy_views_and_io_buffer_roundtrip() {
        let mut slab = ColumnSlab::<f64>::with_capacity(128).unwrap();
        for i in 0..128 { slab.push(i as f64).unwrap(); }
        let view = VuroSliceF64::from_column_slab_mut(&mut slab);
        assert!(view.validate().is_ok() && view.ptr as usize == slab.as_ptr() as usize && (view.ptr as usize) % CACHE_LINE_ALIGN == 0);

        let text = "VURO🚀零拷贝";
        let (mut chars, mut addr) = (0u64, 0usize);
        assert!(unsafe { vuro_ffi_str_validate_zero_copy(&VuroSliceU8::from_str(text), &mut chars, &mut addr) }.is_ok());
        assert_eq!((chars, addr), (8, text.as_ptr() as usize));

        let mut pool = Pool::<u64>::new();
        let h = pool.alloc(42);
        let mut packed = 0u64;
        assert_eq!(unsafe { vuro_ffi_handle_pack_roundtrip(h.idx, h.gen, &mut packed) }, VuroHandleC::from_handle(h));
        assert_eq!(packed, h.pack_u64());

        let mut io_slab = FixedBufferSlab::new(4, 256, true).unwrap();
        let lease = io_slab.acquire().unwrap();
        let mut io_view = VuroSliceU8::from_io_buffer_lease(&mut io_slab, lease).unwrap();
        assert_eq!((io_view.ptr as usize) % CACHE_LINE_ALIGN, 0);
        unsafe { slice::from_raw_parts_mut(io_view.ptr, 4).copy_from_slice(b"VURO"); }
        io_view.len = 4;
        let mut csum = 0u32;
        assert!(unsafe { vuro_ffi_io_fixed_slice_roundtrip(&mut io_view, &mut csum) }.is_ok() && csum != 0);
        assert!(io_slab.release(lease).is_ok());

        let mut tbl = SoaTable::new(&[ColType::F64, ColType::F64], 64).unwrap();
        tbl.resize(100).unwrap();
        for (i, v) in tbl.col_slice_mut::<f64>(0).unwrap().iter_mut().enumerate() { *v = i as f64; }
        let expected_ptr = tbl.col_ptr_mut(0).unwrap() as usize;
        let (mut sum, mut got_ptr) = (0.0, 0usize);
        assert!(unsafe { vuro_ffi_table_masked_sum_f64(&VuroTableView::from_soa_table(&mut tbl).unwrap(), 0, &mut sum, &mut got_ptr) }.is_ok());
        assert_eq!(got_ptr, expected_ptr);
        assert!((sum - 4950.0).abs() < 1e-9);
    }
}
