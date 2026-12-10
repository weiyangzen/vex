//! 64-byte aligned columnar SoA [`ColumnSlab<T>`], branchless SIMD [`ActiveMask`],
//! and dynamic [`SoaTable`] descriptors (`vuro_spec_v1#pipelines`, `C-SOA`).

use std::mem::{align_of, size_of};
use std::ptr::{self, NonNull};
use std::slice;

use crate::{alloc_aligned_zeroed, dealloc_aligned, MemError, MemResult, CACHE_LINE_ALIGN};

/// Contiguous 64-byte aligned column buffer for flat `Copy` element types.
pub struct ColumnSlab<T: Copy> {
    ptr: NonNull<T>,
    len: usize,
    cap: usize,
}

unsafe impl<T: Copy + Send> Send for ColumnSlab<T> {}
unsafe impl<T: Copy + Sync> Sync for ColumnSlab<T> {}

impl<T: Copy> Default for ColumnSlab<T> {
    fn default() -> Self { Self::new() }
}

impl<T: Copy> ColumnSlab<T> {
    #[inline]
    const fn elem_align() -> usize {
        if align_of::<T>() > CACHE_LINE_ALIGN { align_of::<T>() } else { CACHE_LINE_ALIGN }
    }

    #[inline]
    pub const fn new() -> Self {
        assert!(size_of::<T>() > 0, "ColumnSlab does not support zero-sized types");
        // SAFETY: `elem_align()` is a non-zero power of two >= 64.
        Self { ptr: unsafe { NonNull::new_unchecked(Self::elem_align() as *mut T) }, len: 0, cap: 0 }
    }

    pub fn with_capacity(cap: usize) -> MemResult<Self> {
        let mut slab = Self::new();
        if cap > 0 { slab.reserve(cap)?; }
        Ok(slab)
    }

    pub fn zeroed(len: usize) -> MemResult<Self> {
        let mut slab = Self::with_capacity(len)?;
        slab.len = len;
        Ok(slab)
    }

    pub fn reserve(&mut self, additional: usize) -> MemResult<()> {
        let needed = self.len.checked_add(additional).ok_or(MemError::CapacityOverflow)?;
        if needed <= self.cap { return Ok(()); }
        let min_line = (CACHE_LINE_ALIGN / size_of::<T>()).max(1);
        let new_cap = self.cap.saturating_mul(2).max(min_line).max(needed);
        let new_bytes = new_cap.checked_mul(size_of::<T>()).ok_or(MemError::CapacityOverflow)?;
        let align = Self::elem_align();
        let new_ptr = alloc_aligned_zeroed(new_bytes, align)?.cast::<T>();
        if self.cap > 0 {
            let old_bytes = self.cap * size_of::<T>();
            // SAFETY: non-overlapping buffers; `self.len <= self.cap < new_cap`.
            unsafe {
                if self.len > 0 { ptr::copy_nonoverlapping(self.ptr.as_ptr(), new_ptr.as_ptr(), self.len); }
                dealloc_aligned(self.ptr.cast::<u8>(), old_bytes, align);
            }
        }
        self.ptr = new_ptr;
        self.cap = new_cap;
        debug_assert_eq!((self.ptr.as_ptr() as usize) % CACHE_LINE_ALIGN, 0);
        Ok(())
    }

    #[inline]
    pub fn push(&mut self, val: T) -> MemResult<()> {
        if self.len == self.cap { self.reserve(1)?; }
        unsafe { self.ptr.as_ptr().add(self.len).write(val) };
        self.len += 1;
        Ok(())
    }

    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 { return None; }
        self.len -= 1;
        Some(unsafe { self.ptr.as_ptr().add(self.len).read() })
    }

    pub fn extend_from_slice(&mut self, src: &[T]) -> MemResult<()> {
        if src.is_empty() { return Ok(()); }
        self.reserve(src.len())?;
        unsafe { ptr::copy_nonoverlapping(src.as_ptr(), self.ptr.as_ptr().add(self.len), src.len()); }
        self.len += src.len();
        Ok(())
    }

    pub fn resize(&mut self, new_len: usize, fill: T) -> MemResult<()> {
        if new_len > self.len {
            self.reserve(new_len - self.len)?;
            for i in self.len..new_len {
                unsafe { self.ptr.as_ptr().add(i).write(fill) };
            }
        }
        self.len = new_len;
        Ok(())
    }

    #[inline] pub fn clear(&mut self) { self.len = 0; }
    #[inline] pub fn len(&self) -> usize { self.len }
    #[inline] pub fn capacity(&self) -> usize { self.cap }
    #[inline] pub fn is_empty(&self) -> bool { self.len == 0 }
    #[inline] pub fn as_ptr(&self) -> *const T { self.ptr.as_ptr() }
    #[inline] pub fn as_mut_ptr(&mut self) -> *mut T { self.ptr.as_ptr() }
    #[inline] pub fn as_slice(&self) -> &[T] { unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.len) } }
    #[inline] pub fn as_mut_slice(&mut self) -> &mut [T] { unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) } }
    #[inline] pub fn get(&self, idx: usize) -> Option<T> { self.as_slice().get(idx).copied() }
    #[inline] pub fn get_mut(&mut self, idx: usize) -> Option<&mut T> { self.as_mut_slice().get_mut(idx) }
    #[inline] pub fn is_aligned_64(&self) -> bool { (self.ptr.as_ptr() as usize) % CACHE_LINE_ALIGN == 0 }
    #[inline] pub fn byte_len(&self) -> usize { self.len * size_of::<T>() }
}

impl<T: Copy> Drop for ColumnSlab<T> {
    fn drop(&mut self) {
        if self.cap > 0 {
            unsafe { dealloc_aligned(self.ptr.cast::<u8>(), self.cap * size_of::<T>(), Self::elem_align()) };
        }
    }
}

/// 64-byte aligned `u64` word bitmask for branchless SIMD row filtering over SoA columns.
pub struct ActiveMask {
    words: ColumnSlab<u64>,
    len_bits: usize,
}

impl Default for ActiveMask { fn default() -> Self { Self::new() } }

impl ActiveMask {
    #[inline] const fn words_for(bits: usize) -> usize { (bits + 63) / 64 }

    #[inline]
    fn mask_tail_bits(&mut self) {
        let rem = self.len_bits & 63;
        if rem != 0 {
            if let Some(last) = self.words.as_mut_slice().last_mut() { *last &= (1u64 << rem) - 1; }
        }
    }

    #[inline] pub const fn new() -> Self { Self { words: ColumnSlab::new(), len_bits: 0 } }

    pub fn all_active(len_bits: usize) -> MemResult<Self> {
        let mut words = ColumnSlab::with_capacity(Self::words_for(len_bits))?;
        words.resize(Self::words_for(len_bits), u64::MAX)?;
        let mut m = Self { words, len_bits };
        m.mask_tail_bits();
        Ok(m)
    }

    pub fn all_inactive(len_bits: usize) -> MemResult<Self> {
        Ok(Self { words: ColumnSlab::zeroed(Self::words_for(len_bits))?, len_bits })
    }

    pub fn from_predicate<T, F: FnMut(&T) -> bool>(col: &[T], mut pred: F) -> MemResult<Self> {
        let n = col.len();
        let mut mask = Self::all_inactive(n)?;
        let words = mask.words.as_mut_slice();
        let full = n / 64;
        for w in 0..full {
            let base = w * 64;
            let mut bits = 0u64;
            for b in 0..64 { bits |= (pred(&col[base + b]) as u64) << b; }
            words[w] = bits;
        }
        let rem_base = full * 64;
        if rem_base < n {
            let mut bits = 0u64;
            for b in 0..(n - rem_base) { bits |= (pred(&col[rem_base + b]) as u64) << b; }
            words[full] = bits;
        }
        Ok(mask)
    }

    pub fn resize(&mut self, new_len: usize, default_active: bool) -> MemResult<()> {
        let old_len = self.len_bits;
        self.words.resize(Self::words_for(new_len), 0)?;
        self.len_bits = new_len;
        if new_len > old_len && default_active {
            for i in old_len..new_len { self.set(i); }
        }
        self.mask_tail_bits();
        Ok(())
    }

    #[inline] pub fn len(&self) -> usize { self.len_bits }
    #[inline] pub fn is_empty(&self) -> bool { self.len_bits == 0 }
    #[inline] pub fn set(&mut self, idx: usize) { self.words.as_mut_slice()[idx >> 6] |= 1u64 << (idx & 63); }
    #[inline] pub fn clear_bit(&mut self, idx: usize) { self.words.as_mut_slice()[idx >> 6] &= !(1u64 << (idx & 63)); }

    #[inline]
    pub fn set_to(&mut self, idx: usize, active: bool) {
        let w = &mut self.words.as_mut_slice()[idx >> 6];
        let bit = 1u64 << (idx & 63);
        *w = (*w & !bit) | ((active as u64).wrapping_neg() & bit);
    }

    #[inline]
    pub fn test(&self, idx: usize) -> bool {
        idx < self.len_bits && ((self.words.as_slice()[idx >> 6] >> (idx & 63)) & 1) != 0
    }

    pub fn and_with(&mut self, other: &ActiveMask) {
        let n = self.words.len().min(other.words.len());
        let (dst, src) = (self.words.as_mut_slice(), other.words.as_slice());
        for i in 0..n { dst[i] &= src[i]; }
        for w in &mut dst[n..] { *w = 0; }
        self.mask_tail_bits();
    }

    pub fn or_with(&mut self, other: &ActiveMask) {
        let n = self.words.len().min(other.words.len());
        let (dst, src) = (self.words.as_mut_slice(), other.words.as_slice());
        for i in 0..n { dst[i] |= src[i]; }
        self.mask_tail_bits();
    }

    pub fn not_in_place(&mut self) {
        for w in self.words.as_mut_slice() { *w = !*w; }
        self.mask_tail_bits();
    }

    #[inline] pub fn count_ones(&self) -> usize { self.words.as_slice().iter().map(|&w| w.count_ones() as usize).sum() }
    #[inline] pub fn words(&self) -> &[u64] { self.words.as_slice() }
    #[inline] pub fn words_mut(&mut self) -> &mut [u64] { self.words.as_mut_slice() }
    #[inline] pub fn is_aligned_64(&self) -> bool { self.words.is_aligned_64() }

    #[inline]
    pub fn iter_active(&self) -> ActiveIndexIter<'_> {
        let words = self.words.as_slice();
        ActiveIndexIter { words, word_idx: 0, cur_word: words.first().copied().unwrap_or(0) }
    }
}

pub struct ActiveIndexIter<'a> {
    words: &'a [u64],
    word_idx: usize,
    cur_word: u64,
}

impl<'a> Iterator for ActiveIndexIter<'a> {
    type Item = usize;
    #[inline]
    fn next(&mut self) -> Option<usize> {
        while self.cur_word == 0 {
            self.word_idx += 1;
            if self.word_idx >= self.words.len() { return None; }
            self.cur_word = self.words[self.word_idx];
        }
        let tz = self.cur_word.trailing_zeros() as usize;
        self.cur_word &= self.cur_word - 1;
        Some((self.word_idx << 6) + tz)
    }
}

/// Fused zero-allocation masked reduction over a contiguous `f64` column.
pub fn masked_sum_f64(col: &[f64], mask: &ActiveMask) -> f64 {
    let mut sum = 0.0f64;
    let n = col.len().min(mask.len());
    for (w_idx, &word) in mask.words().iter().enumerate() {
        if word == 0 { continue; }
        let base = w_idx << 6;
        if word == u64::MAX && base + 64 <= n {
            sum += col[base..base + 64].iter().sum::<f64>();
        } else {
            let mut w = word;
            while w != 0 {
                let idx = base + (w.trailing_zeros() as usize);
                if idx < n { sum += col[idx]; }
                w &= w - 1;
            }
        }
    }
    sum
}

/// Fused zero-allocation masked AXPY update: `dst[i] += alpha * src[i]` for active rows.
pub fn masked_axpy_f64(dst: &mut [f64], src: &[f64], alpha: f64, mask: &ActiveMask) {
    let n = dst.len().min(src.len()).min(mask.len());
    for (w_idx, &word) in mask.words().iter().enumerate() {
        if word == 0 { continue; }
        let base = w_idx << 6;
        if word == u64::MAX && base + 64 <= n {
            for i in 0..64 { dst[base + i] += alpha * src[base + i]; }
        } else {
            let mut w = word;
            while w != 0 {
                let idx = base + (w.trailing_zeros() as usize);
                if idx < n { dst[idx] += alpha * src[idx]; }
                w &= w - 1;
            }
        }
    }
}

/// Runtime column scalar/handle type tag for dynamic [`SoaTable`] descriptors (C-ABI / MLIR).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColType { F32 = 0, F64 = 1, I32 = 2, I64 = 3, U32 = 4, U64 = 5, U8 = 6, Bool = 7, Handle = 8 }

impl ColType {
    #[inline]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::F32), 1 => Some(Self::F64), 2 => Some(Self::I32), 3 => Some(Self::I64),
            4 => Some(Self::U32), 5 => Some(Self::U64), 6 => Some(Self::U8), 7 => Some(Self::Bool),
            8 => Some(Self::Handle), _ => None,
        }
    }

    #[inline]
    pub const fn elem_size(self) -> usize {
        match self {
            Self::U8 | Self::Bool => 1,
            Self::F32 | Self::I32 | Self::U32 => 4,
            Self::F64 | Self::I64 | Self::U64 | Self::Handle => 8,
        }
    }
}

struct RawColumn { ptr: NonNull<u8>, cap: usize, col_type: ColType }

impl RawColumn {
    fn new(col_type: ColType, cap: usize) -> MemResult<Self> {
        let mut col = Self {
            ptr: unsafe { NonNull::new_unchecked(CACHE_LINE_ALIGN as *mut u8) },
            cap: 0,
            col_type,
        };
        if cap > 0 { col.grow(cap, 0)?; }
        Ok(col)
    }

    fn grow(&mut self, new_cap: usize, live_len: usize) -> MemResult<()> {
        let esz = self.col_type.elem_size();
        let new_ptr = alloc_aligned_zeroed(new_cap.checked_mul(esz).ok_or(MemError::CapacityOverflow)?, CACHE_LINE_ALIGN)?;
        if self.cap > 0 {
            unsafe {
                if live_len > 0 { ptr::copy_nonoverlapping(self.ptr.as_ptr(), new_ptr.as_ptr(), live_len * esz); }
                dealloc_aligned(self.ptr, self.cap * esz, CACHE_LINE_ALIGN);
            }
        }
        self.ptr = new_ptr;
        self.cap = new_cap;
        Ok(())
    }
}

impl Drop for RawColumn {
    fn drop(&mut self) {
        if self.cap > 0 {
            unsafe { dealloc_aligned(self.ptr, self.cap * self.col_type.elem_size(), CACHE_LINE_ALIGN) };
        }
    }
}

/// Dynamic columnar SoA table descriptor (C-ABI / MLIR lowering target) with 64-byte aligned
/// per-column buffers and an integrated SIMD [`ActiveMask`].
pub struct SoaTable {
    columns: Vec<RawColumn>,
    len: usize,
    cap: usize,
    active: ActiveMask,
}

unsafe impl Send for SoaTable {}
unsafe impl Sync for SoaTable {}

impl SoaTable {
    pub fn new(schema: &[ColType], initial_cap: usize) -> MemResult<Self> {
        let mut columns = Vec::with_capacity(schema.len());
        for &ct in schema { columns.push(RawColumn::new(ct, initial_cap)?); }
        Ok(Self { columns, len: 0, cap: initial_cap, active: ActiveMask::all_inactive(0)? })
    }

    pub fn resize(&mut self, new_len: usize) -> MemResult<()> {
        if new_len > self.cap {
            let new_cap = self.cap.saturating_mul(2).max(64).max(new_len);
            for col in &mut self.columns { col.grow(new_cap, self.len)?; }
            self.cap = new_cap;
        } else if new_len > self.len {
            for col in &mut self.columns {
                let esz = col.col_type.elem_size();
                unsafe { ptr::write_bytes(col.ptr.as_ptr().add(self.len * esz), 0, (new_len - self.len) * esz) };
            }
        }
        self.active.resize(new_len, true)?;
        self.len = new_len;
        Ok(())
    }

    #[inline] pub fn len(&self) -> usize { self.len }
    #[inline] pub fn capacity(&self) -> usize { self.cap }
    #[inline] pub fn is_empty(&self) -> bool { self.len == 0 }
    #[inline] pub fn col_count(&self) -> usize { self.columns.len() }
    #[inline] pub fn col_type(&self, col_idx: usize) -> Option<ColType> { self.columns.get(col_idx).map(|c| c.col_type) }
    #[inline] pub fn col_ptr_mut(&mut self, col_idx: usize) -> Option<*mut u8> { self.columns.get(col_idx).map(|c| c.ptr.as_ptr()) }
    #[inline] pub fn active_mask(&self) -> &ActiveMask { &self.active }
    #[inline] pub fn active_mask_mut(&mut self) -> &mut ActiveMask { &mut self.active }

    pub fn col_slice<T: Copy>(&self, col_idx: usize) -> MemResult<&[T]> {
        let col = self.columns.get(col_idx).ok_or(MemError::InvalidColumn)?;
        if size_of::<T>() != col.col_type.elem_size() { return Err(MemError::InvalidColumn); }
        Ok(unsafe { slice::from_raw_parts(col.ptr.as_ptr() as *const T, self.len) })
    }

    pub fn col_slice_mut<T: Copy>(&mut self, col_idx: usize) -> MemResult<&mut [T]> {
        let col = self.columns.get_mut(col_idx).ok_or(MemError::InvalidColumn)?;
        if size_of::<T>() != col.col_type.elem_size() { return Err(MemError::InvalidColumn); }
        Ok(unsafe { slice::from_raw_parts_mut(col.ptr.as_ptr() as *mut T, self.len) })
    }

    pub fn all_columns_aligned_64(&self) -> bool {
        self.active.is_aligned_64()
            && self.columns.iter().all(|c| (c.ptr.as_ptr() as usize) % CACHE_LINE_ALIGN == 0)
    }

    pub fn logical_data_bytes(&self) -> usize {
        self.columns.iter().map(|c| self.len * c.col_type.elem_size()).sum()
    }
}

// --- C-ABI 64-byte aligned standalone column allocation with 64-byte prefix header ---

const SOA_COL_MAGIC: u64 = 0x5645_5853_4F41_4331;

#[repr(C, align(64))]
struct CColHeader { magic: u64, total_bytes: usize, elem_count: usize, elem_size: usize }

const _: () = { assert!(size_of::<CColHeader>() == CACHE_LINE_ALIGN); };

pub(crate) fn alloc_c_column(count: usize, elem_size: usize) -> *mut u8 {
    let Some(payload) = count.checked_mul(elem_size) else { return ptr::null_mut(); };
    let Some(total_bytes) = CACHE_LINE_ALIGN.checked_add(payload.max(1)) else { return ptr::null_mut(); };
    let Ok(base) = alloc_aligned_zeroed(total_bytes, CACHE_LINE_ALIGN) else { return ptr::null_mut(); };
    unsafe {
        (base.as_ptr() as *mut CColHeader).write(CColHeader { magic: SOA_COL_MAGIC, total_bytes, elem_count: count, elem_size });
        base.as_ptr().add(CACHE_LINE_ALIGN)
    }
}

pub(crate) unsafe fn c_column_len(data_ptr: *const u8) -> usize {
    if data_ptr.is_null() || ((data_ptr as usize) % CACHE_LINE_ALIGN) != 0 { return 0; }
    let hdr = &*(data_ptr.sub(CACHE_LINE_ALIGN) as *const CColHeader);
    if hdr.magic == SOA_COL_MAGIC { hdr.elem_count } else { 0 }
}

pub(crate) unsafe fn free_c_column(data_ptr: *mut u8) {
    if data_ptr.is_null() { return; }
    let base_ptr = data_ptr.sub(CACHE_LINE_ALIGN);
    let hdr = &mut *(base_ptr as *mut CColHeader);
    if hdr.magic != SOA_COL_MAGIC { return; }
    let total_bytes = hdr.total_bytes;
    hdr.magic = 0;
    dealloc_aligned(NonNull::new_unchecked(base_ptr), total_bytes, CACHE_LINE_ALIGN);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_slab_and_soa_table_aligned() {
        let mut col = ColumnSlab::<f64>::with_capacity(64).unwrap();
        for i in 0..256 { col.push(i as f64).unwrap(); }
        assert!(col.is_aligned_64() && col.len() == 256);

        let mut tbl = SoaTable::new(&[ColType::F64, ColType::F32, ColType::U8], 32).unwrap();
        tbl.resize(500).unwrap();
        assert!(tbl.all_columns_aligned_64());
        assert_eq!(tbl.logical_data_bytes(), 500 * 13);
    }

    #[test]
    fn active_mask_ops_and_masked_pipelines() {
        let vals: Vec<f64> = (0..200).map(|i| i as f64).collect();
        let mut m = ActiveMask::from_predicate(&vals, |&v| v >= 100.0).unwrap();
        let even = ActiveMask::from_predicate(&vals, |&v| (v as usize) % 2 == 0).unwrap();
        m.and_with(&even);
        assert_eq!(m.count_ones(), 50);
        let expected: f64 = (100..200).step_by(2).map(|i| i as f64).sum();
        assert_eq!(masked_sum_f64(&vals, &m), expected);
        let mut dst = vec![1.0f64; 200];
        masked_axpy_f64(&mut dst, &vals, 2.0, &m);
        assert_eq!(dst[100], 201.0);
        assert_eq!(dst[101], 1.0);
    }
}
