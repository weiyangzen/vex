//! Lexical 64-byte aligned bump-pointer slab [`Arena`] with O(1) bulk `reset()` and `ArenaMark` rewind.

use std::mem::{align_of, size_of};
use std::ptr::{self, NonNull};
use std::slice;

use crate::{
    align_up, alloc_aligned, dealloc_aligned, MemError, MemResult, CACHE_LINE_ALIGN, MAX_ALIGN,
};

/// Default initial slab capacity (64 KiB, multiple of 64 bytes).
pub const DEFAULT_SLAB_BYTES: usize = 64 * 1024;
const MAX_GROWTH_SLAB_BYTES: usize = 16 * 1024 * 1024;

/// Snapshot position inside an [`Arena`] enabling O(1) scoped lexical rewind.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaMark {
    pub slab_idx: usize,
    pub offset: usize,
    pub total_allocated: usize,
    pub epoch: u64,
}

struct Slab {
    base: NonNull<u8>,
    cap: usize,
    align: usize,
    used: usize,
}

impl Slab {
    fn new(min_bytes: usize, min_align: usize) -> MemResult<Self> {
        let align = min_align.max(CACHE_LINE_ALIGN);
        if !align.is_power_of_two() || align > MAX_ALIGN {
            return Err(MemError::InvalidAlignment);
        }
        let cap = align_up(min_bytes.max(CACHE_LINE_ALIGN), CACHE_LINE_ALIGN)
            .ok_or(MemError::CapacityOverflow)?;
        let base = alloc_aligned(cap, align)?;
        debug_assert_eq!((base.as_ptr() as usize) % CACHE_LINE_ALIGN, 0);
        Ok(Self { base, cap, align, used: 0 })
    }

    #[inline]
    fn try_alloc(&mut self, size: usize, align: usize) -> Option<NonNull<u8>> {
        let base_addr = self.base.as_ptr() as usize;
        let aligned_addr = align_up(base_addr.checked_add(self.used)?, align)?;
        let start_off = aligned_addr - base_addr;
        let end_off = start_off.checked_add(size)?;
        if end_off > self.cap {
            return None;
        }
        self.used = end_off;
        // SAFETY: `start_off <= self.cap` within this owned slab.
        NonNull::new(unsafe { self.base.as_ptr().add(start_off) })
    }
}

impl Drop for Slab {
    fn drop(&mut self) {
        // SAFETY: `self.base` was allocated via `alloc_aligned(self.cap, self.align)`.
        unsafe { dealloc_aligned(self.base, self.cap, self.align) };
    }
}

/// Lexical bump-pointer slab allocator with 64-byte aligned slabs and O(1) bulk reset.
pub struct Arena {
    slabs: Vec<Slab>,
    active_slab: usize,
    total_allocated: usize,
    epoch: u64,
}

// SAFETY: `Arena` uniquely owns all slab buffers with no interior mutability.
unsafe impl Send for Arena {}

impl Default for Arena {
    fn default() -> Self { Self::new() }
}

impl Arena {
    pub fn new() -> Self { Self::with_capacity(DEFAULT_SLAB_BYTES) }

    pub fn with_capacity(initial_bytes: usize) -> Self {
        let first = Slab::new(initial_bytes.max(CACHE_LINE_ALIGN), CACHE_LINE_ALIGN)
            .expect("failed to allocate initial VURO Arena slab");
        Self { slabs: vec![first], active_slab: 0, total_allocated: 0, epoch: 0 }
    }

    /// Allocates `size` bytes aligned to `align` (`0` defaults to 64 bytes).
    #[inline]
    pub fn alloc_layout(&mut self, size: usize, align: usize) -> MemResult<NonNull<u8>> {
        let align = if align == 0 { CACHE_LINE_ALIGN } else { align };
        if !align.is_power_of_two() || align > MAX_ALIGN {
            return Err(MemError::InvalidAlignment);
        }
        if let Some(ptr) = self.slabs[self.active_slab].try_alloc(size, align) {
            self.total_allocated = self.total_allocated.saturating_add(size);
            return Ok(ptr);
        }
        self.alloc_slow(size, align)
    }

    #[cold]
    fn alloc_slow(&mut self, size: usize, align: usize) -> MemResult<NonNull<u8>> {
        while self.active_slab + 1 < self.slabs.len() {
            self.active_slab += 1;
            self.slabs[self.active_slab].used = 0;
            if let Some(ptr) = self.slabs[self.active_slab].try_alloc(size, align) {
                self.total_allocated = self.total_allocated.saturating_add(size);
                return Ok(ptr);
            }
        }
        let prev_cap = self.slabs.last().map_or(DEFAULT_SLAB_BYTES, |s| s.cap);
        let next_cap = prev_cap.saturating_mul(2).min(MAX_GROWTH_SLAB_BYTES).max(size.max(CACHE_LINE_ALIGN));
        let mut slab = Slab::new(next_cap, align)?;
        let ptr = slab.try_alloc(size, align).ok_or(MemError::OutOfMemory)?;
        self.slabs.push(slab);
        self.active_slab = self.slabs.len() - 1;
        self.total_allocated = self.total_allocated.saturating_add(size);
        Ok(ptr)
    }

    #[inline]
    pub fn alloc_aligned64(&mut self, size: usize) -> MemResult<NonNull<u8>> {
        self.alloc_layout(size, CACHE_LINE_ALIGN)
    }

    #[inline]
    pub fn alloc_zeroed(&mut self, size: usize, align: usize) -> MemResult<NonNull<u8>> {
        let ptr = self.alloc_layout(size, align)?;
        if size > 0 {
            // SAFETY: `ptr` points to `size` writable bytes in this arena.
            unsafe { ptr::write_bytes(ptr.as_ptr(), 0, size) };
        }
        Ok(ptr)
    }

    #[inline]
    pub fn alloc_val<T: Copy>(&mut self, val: T) -> &mut T {
        let ptr = self.alloc_layout(size_of::<T>(), align_of::<T>()).expect("arena alloc").as_ptr() as *mut T;
        // SAFETY: aligned, non-null, uniquely borrowed for `&mut self`.
        unsafe { ptr.write(val); &mut *ptr }
    }

    #[inline]
    pub fn alloc_slice_copy<T: Copy>(&mut self, src: &[T]) -> &mut [T] {
        let bytes = src.len().checked_mul(size_of::<T>()).expect("slice overflow");
        let ptr = self.alloc_layout(bytes, align_of::<T>()).expect("arena slice").as_ptr() as *mut T;
        // SAFETY: non-overlapping valid slice of `src.len()` elements.
        unsafe {
            if !src.is_empty() { ptr::copy_nonoverlapping(src.as_ptr(), ptr, src.len()); }
            slice::from_raw_parts_mut(ptr, src.len())
        }
    }

    #[inline]
    pub fn alloc_slice_aligned64<T: Copy>(&mut self, len: usize) -> &mut [T] {
        let bytes = len.checked_mul(size_of::<T>()).expect("slice overflow");
        let ptr = self.alloc_zeroed(bytes, align_of::<T>().max(CACHE_LINE_ALIGN)).expect("arena slice64").as_ptr() as *mut T;
        // SAFETY: 64-byte aligned, zero-initialized buffer of `len` elements.
        unsafe { slice::from_raw_parts_mut(ptr, len) }
    }

    #[inline]
    pub fn alloc_str(&mut self, s: &str) -> &str {
        let dst = self.alloc_slice_copy(s.as_bytes());
        // SAFETY: exact byte copy of valid UTF-8.
        unsafe { std::str::from_utf8_unchecked(dst) }
    }

    #[inline]
    pub fn mark(&self) -> ArenaMark {
        ArenaMark {
            slab_idx: self.active_slab,
            offset: self.slabs[self.active_slab].used,
            total_allocated: self.total_allocated,
            epoch: self.epoch,
        }
    }

    /// Rewinds the arena back to `mark` in O(1); rejects stale or forward marks.
    #[inline]
    pub fn rewind(&mut self, mark: ArenaMark) -> bool {
        if mark.epoch != self.epoch
            || mark.slab_idx > self.active_slab
            || (mark.slab_idx == self.active_slab && mark.offset > self.slabs[self.active_slab].used)
            || mark.offset > self.slabs[mark.slab_idx].cap
        {
            return false;
        }
        self.active_slab = mark.slab_idx;
        self.slabs[self.active_slab].used = mark.offset;
        self.total_allocated = mark.total_allocated;
        true
    }

    /// Resets the arena in strictly O(1) time, retaining allocated slabs for warm reuse.
    #[inline]
    pub fn reset(&mut self) {
        self.active_slab = 0;
        self.slabs[0].used = 0;
        self.total_allocated = 0;
        self.epoch = self.epoch.wrapping_add(1);
    }

    pub fn reset_and_shrink(&mut self) {
        self.slabs.truncate(1);
        self.reset();
    }

    #[inline] pub fn bytes_used(&self) -> usize { self.total_allocated }
    #[inline] pub fn slab_count(&self) -> usize { self.slabs.len() }
    pub fn bytes_reserved(&self) -> usize { self.slabs.iter().map(|s| s.cap).sum() }
    pub fn slab_base_addrs(&self) -> Vec<usize> { self.slabs.iter().map(|s| s.base.as_ptr() as usize).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arena_slabs_aligned_and_reset_reusable() {
        let mut arena = Arena::with_capacity(256);
        for _ in 0..32 {
            assert_eq!((arena.alloc_aligned64(64).unwrap().as_ptr() as usize) % CACHE_LINE_ALIGN, 0);
        }
        let slabs = arena.slab_count();
        assert!(slabs >= 2);
        assert!(arena.slab_base_addrs().iter().all(|&a| a % CACHE_LINE_ALIGN == 0));

        arena.reset();
        assert_eq!(arena.bytes_used(), 0);
        for _ in 0..32 {
            assert_eq!((arena.alloc_aligned64(64).unwrap().as_ptr() as usize) % CACHE_LINE_ALIGN, 0);
        }
        assert_eq!(arena.slab_count(), slabs);
    }

    #[test]
    fn arena_mark_rewind_and_high_alignment() {
        let mut arena = Arena::with_capacity(128);
        assert_eq!(*arena.alloc_val(42u64), 42);
        let mark = arena.mark();
        let _big = arena.alloc_slice_aligned64::<u64>(256);
        assert!(arena.slab_count() >= 2 && arena.rewind(mark));
        assert_eq!(arena.bytes_used(), mark.total_allocated);
        arena.reset();
        assert!(!arena.rewind(mark));
        assert_eq!((arena.alloc_layout(0, 64).unwrap().as_ptr() as usize) % 64, 0);
        assert_eq!((arena.alloc_layout(128, 4096).unwrap().as_ptr() as usize) % 4096, 0);
        assert_eq!(arena.alloc_layout(16, 3), Err(MemError::InvalidAlignment));
    }
}
