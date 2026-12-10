//! Generational [`Pool<T>`] & [`Handle<T>`] arena (runtime mirror of `Specs.HandleSafety`),
//! 4-byte [`RawHandle<T>`], zero-overhead cold [`SideTable<T, C>`], and type-erased [`RawPool`].

use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::num::NonZeroU32;
use std::ptr::{self, NonNull};

use crate::{align_up, alloc_aligned_zeroed, dealloc_aligned, CACHE_LINE_ALIGN};

/// Generation wrap-guard sentinel (`u32::MAX`): retired slots never wrap back to earlier generations.
pub const RETIRED_GEN: u32 = u32::MAX;

/// Dense 4-byte 1-based typed handle (`size_of == 4`, `Option<RawHandle<T>> == 4`, `C-SOA`).
#[repr(transparent)]
pub struct RawHandle<T> {
    one_based: NonZeroU32,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Copy for RawHandle<T> {}
impl<T> Clone for RawHandle<T> { #[inline] fn clone(&self) -> Self { *self } }
impl<T> PartialEq for RawHandle<T> { #[inline] fn eq(&self, o: &Self) -> bool { self.one_based == o.one_based } }
impl<T> Eq for RawHandle<T> {}
impl<T> PartialOrd for RawHandle<T> { #[inline] fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl<T> Ord for RawHandle<T> { #[inline] fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.one_based.cmp(&o.one_based) } }
impl<T> Hash for RawHandle<T> { #[inline] fn hash<H: Hasher>(&self, s: &mut H) { self.one_based.hash(s); } }
impl<T> fmt::Debug for RawHandle<T> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "RawHandle({})", self.index()) } }

impl<T> RawHandle<T> {
    #[inline]
    pub const fn from_index(idx: u32) -> Option<Self> {
        match idx.checked_add(1) {
            Some(v) => match NonZeroU32::new(v) {
                Some(one_based) => Some(Self { one_based, _marker: PhantomData }),
                None => None,
            },
            None => None,
        }
    }
    #[inline] pub const fn index(self) -> u32 { self.one_based.get() - 1 }
    #[inline] pub const fn as_raw(self) -> u32 { self.one_based.get() }
}

/// 64-bit C-ABI generational handle `{ idx: u32, gen: u32 }` (8 bytes, 8-byte aligned).
#[repr(C, align(8))]
pub struct Handle<T> {
    pub idx: u32,
    pub gen: u32,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Copy for Handle<T> {}
impl<T> Clone for Handle<T> { #[inline] fn clone(&self) -> Self { *self } }
impl<T> PartialEq for Handle<T> { #[inline] fn eq(&self, o: &Self) -> bool { self.idx == o.idx && self.gen == o.gen } }
impl<T> Eq for Handle<T> {}
impl<T> Hash for Handle<T> { #[inline] fn hash<H: Hasher>(&self, s: &mut H) { self.pack_u64().hash(s); } }
impl<T> fmt::Debug for Handle<T> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "Handle(idx={}, gen={})", self.idx, self.gen) } }

impl<T> Handle<T> {
    pub const INVALID: Self = Self { idx: u32::MAX, gen: RETIRED_GEN, _marker: PhantomData };
    #[inline] pub const fn new(idx: u32, gen: u32) -> Self { Self { idx, gen, _marker: PhantomData } }
    #[inline] pub const fn pack_u64(self) -> u64 { ((self.gen as u64) << 32) | (self.idx as u64) }
    #[inline] pub const fn unpack_u64(bits: u64) -> Self { Self::new(bits as u32, (bits >> 32) as u32) }
    #[inline] pub const fn index(self) -> u32 { self.idx }
    #[inline] pub const fn generation(self) -> u32 { self.gen }
    #[inline] pub const fn to_raw(self) -> Option<RawHandle<T>> { RawHandle::from_index(self.idx) }
    #[inline] pub const fn is_invalid(self) -> bool { self.idx == u32::MAX && self.gen == RETIRED_GEN }
}

struct Slot<T> {
    gen: u32,
    occupied: bool,
    value: MaybeUninit<T>,
}

/// Generational typed slot arena with O(1) free-list reuse, monotonic `gen += 1` on `free()`,
/// and permanent ABA immunity without tracing GC.
pub struct Pool<T> {
    slots: Vec<Slot<T>>,
    free_list: Vec<u32>,
    live_count: usize,
    retired_count: usize,
}

impl<T> Default for Pool<T> {
    fn default() -> Self { Self::new() }
}

impl<T> Pool<T> {
    #[inline] pub fn new() -> Self { Self { slots: Vec::new(), free_list: Vec::new(), live_count: 0, retired_count: 0 } }
    #[inline] pub fn with_capacity(cap: usize) -> Self { Self { slots: Vec::with_capacity(cap), free_list: Vec::new(), live_count: 0, retired_count: 0 } }

    #[inline]
    pub fn alloc(&mut self, value: T) -> Handle<T> {
        if let Some(idx) = self.free_list.pop() {
            let slot = &mut self.slots[idx as usize];
            debug_assert!(!slot.occupied && slot.gen < RETIRED_GEN);
            slot.value.write(value);
            slot.occupied = true;
            self.live_count += 1;
            return Handle::new(idx, slot.gen);
        }
        assert!(self.slots.len() < (u32::MAX as usize), "VURO Pool index space exhausted");
        let idx = self.slots.len() as u32;
        self.slots.push(Slot { gen: 0, occupied: true, value: MaybeUninit::new(value) });
        self.live_count += 1;
        Handle::new(idx, 0)
    }

    /// Deterministic same-slot reuse mirroring `Specs.HandleSafety.poolReallocAt`.
    pub fn realloc_at(&mut self, idx: u32, value: T) -> Handle<T> {
        if let Some(slot) = self.slots.get_mut(idx as usize) {
            if !slot.occupied && slot.gen < RETIRED_GEN {
                if let Some(pos) = self.free_list.iter().rposition(|&i| i == idx) {
                    self.free_list.swap_remove(pos);
                }
                slot.value.write(value);
                slot.occupied = true;
                self.live_count += 1;
                return Handle::new(idx, slot.gen);
            }
        }
        self.alloc(value)
    }

    #[inline]
    pub fn get(&self, h: Handle<T>) -> Option<&T> {
        let slot = self.slots.get(h.idx as usize)?;
        if slot.occupied && slot.gen == h.gen {
            // SAFETY: `slot.occupied == true`.
            Some(unsafe { slot.value.assume_init_ref() })
        } else { None }
    }

    #[inline]
    pub fn get_mut(&mut self, h: Handle<T>) -> Option<&mut T> {
        let slot = self.slots.get_mut(h.idx as usize)?;
        if slot.occupied && slot.gen == h.gen {
            // SAFETY: `slot.occupied == true`.
            Some(unsafe { slot.value.assume_init_mut() })
        } else { None }
    }

    #[inline]
    pub fn contains(&self, h: Handle<T>) -> bool {
        self.slots.get(h.idx as usize).map_or(false, |s| s.occupied && s.gen == h.gen)
    }

    #[inline] pub fn free(&mut self, h: Handle<T>) -> bool { self.take(h).is_some() }

    #[inline]
    pub fn take(&mut self, h: Handle<T>) -> Option<T> {
        let slot = self.slots.get_mut(h.idx as usize)?;
        if !slot.occupied || slot.gen != h.gen { return None; }
        slot.occupied = false;
        // SAFETY: `slot.occupied` was true; read moves value out once.
        let val = unsafe { slot.value.assume_init_read() };
        slot.gen = slot.gen.saturating_add(1);
        self.live_count -= 1;
        if slot.gen < RETIRED_GEN { self.free_list.push(h.idx); } else { self.retired_count += 1; }
        Some(val)
    }

    pub fn clear(&mut self) {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.occupied {
                slot.occupied = false;
                // SAFETY: `slot.occupied` was true.
                unsafe { slot.value.assume_init_drop() };
                slot.gen = slot.gen.saturating_add(1);
                if slot.gen < RETIRED_GEN { self.free_list.push(idx as u32); } else { self.retired_count += 1; }
            }
        }
        self.live_count = 0;
    }

    #[inline] pub fn len(&self) -> usize { self.live_count }
    #[inline] pub fn is_empty(&self) -> bool { self.live_count == 0 }
    #[inline] pub fn slot_count(&self) -> usize { self.slots.len() }
    #[inline] pub fn retired_count(&self) -> usize { self.retired_count }

    pub fn iter(&self) -> impl Iterator<Item = (Handle<T>, &T)> {
        self.slots.iter().enumerate().filter_map(|(i, s)| {
            s.occupied.then(|| (Handle::new(i as u32, s.gen), unsafe { s.value.assume_init_ref() }))
        })
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (Handle<T>, &mut T)> {
        self.slots.iter_mut().enumerate().filter_map(|(i, s)| {
            s.occupied.then(|| (Handle::new(i as u32, s.gen), unsafe { s.value.assume_init_mut() }))
        })
    }

    #[cfg(test)]
    fn force_slot_gen_for_test(&mut self, idx: u32, gen: u32) { self.slots[idx as usize].gen = gen; }
}

impl<T> Drop for Pool<T> {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            if slot.occupied {
                slot.occupied = false;
                // SAFETY: `slot.occupied` was true.
                unsafe { slot.value.assume_init_drop() };
            }
        }
    }
}

/// Zero-overhead cold/overflow side table keyed by generational `Handle<T>` (`C-SOA`).
pub struct SideTable<T, C> {
    map: Option<HashMap<u64, C>>,
    _marker: PhantomData<fn() -> T>,
}

impl<T, C> Default for SideTable<T, C> { fn default() -> Self { Self::new() } }

impl<T, C> SideTable<T, C> {
    #[inline] pub const fn new() -> Self { Self { map: None, _marker: PhantomData } }
    #[inline] pub fn is_allocated(&self) -> bool { self.map.is_some() }
    #[inline] pub fn insert(&mut self, h: Handle<T>, cold: C) -> Option<C> { self.map.get_or_insert_with(HashMap::new).insert(h.pack_u64(), cold) }
    #[inline] pub fn get(&self, h: Handle<T>) -> Option<&C> { self.map.as_ref()?.get(&h.pack_u64()) }
    #[inline] pub fn remove(&mut self, h: Handle<T>) -> Option<C> { self.map.as_mut()?.remove(&h.pack_u64()) }
    #[inline] pub fn len(&self) -> usize { self.map.as_ref().map_or(0, HashMap::len) }
    #[inline] pub fn is_empty(&self) -> bool { self.len() == 0 }
}

#[derive(Clone, Copy)]
struct RawSlotMeta { gen: u32, occupied: bool }

/// Type-erased generational pool for fixed-size value records exposed via C-ABI / MLIR.
pub struct RawPool {
    data: Option<NonNull<u8>>,
    stride: usize,
    elem_size: usize,
    data_align: usize,
    cap: usize,
    meta: Vec<RawSlotMeta>,
    free_list: Vec<u32>,
    live_count: usize,
}

// SAFETY: `RawPool` uniquely owns its contiguous buffer.
unsafe impl Send for RawPool {}

impl RawPool {
    pub fn new(elem_size: usize, elem_align: usize, initial_cap: usize) -> Option<Self> {
        let elem_align = elem_align.max(1);
        if !elem_align.is_power_of_two() || elem_align > CACHE_LINE_ALIGN { return None; }
        let stride = align_up(elem_size.max(1), elem_align)?;
        let mut pool = Self {
            data: None, stride, elem_size, data_align: elem_align.max(CACHE_LINE_ALIGN),
            cap: 0, meta: Vec::with_capacity(initial_cap), free_list: Vec::new(), live_count: 0,
        };
        if initial_cap > 0 { pool.grow(initial_cap)?; }
        Some(pool)
    }

    fn grow(&mut self, min_cap: usize) -> Option<()> {
        let new_cap = self.cap.saturating_mul(2).max(16).max(min_cap);
        let new_ptr = alloc_aligned_zeroed(new_cap.checked_mul(self.stride)?, self.data_align).ok()?;
        if let Some(old_ptr) = self.data {
            let old_bytes = self.cap * self.stride;
            // SAFETY: non-overlapping buffers with `old_bytes <= new_cap * stride`.
            unsafe {
                ptr::copy_nonoverlapping(old_ptr.as_ptr(), new_ptr.as_ptr(), old_bytes);
                dealloc_aligned(old_ptr, old_bytes, self.data_align);
            }
        }
        self.data = Some(new_ptr);
        self.cap = new_cap;
        Some(())
    }

    pub unsafe fn alloc_raw(&mut self, src: *const u8) -> Handle<()> {
        let (idx, gen) = if let Some(idx) = self.free_list.pop() {
            let m = &mut self.meta[idx as usize];
            m.occupied = true;
            (idx, m.gen)
        } else {
            if self.meta.len() >= (u32::MAX as usize) { return Handle::INVALID; }
            if self.meta.len() == self.cap && self.grow(self.meta.len() + 1).is_none() { return Handle::INVALID; }
            let idx = self.meta.len() as u32;
            self.meta.push(RawSlotMeta { gen: 0, occupied: true });
            (idx, 0)
        };
        let dst = self.data.unwrap().as_ptr().add((idx as usize) * self.stride);
        if self.elem_size > 0 {
            if !src.is_null() { ptr::copy_nonoverlapping(src, dst, self.elem_size); } else { ptr::write_bytes(dst, 0, self.elem_size); }
        }
        self.live_count += 1;
        Handle::new(idx, gen)
    }

    #[inline]
    pub fn get_ptr(&mut self, h: Handle<()>) -> *mut u8 {
        match (self.meta.get(h.idx as usize), self.data) {
            (Some(m), Some(base)) if m.occupied && m.gen == h.gen => unsafe { base.as_ptr().add((h.idx as usize) * self.stride) },
            _ => ptr::null_mut(),
        }
    }

    #[inline]
    pub fn free(&mut self, h: Handle<()>) -> bool {
        let Some(m) = self.meta.get_mut(h.idx as usize) else { return false; };
        if !m.occupied || m.gen != h.gen { return false; }
        m.occupied = false;
        m.gen = m.gen.saturating_add(1);
        self.live_count -= 1;
        if m.gen < RETIRED_GEN { self.free_list.push(h.idx); }
        true
    }

    #[inline] pub fn len(&self) -> usize { self.live_count }
    #[inline] pub fn is_empty(&self) -> bool { self.live_count == 0 }
}

impl Drop for RawPool {
    fn drop(&mut self) {
        if let Some(ptr) = self.data {
            unsafe { dealloc_aligned(ptr, self.cap * self.stride, self.data_align) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_safety_lean_theorems_and_wrap_guard() {
        let mut pool = Pool::new();
        let h1 = pool.alloc(100u64);
        let h2 = pool.alloc(200u64);
        assert!(pool.free(h1) && !pool.free(h1));
        assert_eq!(pool.get(h1), None);
        assert_eq!(pool.get(h2), Some(&200));

        let h1_new = pool.realloc_at(h1.idx, 999);
        assert_eq!((h1_new.idx, h1_new.gen), (h1.idx, h1.gen + 1));
        assert_eq!(pool.get(h1), None);
        assert_eq!(pool.get(h1_new), Some(&999));

        // Wrap guard: retiring at u32::MAX prevents generation wraparound.
        pool.force_slot_gen_for_test(h1_new.idx, RETIRED_GEN - 1);
        let h_last = Handle::new(h1_new.idx, RETIRED_GEN - 1);
        assert!(pool.free(h_last));
        assert_eq!(pool.retired_count(), 1);
        let h_fresh = pool.alloc(777);
        assert_ne!(h_fresh.idx, h1_new.idx);
        assert_eq!(pool.get(h1), None);
        assert_eq!(pool.get(h_last), None);
    }

    #[test]
    fn cold_side_table_zero_alloc_and_gen_isolation() {
        let mut pool = Pool::new();
        let h = pool.alloc(10u32);
        let mut cold: SideTable<u32, &str> = SideTable::new();
        assert!(!cold.is_allocated() && cold.get(h).is_none() && !cold.is_allocated());
        cold.insert(h, "cold");
        assert!(cold.is_allocated() && cold.get(h) == Some(&"cold"));
        assert!(pool.free(h));
        let h_reused = pool.alloc(20u32);
        assert_eq!(h_reused.idx, h.idx);
        assert_eq!(cold.get(h_reused), None);
    }
}
