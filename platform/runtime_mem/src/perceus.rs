//! Koka-style Perceus FBIP reference counting, [`ReuseToken`], and stackless drop (`C-KOKA`).
//!
//! Zero-based signed 32-bit RC header (`PerceusHeader`, stored at `payload - 16`):
//! - `rc == 0`: unique owner (fast non-atomic reuse / drop, 0 atomic RMWs).
//! - `rc > 0`: thread-local shared (`rc + 1` refs, relaxed load/store, 0 atomic RMWs).
//! - `rc < 0`: thread-shared atomic (`-rc` refs, Release/Acquire on final drop; `<= RC_STICKY_THRESHOLD` immortal).

use std::cell::Cell;
use std::marker::PhantomData;
use std::mem::{align_of, size_of, ManuallyDrop};
use std::ops::Deref;
use std::ptr::{self, NonNull};
use std::sync::atomic::{fence, AtomicI32, Ordering};

use crate::{alloc_aligned, dealloc_aligned};

/// Sticky/immortal refcount threshold in the negative atomic range.
pub const RC_STICKY_THRESHOLD: i32 = -0x4000_0000;
const RC_STICKY: i32 = i32::MIN / 2;
pub const HEADER_ALIGN: usize = 16;

/// Zero-based signed 32-bit Perceus header immediately preceding every payload (`payload - 16`).
#[repr(C, align(16))]
pub struct PerceusHeader {
    pub rc: AtomicI32,
    pub tag: u16,
    pub scan_fsize: u16,
    pub payload_size: u32,
    pub align: u32,
}

/// Per-thread instrumentation counters for verifying 0-alloc / 0-RMW FBIP transforms.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PerceusStats {
    pub allocs: u64,
    pub deallocs: u64,
    pub reuse_hits: u64,
    pub non_atomic_dups: u64,
    pub non_atomic_drops: u64,
    pub atomic_rmws: u64,
}

thread_local! {
    static THREAD_STATS: Cell<PerceusStats> = const {
        Cell::new(PerceusStats {
            allocs: 0, deallocs: 0, reuse_hits: 0,
            non_atomic_dups: 0, non_atomic_drops: 0, atomic_rmws: 0,
        })
    };
}

#[inline]
fn update_stats(f: impl FnOnce(&mut PerceusStats)) {
    THREAD_STATS.with(|c| {
        let mut s = c.get();
        f(&mut s);
        c.set(s);
    });
}

impl PerceusStats {
    #[inline] pub fn snapshot() -> Self { THREAD_STATS.with(Cell::get) }

    #[inline]
    pub fn since(prev: Self) -> Self {
        let now = Self::snapshot();
        Self {
            allocs: now.allocs.saturating_sub(prev.allocs),
            deallocs: now.deallocs.saturating_sub(prev.deallocs),
            reuse_hits: now.reuse_hits.saturating_sub(prev.reuse_hits),
            non_atomic_dups: now.non_atomic_dups.saturating_sub(prev.non_atomic_dups),
            non_atomic_drops: now.non_atomic_drops.saturating_sub(prev.non_atomic_drops),
            atomic_rmws: now.atomic_rmws.saturating_sub(prev.atomic_rmws),
        }
    }
}

// --- Raw block primitives (shared by PerceusBox<T> and C-ABI) ---

pub(crate) unsafe fn raw_alloc_block(payload_size: usize, payload_align: usize, tag: u16, scan_fsize: u16) -> Option<NonNull<u8>> {
    let block_align = payload_align.max(HEADER_ALIGN);
    if !block_align.is_power_of_two() { return None; }
    let payload_size_u32 = u32::try_from(payload_size).ok()?;
    let align_u32 = u32::try_from(block_align).ok()?;
    let base = alloc_aligned(block_align.checked_add(payload_size.max(1))?, block_align).ok()?;
    let hdr_ptr = base.as_ptr().add(block_align - size_of::<PerceusHeader>()) as *mut PerceusHeader;
    hdr_ptr.write(PerceusHeader { rc: AtomicI32::new(0), tag, scan_fsize, payload_size: payload_size_u32, align: align_u32 });
    update_stats(|s| s.allocs += 1);
    NonNull::new(base.as_ptr().add(block_align))
}

#[inline] pub(crate) unsafe fn header_from_payload<'a>(payload: *const u8) -> &'a PerceusHeader { &*(payload.sub(size_of::<PerceusHeader>()) as *const PerceusHeader) }
#[inline] pub(crate) unsafe fn header_from_payload_mut<'a>(payload: *mut u8) -> &'a mut PerceusHeader { &mut *(payload.sub(size_of::<PerceusHeader>()) as *mut PerceusHeader) }

pub(crate) unsafe fn raw_dealloc_block(payload: NonNull<u8>) {
    let hdr = header_from_payload(payload.as_ptr());
    let block_align = hdr.align as usize;
    let total_size = block_align + (hdr.payload_size as usize).max(1);
    dealloc_aligned(NonNull::new_unchecked(payload.as_ptr().sub(block_align)), total_size, block_align);
    update_stats(|s| s.deallocs += 1);
}

#[inline]
pub(crate) unsafe fn raw_dup(payload: *const u8) {
    let hdr = header_from_payload(payload);
    let rc = hdr.rc.load(Ordering::Relaxed);
    if rc >= 0 {
        update_stats(|s| s.non_atomic_dups += 1);
        hdr.rc.store(if rc < i32::MAX { rc + 1 } else { RC_STICKY }, Ordering::Relaxed);
    } else if rc > RC_STICKY_THRESHOLD {
        update_stats(|s| s.atomic_rmws += 1);
        hdr.rc.fetch_sub(1, Ordering::Relaxed);
    }
}

#[inline]
pub(crate) unsafe fn raw_is_unique(payload: *const u8) -> bool {
    let hdr = header_from_payload(payload);
    let rc = hdr.rc.load(Ordering::Relaxed);
    if rc == 0 { return true; }
    if rc > 0 || rc <= RC_STICKY_THRESHOLD { return false; }
    hdr.rc.load(Ordering::Acquire) == -1
}

#[inline]
pub(crate) unsafe fn raw_make_shared(payload: *const u8) {
    let hdr = header_from_payload(payload);
    let rc = hdr.rc.load(Ordering::Relaxed);
    if rc >= 0 {
        let shared = match rc.checked_add(1) { Some(k) if k <= 0x3FFF_FFFF => -k, _ => RC_STICKY };
        hdr.rc.store(shared, Ordering::Release);
    }
}

#[inline]
pub(crate) unsafe fn raw_dec_should_free(payload: *const u8) -> bool {
    let hdr = header_from_payload(payload);
    let rc = hdr.rc.load(Ordering::Relaxed);
    if rc == 0 { update_stats(|s| s.non_atomic_drops += 1); return true; }
    if rc > 0 { update_stats(|s| s.non_atomic_drops += 1); hdr.rc.store(rc - 1, Ordering::Relaxed); return false; }
    if rc <= RC_STICKY_THRESHOLD { return false; }
    update_stats(|s| s.atomic_rmws += 1);
    if hdr.rc.fetch_add(1, Ordering::Release) == -1 { fence(Ordering::Acquire); true } else { false }
}

pub(crate) unsafe fn raw_alloc_at(
    reuse_token: *mut u8, payload_size: usize, payload_align: usize, tag: u16, scan_fsize: u16,
) -> Option<NonNull<u8>> {
    if !reuse_token.is_null() {
        let hdr = header_from_payload_mut(reuse_token);
        if hdr.payload_size as usize == payload_size && hdr.align == payload_align.max(HEADER_ALIGN) as u32 {
            hdr.rc.store(0, Ordering::Relaxed);
            hdr.tag = tag;
            hdr.scan_fsize = scan_fsize;
            update_stats(|s| s.reuse_hits += 1);
            return NonNull::new(reuse_token);
        }
        raw_dealloc_block(NonNull::new_unchecked(reuse_token));
    }
    raw_alloc_block(payload_size, payload_align, tag, scan_fsize)
}

/// Owned FBIP reuse token ready for O(1) zero-allocation overwrite via [`PerceusBox::alloc_at`].
pub struct ReuseToken<T> {
    payload: NonNull<u8>,
    _marker: PhantomData<T>,
}

impl<T> ReuseToken<T> {
    #[inline] pub fn as_ptr(&self) -> *const T { self.payload.as_ptr() as *const T }
}

impl<T> Drop for ReuseToken<T> {
    fn drop(&mut self) { unsafe { raw_dealloc_block(self.payload) }; }
}

/// Perceus reference-counted value (`rc = 0` unique fast path; zero atomic RMWs while thread-local).
pub struct PerceusBox<T> {
    payload: NonNull<u8>,
    _marker: PhantomData<*mut T>,
}

impl<T> PerceusBox<T> {
    #[inline] pub fn new(val: T) -> Self { Self::new_tagged(val, 0, 0) }

    #[inline]
    pub fn new_tagged(val: T, tag: u16, scan_fsize: u16) -> Self {
        unsafe {
            let payload = raw_alloc_block(size_of::<T>(), align_of::<T>(), tag, scan_fsize)
                .expect("PerceusBox allocation failed");
            (payload.as_ptr() as *mut T).write(val);
            Self { payload, _marker: PhantomData }
        }
    }

    #[inline] pub fn alloc_at(token: Option<ReuseToken<T>>, val: T) -> Self { Self::alloc_at_tagged(token, val, 0, 0) }

    #[inline]
    pub fn alloc_at_tagged(token: Option<ReuseToken<T>>, val: T, tag: u16, scan_fsize: u16) -> Self {
        if let Some(tok) = token {
            let tok = ManuallyDrop::new(tok);
            unsafe {
                let hdr = header_from_payload_mut(tok.payload.as_ptr());
                hdr.rc.store(0, Ordering::Relaxed);
                hdr.tag = tag;
                hdr.scan_fsize = scan_fsize;
                (tok.payload.as_ptr() as *mut T).write(val);
                update_stats(|s| s.reuse_hits += 1);
                Self { payload: tok.payload, _marker: PhantomData }
            }
        } else {
            Self::new_tagged(val, tag, scan_fsize)
        }
    }

    #[inline] pub fn dup(&self) -> Self { unsafe { raw_dup(self.payload.as_ptr()) }; Self { payload: self.payload, _marker: PhantomData } }
    #[inline] pub fn is_unique(&self) -> bool { unsafe { raw_is_unique(self.payload.as_ptr()) } }
    #[inline] pub fn raw_rc(&self) -> i32 { unsafe { header_from_payload(self.payload.as_ptr()).rc.load(Ordering::Relaxed) } }
    #[inline] pub fn tag(&self) -> u16 { unsafe { header_from_payload(self.payload.as_ptr()).tag } }
    #[inline] pub fn as_ptr(&self) -> *const T { self.payload.as_ptr() as *const T }
    #[inline] pub fn make_shared(&self) { unsafe { raw_make_shared(self.payload.as_ptr()) }; }

    #[inline]
    pub fn into_shared(self) -> SharedPerceus<T> where T: Send + Sync {
        self.make_shared();
        SharedPerceus(self)
    }

    /// If unique (`rc == 0`), drops `T` in place and returns `Some(ReuseToken<T>)`; else decrements `rc`.
    #[inline]
    pub fn drop_reuse(self) -> Option<ReuseToken<T>> {
        let this = ManuallyDrop::new(self);
        unsafe {
            if raw_dec_should_free(this.payload.as_ptr()) {
                ptr::drop_in_place(this.payload.as_ptr() as *mut T);
                Some(ReuseToken { payload: this.payload, _marker: PhantomData })
            } else { None }
        }
    }

    #[inline]
    pub fn into_inner_and_reuse(self) -> Result<(T, ReuseToken<T>), Self> {
        let this = ManuallyDrop::new(self);
        unsafe {
            if raw_is_unique(this.payload.as_ptr()) {
                let ok = raw_dec_should_free(this.payload.as_ptr());
                debug_assert!(ok);
                Ok(((this.payload.as_ptr() as *mut T).read(), ReuseToken { payload: this.payload, _marker: PhantomData }))
            } else {
                Err(ManuallyDrop::into_inner(this))
            }
        }
    }

    #[inline]
    pub fn unpack_reuse(self) -> (T, Option<ReuseToken<T>>) where T: Clone {
        match self.into_inner_and_reuse() {
            Ok((val, tok)) => (val, Some(tok)),
            Err(shared) => { let cloned = (*shared).clone(); drop(shared); (cloned, None) }
        }
    }
}

impl<T> Clone for PerceusBox<T> { #[inline] fn clone(&self) -> Self { self.dup() } }
impl<T> Deref for PerceusBox<T> { type Target = T; #[inline] fn deref(&self) -> &T { unsafe { &*(self.payload.as_ptr() as *const T) } } }
impl<T> Drop for PerceusBox<T> {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            if raw_dec_should_free(self.payload.as_ptr()) {
                ptr::drop_in_place(self.payload.as_ptr() as *mut T);
                raw_dealloc_block(self.payload);
            }
        }
    }
}

/// Cross-thread handle to a Perceus block promoted into the negative atomic RC range.
pub struct SharedPerceus<T: Send + Sync>(PerceusBox<T>);
unsafe impl<T: Send + Sync> Send for SharedPerceus<T> {}
unsafe impl<T: Send + Sync> Sync for SharedPerceus<T> {}

impl<T: Send + Sync> SharedPerceus<T> {
    #[inline] pub fn dup(&self) -> Self { Self(self.0.dup()) }
    #[inline] pub fn raw_rc(&self) -> i32 { self.0.raw_rc() }
}
impl<T: Send + Sync> Clone for SharedPerceus<T> { #[inline] fn clone(&self) -> Self { self.dup() } }
impl<T: Send + Sync> Deref for SharedPerceus<T> { type Target = T; #[inline] fn deref(&self) -> &T { &self.0 } }

// --- Functional FBIP List & Tree with O(1)-Stack Drop ---

#[derive(Clone)]
struct ConsNode<T> { head: T, tail: PerceusList<T> }

#[derive(Clone)]
pub struct PerceusList<T> { head: Option<PerceusBox<ConsNode<T>>> }

impl<T> Default for PerceusList<T> { fn default() -> Self { Self::nil() } }

impl<T> PerceusList<T> {
    #[inline] pub const fn nil() -> Self { Self { head: None } }
    #[inline] pub fn cons(head: T, tail: Self) -> Self { Self { head: Some(PerceusBox::new_tagged(ConsNode { head, tail }, 1, 1)) } }
    #[inline] pub fn is_empty(&self) -> bool { self.head.is_none() }

    pub fn reverse_fbip(mut self) -> Self where T: Clone {
        let mut acc = Self::nil();
        while let Some(node) = self.head.take() {
            let (cons, tok) = node.unpack_reuse();
            self = cons.tail;
            acc = Self { head: Some(PerceusBox::alloc_at_tagged(tok, ConsNode { head: cons.head, tail: acc }, 1, 1)) };
        }
        acc
    }

    pub fn map_fbip<F: FnMut(T) -> T>(mut self, mut f: F) -> Self where T: Clone {
        let mut rev = Self::nil();
        while let Some(node) = self.head.take() {
            let (cons, tok) = node.unpack_reuse();
            self = cons.tail;
            rev = Self { head: Some(PerceusBox::alloc_at_tagged(tok, ConsNode { head: f(cons.head), tail: rev }, 1, 1)) };
        }
        rev.reverse_fbip()
    }

    pub fn to_vec(&self) -> Vec<T> where T: Clone {
        let mut out = Vec::new();
        let mut cur = self.head.as_ref();
        while let Some(n) = cur { out.push(n.head.clone()); cur = n.tail.head.as_ref(); }
        out
    }
}

impl<T> Drop for PerceusList<T> {
    fn drop(&mut self) {
        let mut cur = self.head.take();
        while let Some(node) = cur {
            match node.into_inner_and_reuse() {
                Ok((mut cons, _tok)) => cur = cons.tail.head.take(),
                Err(shared) => { drop(shared); break; }
            }
        }
    }
}

#[derive(Clone)]
struct TreeNode<T> { val: T, left: PerceusTree<T>, right: PerceusTree<T> }

#[derive(Clone)]
pub struct PerceusTree<T> { root: Option<PerceusBox<TreeNode<T>>> }

impl<T> Default for PerceusTree<T> { fn default() -> Self { Self::leaf() } }

impl<T> PerceusTree<T> {
    #[inline] pub const fn leaf() -> Self { Self { root: None } }
    #[inline] pub fn node(val: T, left: Self, right: Self) -> Self { Self { root: Some(PerceusBox::new_tagged(TreeNode { val, left, right }, 2, 2)) } }

    pub fn mirror_fbip(mut self) -> Self where T: Clone {
        match self.root.take() {
            None => Self::leaf(),
            Some(b) => {
                let (n, tok) = b.unpack_reuse();
                let (left, right) = (n.right.mirror_fbip(), n.left.mirror_fbip());
                Self { root: Some(PerceusBox::alloc_at_tagged(tok, TreeNode { val: n.val, left, right }, 2, 2)) }
            }
        }
    }

    pub fn map_fbip<F: FnMut(T) -> T>(mut self, f: &mut F) -> Self where T: Clone {
        match self.root.take() {
            None => Self::leaf(),
            Some(b) => {
                let (n, tok) = b.unpack_reuse();
                let (left, right) = (n.left.map_fbip(f), n.right.map_fbip(f));
                Self { root: Some(PerceusBox::alloc_at_tagged(tok, TreeNode { val: f(n.val), left, right }, 2, 2)) }
            }
        }
    }

    pub fn sum_i64(&self) -> i64 where T: Copy + Into<i64> {
        let mut total = 0i64;
        let mut stack: Vec<&PerceusBox<TreeNode<T>>> = self.root.iter().collect();
        while let Some(n) = stack.pop() {
            total += n.val.into();
            if let Some(l) = n.left.root.as_ref() { stack.push(l); }
            if let Some(r) = n.right.root.as_ref() { stack.push(r); }
        }
        total
    }
}

impl<T> Drop for PerceusTree<T> {
    fn drop(&mut self) {
        let mut cur = self.root.take();
        while let Some(node) = cur {
            match node.into_inner_and_reuse() {
                Ok((mut n, tok)) => {
                    if let Some(left_box) = n.left.root.take() {
                        match left_box.into_inner_and_reuse() {
                            Ok((mut l, left_tok)) => {
                                n.left.root = l.right.root.take();
                                l.right.root = Some(PerceusBox::alloc_at_tagged(Some(tok), n, 2, 2));
                                cur = Some(PerceusBox::alloc_at_tagged(Some(left_tok), l, 2, 2));
                                continue;
                            }
                            Err(shared_left) => drop(shared_left),
                        }
                    }
                    cur = n.right.root.take();
                    drop(tok);
                }
                Err(shared) => { drop(shared); break; }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_based_rc_reuse_and_atomic_sharing() {
        let b = PerceusBox::new(123u64);
        let orig = b.as_ptr();
        assert_eq!(b.raw_rc(), 0);
        let b2 = b.dup();
        assert_eq!(b.raw_rc(), 1);
        assert!(b.drop_reuse().is_none());
        let tok = b2.drop_reuse().expect("unique yields reuse token");
        assert_eq!(tok.as_ptr(), orig);

        let snap = PerceusStats::snapshot();
        let reused = PerceusBox::alloc_at(Some(tok), 456u64);
        let d = PerceusStats::since(snap);
        assert_eq!((d.allocs, d.atomic_rmws, d.reuse_hits), (0, 0, 1));
        assert_eq!((reused.as_ptr(), *reused), (orig, 456));

        let shared = reused.into_shared();
        assert_eq!(shared.raw_rc(), -1);
        let handles: Vec<_> = (0..8).map(|_| {
            let s = shared.dup();
            std::thread::spawn(move || assert_eq!(*s, 456))
        }).collect();
        for h in handles { h.join().unwrap(); }
        assert_eq!(shared.raw_rc(), -1);
    }

    #[test]
    fn stackless_drop_deep_structures() {
        let mut list = PerceusList::nil();
        for i in 0..100_000i64 { list = PerceusList::cons(i, list); }
        drop(list);
        let mut tree = PerceusTree::leaf();
        for i in 0..50_000i64 { tree = PerceusTree::node(i, tree, PerceusTree::leaf()); }
        drop(tree);
    }
}
