//! Lock-free Chase-Lev work-stealing deque with 64-byte cache-line padding.
//!
//! Memory orderings follow Le et al. (PPoPP 2013, "Correct and Efficient
//! Work-Stealing for Weak Memory Models"). Each ring slot stores two relaxed
//! `AtomicU64` words so speculative loads in `steal()` are strictly free of
//! C++11/Rust data races even under arbitrary OS preemption and ring wraparound.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::cell::UnsafeCell;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicIsize, AtomicPtr, AtomicU64, Ordering};
use std::sync::Arc;

use vuro_pal::sync::CACHE_LINE_SIZE;

/// 64-byte cache-line aligned wrapper eliminating false sharing (`perf c2c` clean).
#[repr(C, align(64))]
#[derive(Debug, Default)]
pub struct CachePadded<T> {
    pub value: T,
}

impl<T> CachePadded<T> {
    #[inline(always)]
    pub const fn new(value: T) -> Self {
        Self { value }
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

const _: () = {
    assert!(core::mem::align_of::<CachePadded<AtomicIsize>>() == CACHE_LINE_SIZE);
    assert!(core::mem::size_of::<CachePadded<AtomicIsize>>() == CACHE_LINE_SIZE);
};

/// Fixed-size 128-bit atomic payload trait for lock-free, race-free Chase-Lev slots.
pub trait DequeItem: Copy {
    fn into_words(self) -> (u64, u64);
    fn from_words(w0: u64, w1: u64) -> Self;
}

impl DequeItem for u64 {
    #[inline(always)]
    fn into_words(self) -> (u64, u64) {
        (self, 0)
    }
    #[inline(always)]
    fn from_words(w0: u64, _w1: u64) -> Self {
        w0
    }
}

impl DequeItem for usize {
    #[inline(always)]
    fn into_words(self) -> (u64, u64) {
        (self as u64, 0)
    }
    #[inline(always)]
    fn from_words(w0: u64, _w1: u64) -> Self {
        w0 as usize
    }
}

impl DequeItem for (usize, usize) {
    #[inline(always)]
    fn into_words(self) -> (u64, u64) {
        (self.0 as u64, self.1 as u64)
    }
    #[inline(always)]
    fn from_words(w0: u64, w1: u64) -> Self {
        (w0 as usize, w1 as usize)
    }
}

/// Half-open index range `[start, end)` scheduled across work-stealing workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeTask {
    pub start: usize,
    pub end: usize,
}

impl RangeTask {
    #[inline(always)]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    #[inline(always)]
    pub const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }
}

impl DequeItem for RangeTask {
    #[inline(always)]
    fn into_words(self) -> (u64, u64) {
        (self.start as u64, self.end as u64)
    }
    #[inline(always)]
    fn from_words(w0: u64, w1: u64) -> Self {
        Self { start: w0 as usize, end: w1 as usize }
    }
}

/// Result of attempting a lock-free steal from a victim worker's deque.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Steal<T> {
    Empty,
    Success(T),
    Retry,
}

impl<T> Steal<T> {
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        matches!(self, Steal::Empty)
    }

    #[inline(always)]
    pub fn success(self) -> Option<T> {
        match self {
            Steal::Success(v) => Some(v),
            _ => None,
        }
    }
}

#[repr(C)]
struct AtomicSlot {
    w0: AtomicU64,
    w1: AtomicU64,
}

struct RingBuf {
    ptr: NonNull<AtomicSlot>,
    cap: usize,
    mask: usize,
}

impl RingBuf {
    fn alloc(cap: usize) -> *mut Self {
        let cap = cap.max(16).next_power_of_two();
        let bytes = cap
            .checked_mul(core::mem::size_of::<AtomicSlot>())
            .expect("RingBuf capacity overflow");
        let layout = Layout::from_size_align(bytes, CACHE_LINE_SIZE).expect("valid RingBuf layout");
        let raw = unsafe { alloc_zeroed(layout) } as *mut AtomicSlot;
        let ptr = NonNull::new(raw).expect("RingBuf allocation failed");
        Box::into_raw(Box::new(Self { ptr, cap, mask: cap - 1 }))
    }

    #[inline(always)]
    unsafe fn put<T: DequeItem>(&self, idx: isize, item: T) {
        let slot = &*self.ptr.as_ptr().add((idx as usize) & self.mask);
        let (w0, w1) = item.into_words();
        slot.w0.store(w0, Ordering::Relaxed);
        slot.w1.store(w1, Ordering::Relaxed);
    }

    #[inline(always)]
    unsafe fn get<T: DequeItem>(&self, idx: isize) -> T {
        let slot = &*self.ptr.as_ptr().add((idx as usize) & self.mask);
        let w0 = slot.w0.load(Ordering::Relaxed);
        let w1 = slot.w1.load(Ordering::Relaxed);
        T::from_words(w0, w1)
    }

    unsafe fn grow(&self, top: isize, bottom: isize) -> *mut Self {
        let next = Self::alloc(self.cap.checked_mul(2).expect("RingBuf grow overflow"));
        let next_ref = &*next;
        let mut i = top;
        while i != bottom {
            let src = &*self.ptr.as_ptr().add((i as usize) & self.mask);
            let dst = &*next_ref.ptr.as_ptr().add((i as usize) & next_ref.mask);
            dst.w0.store(src.w0.load(Ordering::Relaxed), Ordering::Relaxed);
            dst.w1.store(src.w1.load(Ordering::Relaxed), Ordering::Relaxed);
            i = i.wrapping_add(1);
        }
        next
    }
}

impl Drop for RingBuf {
    fn drop(&mut self) {
        let bytes = self.cap * core::mem::size_of::<AtomicSlot>();
        let layout = Layout::from_size_align(bytes, CACHE_LINE_SIZE).expect("valid RingBuf layout");
        unsafe { dealloc(self.ptr.as_ptr() as *mut u8, layout) };
    }
}

struct DequeInner<T: DequeItem> {
    /// Stolen index (modified by thieves and owner on last-element contention).
    top: CachePadded<AtomicIsize>,
    /// Owner push/pop index (modified exclusively by the owning worker thread).
    bottom: CachePadded<AtomicIsize>,
    /// Active circular buffer pointer (replaced only by the owning worker on grow).
    buffer: CachePadded<AtomicPtr<RingBuf>>,
    /// Old buffers retired during resize; reclaimed safely only when all handles drop.
    retired: UnsafeCell<Vec<*mut RingBuf>>,
    _marker: core::marker::PhantomData<T>,
}

unsafe impl<T: DequeItem + Send> Send for DequeInner<T> {}
unsafe impl<T: DequeItem + Send> Sync for DequeInner<T> {}

impl<T: DequeItem> Drop for DequeInner<T> {
    fn drop(&mut self) {
        let active = *self.buffer.get_mut();
        if !active.is_null() {
            unsafe { drop(Box::from_raw(active)) };
        }
        for old in self.retired.get_mut().drain(..) {
            if !old.is_null() {
                unsafe { drop(Box::from_raw(old)) };
            }
        }
    }
}

/// Single-owner LIFO end of a Chase-Lev work-stealing deque.
pub struct WorkerDeque<T: DequeItem> {
    inner: Arc<DequeInner<T>>,
}

/// Multi-thread FIFO stealing handle for a Chase-Lev work-stealing deque.
pub struct Stealer<T: DequeItem> {
    inner: Arc<DequeInner<T>>,
}

impl<T: DequeItem> Clone for Stealer<T> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

unsafe impl<T: DequeItem + Send> Send for WorkerDeque<T> {}
unsafe impl<T: DequeItem + Send> Send for Stealer<T> {}
unsafe impl<T: DequeItem + Send> Sync for Stealer<T> {}

/// Creates a paired `(WorkerDeque, Stealer)` with at least `initial_cap` slots.
pub fn new_deque<T: DequeItem>(initial_cap: usize) -> (WorkerDeque<T>, Stealer<T>) {
    let buf = RingBuf::alloc(initial_cap);
    let inner = Arc::new(DequeInner {
        top: CachePadded::new(AtomicIsize::new(0)),
        bottom: CachePadded::new(AtomicIsize::new(0)),
        buffer: CachePadded::new(AtomicPtr::new(buf)),
        retired: UnsafeCell::new(Vec::new()),
        _marker: core::marker::PhantomData,
    });
    (WorkerDeque { inner: Arc::clone(&inner) }, Stealer { inner })
}

impl<T: DequeItem> WorkerDeque<T> {
    /// Creates a new steal handle pointing to this worker's deque.
    pub fn stealer(&self) -> Stealer<T> {
        Stealer { inner: Arc::clone(&self.inner) }
    }

    /// Approximate number of items currently queued.
    #[inline]
    pub fn len(&self) -> usize {
        let b = self.inner.bottom.load(Ordering::Relaxed);
        let t = self.inner.top.load(Ordering::Acquire);
        b.wrapping_sub(t).max(0) as usize
    }

    /// Returns `true` if the deque appears empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Pushes `item` onto the owner's bottom end in O(1) amortized lock-free time.
    #[inline]
    pub fn push(&mut self, item: T) {
        let b = self.inner.bottom.load(Ordering::Relaxed);
        let t = self.inner.top.load(Ordering::Acquire);
        let mut buf_ptr = self.inner.buffer.load(Ordering::Relaxed);
        let cap = unsafe { (*buf_ptr).cap as isize };
        if b.wrapping_sub(t) >= cap - 1 {
            let new_ptr = unsafe { (*buf_ptr).grow(t, b) };
            // SAFETY: only the owning `WorkerDeque` ever mutates `retired` or `buffer`.
            unsafe { (*self.inner.retired.get()).push(buf_ptr) };
            self.inner.buffer.store(new_ptr, Ordering::Release);
            buf_ptr = new_ptr;
        }
        unsafe { (*buf_ptr).put(b, item) };
        self.inner.bottom.store(b.wrapping_add(1), Ordering::Release);
    }

    /// Pops the most recently pushed item (LIFO) for maximum L1/L2 temporal locality.
    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        let b = self.inner.bottom.load(Ordering::Relaxed).wrapping_sub(1);
        let buf_ptr = self.inner.buffer.load(Ordering::Relaxed);
        self.inner.bottom.store(b, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        let t = self.inner.top.load(Ordering::Relaxed);
        let diff = b.wrapping_sub(t);
        if diff >= 0 {
            let item = unsafe { (*buf_ptr).get::<T>(b) };
            if diff == 0 {
                let won = self
                    .inner
                    .top
                    .compare_exchange(t, t.wrapping_add(1), Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok();
                self.inner.bottom.store(b.wrapping_add(1), Ordering::Relaxed);
                if won {
                    Some(item)
                } else {
                    None
                }
            } else {
                Some(item)
            }
        } else {
            self.inner.bottom.store(b.wrapping_add(1), Ordering::Relaxed);
            None
        }
    }
}

impl<T: DequeItem> Stealer<T> {
    /// Attempts a lock-free FIFO steal from the victim's top end.
    #[inline]
    pub fn steal(&self) -> Steal<T> {
        let t = self.inner.top.load(Ordering::Acquire);
        fence(Ordering::SeqCst);
        let b = self.inner.bottom.load(Ordering::Acquire);
        if b.wrapping_sub(t) > 0 {
            let buf_ptr = self.inner.buffer.load(Ordering::Acquire);
            let item = unsafe { (*buf_ptr).get::<T>(t) };
            if self
                .inner
                .top
                .compare_exchange(t, t.wrapping_add(1), Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
            {
                Steal::Success(item)
            } else {
                Steal::Retry
            }
        } else {
            Steal::Empty
        }
    }

    /// Steals an item, spinning briefly on transient CAS contention (`Steal::Retry`).
    #[inline]
    pub fn steal_retry(&self) -> Option<T> {
        loop {
            match self.steal() {
                Steal::Success(v) => return Some(v),
                Steal::Empty => return None,
                Steal::Retry => vuro_pal::sync::spin_hint(),
            }
        }
    }

    /// Returns `true` if the victim deque appears empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        let t = self.inner.top.load(Ordering::Acquire);
        let b = self.inner.bottom.load(Ordering::Acquire);
        b.wrapping_sub(t) <= 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::thread;

    #[test]
    fn lifo_pop_fifo_steal_and_dynamic_grow() {
        let (mut worker, stealer) = new_deque::<u64>(16);
        assert!(worker.is_empty());
        assert_eq!(worker.pop(), None);
        assert_eq!(stealer.steal(), Steal::Empty);

        // Push 1024 items to force multiple dynamic ring resizes.
        for i in 0..1024u64 {
            worker.push(i);
        }
        assert_eq!(worker.len(), 1024);

        // Stealer observes FIFO order from top.
        for i in 0..256u64 {
            assert_eq!(stealer.steal(), Steal::Success(i));
        }
        // Owner observes LIFO order from bottom.
        for i in (256..1024u64).rev() {
            assert_eq!(worker.pop(), Some(i));
        }
        assert_eq!(worker.pop(), None);
        assert_eq!(stealer.steal(), Steal::Empty);
    }

    #[test]
    fn cache_line_separation_verified() {
        let (worker, _) = new_deque::<RangeTask>(32);
        let top_addr = std::ptr::addr_of!(worker.inner.top) as usize;
        let bot_addr = std::ptr::addr_of!(worker.inner.bottom) as usize;
        let buf_addr = std::ptr::addr_of!(worker.inner.buffer) as usize;
        assert_eq!(top_addr % CACHE_LINE_SIZE, 0);
        assert_eq!(bot_addr % CACHE_LINE_SIZE, 0);
        assert_eq!(buf_addr % CACHE_LINE_SIZE, 0);
        assert!(bot_addr.abs_diff(top_addr) >= CACHE_LINE_SIZE);
        assert!(buf_addr.abs_diff(bot_addr) >= CACHE_LINE_SIZE);
    }

    #[test]
    fn multithreaded_chase_lev_linearizability_stress() {
        const TOTAL_ITEMS: u64 = 120_000;
        const THIEVES: usize = 8;

        let (mut worker, stealer) = new_deque::<u64>(64);
        let done_pushing = Arc::new(AtomicBool::new(false));
        let stolen_count = Arc::new(AtomicUsize::new(0));
        let stolen_sum = Arc::new(AtomicU64::new(0));

        let mut handles = Vec::with_capacity(THIEVES);
        for _ in 0..THIEVES {
            let s = stealer.clone();
            let done = Arc::clone(&done_pushing);
            let cnt = Arc::clone(&stolen_count);
            let sum = Arc::clone(&stolen_sum);
            handles.push(thread::spawn(move || {
                let mut local_cnt = 0usize;
                let mut local_sum = 0u64;
                loop {
                    match s.steal() {
                        Steal::Success(v) => {
                            local_cnt += 1;
                            local_sum = local_sum.wrapping_add(v);
                        }
                        Steal::Retry => vuro_pal::sync::spin_hint(),
                        Steal::Empty => {
                            if done.load(Ordering::Acquire) && s.is_empty() {
                                break;
                            }
                            thread::yield_now();
                        }
                    }
                }
                cnt.fetch_add(local_cnt, Ordering::Relaxed);
                sum.fetch_add(local_sum, Ordering::Relaxed);
            }));
        }

        let mut owner_cnt = 0usize;
        let mut owner_sum = 0u64;
        for i in 1..=TOTAL_ITEMS {
            worker.push(i);
            if i % 3 == 0 {
                if let Some(v) = worker.pop() {
                    owner_cnt += 1;
                    owner_sum = owner_sum.wrapping_add(v);
                }
            }
        }
        while let Some(v) = worker.pop() {
            owner_cnt += 1;
            owner_sum = owner_sum.wrapping_add(v);
        }
        done_pushing.store(true, Ordering::Release);

        for h in handles {
            h.join().expect("thief thread panicked");
        }

        let total_cnt = owner_cnt + stolen_count.load(Ordering::Acquire);
        let total_sum = owner_sum.wrapping_add(stolen_sum.load(Ordering::Acquire));
        let expected_sum = TOTAL_ITEMS * (TOTAL_ITEMS + 1) / 2;
        assert_eq!(total_cnt, TOTAL_ITEMS as usize, "lost or duplicated items in Chase-Lev");
        assert_eq!(total_sum, expected_sum, "checksum mismatch across Chase-Lev stress test");
    }
}
