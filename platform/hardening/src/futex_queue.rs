//! Fair per-address FIFO futex queue preventing bucket-collision lost wakeups (`G10`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FutexOutcome { Woken, ValueChanged, TimedOut }

struct WaiterNode { addr: usize, woken: Mutex<bool>, cv: Condvar }
struct Bucket { queue: Mutex<VecDeque<Arc<WaiterNode>>> }

/// Sharded, collision-immune FIFO futex table (strict lock hierarchy: `bucket.queue -> node.woken`).
pub struct FutexQueue { buckets: Vec<Bucket> }

impl Default for FutexQueue { fn default() -> Self { Self::new() } }

impl FutexQueue {
    pub fn new() -> Self { Self::with_buckets(64) }

    pub fn with_buckets(num_buckets: usize) -> Self {
        let count = num_buckets.max(1);
        Self { buckets: (0..count).map(|_| Bucket { queue: Mutex::new(VecDeque::new()) }).collect() }
    }

    #[inline]
    fn bucket_for(&self, addr: usize) -> &Bucket {
        let mixed = (addr >> 2).wrapping_mul(0x9E37_79B9_7F4A_7C15usize.min(usize::MAX));
        &self.buckets[mixed % self.buckets.len()]
    }

    #[inline] pub fn addr_of(atom: &AtomicU32) -> usize { atom as *const AtomicU32 as usize }

    /// Blocks while `atom == expected` with monotonic `Instant` deadline recomputation and zero lost wakeups.
    pub fn wait_timeout(&self, atom: &AtomicU32, expected: u32, timeout: Option<Duration>) -> FutexOutcome {
        let addr = Self::addr_of(atom);
        let bucket = self.bucket_for(addr);
        let (node, deadline) = {
            let mut q = bucket.queue.lock().unwrap_or_else(|e| e.into_inner());
            if atom.load(Ordering::Acquire) != expected { return FutexOutcome::ValueChanged; }
            if matches!(timeout, Some(d) if d.is_zero()) { return FutexOutcome::TimedOut; }
            let node = Arc::new(WaiterNode { addr, woken: Mutex::new(false), cv: Condvar::new() });
            q.push_back(Arc::clone(&node));
            (node, timeout.and_then(|d| Instant::now().checked_add(d)))
        };

        let mut woken_now = {
            let mut guard = node.woken.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if *guard { break true; }
                match deadline {
                    None => guard = node.cv.wait(guard).unwrap_or_else(|e| e.into_inner()),
                    Some(dl) => {
                        let Some(rem) = dl.checked_duration_since(Instant::now()) else { break *guard; };
                        if rem.is_zero() { break *guard; }
                        guard = node.cv.wait_timeout(guard, rem).unwrap_or_else(|e| e.into_inner()).0;
                    }
                }
            }
        };
        if woken_now { return FutexOutcome::Woken; }

        // Strict lock order (`bucket.queue -> node.woken`) handles race between timeout and waker.
        let mut q = bucket.queue.lock().unwrap_or_else(|e| e.into_inner());
        woken_now = *node.woken.lock().unwrap_or_else(|e| e.into_inner());
        if woken_now { return FutexOutcome::Woken; }
        if let Some(pos) = q.iter().position(|n| Arc::ptr_eq(n, &node)) { q.remove(pos); }
        FutexOutcome::TimedOut
    }

    /// Wakes strictly up to `n` oldest FIFO waiters matching `addr` (colliding addresses untouched).
    pub fn wake_addr_exact(&self, addr: usize, n: usize) -> usize {
        if n == 0 { return 0; }
        let bucket = self.bucket_for(addr);
        let mut woken_nodes = Vec::with_capacity(n.min(16));
        {
            let mut q = bucket.queue.lock().unwrap_or_else(|e| e.into_inner());
            let mut i = 0usize;
            while i < q.len() && woken_nodes.len() < n {
                if q[i].addr == addr {
                    if let Some(node) = q.remove(i) {
                        *node.woken.lock().unwrap_or_else(|e| e.into_inner()) = true;
                        woken_nodes.push(node);
                    }
                } else {
                    i += 1;
                }
            }
        }
        let count = woken_nodes.len();
        for node in woken_nodes { node.cv.notify_one(); }
        count
    }

    #[inline] pub fn wake_exact(&self, atom: &AtomicU32, n: usize) -> usize { self.wake_addr_exact(Self::addr_of(atom), n) }
    #[inline] pub fn wake_all(&self, atom: &AtomicU32) -> usize { self.wake_exact(atom, usize::MAX) }

    pub fn waiter_count(&self, atom: &AtomicU32) -> usize {
        let addr = Self::addr_of(atom);
        let q = self.bucket_for(addr).queue.lock().unwrap_or_else(|e| e.into_inner());
        q.iter().filter(|n| n.addr == addr).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn bucket_collision_immunity_fifo_exact_wake_and_monotonic_timeout() {
        // Single bucket forces collision between `a` and `b`.
        let q = Arc::new(FutexQueue::with_buckets(1));
        let (a, b) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
        let (qa, aa) = (Arc::clone(&q), Arc::clone(&a));
        let ta = thread::spawn(move || qa.wait_timeout(&aa, 0, Some(Duration::from_secs(3))));
        while q.waiter_count(&a) < 1 { thread::yield_now(); }
        let (qb, ab) = (Arc::clone(&q), Arc::clone(&b));
        let tb = thread::spawn(move || qb.wait_timeout(&ab, 0, Some(Duration::from_secs(3))));
        while q.waiter_count(&b) < 1 { thread::yield_now(); }

        assert_eq!(q.wake_exact(&b, 1), 1);
        assert_eq!(tb.join().unwrap(), FutexOutcome::Woken);
        assert_eq!((q.waiter_count(&a), q.waiter_count(&b)), (1, 0));
        assert_eq!(q.wake_exact(&a, 1), 1);
        assert_eq!(ta.join().unwrap(), FutexOutcome::Woken);

        // Monotonic timeout & FIFO exact-count wake.
        let atom = Arc::new(AtomicU32::new(7));
        assert_eq!(q.wait_timeout(&atom, 8, None), FutexOutcome::ValueChanged);
        let t0 = Instant::now();
        assert_eq!(q.wait_timeout(&atom, 7, Some(Duration::from_millis(20))), FutexOutcome::TimedOut);
        assert!(t0.elapsed() >= Duration::from_millis(15));

        let order = Arc::new(Mutex::new(Vec::<usize>::new()));
        let mut handles = Vec::new();
        for id in 0..4usize {
            let (qc, ac, oc) = (Arc::clone(&q), Arc::clone(&atom), Arc::clone(&order));
            handles.push(thread::spawn(move || {
                let res = qc.wait_timeout(&ac, 7, Some(Duration::from_secs(3)));
                oc.lock().unwrap().push(id);
                res
            }));
            while q.waiter_count(&atom) < id + 1 { thread::yield_now(); }
        }
        assert_eq!(q.wake_exact(&atom, 2), 2);
        assert_eq!(q.waiter_count(&atom), 2);
        while order.lock().unwrap().len() < 2 { thread::yield_now(); }
        let mut first_two = order.lock().unwrap().clone();
        first_two.sort_unstable();
        assert_eq!(first_two, vec![0, 1]);
        assert_eq!(q.wake_exact(&atom, 10), 2);
        for h in handles { assert_eq!(h.join().unwrap(), FutexOutcome::Woken); }
        assert_eq!(q.waiter_count(&atom), 0);
    }
}
