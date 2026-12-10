//! Persistent M:N lock-free work-stealing thread pool (`VuroPool`).
//!
//! - Zero heap allocations and zero mutexes on the `parallel_for` / `parallel_reduce_f64` hot path.
//! - Each worker owns a 64-byte cache-line-padded Chase-Lev [`WorkerDeque`] with lock-free
//!   stealing from peers and unclaimed initial partitions.
//! - Linux hardware core pinning via `vuro_pal::sync::pin_current_thread`.
//! - Adaptive spin-before-park using `vuro_pal::sync::spin_hint` and OS futex parking
//!   via `vuro_pal::sync::futex_wait` / `futex_wake_all`.
//! - Adaptive inline threshold (`DEFAULT_ADAPTIVE_THRESHOLD = 4096`): small loops execute
//!   inline on the caller thread with zero synchronization overhead.

use std::cell::{Cell, UnsafeCell};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate::deque::{new_deque, CachePadded, RangeTask, Steal, Stealer, WorkerDeque};
use crate::pure_lower::DEFAULT_ADAPTIVE_THRESHOLD;

/// Default spin iterations (~0.4–0.6 ms on modern x86_64/ARM64) before futex parking.
const DEFAULT_SPIN_LIMIT: u32 = 40_000;

thread_local! {
    /// Tracks whether the current OS thread is executing inside a `VuroPool` dispatch
    /// so nested `parallel_for` calls transparently execute inline without deadlocking.
    static IN_POOL_DISPATCH: Cell<bool> = const { Cell::new(false) };
}

/// Configuration for constructing a [`VuroPool`].
#[derive(Debug, Clone, Copy)]
pub struct PoolConfig {
    /// Total worker count including the calling thread (`0` = auto-detect hardware threads).
    pub num_threads: usize,
    /// Minimum element count before parallelizing (`< threshold` runs inline on caller).
    pub adaptive_threshold: usize,
    /// Pin spawned worker threads to OS logical CPUs on Linux via `vuro_pal::sync::pin_current_thread`.
    pub pin_workers: bool,
    /// Also pin the calling thread (worker 0) to the first available CPU during pool init.
    pub pin_caller: bool,
    /// Number of `spin_hint` iterations workers perform between epochs before futex parking.
    pub spin_limit: u32,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            num_threads: 0,
            adaptive_threshold: DEFAULT_ADAPTIVE_THRESHOLD,
            pin_workers: true,
            pin_caller: false,
            spin_limit: DEFAULT_SPIN_LIMIT,
        }
    }
}

#[derive(Clone, Copy)]
struct ActiveJob {
    exec_fn: unsafe fn(usize, usize, usize, *const ()),
    ctx: *const (),
    len: usize,
    grain: usize,
    total_chunks: usize,
}

impl ActiveJob {
    const EMPTY: Self = Self {
        exec_fn: noop_exec,
        ctx: ptr::null(),
        len: 0,
        grain: 1,
        total_chunks: 0,
    };
}

unsafe fn noop_exec(_worker: usize, _start: usize, _end: usize, _ctx: *const ()) {}

struct PoolShared {
    num_workers: usize,
    spin_limit: u32,
    /// Monotonic dispatch generation counter; also serves as the OS futex word.
    epoch: CachePadded<AtomicU32>,
    /// Number of background workers currently entering or blocked in `futex_wait`.
    sleepers: CachePadded<AtomicU32>,
    /// Uncompleted chunk count for the active epoch.
    remaining_chunks: CachePadded<AtomicUsize>,
    /// Shutdown signal observed by background workers.
    shutdown: CachePadded<AtomicBool>,
    /// Count of background workers initialized and ready to accept epochs.
    ready_workers: CachePadded<AtomicUsize>,
    /// Serializes concurrent external callers to the same pool instance.
    dispatch_busy: CachePadded<AtomicBool>,
    /// Current dispatch descriptor; written by caller while all background workers are idle.
    job: CachePadded<UnsafeCell<ActiveJob>>,
    /// Per-worker steal handles for all `num_workers` Chase-Lev deques.
    stealers: Box<[Stealer<RangeTask>]>,
    /// Per-worker epoch claim word preventing double-claiming of initial partitions.
    claimed_epoch: Box<[CachePadded<AtomicU32>]>,
    /// Per-worker completion word (uncontended single-writer release store per worker).
    done_epoch: Box<[CachePadded<AtomicU32>]>,
    /// Pre-allocated cache-line-padded per-worker `f64` reduction slots (zero per-call alloc).
    reduce_slots: Box<[CachePadded<UnsafeCell<f64>>]>,
}

unsafe impl Send for PoolShared {}
unsafe impl Sync for PoolShared {}

/// Persistent M:N Lock-Free Work-Stealing Thread Pool.
pub struct VuroPool {
    shared: Arc<PoolShared>,
    /// Worker 0's local Chase-Lev deque (owned exclusively by caller under `dispatch_busy`).
    caller_deque: UnsafeCell<WorkerDeque<RangeTask>>,
    adaptive_threshold: usize,
    handles: Vec<JoinHandle<()>>,
    /// Cumulative number of parallel dispatches executed on this pool.
    dispatches: AtomicUsize,
}

// SAFETY: External access to `caller_deque` is strictly serialized by `shared.dispatch_busy`.
unsafe impl Sync for VuroPool {}
unsafe impl Send for VuroPool {}

struct DispatchGuard<'a> {
    busy: &'a AtomicBool,
    prev_in_dispatch: bool,
}

impl<'a> DispatchGuard<'a> {
    #[inline]
    fn acquire(busy: &'a AtomicBool) -> Self {
        while busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            vuro_pal::sync::spin_hint();
        }
        let prev_in_dispatch = IN_POOL_DISPATCH.with(|flag| {
            let prev = flag.get();
            flag.set(true);
            prev
        });
        Self { busy, prev_in_dispatch }
    }
}

impl Drop for DispatchGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        IN_POOL_DISPATCH.with(|flag| flag.set(self.prev_in_dispatch));
        self.busy.store(false, Ordering::Release);
    }
}

/// Computes the deterministic initial chunk range `[c_lo, c_hi)` owned by `worker_id`.
#[inline(always)]
fn worker_chunk_bounds(total_chunks: usize, num_workers: usize, worker_id: usize) -> (usize, usize) {
    let base = total_chunks / num_workers;
    let extra = total_chunks % num_workers;
    let lo = worker_id * base + worker_id.min(extra);
    let hi = lo + base + usize::from(worker_id < extra);
    (lo, hi)
}

#[inline(always)]
fn chunk_to_range(chunk_idx: usize, grain: usize, len: usize) -> RangeTask {
    let start = chunk_idx * grain;
    let end = start.saturating_add(grain).min(len);
    RangeTask::new(start, end)
}

/// Core work-stealing execution loop shared by worker 0 (caller) and background workers `1..P`.
#[inline]
fn run_epoch_worker(
    shared: &PoolShared,
    worker_id: usize,
    deque: &mut WorkerDeque<RangeTask>,
    epoch: u32,
) {
    // SAFETY: Caller published `job` before releasing `epoch`, and keeps `job` immutable
    // until every worker `1..P` stores `done_epoch[w] = epoch`.
    let job = unsafe { *shared.job.get() };
    let num_workers = shared.num_workers;

    // 1. Attempt to claim this worker's primary cache-local partition first.
    if shared.claimed_epoch[worker_id].swap(epoch, Ordering::AcqRel) != epoch {
        let (c_lo, c_hi) = worker_chunk_bounds(job.total_chunks, num_workers, worker_id);
        if c_lo < c_hi {
            // Push tail chunks in reverse so owner pops ascending while thieves steal the far end.
            for c in ((c_lo + 1)..c_hi).rev() {
                deque.push(chunk_to_range(c, job.grain, job.len));
            }
            let first = chunk_to_range(c_lo, job.grain, job.len);
            unsafe { (job.exec_fn)(worker_id, first.start, first.end, job.ctx) };
            shared.remaining_chunks.fetch_sub(1, Ordering::AcqRel);
        }
    }

    // 2. Drain local LIFO deque, then steal from peer deques or unclaimed partitions.
    let mut rng_state = (worker_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (epoch as u64);
    loop {
        while let Some(task) = deque.pop() {
            unsafe { (job.exec_fn)(worker_id, task.start, task.end, job.ctx) };
            shared.remaining_chunks.fetch_sub(1, Ordering::AcqRel);
        }

        if shared.remaining_chunks.load(Ordering::Acquire) == 0 {
            break;
        }

        // Advance lightweight xorshift64 to vary victim start offset without contention.
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let offset = (rng_state as usize) % num_workers;

        let mut made_progress = false;
        for step in 0..num_workers {
            let victim = (offset + step) % num_workers;
            if victim == worker_id {
                continue;
            }
            // 2a. Lock-free Chase-Lev FIFO steal from victim's deque.
            match shared.stealers[victim].steal() {
                Steal::Success(task) => {
                    unsafe { (job.exec_fn)(worker_id, task.start, task.end, job.ctx) };
                    shared.remaining_chunks.fetch_sub(1, Ordering::AcqRel);
                    made_progress = true;
                    break;
                }
                Steal::Retry => {
                    vuro_pal::sync::spin_hint();
                    made_progress = true;
                    break;
                }
                Steal::Empty => {}
            }

            // 2b. If victim hasn't yet woken to claim its initial partition, claim & split it.
            if shared.claimed_epoch[victim].load(Ordering::Relaxed) != epoch
                && shared.claimed_epoch[victim].swap(epoch, Ordering::AcqRel) != epoch
            {
                let (c_lo, c_hi) = worker_chunk_bounds(job.total_chunks, num_workers, victim);
                if c_lo < c_hi {
                    for c in ((c_lo + 1)..c_hi).rev() {
                        deque.push(chunk_to_range(c, job.grain, job.len));
                    }
                    let first = chunk_to_range(c_lo, job.grain, job.len);
                    unsafe { (job.exec_fn)(worker_id, first.start, first.end, job.ctx) };
                    shared.remaining_chunks.fetch_sub(1, Ordering::AcqRel);
                    made_progress = true;
                    break;
                }
            }
        }

        if !made_progress {
            if shared.remaining_chunks.load(Ordering::Acquire) == 0 {
                break;
            }
            vuro_pal::sync::spin_hint();
        }
    }
}

fn background_worker_main(
    shared: Arc<PoolShared>,
    worker_id: usize,
    mut deque: WorkerDeque<RangeTask>,
    cpu_id: Option<usize>,
) {
    if let Some(cpu) = cpu_id {
        let _ = vuro_pal::sync::pin_current_thread(cpu);
    }
    IN_POOL_DISPATCH.with(|flag| flag.set(true));
    shared.ready_workers.fetch_add(1, Ordering::Release);

    let mut seen_epoch = 0u32;
    let spin_limit = shared.spin_limit;

    loop {
        let mut spins = 0u32;
        let active_epoch = loop {
            let cur = shared.epoch.load(Ordering::Acquire);
            if cur != seen_epoch {
                break cur;
            }
            if shared.shutdown.load(Ordering::Acquire) {
                return;
            }
            if spins < spin_limit {
                vuro_pal::sync::spin_hint();
                spins += 1;
            } else {
                // Dekker protocol with SeqCst prevents lost futex wakeups.
                shared.sleepers.fetch_add(1, Ordering::SeqCst);
                let cur2 = shared.epoch.load(Ordering::SeqCst);
                if cur2 == seen_epoch && !shared.shutdown.load(Ordering::Acquire) {
                    let _ = vuro_pal::sync::futex_wait(&shared.epoch, seen_epoch, None);
                }
                shared.sleepers.fetch_sub(1, Ordering::Relaxed);
                spins = 0;
            }
        };

        if shared.shutdown.load(Ordering::Acquire) {
            return;
        }
        seen_epoch = active_epoch;
        run_epoch_worker(&shared, worker_id, &mut deque, active_epoch);
        shared.done_epoch[worker_id].store(active_epoch, Ordering::Release);
    }
}

/// Discovers OS-permitted logical CPU IDs (honors Linux `taskset` / affinity masks).
fn discover_allowed_cpus() -> Vec<usize> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        extern "C" {
            fn sched_getaffinity(pid: i32, cpusetsize: usize, mask: *mut usize) -> i32;
        }
        const BITS: usize = usize::BITS as usize;
        const WORDS: usize = 16;
        let mut mask = [0usize; WORDS];
        if unsafe { sched_getaffinity(0, core::mem::size_of_val(&mask), mask.as_mut_ptr()) } == 0 {
            let mut cpus = Vec::with_capacity(64);
            for (word_idx, &word) in mask.iter().enumerate() {
                let mut w = word;
                while w != 0 {
                    let tz = w.trailing_zeros() as usize;
                    cpus.push(word_idx * BITS + tz);
                    w &= w - 1;
                }
            }
            if !cpus.is_empty() {
                // Sort logical CPUs by L3 cache domain (CCD) first, then CPU ID, so contiguous
                // worker partitions stay L3-local on multi-CCD processors (e.g., dual-CCD Zen 5).
                cpus.sort_by_key(|&cpu| {
                    let path = format!("/sys/devices/system/cpu/cpu{cpu}/cache/index3/id");
                    let l3_id = std::fs::read_to_string(path)
                        .ok()
                        .and_then(|s| s.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    (l3_id, cpu)
                });
                return cpus;
            }
        }
    }
    (0..vuro_pal::sync::cpu_count().max(1)).collect()
}

/// Parses Linux sysfs cache size strings such as `"98304K"` or `"96M"` into bytes.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_sysfs_cache_bytes(s: &str) -> Option<usize> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let last = trimmed.as_bytes()[trimmed.len() - 1];
    match last {
        b'K' | b'k' => trimmed[..trimmed.len() - 1].parse::<usize>().ok().map(|v| v.saturating_mul(1024)),
        b'M' | b'm' => trimmed[..trimmed.len() - 1].parse::<usize>().ok().map(|v| v.saturating_mul(1024 * 1024)),
        b'G' | b'g' => trimmed[..trimmed.len() - 1].parse::<usize>().ok().map(|v| v.saturating_mul(1024 * 1024 * 1024)),
        _ => trimmed.parse::<usize>().ok(),
    }
}

/// Returns `(threads_in_primary_l3_domain, primary_l3_bytes)` for the current process's
/// OS affinity mask. On multi-CCD CPUs (e.g., dual-CCD 3D V-Cache), workloads whose working
/// set fits entirely inside one L3 domain avoid cross-CCD coherence invalidations by sizing
/// their worker pool to the primary L3 domain.
pub fn primary_l3_domain_info() -> (usize, usize) {
    let cpus = discover_allowed_cpus();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(&first_cpu) = cpus.first() {
        let id_path = format!("/sys/devices/system/cpu/cpu{first_cpu}/cache/index3/id");
        let sz_path = format!("/sys/devices/system/cpu/cpu{first_cpu}/cache/index3/size");
        if let (Ok(id_s), Ok(sz_s)) = (std::fs::read_to_string(id_path), std::fs::read_to_string(sz_path)) {
            if let (Ok(dom0), Some(l3_bytes)) = (id_s.trim().parse::<usize>(), parse_sysfs_cache_bytes(&sz_s)) {
                let dom0_count = cpus
                    .iter()
                    .filter(|&&cpu| {
                        let p = format!("/sys/devices/system/cpu/cpu{cpu}/cache/index3/id");
                        std::fs::read_to_string(p)
                            .ok()
                            .and_then(|s| s.trim().parse::<usize>().ok())
                            == Some(dom0)
                    })
                    .count();
                if dom0_count > 0 && l3_bytes > 0 {
                    return (dom0_count, l3_bytes);
                }
            }
        }
    }
    (cpus.len().max(1), 0)
}

impl VuroPool {
    /// Creates a persistent pool with `num_threads` workers (`0` = auto-detect hardware threads).
    pub fn new(num_threads: usize) -> Self {
        Self::with_config(PoolConfig { num_threads, ..PoolConfig::default() })
    }

    /// Creates a persistent pool with explicit [`PoolConfig`].
    pub fn with_config(cfg: PoolConfig) -> Self {
        let allowed_cpus = discover_allowed_cpus();
        let hw_threads = allowed_cpus.len().max(1);
        let num_workers = if cfg.num_threads == 0 { hw_threads } else { cfg.num_threads.max(1) };

        let mut deques = Vec::with_capacity(num_workers);
        let mut stealers = Vec::with_capacity(num_workers);
        for _ in 0..num_workers {
            let (d, s) = new_deque::<RangeTask>(64);
            deques.push(d);
            stealers.push(s);
        }

        let claimed_epoch: Box<[_]> =
            (0..num_workers).map(|_| CachePadded::new(AtomicU32::new(0))).collect();
        let done_epoch: Box<[_]> =
            (0..num_workers).map(|_| CachePadded::new(AtomicU32::new(0))).collect();
        let reduce_slots: Box<[_]> =
            (0..num_workers).map(|_| CachePadded::new(UnsafeCell::new(0.0f64))).collect();

        let shared = Arc::new(PoolShared {
            num_workers,
            spin_limit: cfg.spin_limit,
            epoch: CachePadded::new(AtomicU32::new(0)),
            sleepers: CachePadded::new(AtomicU32::new(0)),
            remaining_chunks: CachePadded::new(AtomicUsize::new(0)),
            shutdown: CachePadded::new(AtomicBool::new(false)),
            ready_workers: CachePadded::new(AtomicUsize::new(0)),
            dispatch_busy: CachePadded::new(AtomicBool::new(false)),
            job: CachePadded::new(UnsafeCell::new(ActiveJob::EMPTY)),
            stealers: stealers.into_boxed_slice(),
            claimed_epoch,
            done_epoch,
            reduce_slots,
        });

        let mut deque_iter = deques.into_iter();
        let caller_deque = deque_iter.next().expect("worker 0 deque");

        let mut handles = Vec::with_capacity(num_workers.saturating_sub(1));
        for (idx, deque) in deque_iter.enumerate() {
            let worker_id = idx + 1;
            let cpu_id = if cfg.pin_workers {
                Some(allowed_cpus[worker_id % allowed_cpus.len()])
            } else {
                None
            };
            let shared_clone = Arc::clone(&shared);
            let handle = thread::Builder::new()
                .name(format!("vuro-w{worker_id}"))
                .spawn(move || background_worker_main(shared_clone, worker_id, deque, cpu_id))
                .expect("failed to spawn VURO worker thread");
            handles.push(handle);
        }

        // Wait until all spawned workers have pinned and entered the dispatch wait loop
        // BEFORE pinning the caller thread (so child threads inherit the full affinity mask).
        let expected_bg = num_workers.saturating_sub(1);
        while shared.ready_workers.load(Ordering::Acquire) < expected_bg {
            vuro_pal::sync::spin_hint();
        }

        if cfg.pin_caller {
            if let Some(&cpu0) = allowed_cpus.first() {
                let _ = vuro_pal::sync::pin_current_thread(cpu0);
            }
        }

        Self {
            shared,
            caller_deque: UnsafeCell::new(caller_deque),
            adaptive_threshold: cfg.adaptive_threshold,
            handles,
            dispatches: AtomicUsize::new(0),
        }
    }

    /// Total number of worker slots (caller + background threads).
    #[inline]
    pub fn num_threads(&self) -> usize {
        self.shared.num_workers
    }

    /// Configured adaptive inline-vs-parallel threshold.
    #[inline]
    pub fn adaptive_threshold(&self) -> usize {
        self.adaptive_threshold
    }

    /// Number of multi-core dispatches completed by this pool.
    #[inline]
    pub fn dispatch_count(&self) -> usize {
        self.dispatches.load(Ordering::Relaxed)
    }

    /// Low-level zero-allocation parallel range dispatch passing `(worker_id, start, end, ctx)`.
    ///
    /// # Safety
    /// `exec_fn` and `ctx` must be safe to invoke concurrently across `0..num_threads()`
    /// for disjoint `[start, end)` sub-ranges of `0..len`.
    pub unsafe fn dispatch_raw(
        &self,
        len: usize,
        chunk: usize,
        exec_fn: unsafe fn(usize, usize, usize, *const ()),
        ctx: *const (),
    ) {
        if len == 0 {
            return;
        }
        let num_workers = self.shared.num_workers;
        let nested = IN_POOL_DISPATCH.with(|flag| flag.get());
        if num_workers <= 1 || len < self.adaptive_threshold || nested {
            exec_fn(0, 0, len, ctx);
            return;
        }

        let _guard = DispatchGuard::acquire(&self.shared.dispatch_busy);

        let grain = if chunk > 0 {
            chunk.min(len)
        } else {
            let target_tasks = num_workers.saturating_mul(4).max(1);
            ((len + target_tasks - 1) / target_tasks).max(64).min(len)
        };
        let total_chunks = (len + grain - 1) / grain;

        // Compute next non-zero epoch (all background workers are guaranteed idle here).
        let prev_epoch = self.shared.epoch.load(Ordering::Relaxed);
        let mut next_epoch = prev_epoch.wrapping_add(1);
        if next_epoch == 0 {
            for c in &self.shared.claimed_epoch {
                c.store(0, Ordering::Relaxed);
            }
            for d in &self.shared.done_epoch {
                d.store(0, Ordering::Relaxed);
            }
            next_epoch = 1;
        }

        *self.shared.job.get() = ActiveJob { exec_fn, ctx, len, grain, total_chunks };
        self.shared.remaining_chunks.store(total_chunks, Ordering::Relaxed);

        // Publish epoch with SeqCst so Dekker sleeper check cannot miss any parking worker.
        self.shared.epoch.store(next_epoch, Ordering::SeqCst);
        if self.shared.sleepers.load(Ordering::SeqCst) > 0 {
            let _ = vuro_pal::sync::futex_wake_all(&self.shared.epoch);
        }

        // Caller participates as Worker 0.
        let caller_deque = &mut *self.caller_deque.get();
        run_epoch_worker(&self.shared, 0, caller_deque, next_epoch);

        // Wait for every background worker `1..num_workers` to exit `next_epoch`.
        for w in 1..num_workers {
            while self.shared.done_epoch[w].load(Ordering::Acquire) != next_epoch {
                vuro_pal::sync::spin_hint();
            }
        }
        self.dispatches.fetch_add(1, Ordering::Relaxed);
    }

    /// Executes `f(start, end)` across disjoint ranges covering `0..len`.
    #[inline]
    pub fn parallel_for<F>(&self, len: usize, chunk: usize, f: F)
    where
        F: Fn(usize, usize) + Sync,
    {
        unsafe fn trampoline<F: Fn(usize, usize) + Sync>(
            _worker_id: usize,
            start: usize,
            end: usize,
            ctx: *const (),
        ) {
            let func = &*(ctx as *const F);
            func(start, end);
        }
        unsafe {
            self.dispatch_raw(len, chunk, trampoline::<F>, (&f as *const F).cast());
        }
    }

    /// Executes `f(worker_id, start, end)` across disjoint ranges covering `0..len`.
    /// `worker_id` is guaranteed to lie in `0..self.num_threads()` and is unique per
    /// concurrently executing thread (enabling lock-free thread-local accumulators).
    #[inline]
    pub fn parallel_for_indexed<F>(&self, len: usize, chunk: usize, f: F)
    where
        F: Fn(usize, usize, usize) + Sync,
    {
        unsafe fn trampoline<F: Fn(usize, usize, usize) + Sync>(
            worker_id: usize,
            start: usize,
            end: usize,
            ctx: *const (),
        ) {
            let func = &*(ctx as *const F);
            func(worker_id, start, end);
        }
        unsafe {
            self.dispatch_raw(len, chunk, trampoline::<F>, (&f as *const F).cast());
        }
    }

    /// Lock-free parallel map-reduce producing an `f64` with cache-line-padded per-worker slots.
    #[inline]
    pub fn parallel_reduce_f64<M, C>(
        &self,
        len: usize,
        chunk: usize,
        identity: f64,
        map: M,
        combine: C,
    ) -> f64
    where
        M: Fn(usize, usize) -> f64 + Sync,
        C: Fn(f64, f64) -> f64 + Sync,
    {
        self.parallel_reduce_f64_indexed(
            len,
            chunk,
            identity,
            |_worker_id, start, end| map(start, end),
            combine,
        )
    }

    /// Lock-free parallel map-reduce passing `worker_id` to `map`.
    pub fn parallel_reduce_f64_indexed<M, C>(
        &self,
        len: usize,
        chunk: usize,
        identity: f64,
        map: M,
        combine: C,
    ) -> f64
    where
        M: Fn(usize, usize, usize) -> f64 + Sync,
        C: Fn(f64, f64) -> f64 + Sync,
    {
        if len == 0 {
            return identity;
        }
        let num_workers = self.shared.num_workers;
        let nested = IN_POOL_DISPATCH.with(|flag| flag.get());
        if num_workers <= 1 || len < self.adaptive_threshold || nested {
            return combine(identity, map(0, 0, len));
        }

        struct ReduceCtx<'a, M, C> {
            slots: &'a [CachePadded<UnsafeCell<f64>>],
            map: &'a M,
            combine: &'a C,
        }

        unsafe fn trampoline<M, C>(worker_id: usize, start: usize, end: usize, ctx: *const ())
        where
            M: Fn(usize, usize, usize) -> f64 + Sync,
            C: Fn(f64, f64) -> f64 + Sync,
        {
            let rc = &*(ctx as *const ReduceCtx<'_, M, C>);
            let val = (rc.map)(worker_id, start, end);
            // SAFETY: `worker_id` is unique among all concurrently active threads.
            let slot = &mut *rc.slots[worker_id].get();
            *slot = (rc.combine)(*slot, val);
        }

        // Acquire dispatch guard around slot initialization + dispatch + deterministic fold.
        let _guard = DispatchGuard::acquire(&self.shared.dispatch_busy);
        for slot in &self.shared.reduce_slots {
            unsafe { *slot.get() = identity };
        }

        let grain = if chunk > 0 {
            chunk.min(len)
        } else {
            let target_tasks = num_workers.saturating_mul(4).max(1);
            ((len + target_tasks - 1) / target_tasks).max(64).min(len)
        };
        let total_chunks = (len + grain - 1) / grain;

        let prev_epoch = self.shared.epoch.load(Ordering::Relaxed);
        let mut next_epoch = prev_epoch.wrapping_add(1);
        if next_epoch == 0 {
            for c in &self.shared.claimed_epoch {
                c.store(0, Ordering::Relaxed);
            }
            for d in &self.shared.done_epoch {
                d.store(0, Ordering::Relaxed);
            }
            next_epoch = 1;
        }

        let rc = ReduceCtx {
            slots: &self.shared.reduce_slots,
            map: &map,
            combine: &combine,
        };
        unsafe {
            *self.shared.job.get() = ActiveJob {
                exec_fn: trampoline::<M, C>,
                ctx: (&rc as *const ReduceCtx<'_, M, C>).cast(),
                len,
                grain,
                total_chunks,
            };
        }
        self.shared.remaining_chunks.store(total_chunks, Ordering::Relaxed);
        self.shared.epoch.store(next_epoch, Ordering::SeqCst);
        if self.shared.sleepers.load(Ordering::SeqCst) > 0 {
            let _ = vuro_pal::sync::futex_wake_all(&self.shared.epoch);
        }

        let caller_deque = unsafe { &mut *self.caller_deque.get() };
        run_epoch_worker(&self.shared, 0, caller_deque, next_epoch);

        for w in 1..num_workers {
            while self.shared.done_epoch[w].load(Ordering::Acquire) != next_epoch {
                vuro_pal::sync::spin_hint();
            }
        }
        self.dispatches.fetch_add(1, Ordering::Relaxed);

        // Deterministic ordered reduction across workers `0..num_workers`.
        let mut acc = identity;
        for slot in &self.shared.reduce_slots {
            let partial = unsafe { *slot.get() };
            acc = combine(acc, partial);
        }
        acc
    }
}

impl Drop for VuroPool {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        self.shared.epoch.fetch_add(1, Ordering::SeqCst);
        let _ = vuro_pal::sync::futex_wake_all(&self.shared.epoch);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;

    #[test]
    fn adaptive_threshold_runs_small_inline_and_large_parallel() {
        let pool = VuroPool::new(4);
        let mut small = vec![0u64; 1024];
        let small_ptr = small.as_mut_ptr() as usize;
        pool.parallel_for(small.len(), 0, |s, e| {
            let ptr = small_ptr as *mut u64;
            for i in s..e {
                unsafe { *ptr.add(i) = (i as u64) * 3 + 1 };
            }
        });
        assert_eq!(pool.dispatch_count(), 0, "small N < 4096 must stay inline");
        assert!(small.iter().enumerate().all(|(i, &v)| v == (i as u64) * 3 + 1));

        let n = 65_536usize;
        let mut large = vec![0u64; n];
        let large_ptr = large.as_mut_ptr() as usize;
        pool.parallel_for(n, 1024, |s, e| {
            let ptr = large_ptr as *mut u64;
            for i in s..e {
                unsafe { *ptr.add(i) = (i as u64).wrapping_mul(7) };
            }
        });
        assert_eq!(pool.dispatch_count(), 1, "large N >= 4096 must dispatch parallel");
        assert!(large.iter().enumerate().all(|(i, &v)| v == (i as u64).wrapping_mul(7)));
    }

    #[test]
    fn parallel_reduce_f64_exact_and_deterministic() {
        let pool = VuroPool::new(8);
        let n = 100_000usize;
        let sum = pool.parallel_reduce_f64(
            n,
            1024,
            0.0,
            |s, e| {
                let mut acc = 0.0f64;
                for i in s..e {
                    acc += (i + 1) as f64;
                }
                acc
            },
            |a, b| a + b,
        );
        let expected = (n as f64) * ((n + 1) as f64) * 0.5;
        assert!((sum - expected).abs() / expected < 1e-12, "got {sum} vs {expected}");
    }

    #[test]
    fn futex_park_and_wake_across_idle_gap() {
        let pool = VuroPool::with_config(PoolConfig {
            num_threads: 4,
            adaptive_threshold: 64,
            pin_workers: false,
            pin_caller: false,
            spin_limit: 50, // park quickly in futex_wait
        });
        let visited = AtomicU64::new(0);
        pool.parallel_for(4096, 256, |s, e| {
            visited.fetch_add((e - s) as u64, Ordering::Relaxed);
        });
        assert_eq!(visited.load(Ordering::Acquire), 4096);

        // Sleep long enough that all background workers park in OS futex_wait.
        thread::sleep(Duration::from_millis(15));
        pool.parallel_for(8192, 256, |s, e| {
            visited.fetch_add((e - s) as u64, Ordering::Relaxed);
        });
        assert_eq!(visited.load(Ordering::Acquire), 4096 + 8192);
    }

    #[test]
    fn work_stealing_balances_skewed_workloads_and_nested_calls_dont_deadlock() {
        let pool = VuroPool::new(4);
        let hits = (0..16_384).map(|_| AtomicU32::new(0)).collect::<Vec<_>>();
        pool.parallel_for_indexed(hits.len(), 256, |_wid, s, e| {
            // Skew early chunks so other workers must steal trailing chunks.
            if s < 2048 {
                for _ in 0..2000 {
                    vuro_pal::sync::spin_hint();
                }
            }
            // Nested parallel_for must execute inline safely without deadlock.
            pool.parallel_for(e - s, 64, |ls, le| {
                for i in (s + ls)..(s + le) {
                    hits[i].fetch_add(1, Ordering::Relaxed);
                }
            });
        });
        assert!(hits.iter().all(|h| h.load(Ordering::Relaxed) == 1));
    }
}
