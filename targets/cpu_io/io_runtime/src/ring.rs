//! Zero-copy fixed-buffer completion reactor (`IoReactor`), 64B-aligned static
//! slab (`FixedBufferSlab`), bounded in-flight `OpPool`, and deferred
//! non-reentrant `CompletedQueue`.
//!
//! Backed by `vuro_pal::io_poll::CompletionRing` (native Linux `io_uring`,
//! macOS `kqueue`, Windows `IOCP`) or deterministic zero-alloc `SimBackend`.

use std::ptr::NonNull;
use std::slice;

use vuro_pal::clock;
use vuro_pal::io_poll::{CompletionRing, IoBackend, IoCompletion, IoOp, RawFdHandle};
use vuro_runtime_mem::{align_up, Arena};

use crate::{vuro_inv, vuro_post, vuro_pre, IoError, IoResult, StaticPhase, IO_BUFFER_ALIGN, MAX_POOL_SLOTS};

/// Fixed stack harvest batch size for kernel CQE/kevent reaping (`C-TB` Rule 5).
pub const HARVEST_BATCH: usize = 64;

/// Fixed capacity of the deferred non-reentrant completion queue (power of two).
pub const COMPLETED_QUEUE_CAP: usize = 512;
const COMPLETED_QUEUE_MASK: usize = COMPLETED_QUEUE_CAP - 1;

/// Identifies which completion backend powers an [`IoReactor`].
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind { IoUring = 1, Kqueue = 2, Iocp = 3, WasiFallback = 4, Simulated = 5 }

impl From<IoBackend> for BackendKind {
    fn from(b: IoBackend) -> Self {
        match b {
            IoBackend::IoUring => BackendKind::IoUring,
            IoBackend::Kqueue => BackendKind::Kqueue,
            IoBackend::Iocp => BackendKind::Iocp,
            IoBackend::WasiFallback => BackendKind::WasiFallback,
        }
    }
}

/// Configuration for initializing a statically frozen [`IoReactor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReactorConfig {
    pub ring_entries: u32,
    pub buffer_count: usize,
    pub buffer_size: usize,
    pub poison_on_release: bool,
}

impl Default for ReactorConfig {
    fn default() -> Self {
        Self { ring_entries: 128, buffer_count: 64, buffer_size: 4096, poison_on_release: false }
    }
}

/// Generational token identifying a leased 64B-aligned buffer inside [`FixedBufferSlab`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BufferLease { pub index: u16, pub generation: u16 }

/// Pre-allocated static slab of 64B-aligned I/O buffers built on `vuro_runtime_mem::Arena`.
/// Freezes `.Init -> .Static` at construction; zero heap/arena allocations during steady state.
pub struct FixedBufferSlab {
    arena: Arena,
    base: NonNull<u8>,
    slot_count: usize,
    slot_size: usize,
    free_bits: [u64; 4], // 1 = free, 0 = leased (TigerBeetle IOPSType bitset)
    generations: [u16; MAX_POOL_SLOTS],
    leased_count: usize,
    phase: StaticPhase,
    poison_on_release: bool,
}

unsafe impl Send for FixedBufferSlab {}

impl FixedBufferSlab {
    pub fn new(slot_count: usize, slot_size: usize, poison_on_release: bool) -> IoResult<Self> {
        if slot_count == 0 || slot_count > MAX_POOL_SLOTS || slot_size == 0 {
            return Err(IoError::InvalidArgument);
        }
        let aligned_slot = align_up(slot_size.max(IO_BUFFER_ALIGN), IO_BUFFER_ALIGN).ok_or(IoError::InvalidArgument)?;
        let total_bytes = aligned_slot.checked_mul(slot_count).ok_or(IoError::InvalidArgument)?;
        let mut arena = Arena::with_capacity(total_bytes);
        let base = arena.alloc_zeroed(total_bytes, IO_BUFFER_ALIGN)?;
        vuro_post!((base.as_ptr() as usize) % IO_BUFFER_ALIGN == 0, "slab base must be 64B-aligned");
        vuro_post!(arena.slab_count() == 1, "fixed buffer slab must fit in 1 static Arena slab");

        let mut free_bits = [0u64; 4];
        for i in 0..slot_count { free_bits[i >> 6] |= 1u64 << (i & 63); }
        let slab = Self {
            arena, base, slot_count, slot_size: aligned_slot, free_bits,
            generations: [1u16; MAX_POOL_SLOTS], leased_count: 0, phase: StaticPhase::Static, poison_on_release,
        };
        slab.check_invariants();
        Ok(slab)
    }

    #[inline] pub fn slot_count(&self) -> usize { self.slot_count }
    #[inline] pub fn slot_size(&self) -> usize { self.slot_size }
    #[inline] pub fn leased_count(&self) -> usize { self.leased_count }
    #[inline] pub fn free_count(&self) -> usize { self.slot_count - self.leased_count }
    #[inline] pub fn phase(&self) -> StaticPhase { self.phase }
    #[inline] pub fn arena_slab_count(&self) -> usize { self.arena.slab_count() }
    #[inline] pub fn arena_bytes_used(&self) -> usize { self.arena.bytes_used() }

    #[inline]
    pub fn check_invariants(&self) {
        vuro_inv!(self.phase == StaticPhase::Static, "slab must remain frozen in Static phase");
        vuro_inv!(self.arena.slab_count() == 1, "static slab arena unexpectedly grew");
        vuro_inv!(self.leased_count <= self.slot_count, "leased_count exceeds slot_count");
        let free_ones: usize = self.free_bits.iter().map(|w| w.count_ones() as usize).sum();
        vuro_inv!(free_ones + self.leased_count == self.slot_count, "buffer conservation violated");
    }

    #[inline]
    pub fn acquire(&mut self) -> IoResult<BufferLease> {
        if self.phase != StaticPhase::Static { return Err(IoError::FrozenAllocatorViolation); }
        for (word_idx, word) in self.free_bits.iter_mut().enumerate() {
            if *word != 0 {
                let bit = word.trailing_zeros() as usize;
                let idx = (word_idx << 6) | bit;
                if idx >= self.slot_count { break; }
                *word &= !(1u64 << bit);
                self.leased_count += 1;
                let lease = BufferLease { index: idx as u16, generation: self.generations[idx] };
                vuro_post!((self.slot_ptr_unchecked(idx) as usize) % IO_BUFFER_ALIGN == 0, "64B alignment");
                return Ok(lease);
            }
        }
        Err(IoError::BufferPoolExhausted)
    }

    #[inline]
    pub fn is_valid(&self, lease: BufferLease) -> bool {
        let idx = lease.index as usize;
        if idx >= self.slot_count { return false; }
        let is_free = (self.free_bits[idx >> 6] & (1u64 << (idx & 63))) != 0;
        !is_free && self.generations[idx] == lease.generation
    }

    #[inline]
    pub fn release(&mut self, lease: BufferLease) -> IoResult<()> {
        if !self.is_valid(lease) { return Err(IoError::InvalidBufferLease); }
        let idx = lease.index as usize;
        if self.poison_on_release {
            unsafe { std::ptr::write_bytes(self.slot_ptr_unchecked(idx), 0xAA, self.slot_size); }
        }
        let next_gen = self.generations[idx].wrapping_add(1);
        self.generations[idx] = if next_gen == 0 { 1 } else { next_gen };
        self.free_bits[idx >> 6] |= 1u64 << (idx & 63);
        self.leased_count -= 1;
        Ok(())
    }

    #[inline]
    pub fn release_by_index(&mut self, index: u16) -> IoResult<()> {
        let idx = index as usize;
        if idx >= self.slot_count { return Err(IoError::InvalidBufferLease); }
        self.release(BufferLease { index, generation: self.generations[idx] })
    }

    #[inline]
    pub fn lease_for_index(&self, index: u16) -> IoResult<BufferLease> {
        let idx = index as usize;
        if idx >= self.slot_count { return Err(IoError::InvalidBufferLease); }
        let lease = BufferLease { index, generation: self.generations[idx] };
        if self.is_valid(lease) { Ok(lease) } else { Err(IoError::InvalidBufferLease) }
    }

    #[inline]
    fn slot_ptr_unchecked(&self, idx: usize) -> *mut u8 {
        debug_assert!(idx < self.slot_count);
        unsafe { self.base.as_ptr().add(idx * self.slot_size) }
    }

    #[inline]
    pub fn slice(&self, lease: BufferLease) -> IoResult<&[u8]> {
        if !self.is_valid(lease) { return Err(IoError::InvalidBufferLease); }
        Ok(unsafe { slice::from_raw_parts(self.slot_ptr_unchecked(lease.index as usize), self.slot_size) })
    }

    #[inline]
    pub fn slice_mut(&mut self, lease: BufferLease) -> IoResult<&mut [u8]> {
        if !self.is_valid(lease) { return Err(IoError::InvalidBufferLease); }
        Ok(unsafe { slice::from_raw_parts_mut(self.slot_ptr_unchecked(lease.index as usize), self.slot_size) })
    }

    #[inline]
    pub fn pair_mut(&mut self, a: BufferLease, b: BufferLease) -> IoResult<(&mut [u8], &mut [u8])> {
        if a.index == b.index || !self.is_valid(a) || !self.is_valid(b) { return Err(IoError::InvalidBufferLease); }
        let (pa, pb) = (self.slot_ptr_unchecked(a.index as usize), self.slot_ptr_unchecked(b.index as usize));
        unsafe { Ok((slice::from_raw_parts_mut(pa, self.slot_size), slice::from_raw_parts_mut(pb, self.slot_size))) }
    }

    #[inline]
    pub fn raw_ptr(&self, lease: BufferLease) -> IoResult<*mut u8> {
        if !self.is_valid(lease) { return Err(IoError::InvalidBufferLease); }
        Ok(self.slot_ptr_unchecked(lease.index as usize))
    }
}

impl Drop for FixedBufferSlab {
    fn drop(&mut self) { self.phase = StaticPhase::Deinit; }
}

/// Kind of asynchronous completion operation tracked by [`IoReactor`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpKind { #[default] Nop = 0, Read = 1, Write = 2, PollReadable = 3 }

#[derive(Debug, Clone, Copy, Default)]
struct OpSlot {
    kind: OpKind,
    user_tag: u64,
    fd: RawFdHandle,
    buf_index: u16,
    buf_gen: u16,
    len: u32,
    offset: u64,
    generation: u16,
    active: bool,
}

struct OpPool {
    slots: [OpSlot; MAX_POOL_SLOTS],
    free_bits: [u64; 4],
    capacity: usize,
    active_count: usize,
}

impl OpPool {
    fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_POOL_SLOTS);
        let mut slots = [OpSlot::default(); MAX_POOL_SLOTS];
        let mut free_bits = [0u64; 4];
        for i in 0..cap {
            slots[i].generation = 1;
            free_bits[i >> 6] |= 1u64 << (i & 63);
        }
        Self { slots, free_bits, capacity: cap, active_count: 0 }
    }

    #[inline] fn active_count(&self) -> usize { self.active_count }

    #[inline]
    fn alloc(&mut self, kind: OpKind, fd: RawFdHandle, lease: Option<BufferLease>, len: u32, offset: u64, user_tag: u64) -> IoResult<(u16, u64)> {
        for (word_idx, word) in self.free_bits.iter_mut().enumerate() {
            if *word != 0 {
                let bit = word.trailing_zeros() as usize;
                let idx = (word_idx << 6) | bit;
                if idx >= self.capacity { break; }
                *word &= !(1u64 << bit);
                let slot = &mut self.slots[idx];
                slot.kind = kind;
                slot.user_tag = user_tag;
                slot.fd = fd;
                (slot.buf_index, slot.buf_gen) = lease.map_or((u16::MAX, 0), |l| (l.index, l.generation));
                slot.len = len;
                slot.offset = offset;
                slot.active = true;
                self.active_count += 1;
                return Ok((idx as u16, ((slot.generation as u64) << 32) | (idx as u64)));
            }
        }
        Err(IoError::OpPoolExhausted)
    }

    #[inline]
    fn rollback(&mut self, idx: u16) {
        let i = idx as usize;
        if i < self.capacity && self.slots[i].active {
            self.slots[i].active = false;
            self.free_bits[i >> 6] |= 1u64 << (i & 63);
            self.active_count -= 1;
        }
    }

    #[inline]
    fn complete(&mut self, encoded_user_data: u64) -> Option<OpSlot> {
        let idx = (encoded_user_data & 0xFFFF_FFFF) as usize;
        let gen_tag = (encoded_user_data >> 32) as u16;
        if idx >= self.capacity { return None; }
        let slot = &mut self.slots[idx];
        if !slot.active || slot.generation != gen_tag { return None; }
        let out = *slot;
        slot.active = false;
        let next_gen = slot.generation.wrapping_add(1);
        slot.generation = if next_gen == 0 { 1 } else { next_gen };
        self.free_bits[idx >> 6] |= 1u64 << (idx & 63);
        self.active_count -= 1;
        Some(out)
    }

    #[inline]
    fn check_invariants(&self) {
        let free_ones: usize = self.free_bits.iter().map(|w| w.count_ones() as usize).sum();
        vuro_inv!(free_ones + self.active_count == self.capacity, "OpPool conservation violated");
    }
}

/// Completed I/O event delivered iteratively after kernel CQE harvesting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompletedEvent {
    pub kind: OpKind,
    pub user_tag: u64,
    pub fd: RawFdHandle,
    pub buf_lease: Option<BufferLease>,
    pub result: i32,
    pub flags: u32,
}

struct CompletedQueue {
    buf: [CompletedEvent; COMPLETED_QUEUE_CAP],
    head: usize,
    tail: usize,
    len: usize,
}

impl CompletedQueue {
    fn new() -> Self { Self { buf: [CompletedEvent::default(); COMPLETED_QUEUE_CAP], head: 0, tail: 0, len: 0 } }
    #[inline] fn len(&self) -> usize { self.len }

    #[inline]
    fn push(&mut self, ev: CompletedEvent) -> IoResult<()> {
        if self.len == COMPLETED_QUEUE_CAP { return Err(IoError::CompletionQueueFull); }
        self.buf[self.tail] = ev;
        self.tail = (self.tail + 1) & COMPLETED_QUEUE_MASK;
        self.len += 1;
        Ok(())
    }

    #[inline]
    fn pop(&mut self) -> Option<CompletedEvent> {
        if self.len == 0 { return None; }
        let ev = self.buf[self.head];
        self.head = (self.head + 1) & COMPLETED_QUEUE_MASK;
        self.len -= 1;
        Some(ev)
    }
}

/// Swappable completion-ring backend abstraction (real OS kernel vs deterministic simulation).
pub trait CompletionBackend {
    fn backend_kind(&self) -> BackendKind;
    fn capacity(&self) -> u32;
    unsafe fn submit_op(&mut self, op: IoOp) -> IoResult<()>;
    fn submit_and_wait(&mut self, min_complete: u32, out: &mut [IoCompletion]) -> IoResult<usize>;
    fn poll_completions(&mut self, out: &mut [IoCompletion]) -> IoResult<usize>;
}

/// Production OS backend wrapping `vuro_pal::io_poll::CompletionRing`.
pub struct PalBackend { ring: CompletionRing }

impl PalBackend {
    pub fn new(entries: u32) -> IoResult<Self> { Ok(Self { ring: CompletionRing::new(entries)? }) }

    pub const fn platform_driver_name() -> &'static str {
        #[cfg(target_os = "linux")] { "linux-io_uring" }
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))] { "darwin-kqueue" }
        #[cfg(target_os = "windows")] { "windows-iocp-stub" }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "windows")))] { "wasi-fallback" }
    }
}

impl CompletionBackend for PalBackend {
    #[inline] fn backend_kind(&self) -> BackendKind { self.ring.backend().into() }
    #[inline] fn capacity(&self) -> u32 { self.ring.capacity() }
    #[inline] unsafe fn submit_op(&mut self, op: IoOp) -> IoResult<()> { self.ring.submit_op(op).map_err(IoError::from) }
    #[inline] fn submit_and_wait(&mut self, min_complete: u32, out: &mut [IoCompletion]) -> IoResult<usize> {
        self.ring.submit_and_wait(min_complete, out).map_err(IoError::from)
    }
    #[inline] fn poll_completions(&mut self, out: &mut [IoCompletion]) -> IoResult<usize> {
        self.ring.poll_completions(out).map_err(IoError::from)
    }
}

/// Zero-allocation deterministic in-memory completion backend used for DST & freeze verification.
pub struct SimBackend {
    capacity: u32,
    sq: [Option<IoOp>; MAX_POOL_SLOTS],
    sq_len: usize,
    cq: [IoCompletion; MAX_POOL_SLOTS],
    cq_head: usize,
    cq_tail: usize,
    cq_len: usize,
    auto_complete_ops: bool,
}

impl SimBackend {
    pub fn new(entries: u32, auto_complete_ops: bool) -> Self {
        Self {
            capacity: entries.clamp(1, MAX_POOL_SLOTS as u32),
            sq: [None; MAX_POOL_SLOTS], sq_len: 0,
            cq: [IoCompletion::default(); MAX_POOL_SLOTS], cq_head: 0, cq_tail: 0, cq_len: 0,
            auto_complete_ops,
        }
    }

    pub fn push_completion(&mut self, cqe: IoCompletion) -> IoResult<()> {
        if self.cq_len >= MAX_POOL_SLOTS { return Err(IoError::CompletionQueueFull); }
        self.cq[self.cq_tail] = cqe;
        self.cq_tail = (self.cq_tail + 1) & (MAX_POOL_SLOTS - 1);
        self.cq_len += 1;
        Ok(())
    }

    fn flush_sq(&mut self) {
        if !self.auto_complete_ops { self.sq_len = 0; return; }
        for i in 0..self.sq_len {
            if let Some(op) = self.sq[i].take() {
                let cqe = match op {
                    IoOp::Nop { user_data } => IoCompletion { user_data, result: 0, flags: 0 },
                    IoOp::Read { len, user_data, .. } | IoOp::Write { len, user_data, .. } => {
                        IoCompletion { user_data, result: len as i32, flags: 0 }
                    }
                    IoOp::PollReadable { user_data, .. } => IoCompletion { user_data, result: 1, flags: 0 },
                };
                let _ = self.push_completion(cqe);
            }
        }
        self.sq_len = 0;
    }

    fn drain_cq(&mut self, out: &mut [IoCompletion]) -> usize {
        let mut n = 0;
        while n < out.len() && self.cq_len > 0 {
            out[n] = self.cq[self.cq_head];
            self.cq_head = (self.cq_head + 1) & (MAX_POOL_SLOTS - 1);
            self.cq_len -= 1;
            n += 1;
        }
        n
    }
}

impl CompletionBackend for SimBackend {
    #[inline] fn backend_kind(&self) -> BackendKind { BackendKind::Simulated }
    #[inline] fn capacity(&self) -> u32 { self.capacity }
    #[inline] unsafe fn submit_op(&mut self, op: IoOp) -> IoResult<()> {
        if self.sq_len >= self.capacity as usize { return Err(IoError::OpPoolExhausted); }
        self.sq[self.sq_len] = Some(op);
        self.sq_len += 1;
        Ok(())
    }
    #[inline] fn submit_and_wait(&mut self, _min_complete: u32, out: &mut [IoCompletion]) -> IoResult<usize> {
        self.flush_sq();
        Ok(self.drain_cq(out))
    }
    #[inline] fn poll_completions(&mut self, out: &mut [IoCompletion]) -> IoResult<usize> {
        self.flush_sq();
        Ok(self.drain_cq(out))
    }
}

/// Telemetry returned from each paced [`IoReactor::tick`] or [`IoReactor::run_for_ns`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TickReport {
    pub harvested: usize,
    pub dispatched: usize,
    pub kernel_ns: u64,
    pub callback_ns: u64,
    pub remaining_in_flight: usize,
}

/// Zero-copy fixed-buffer completion event loop (`C-TB` Rules 4 & 5).
pub struct IoReactor<B: CompletionBackend = PalBackend> {
    backend: B,
    slab: FixedBufferSlab,
    ops: OpPool,
    completed: CompletedQueue,
    pending_submit: u32,
    last_clock_ns: u64,
    total_submitted: u64,
    total_completed: u64,
    total_kernel_ns: u64,
    total_callback_ns: u64,
    phase: StaticPhase,
}

impl IoReactor<PalBackend> {
    pub fn new(config: ReactorConfig) -> IoResult<Self> {
        Self::with_backend(PalBackend::new(config.ring_entries)?, config)
    }
}

impl<B: CompletionBackend> IoReactor<B> {
    pub fn with_backend(backend: B, config: ReactorConfig) -> IoResult<Self> {
        if config.ring_entries == 0 || config.ring_entries as usize > MAX_POOL_SLOTS {
            return Err(IoError::InvalidArgument);
        }
        let slab = FixedBufferSlab::new(config.buffer_count, config.buffer_size, config.poison_on_release)?;
        let reactor = Self {
            backend, slab, ops: OpPool::new(config.ring_entries as usize), completed: CompletedQueue::new(),
            pending_submit: 0, last_clock_ns: clock::now_ns(),
            total_submitted: 0, total_completed: 0, total_kernel_ns: 0, total_callback_ns: 0,
            phase: StaticPhase::Static,
        };
        reactor.check_invariants();
        Ok(reactor)
    }

    #[inline]
    fn monotonic_now_ns(&mut self) -> u64 {
        let cur = clock::now_ns();
        vuro_inv!(cur >= self.last_clock_ns, "OS monotonic clock regressed");
        self.last_clock_ns = cur;
        cur
    }

    #[inline] pub fn backend_kind(&self) -> BackendKind { self.backend.backend_kind() }
    #[inline] pub fn backend(&self) -> &B { &self.backend }
    #[inline] pub fn backend_mut(&mut self) -> &mut B { &mut self.backend }
    #[inline] pub fn slab(&self) -> &FixedBufferSlab { &self.slab }
    #[inline] pub fn slab_mut(&mut self) -> &mut FixedBufferSlab { &mut self.slab }
    #[inline] pub fn in_flight(&self) -> usize { self.ops.active_count() }
    #[inline] pub fn pending_completed(&self) -> usize { self.completed.len() }
    #[inline] pub fn total_submitted(&self) -> u64 { self.total_submitted }
    #[inline] pub fn total_completed(&self) -> u64 { self.total_completed }
    #[inline] pub fn total_kernel_ns(&self) -> u64 { self.total_kernel_ns }
    #[inline] pub fn total_callback_ns(&self) -> u64 { self.total_callback_ns }
    #[inline] pub fn acquire_buffer(&mut self) -> IoResult<BufferLease> { self.slab.acquire() }
    #[inline] pub fn release_buffer(&mut self, lease: BufferLease) -> IoResult<()> { self.slab.release(lease) }
    #[inline] pub fn buffer_slice(&self, lease: BufferLease) -> IoResult<&[u8]> { self.slab.slice(lease) }
    #[inline] pub fn buffer_slice_mut(&mut self, lease: BufferLease) -> IoResult<&mut [u8]> { self.slab.slice_mut(lease) }

    #[inline]
    pub fn check_invariants(&self) {
        vuro_inv!(self.phase == StaticPhase::Static, "reactor left Static phase");
        self.slab.check_invariants();
        self.ops.check_invariants();
        vuro_inv!(self.completed.len() <= COMPLETED_QUEUE_CAP, "completed queue overflow");
    }

    pub fn submit_nop(&mut self, user_tag: u64) -> IoResult<u16> {
        let (slot_idx, encoded) = self.ops.alloc(OpKind::Nop, -1, None, 0, 0, user_tag)?;
        if let Err(err) = unsafe { self.backend.submit_op(IoOp::Nop { user_data: encoded }) } {
            self.ops.rollback(slot_idx);
            return Err(err);
        }
        self.pending_submit = self.pending_submit.saturating_add(1);
        self.total_submitted += 1;
        Ok(slot_idx)
    }

    pub fn submit_batch_nops(&mut self, tags: &[u64]) -> IoResult<usize> {
        for &tag in tags { self.submit_nop(tag)?; }
        Ok(tags.len())
    }

    pub fn submit_poll_readable(&mut self, fd: RawFdHandle, user_tag: u64) -> IoResult<u16> {
        if fd < 0 { return Err(IoError::InvalidArgument); }
        let (slot_idx, encoded) = self.ops.alloc(OpKind::PollReadable, fd, None, 0, 0, user_tag)?;
        if let Err(err) = unsafe { self.backend.submit_op(IoOp::PollReadable { fd, user_data: encoded }) } {
            self.ops.rollback(slot_idx);
            return Err(err);
        }
        self.pending_submit = self.pending_submit.saturating_add(1);
        self.total_submitted += 1;
        Ok(slot_idx)
    }

    pub fn submit_read(&mut self, fd: RawFdHandle, lease: BufferLease, len: u32, offset: u64, user_tag: u64) -> IoResult<u16> {
        if fd < 0 || (len as usize) > self.slab.slot_size() { return Err(IoError::InvalidArgument); }
        let buf = self.slab.raw_ptr(lease)?;
        let (slot_idx, encoded) = self.ops.alloc(OpKind::Read, fd, Some(lease), len, offset, user_tag)?;
        if let Err(err) = unsafe { self.backend.submit_op(IoOp::Read { fd, buf, len, offset, user_data: encoded }) } {
            self.ops.rollback(slot_idx);
            return Err(err);
        }
        self.pending_submit = self.pending_submit.saturating_add(1);
        self.total_submitted += 1;
        Ok(slot_idx)
    }

    pub fn submit_write(&mut self, fd: RawFdHandle, lease: BufferLease, len: u32, offset: u64, user_tag: u64) -> IoResult<u16> {
        if fd < 0 || (len as usize) > self.slab.slot_size() { return Err(IoError::InvalidArgument); }
        let buf = self.slab.raw_ptr(lease)? as *const u8;
        let (slot_idx, encoded) = self.ops.alloc(OpKind::Write, fd, Some(lease), len, offset, user_tag)?;
        if let Err(err) = unsafe { self.backend.submit_op(IoOp::Write { fd, buf, len, offset, user_data: encoded }) } {
            self.ops.rollback(slot_idx);
            return Err(err);
        }
        self.pending_submit = self.pending_submit.saturating_add(1);
        self.total_submitted += 1;
        Ok(slot_idx)
    }

    /// Runs one paced completion tick: harvests CQEs into a fixed stack array, enqueues onto the
    /// deferred `CompletedQueue`, and drains callbacks iteratively within `budget_ns`.
    pub fn tick<F: FnMut(CompletedEvent)>(&mut self, min_complete: u32, budget_ns: u64, on_complete: &mut F) -> IoResult<TickReport> {
        vuro_pre!(self.phase == StaticPhase::Static, "tick requires Static phase");
        let mut report = TickReport::default();

        let t_kern_start = self.monotonic_now_ns();
        let in_flight = self.ops.active_count() as u32;
        if in_flight > 0 || self.pending_submit > 0 {
            let mut raw_cqes = [IoCompletion::default(); HARVEST_BATCH];
            let wait_nr = min_complete.min(in_flight);
            let mut harvested = if wait_nr > 0 || self.pending_submit > 0 {
                self.pending_submit = 0;
                self.backend.submit_and_wait(wait_nr, &mut raw_cqes)?
            } else { 0 };
            if wait_nr == 0 && harvested < raw_cqes.len() {
                harvested += self.backend.poll_completions(&mut raw_cqes[harvested..])?;
            }
            for cqe in &raw_cqes[..harvested] {
                if let Some(slot) = self.ops.complete(cqe.user_data) {
                    let buf_lease = (slot.buf_index != u16::MAX).then_some(BufferLease { index: slot.buf_index, generation: slot.buf_gen });
                    self.completed.push(CompletedEvent {
                        kind: slot.kind, user_tag: slot.user_tag, fd: slot.fd, buf_lease, result: cqe.result, flags: cqe.flags,
                    })?;
                    report.harvested += 1;
                }
            }
        }
        let t_kern_end = self.monotonic_now_ns();
        report.kernel_ns = t_kern_end.saturating_sub(t_kern_start);
        self.total_kernel_ns = self.total_kernel_ns.saturating_add(report.kernel_ns);

        let deadline_ns = if budget_ns == 0 { u64::MAX } else { t_kern_end.saturating_add(budget_ns) };
        while let Some(ev) = self.completed.pop() {
            on_complete(ev);
            report.dispatched += 1;
            self.total_completed += 1;
            if budget_ns > 0 && self.monotonic_now_ns() >= deadline_ns { break; }
        }
        let t_cb_end = self.monotonic_now_ns();
        report.callback_ns = t_cb_end.saturating_sub(t_kern_end);
        self.total_callback_ns = self.total_callback_ns.saturating_add(report.callback_ns);
        report.remaining_in_flight = self.ops.active_count();
        self.check_invariants();
        Ok(report)
    }

    pub fn run_for_ns<F: FnMut(CompletedEvent)>(&mut self, budget_ns: u64, on_complete: &mut F) -> IoResult<TickReport> {
        let deadline = self.monotonic_now_ns().saturating_add(budget_ns);
        let mut total = TickReport::default();
        loop {
            let rem = deadline.saturating_sub(self.monotonic_now_ns());
            let step = self.tick(0, rem, on_complete)?;
            total.harvested += step.harvested;
            total.dispatched += step.dispatched;
            total.kernel_ns = total.kernel_ns.saturating_add(step.kernel_ns);
            total.callback_ns = total.callback_ns.saturating_add(step.callback_ns);
            total.remaining_in_flight = step.remaining_in_flight;
            if (self.ops.active_count() == 0 && self.completed.len() == 0) || self.monotonic_now_ns() >= deadline { break; }
            if step.harvested == 0 && step.dispatched == 0 { std::hint::spin_loop(); }
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_buffer_slab_alignment_generations_and_conservation() {
        let mut slab = FixedBufferSlab::new(32, 100, true).expect("slab");
        assert_eq!((slab.slot_size(), slab.arena_slab_count(), slab.phase()), (128, 1, StaticPhase::Static));
        let mut leases = [BufferLease { index: 0, generation: 0 }; 32];
        for slot in &mut leases {
            let l = slab.acquire().expect("acquire");
            assert_eq!((slab.raw_ptr(l).unwrap() as usize) % IO_BUFFER_ALIGN, 0);
            *slot = l;
        }
        assert_eq!(slab.acquire(), Err(IoError::BufferPoolExhausted));
        let stale = leases[7];
        slab.release(stale).expect("release");
        assert_eq!(slab.release(stale), Err(IoError::InvalidBufferLease));
        assert!(slab.slice(stale).is_err());

        let reacquired = slab.acquire().expect("reacquire");
        assert_eq!(reacquired.index, stale.index);
        assert_ne!(reacquired.generation, stale.generation);
        assert!(slab.slice(reacquired).unwrap().iter().all(|&b| b == 0xAA));
        leases[7] = reacquired;
        for l in leases { slab.release(l).expect("release all"); }
        assert_eq!((slab.leased_count(), slab.free_count()), (0, 32));
        slab.check_invariants();
    }

    #[test]
    fn pal_reactor_selects_native_backend_and_batches_nops() {
        let mut reactor = IoReactor::new(ReactorConfig { ring_entries: 64, buffer_count: 16, buffer_size: 4096, poison_on_release: false }).unwrap();
        #[cfg(target_os = "linux")] assert_eq!(reactor.backend_kind(), BackendKind::IoUring);
        #[cfg(any(target_os = "macos", target_os = "ios"))] assert_eq!(reactor.backend_kind(), BackendKind::Kqueue);
        #[cfg(target_os = "windows")] assert_eq!(reactor.backend_kind(), BackendKind::Iocp);

        let tags: [u64; 24] = core::array::from_fn(|i| 0xCAFE_0000 + i as u64);
        assert_eq!(reactor.submit_batch_nops(&tags).unwrap(), 24);
        let (mut seen, mut count) = ([false; 24], 0usize);
        while count < 24 {
            let rep = reactor.tick((24 - count) as u32, 0, &mut |ev| {
                assert_eq!((ev.kind, ev.result), (OpKind::Nop, 0));
                let idx = (ev.user_tag - 0xCAFE_0000) as usize;
                assert!(!seen[idx]);
                seen[idx] = true;
                count += 1;
            }).unwrap();
            assert!(rep.dispatched > 0);
        }
        assert_eq!((reactor.in_flight(), reactor.total_completed()), (0, 24));
    }

    #[cfg(unix)]
    #[test]
    fn pal_reactor_zero_copy_file_write_read_roundtrip() {
        use std::fs::OpenOptions;
        use std::os::unix::io::AsRawFd;
        let path = std::env::temp_dir().join(format!("vuro_io_reactor_file_{}_{}.bin", std::process::id(), clock::now_ns()));
        let file = OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&path).unwrap();
        let fd = file.as_raw_fd() as RawFdHandle;
        let mut reactor = IoReactor::new(ReactorConfig::default()).unwrap();
        let (tx, rx) = (reactor.acquire_buffer().unwrap(), reactor.acquire_buffer().unwrap());
        let msg = b"VURO-CIO-001-ZERO-COPY-FIXED-SLAB-IO-ROUNDTRIP-2026!";
        reactor.buffer_slice_mut(tx).unwrap()[..msg.len()].copy_from_slice(msg);

        reactor.submit_write(fd, tx, msg.len() as u32, 64, 1001).unwrap();
        let mut wrote = 0i32;
        reactor.tick(1, 0, &mut |ev| { assert_eq!((ev.kind, ev.user_tag, ev.buf_lease), (OpKind::Write, 1001, Some(tx))); wrote = ev.result; }).unwrap();
        assert_eq!(wrote as usize, msg.len());

        reactor.submit_read(fd, rx, msg.len() as u32, 64, 1002).unwrap();
        let mut read_n = 0i32;
        reactor.tick(1, 0, &mut |ev| { assert_eq!((ev.kind, ev.user_tag, ev.buf_lease), (OpKind::Read, 1002, Some(rx))); read_n = ev.result; }).unwrap();
        assert_eq!(read_n as usize, msg.len());
        assert_eq!(&reactor.buffer_slice(rx).unwrap()[..msg.len()], msg);

        reactor.release_buffer(tx).unwrap();
        reactor.release_buffer(rx).unwrap();
        drop(file);
        let _ = std::fs::remove_file(&path);
    }
}
