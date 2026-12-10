//! Lock-free atomic stack guard, effect-indexed interrupt lattice, 3-bit RAII reentry guard,
//! and non-swallowable termination propagation (`G03`, `G06`).

use std::sync::atomic::{AtomicU32, AtomicU8, AtomicUsize, Ordering};

/// Sentinel limit forcing `stack_ptr > active_limit` onto the slow path when interrupts are pending.
pub const K_INTERRUPT_LIMIT: usize = usize::MAX;

pub const INTERRUPT_TERMINATE: u32 = 1 << 0;
pub const INTERRUPT_API: u32 = 1 << 1;
pub const INTERRUPT_WATCHDOG: u32 = 1 << 2;
pub const INTERRUPT_ALL_MASK: u32 = INTERRUPT_TERMINATE | INTERRUPT_API | INTERRUPT_WATCHDOG;

pub const DISALLOW_HOST_CALL: u8 = 1 << 0;
pub const DISALLOW_ALLOC: u8 = 1 << 1;
pub const DISALLOW_EVAL: u8 = 1 << 2;
pub const DISALLOW_ALL: u8 = DISALLOW_HOST_CALL | DISALLOW_ALLOC | DISALLOW_EVAL;

/// Effect lattice (`TerminateOnly = 0 < NoHeapWrites = 1 < AnyEffect = 2`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InterruptLevel { TerminateOnly = 0, NoHeapWrites = 1, AnyEffect = 2 }

impl InterruptLevel {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v { 0 => Some(Self::TerminateOnly), 1 => Some(Self::NoHeapWrites), 2 => Some(Self::AnyEffect), _ => None }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollAction { Continue = 0, StackOverflow = 1, Terminate = 2, WatchdogTimeout = 3, ApiInterrupt = 4 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardError { ReentryDisallowed(u8), TerminationActiveInFrame }

/// Lock-free cooperative stack redzone & interrupt guard modeled after V8's `StackGuard`.
pub struct VuroStackGuard {
    active_limit: AtomicUsize,
    real_limit: AtomicUsize,
    flags: AtomicU32,
}

impl VuroStackGuard {
    pub const fn new(real_limit: usize) -> Self {
        Self { active_limit: AtomicUsize::new(real_limit), real_limit: AtomicUsize::new(real_limit), flags: AtomicU32::new(0) }
    }

    #[inline]
    pub const fn with_redzone(stack_low: usize, stack_size: usize, redzone_bytes: usize) -> Self {
        Self::new(stack_low.saturating_add(if redzone_bytes > stack_size { stack_size } else { redzone_bytes }))
    }

    #[inline(never)]
    pub fn current_stack_ptr() -> usize {
        let local: usize = 0;
        core::hint::black_box(&local as *const usize as usize)
    }

    #[inline] pub fn active_limit(&self) -> usize { self.active_limit.load(Ordering::Acquire) }
    #[inline] pub fn real_limit(&self) -> usize { self.real_limit.load(Ordering::Acquire) }
    #[inline] pub fn pending_flags(&self) -> u32 { self.flags.load(Ordering::Acquire) }

    pub fn set_real_limit(&self, new_real_limit: usize) {
        self.real_limit.store(new_real_limit, Ordering::SeqCst);
        if self.flags.load(Ordering::SeqCst) == 0 {
            self.active_limit.store(new_real_limit, Ordering::SeqCst);
            if self.flags.load(Ordering::SeqCst) != 0 {
                self.active_limit.store(K_INTERRUPT_LIMIT, Ordering::SeqCst);
            }
        }
    }

    pub fn request_interrupt(&self, flag: u32) {
        let masked = flag & INTERRUPT_ALL_MASK;
        if masked == 0 { return; }
        self.flags.fetch_or(masked, Ordering::SeqCst);
        self.active_limit.store(K_INTERRUPT_LIMIT, Ordering::SeqCst);
    }

    /// Clears `flag` and restores `real_limit` iff no flags remain (re-checks under `SeqCst` against lost interrupts).
    pub fn clear_interrupt(&self, flag: u32) {
        let masked = flag & INTERRUPT_ALL_MASK;
        if masked == 0 { return; }
        let prev = self.flags.fetch_and(!masked, Ordering::SeqCst);
        if (prev & !masked) == 0 {
            let real = self.real_limit.load(Ordering::SeqCst);
            let _ = self.active_limit.compare_exchange(K_INTERRUPT_LIMIT, real, Ordering::SeqCst, Ordering::SeqCst);
            if self.flags.load(Ordering::SeqCst) != 0 {
                self.active_limit.store(K_INTERRUPT_LIMIT, Ordering::SeqCst);
            }
        }
    }

    /// Cooperative safepoint: single unsigned compare fast path (`stack_ptr > active_limit`).
    #[inline]
    pub fn poll_watchdog(&self, effect_level: InterruptLevel, stack_ptr: usize) -> PollAction {
        if stack_ptr > self.active_limit.load(Ordering::Acquire) { return PollAction::Continue; }
        self.poll_slow(effect_level, stack_ptr)
    }

    #[cold]
    fn poll_slow(&self, effect_level: InterruptLevel, stack_ptr: usize) -> PollAction {
        if stack_ptr <= self.real_limit.load(Ordering::Acquire) { return PollAction::StackOverflow; }
        let f = self.flags.load(Ordering::Acquire);
        if (f & INTERRUPT_TERMINATE) != 0 { return PollAction::Terminate; }
        if (f & INTERRUPT_WATCHDOG) != 0 && effect_level >= InterruptLevel::NoHeapWrites { return PollAction::WatchdogTimeout; }
        if (f & INTERRUPT_API) != 0 && effect_level >= InterruptLevel::AnyEffect { return PollAction::ApiInterrupt; }
        PollAction::Continue
    }
}

/// 3-bit reentry disallow mask backing nested RAII [`DisallowReentryScope`] guards.
pub struct ReentryGuard { mask: AtomicU8 }

impl Default for ReentryGuard { fn default() -> Self { Self::new() } }

impl ReentryGuard {
    pub const fn new() -> Self { Self { mask: AtomicU8::new(0) } }
    #[inline] pub fn active_bits(&self) -> u8 { self.mask.load(Ordering::Acquire) & DISALLOW_ALL }
    #[inline] pub fn disallow(&self, bits: u8) -> DisallowReentryScope<'_> {
        let prev = self.mask.fetch_or(bits & DISALLOW_ALL, Ordering::AcqRel) & DISALLOW_ALL;
        DisallowReentryScope { guard: self, prev }
    }
    #[inline] fn check_bit(&self, bit: u8) -> Result<(), GuardError> {
        if (self.active_bits() & bit) != 0 { Err(GuardError::ReentryDisallowed(bit)) } else { Ok(()) }
    }
    #[inline] pub fn check_host_call(&self) -> Result<(), GuardError> { self.check_bit(DISALLOW_HOST_CALL) }
    #[inline] pub fn check_alloc(&self) -> Result<(), GuardError> { self.check_bit(DISALLOW_ALLOC) }
    #[inline] pub fn check_eval(&self) -> Result<(), GuardError> { self.check_bit(DISALLOW_EVAL) }
}

pub struct DisallowReentryScope<'a> { guard: &'a ReentryGuard, prev: u8 }
impl Drop for DisallowReentryScope<'_> {
    #[inline] fn drop(&mut self) { self.guard.mask.store(self.prev, Ordering::Release); }
}

/// Non-swallowable termination state implementing V8's `MustPropagateTerminationException` (`G06`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TerminationState {
    terminating: bool,
    call_depth: u32,
    try_depth: u32,
    pending_exception: bool,
}

impl TerminationState {
    pub const fn new() -> Self { Self { terminating: false, call_depth: 0, try_depth: 0, pending_exception: false } }
    #[inline] pub fn enter_call(&mut self) { self.call_depth = self.call_depth.saturating_add(1); }
    #[inline] pub fn exit_call(&mut self) { self.call_depth = self.call_depth.saturating_sub(1); }
    #[inline] pub fn call_depth(&self) -> u32 { self.call_depth }
    #[inline] pub fn try_depth(&self) -> u32 { self.try_depth }
    #[inline] pub fn is_terminating(&self) -> bool { self.terminating }
    #[inline] pub fn has_pending_exception(&self) -> bool { self.pending_exception }
    #[inline] pub fn throw_exception(&mut self) { self.pending_exception = true; }
    #[inline] pub fn request_termination(&mut self) { self.terminating = true; self.pending_exception = true; }
    #[inline] pub fn push_try(&mut self) { self.try_depth = self.try_depth.saturating_add(1); }
    #[inline] pub fn pop_try(&mut self) -> bool {
        self.try_depth = self.try_depth.saturating_sub(1);
        if self.terminating { self.pending_exception = true; true } else { false }
    }
    #[inline] pub fn reset_try(&mut self) -> bool {
        if self.terminating {
            if self.call_depth > 0 || self.try_depth > 0 { self.pending_exception = true; }
            return false;
        }
        self.pending_exception = false;
        true
    }
    #[inline] pub const fn must_propagate_termination(&self) -> bool { self.terminating && (self.call_depth > 0 || self.try_depth > 0) }
    pub fn cancel_terminate_execution(&mut self) -> Result<(), GuardError> {
        if self.call_depth > 0 || self.try_depth > 0 { return Err(GuardError::TerminationActiveInFrame); }
        self.terminating = false;
        self.pending_exception = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, atomic::AtomicU64};
    use std::thread;

    #[test]
    fn stack_guard_effect_lattice_and_redzone() {
        assert!(InterruptLevel::TerminateOnly < InterruptLevel::NoHeapWrites && InterruptLevel::NoHeapWrites < InterruptLevel::AnyEffect);
        let guard = VuroStackGuard::new(0x1000);
        assert_eq!(guard.poll_watchdog(InterruptLevel::AnyEffect, 0x2000), PollAction::Continue);
        assert_eq!(guard.poll_watchdog(InterruptLevel::TerminateOnly, 0x1000), PollAction::StackOverflow);

        guard.request_interrupt(INTERRUPT_API);
        assert_eq!(guard.active_limit(), K_INTERRUPT_LIMIT);
        assert_eq!(guard.poll_watchdog(InterruptLevel::TerminateOnly, 0x2000), PollAction::Continue);
        assert_eq!(guard.poll_watchdog(InterruptLevel::NoHeapWrites, 0x2000), PollAction::Continue);
        assert_eq!(guard.poll_watchdog(InterruptLevel::AnyEffect, 0x2000), PollAction::ApiInterrupt);

        guard.request_interrupt(INTERRUPT_WATCHDOG);
        assert_eq!(guard.poll_watchdog(InterruptLevel::TerminateOnly, 0x2000), PollAction::Continue);
        assert_eq!(guard.poll_watchdog(InterruptLevel::NoHeapWrites, 0x2000), PollAction::WatchdogTimeout);

        guard.request_interrupt(INTERRUPT_TERMINATE);
        assert_eq!(guard.poll_watchdog(InterruptLevel::TerminateOnly, 0x2000), PollAction::Terminate);
        guard.clear_interrupt(INTERRUPT_TERMINATE | INTERRUPT_WATCHDOG);
        assert_eq!(guard.active_limit(), K_INTERRUPT_LIMIT);
        guard.clear_interrupt(INTERRUPT_API);
        assert_eq!(guard.active_limit(), 0x1000);
    }

    #[test]
    fn stack_guard_multithreaded_watchdog_interrupt_stops_tight_loop() {
        let guard = Arc::new(VuroStackGuard::new(1));
        let iters = Arc::new(AtomicU64::new(0));
        let (g, c) = (Arc::clone(&guard), Arc::clone(&iters));
        let worker = thread::spawn(move || {
            let sp = VuroStackGuard::current_stack_ptr();
            loop {
                c.fetch_add(1, Ordering::Relaxed);
                match g.poll_watchdog(InterruptLevel::NoHeapWrites, sp) {
                    PollAction::Continue => {}
                    other => return other,
                }
            }
        });
        while iters.load(Ordering::Relaxed) < 1_000 { thread::yield_now(); }
        guard.request_interrupt(INTERRUPT_WATCHDOG);
        assert_eq!(worker.join().unwrap(), PollAction::WatchdogTimeout);

        let g2 = Arc::new(VuroStackGuard::new(0x100));
        let (a, b) = (Arc::clone(&g2), Arc::clone(&g2));
        let t1 = thread::spawn(move || for _ in 0..5_000 { a.request_interrupt(INTERRUPT_TERMINATE); a.clear_interrupt(INTERRUPT_TERMINATE); });
        let t2 = thread::spawn(move || for _ in 0..5_000 { b.request_interrupt(INTERRUPT_API); b.clear_interrupt(INTERRUPT_API); });
        t1.join().unwrap(); t2.join().unwrap();
        g2.request_interrupt(INTERRUPT_WATCHDOG);
        assert_eq!(g2.active_limit(), K_INTERRUPT_LIMIT);
        assert_eq!(g2.poll_watchdog(InterruptLevel::NoHeapWrites, 0x9999), PollAction::WatchdogTimeout);
    }

    #[test]
    fn disallow_reentry_scope_and_termination_propagation() {
        let rg = ReentryGuard::new();
        {
            let _s1 = rg.disallow(DISALLOW_ALLOC);
            assert!(rg.check_host_call().is_ok() && rg.check_alloc().is_err());
            {
                let _s2 = rg.disallow(DISALLOW_HOST_CALL | DISALLOW_EVAL);
                assert_eq!(rg.active_bits(), DISALLOW_ALL);
                assert!(rg.check_host_call().is_err() && rg.check_alloc().is_err() && rg.check_eval().is_err());
            }
            assert_eq!(rg.active_bits(), DISALLOW_ALLOC);
        }
        assert_eq!(rg.active_bits(), 0);

        let mut ts = TerminationState::new();
        ts.enter_call(); ts.push_try(); ts.throw_exception();
        assert!(ts.reset_try() && !ts.pop_try());
        ts.enter_call(); ts.push_try(); ts.push_try(); ts.request_termination();
        assert!(ts.must_propagate_termination() && !ts.reset_try() && ts.pop_try() && !ts.reset_try() && ts.pop_try());
        assert_eq!(ts.cancel_terminate_execution(), Err(GuardError::TerminationActiveInFrame));
        ts.exit_call();
        assert!(ts.must_propagate_termination() && !ts.reset_try());
        ts.exit_call();
        assert!(!ts.must_propagate_termination() && ts.cancel_terminate_execution().is_ok() && !ts.is_terminating());
    }
}
