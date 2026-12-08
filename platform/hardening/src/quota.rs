//! Per-sandbox memory quota with bounded reclaim retries, atomic rollback on OOM, and
//! deterministic seeded OOM fault-injection countdown (`G04`).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Maximum reclaim retry iterations before failing with [`QuotaError::QuotaExceeded`].
pub const MAX_RECLAIM_RETRIES: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    InvalidLimits,
    Overflow,
    QuotaExceeded { requested: usize, used: usize, hard_limit: usize },
    InjectedOom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaReservation {
    pub bytes: usize,
    pub used_after: usize,
    pub soft_limit_crossed: bool,
    pub reclaim_retries_used: u32,
}

/// Atomic per-sandbox memory budget enforcing `used_bytes <= hard_limit` with zero panics on OOM.
pub struct SandboxQuota {
    used_bytes: AtomicUsize,
    soft_limit: usize,
    hard_limit: usize,
    oom_countdown: AtomicU64,
    oom_injected_count: AtomicU64,
    reclaim_attempts: AtomicU64,
}

impl SandboxQuota {
    pub fn new(soft_limit: usize, hard_limit: usize) -> Result<Self, QuotaError> {
        if hard_limit == 0 || soft_limit > hard_limit { return Err(QuotaError::InvalidLimits); }
        Ok(Self {
            used_bytes: AtomicUsize::new(0), soft_limit, hard_limit,
            oom_countdown: AtomicU64::new(0), oom_injected_count: AtomicU64::new(0), reclaim_attempts: AtomicU64::new(0),
        })
    }

    #[inline] pub fn used_bytes(&self) -> usize { self.used_bytes.load(Ordering::Acquire) }
    #[inline] pub const fn soft_limit(&self) -> usize { self.soft_limit }
    #[inline] pub const fn hard_limit(&self) -> usize { self.hard_limit }
    #[inline] pub fn remaining_bytes(&self) -> usize { self.hard_limit.saturating_sub(self.used_bytes()) }
    #[inline] pub fn is_over_soft_limit(&self) -> bool { self.used_bytes() >= self.soft_limit }
    #[inline] pub fn oom_injected_count(&self) -> u64 { self.oom_injected_count.load(Ordering::Acquire) }
    #[inline] pub fn reclaim_attempts(&self) -> u64 { self.reclaim_attempts.load(Ordering::Acquire) }
    #[inline] pub fn oom_countdown_remaining(&self) -> u64 { self.oom_countdown.load(Ordering::Acquire) }

    /// Arms deterministic OOM countdown (`0` = disarmed; `n >= 1` = fail deterministically on `n`-th alloc).
    pub fn arm_oom_countdown(&self, n: u64) { self.oom_countdown.store(n, Ordering::Release); }

    /// Deterministically arms an OOM countdown in `[min_ops.max(1), max_ops]` derived from `seed`.
    pub fn arm_seeded_oom(&self, seed: u64, min_ops: u64, max_ops: u64) -> u64 {
        let lo = min_ops.max(1);
        let span = max_ops.max(lo) - lo + 1;
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let countdown = lo + ((z ^ (z >> 31)) % span);
        self.arm_oom_countdown(countdown);
        countdown
    }

    fn tick_oom_injector(&self) -> bool {
        loop {
            let cur = self.oom_countdown.load(Ordering::Acquire);
            if cur == 0 { return false; }
            if self.oom_countdown.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                if cur == 1 { self.oom_injected_count.fetch_add(1, Ordering::Relaxed); return true; }
                return false;
            }
        }
    }

    fn try_commit_atomic(&self, bytes: usize) -> Result<usize, QuotaError> {
        loop {
            let cur = self.used_bytes.load(Ordering::Acquire);
            let next = cur.checked_add(bytes).ok_or(QuotaError::Overflow)?;
            if next > self.hard_limit {
                return Err(QuotaError::QuotaExceeded { requested: bytes, used: cur, hard_limit: self.hard_limit });
            }
            if self.used_bytes.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                return Ok(next);
            }
        }
    }

    pub fn try_reserve(&self, bytes: usize) -> Result<QuotaReservation, QuotaError> {
        self.reserve_with_reclaim(bytes, |_| 0)
    }

    /// Reserves `bytes`, invoking `reclaim(deficit) -> freed` up to [`MAX_RECLAIM_RETRIES`] times;
    /// rolls back atomically with `Err(QuotaError::QuotaExceeded)` on exhaustion.
    pub fn reserve_with_reclaim<F: FnMut(usize) -> usize>(&self, bytes: usize, mut reclaim: F) -> Result<QuotaReservation, QuotaError> {
        if self.tick_oom_injector() { return Err(QuotaError::InjectedOom); }
        let mut retries = 0u32;
        loop {
            match self.try_commit_atomic(bytes) {
                Ok(used_after) => return Ok(QuotaReservation { bytes, used_after, soft_limit_crossed: used_after >= self.soft_limit, reclaim_retries_used: retries }),
                Err(QuotaError::QuotaExceeded { requested, used, hard_limit }) if retries < MAX_RECLAIM_RETRIES => {
                    retries += 1;
                    self.reclaim_attempts.fetch_add(1, Ordering::Relaxed);
                    let freed = reclaim(used.saturating_add(requested).saturating_sub(hard_limit));
                    if freed > 0 { self.release(freed); }
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn release(&self, bytes: usize) -> usize {
        if bytes == 0 { return self.used_bytes(); }
        loop {
            let cur = self.used_bytes.load(Ordering::Acquire);
            let next = cur.saturating_sub(bytes);
            if self.used_bytes.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                return next;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_reclaim_rollback_and_seeded_oom_injection() {
        assert_eq!(SandboxQuota::new(200, 100).err(), Some(QuotaError::InvalidLimits));
        let q = SandboxQuota::new(64, 128).unwrap();
        let r1 = q.try_reserve(80).unwrap();
        assert!(r1.soft_limit_crossed && q.is_over_soft_limit());

        let mut calls = 0u32;
        assert_eq!(
            q.reserve_with_reclaim(64, |_| { calls += 1; 0 }),
            Err(QuotaError::QuotaExceeded { requested: 64, used: 80, hard_limit: 128 })
        );
        assert_eq!((calls, q.used_bytes()), (MAX_RECLAIM_RETRIES, 80));

        let mut attempt = 0u32;
        let r2 = q.reserve_with_reclaim(64, |_| { attempt += 1; if attempt == 2 { 40 } else { 0 } }).unwrap();
        assert_eq!((r2.reclaim_retries_used, r2.used_after, q.used_bytes()), (2, 104, 104));
        assert_eq!(q.try_reserve(usize::MAX), Err(QuotaError::Overflow));
        assert_eq!(q.release(999), 0);

        q.arm_oom_countdown(3);
        assert!(q.try_reserve(10).is_ok() && q.try_reserve(10).is_ok());
        assert_eq!(q.try_reserve(10), Err(QuotaError::InjectedOom));
        assert_eq!((q.used_bytes(), q.oom_injected_count()), (20, 1));
        assert!(q.try_reserve(10).is_ok());

        let q2 = SandboxQuota::new(512, 1024).unwrap();
        assert_eq!(q.arm_seeded_oom(0xCAFE_BABE, 2, 10), q2.arm_seeded_oom(0xCAFE_BABE, 2, 10));
    }
}
