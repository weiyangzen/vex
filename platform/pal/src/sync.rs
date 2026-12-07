//! Low-overhead synchronization, hardware topology probe, and Linux CPU pinning.
//!
//! - Linux/Android: direct `SYS_futex` (`FUTEX_WAIT_PRIVATE` / `FUTEX_WAKE_PRIVATE`) + `sched_setaffinity`
//! - macOS/iOS: native Darwin `__ulock_wait` / `__ulock_wake`
//! - Windows: `WaitOnAddress` / `WakeByAddressSingle` / `WakeByAddressAll`
//! - WASI/other: sharded condvar parking fallback

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::{vmem, PalError, PalResult};

/// Hardware cache line size in bytes (64 bytes across x86_64/aarch64/riscv64).
pub const CACHE_LINE_SIZE: usize = vmem::CACHE_LINE_SIZE;

/// Outcome of a [`futex_wait`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FutexWaitResult {
    Woken,
    ValueChanged,
    TimedOut,
    Interrupted,
}

/// Snapshot of host hardware execution topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopologyInfo {
    pub logical_cpus: usize,
    pub cache_line_bytes: usize,
    pub page_bytes: usize,
}

/// Emits an architecture-specific CPU pause/yield hint inside spin loops.
#[inline(always)]
pub fn spin_hint() {
    #[cfg(target_arch = "x86_64")]
    #[allow(unused_unsafe)]
    unsafe { core::arch::x86_64::_mm_pause(); }
    #[cfg(target_arch = "aarch64")]
    unsafe { core::arch::asm!("yield", options(nomem, nostack, preserves_flags)); }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::hint::spin_loop();
}

/// Returns the number of online logical hardware threads (guaranteed `>= 1`).
pub fn cpu_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or_else(|_| os::fallback_cpu_count().max(1))
}

/// Returns the target cache line size in bytes (`64`).
#[inline(always)]
pub const fn cache_line_size() -> usize { CACHE_LINE_SIZE }

/// Probes host CPU count, cache line size, and OS virtual memory page size.
pub fn topology_probe() -> TopologyInfo {
    TopologyInfo {
        logical_cpus: cpu_count(),
        cache_line_bytes: CACHE_LINE_SIZE,
        page_bytes: vmem::page_size(),
    }
}

/// Blocks the calling thread if `atom.load(Acquire) == expected`, optionally bounded by `timeout`.
pub fn futex_wait(atom: &AtomicU32, expected: u32, timeout: Option<Duration>) -> FutexWaitResult {
    if atom.load(Ordering::Acquire) != expected {
        return FutexWaitResult::ValueChanged;
    }
    if matches!(timeout, Some(d) if d.is_zero()) {
        return if atom.load(Ordering::Acquire) != expected {
            FutexWaitResult::ValueChanged
        } else {
            FutexWaitResult::TimedOut
        };
    }
    os::futex_wait(atom, expected, timeout)
}

/// Wakes up to one thread blocked in [`futex_wait`] on `atom`.
pub fn futex_wake_one(atom: &AtomicU32) -> usize { os::futex_wake_one(atom) }

/// Wakes all threads blocked in [`futex_wait`] on `atom`.
pub fn futex_wake_all(atom: &AtomicU32) -> usize { os::futex_wake_all(atom) }

/// Pins the calling thread to `cpu_id` via `sched_setaffinity(2)` on Linux.
pub fn pin_current_thread(cpu_id: usize) -> PalResult<()> {
    if cpu_id >= cpu_count() {
        return Err(PalError::InvalidArgument);
    }
    os::pin_current_thread(cpu_id)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod os {
    use std::ptr;
    use std::sync::atomic::AtomicU32;
    use std::time::Duration;

    use super::FutexWaitResult;
    use crate::{PalError, PalResult};

    #[cfg(target_arch = "x86_64")]
    const SYS_FUTEX: isize = 202;
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    const SYS_FUTEX: isize = 98;

    const FUTEX_WAIT_PRIVATE: i32 = 128;
    const FUTEX_WAKE_PRIVATE: i32 = 129;
    const EAGAIN: i32 = 11;
    const EINTR: i32 = 4;
    const ETIMEDOUT: i32 = 110;
    const SC_NPROCESSORS_ONLN: i32 = 84;

    #[repr(C)]
    struct Timespec { tv_sec: i64, tv_nsec: i64 }

    extern "C" {
        fn syscall(num: isize, ...) -> isize;
        fn sysconf(name: i32) -> isize;
        fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const usize) -> i32;
    }

    pub fn fallback_cpu_count() -> usize {
        let n = unsafe { sysconf(SC_NPROCESSORS_ONLN) };
        if n > 0 { n as usize } else { 1 }
    }

    pub fn futex_wait(atom: &AtomicU32, expected: u32, timeout: Option<Duration>) -> FutexWaitResult {
        let ts = timeout.map(|d| Timespec {
            tv_sec: d.as_secs().min(i64::MAX as u64) as i64,
            tv_nsec: d.subsec_nanos() as i64,
        });
        let ts_ptr = ts.as_ref().map_or(ptr::null(), |t| t as *const Timespec);
        let ret = unsafe {
            syscall(SYS_FUTEX, atom as *const AtomicU32 as *const u32, FUTEX_WAIT_PRIVATE, expected, ts_ptr, ptr::null::<u32>(), 0u32)
        };
        if ret == 0 {
            return FutexWaitResult::Woken;
        }
        match std::io::Error::last_os_error().raw_os_error().unwrap_or(0) {
            EAGAIN => FutexWaitResult::ValueChanged,
            ETIMEDOUT => FutexWaitResult::TimedOut,
            EINTR => FutexWaitResult::Interrupted,
            _ => FutexWaitResult::Woken,
        }
    }

    fn wake(atom: &AtomicU32, count: i32) -> usize {
        let ret = unsafe {
            syscall(SYS_FUTEX, atom as *const AtomicU32 as *const u32, FUTEX_WAKE_PRIVATE, count, ptr::null::<Timespec>(), ptr::null::<u32>(), 0u32)
        };
        if ret > 0 { ret as usize } else { 0 }
    }

    pub fn futex_wake_one(atom: &AtomicU32) -> usize { wake(atom, 1) }
    pub fn futex_wake_all(atom: &AtomicU32) -> usize { wake(atom, i32::MAX) }

    pub fn pin_current_thread(cpu_id: usize) -> PalResult<()> {
        const BITS: usize = usize::BITS as usize;
        const WORDS: usize = 16; // 1024-bit Linux cpu_set_t
        if cpu_id >= WORDS * BITS {
            return Err(PalError::InvalidArgument);
        }
        let mut mask = [0usize; WORDS];
        mask[cpu_id / BITS] = 1usize << (cpu_id % BITS);
        if unsafe { sched_setaffinity(0, std::mem::size_of_val(&mask), mask.as_ptr()) } == 0 {
            Ok(())
        } else {
            Err(PalError::last_os())
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod os {
    use std::ffi::c_void;
    use std::sync::atomic::AtomicU32;
    use std::time::Duration;

    use super::FutexWaitResult;
    use crate::{PalError, PalResult};

    const UL_COMPARE_AND_WAIT: u32 = 1;
    const ULF_WAKE_ALL: u32 = 0x0000_0100;
    const ULF_NO_ERRNO: u32 = 0x0100_0000;
    const EINTR: i32 = 4;
    const ETIMEDOUT: i32 = 60;
    const SC_NPROCESSORS_ONLN: i32 = 58;

    extern "C" {
        fn __ulock_wait(op: u32, addr: *mut c_void, value: u64, timeout_us: u32) -> i32;
        fn __ulock_wake(op: u32, addr: *mut c_void, wake_value: u64) -> i32;
        fn sysconf(name: i32) -> isize;
    }

    pub fn fallback_cpu_count() -> usize {
        let n = unsafe { sysconf(SC_NPROCESSORS_ONLN) };
        if n > 0 { n as usize } else { 1 }
    }

    pub fn futex_wait(atom: &AtomicU32, expected: u32, timeout: Option<Duration>) -> FutexWaitResult {
        let us = timeout.map_or(0u32, |d| d.as_micros().clamp(1, u32::MAX as u128) as u32);
        let ret = unsafe {
            __ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, atom as *const AtomicU32 as *mut c_void, expected as u64, us)
        };
        if ret >= 0 {
            FutexWaitResult::Woken
        } else {
            match -ret {
                ETIMEDOUT => FutexWaitResult::TimedOut,
                EINTR => FutexWaitResult::Interrupted,
                _ => FutexWaitResult::Woken,
            }
        }
    }

    pub fn futex_wake_one(atom: &AtomicU32) -> usize {
        let r = unsafe { __ulock_wake(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, atom as *const AtomicU32 as *mut c_void, 0) };
        usize::from(r >= 0)
    }

    pub fn futex_wake_all(atom: &AtomicU32) -> usize {
        let r = unsafe { __ulock_wake(UL_COMPARE_AND_WAIT | ULF_WAKE_ALL | ULF_NO_ERRNO, atom as *const AtomicU32 as *mut c_void, 0) };
        usize::from(r >= 0)
    }

    pub fn pin_current_thread(_cpu_id: usize) -> PalResult<()> { Err(PalError::Unsupported) }
}

#[cfg(target_os = "windows")]
mod os {
    use std::ffi::c_void;
    use std::sync::atomic::AtomicU32;
    use std::time::Duration;

    use super::FutexWaitResult;
    use crate::{PalError, PalResult};

    const INFINITE: u32 = 0xFFFF_FFFF;
    const ERROR_TIMEOUT: i32 = 1460;

    #[link(name = "synchronization")]
    extern "system" {
        fn WaitOnAddress(addr: *const c_void, cmp: *const c_void, size: usize, ms: u32) -> i32;
        fn WakeByAddressSingle(addr: *const c_void);
        fn WakeByAddressAll(addr: *const c_void);
    }

    pub fn fallback_cpu_count() -> usize { 1 }

    pub fn futex_wait(atom: &AtomicU32, expected: u32, timeout: Option<Duration>) -> FutexWaitResult {
        let ms = timeout.map_or(INFINITE, |d| d.as_millis().clamp(1, (INFINITE - 1) as u128) as u32);
        let ok = unsafe {
            WaitOnAddress(atom as *const AtomicU32 as *const c_void, &expected as *const u32 as *const c_void, 4, ms)
        };
        if ok != 0 {
            FutexWaitResult::Woken
        } else if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_TIMEOUT) {
            FutexWaitResult::TimedOut
        } else {
            FutexWaitResult::Woken
        }
    }

    pub fn futex_wake_one(atom: &AtomicU32) -> usize {
        unsafe { WakeByAddressSingle(atom as *const AtomicU32 as *const c_void) };
        1
    }

    pub fn futex_wake_all(atom: &AtomicU32) -> usize {
        unsafe { WakeByAddressAll(atom as *const AtomicU32 as *const c_void) };
        1
    }

    pub fn pin_current_thread(_cpu_id: usize) -> PalResult<()> { Err(PalError::Unsupported) }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "windows")))]
mod os {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Condvar, Mutex, OnceLock};
    use std::time::Duration;

    use super::FutexWaitResult;
    use crate::{PalError, PalResult};

    const BUCKETS: usize = 64;
    struct Bucket { lock: Mutex<()>, cv: Condvar }

    fn bucket(atom: &AtomicU32) -> &'static Bucket {
        static TABLE: OnceLock<Vec<Bucket>> = OnceLock::new();
        let t = TABLE.get_or_init(|| (0..BUCKETS).map(|_| Bucket { lock: Mutex::new(()), cv: Condvar::new() }).collect());
        &t[((atom as *const AtomicU32 as usize) >> 2) & (BUCKETS - 1)]
    }

    pub fn fallback_cpu_count() -> usize { 1 }

    pub fn futex_wait(atom: &AtomicU32, expected: u32, timeout: Option<Duration>) -> FutexWaitResult {
        let b = bucket(atom);
        let g = b.lock.lock().unwrap_or_else(|e| e.into_inner());
        if atom.load(Ordering::Acquire) != expected {
            return FutexWaitResult::ValueChanged;
        }
        match timeout {
            None => { let _ = b.cv.wait(g); FutexWaitResult::Woken }
            Some(d) => {
                let (_, res) = b.cv.wait_timeout(g, d).unwrap_or_else(|e| e.into_inner());
                if res.timed_out() { FutexWaitResult::TimedOut } else { FutexWaitResult::Woken }
            }
        }
    }

    pub fn futex_wake_one(atom: &AtomicU32) -> usize {
        let b = bucket(atom);
        let _g = b.lock.lock().unwrap_or_else(|e| e.into_inner());
        b.cv.notify_one();
        1
    }

    pub fn futex_wake_all(atom: &AtomicU32) -> usize {
        let b = bucket(atom);
        let _g = b.lock.lock().unwrap_or_else(|e| e.into_inner());
        b.cv.notify_all();
        1
    }

    pub fn pin_current_thread(_cpu_id: usize) -> PalResult<()> { Err(PalError::Unsupported) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn topology_and_spin_hint() {
        let info = topology_probe();
        assert!(info.logical_cpus >= 1 && info.page_bytes >= 4096);
        assert_eq!((info.cache_line_bytes, cache_line_size()), (64, 64));
        for _ in 0..8 {
            spin_hint();
        }
    }

    #[test]
    fn futex_mismatch_and_timeout() {
        let atom = AtomicU32::new(7);
        assert_eq!(futex_wait(&atom, 99, None), FutexWaitResult::ValueChanged);
        let start = std::time::Instant::now();
        assert_eq!(futex_wait(&atom, 7, Some(Duration::from_millis(15))), FutexWaitResult::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(10));
    }

    #[test]
    fn futex_multithreaded_wake_one_and_wake_all() {
        let gate = Arc::new(AtomicU32::new(0));
        let completed = Arc::new(AtomicU32::new(0));
        let (g, c) = (Arc::clone(&gate), Arc::clone(&completed));
        let h = thread::spawn(move || {
            while g.load(Ordering::Acquire) == 0 {
                futex_wait(&g, 0, Some(Duration::from_secs(2)));
            }
            c.fetch_add(1, Ordering::AcqRel);
        });
        thread::sleep(Duration::from_millis(10));
        gate.store(1, Ordering::Release);
        futex_wake_one(&gate);
        h.join().expect("worker joined");
        assert_eq!(completed.load(Ordering::Acquire), 1);

        let barrier = Arc::new(AtomicU32::new(0));
        let done = Arc::new(AtomicU32::new(0));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let (b, d) = (Arc::clone(&barrier), Arc::clone(&done));
                thread::spawn(move || {
                    while b.load(Ordering::Acquire) == 0 {
                        futex_wait(&b, 0, Some(Duration::from_secs(2)));
                    }
                    d.fetch_add(1, Ordering::AcqRel);
                })
            })
            .collect();
        thread::sleep(Duration::from_millis(15));
        barrier.store(1, Ordering::Release);
        futex_wake_all(&barrier);
        for h in handles {
            h.join().expect("broadcast worker joined");
        }
        assert_eq!(done.load(Ordering::Acquire), 4);
    }

    #[test]
    fn thread_pinning_behavior() {
        #[cfg(target_os = "linux")]
        assert_eq!(pin_current_thread(0), Ok(()));
        #[cfg(not(target_os = "linux"))]
        assert_eq!(pin_current_thread(0), Err(PalError::Unsupported));
        assert_eq!(pin_current_thread(usize::MAX), Err(PalError::InvalidArgument));
    }
}
