//! High-resolution monotonic clock, hardware cycle counter, and OS cryptographic entropy.

use crate::PalResult;

/// Returns a monotonic timestamp in nanoseconds from an OS-defined epoch.
#[inline]
pub fn now_ns() -> u64 { os::now_ns() }

/// Reads the hardware cycle/time counter (`RDTSC` / `CNTVCT_EL0` / `rdtime`).
#[inline(always)]
pub fn cpu_cycles() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe { core::arch::x86_64::_rdtsc() }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let count: u64;
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) count, options(nomem, nostack, preserves_flags));
        count
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        let count: u64;
        core::arch::asm!("rdtime {}", out(reg) count, options(nomem, nostack, preserves_flags));
        count
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
    { now_ns() }
}

/// Fills `buf` with cryptographically strong bytes from the OS CSPRNG.
pub fn fill_random(buf: &mut [u8]) -> PalResult<()> {
    if buf.is_empty() { return Ok(()); }
    os::fill_random(buf)
}

#[cfg(unix)]
mod os {
    use crate::PalResult;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use crate::PalError;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const CLOCK_MONOTONIC: i32 = 1;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const CLOCK_MONOTONIC: i32 = 6;
    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    const CLOCK_MONOTONIC: i32 = 4;

    #[repr(C)]
    struct Timespec { tv_sec: i64, tv_nsec: i64 }

    extern "C" {
        fn clock_gettime(clock_id: i32, tp: *mut Timespec) -> i32;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        fn syscall(num: isize, ...) -> isize;
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
        fn arc4random_buf(buf: *mut std::ffi::c_void, nbytes: usize);
    }

    #[inline]
    pub fn now_ns() -> u64 {
        let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
        if unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) } == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            (ts.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as u64)
        } else {
            0
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn fill_random(buf: &mut [u8]) -> PalResult<()> {
        #[cfg(target_arch = "x86_64")]
        const SYS_GETRANDOM: isize = 318;
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        const SYS_GETRANDOM: isize = 278;
        const EINTR: i32 = 4;

        let mut filled = 0usize;
        while filled < buf.len() {
            let n = unsafe { syscall(SYS_GETRANDOM, buf.as_mut_ptr().add(filled), buf.len() - filled, 0u32) };
            if n > 0 {
                filled += n as usize;
            } else {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err != EINTR { return Err(PalError::Os(err)); }
            }
        }
        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    pub fn fill_random(buf: &mut [u8]) -> PalResult<()> {
        unsafe { arc4random_buf(buf.as_mut_ptr() as *mut std::ffi::c_void, buf.len()) };
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod os {
    use std::ptr;
    use std::sync::OnceLock;
    use crate::{PalError, PalResult};

    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "kernel32")]
    extern "system" {
        fn QueryPerformanceCounter(counter: *mut i64) -> i32;
        fn QueryPerformanceFrequency(freq: *mut i64) -> i32;
    }

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(alg: *mut std::ffi::c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
    }

    pub fn now_ns() -> u64 {
        static FREQ: OnceLock<u64> = OnceLock::new();
        let freq = *FREQ.get_or_init(|| {
            let mut f = 0i64;
            unsafe { QueryPerformanceFrequency(&mut f) };
            f.max(1) as u64
        });
        let mut c = 0i64;
        unsafe { QueryPerformanceCounter(&mut c) };
        (((c.max(0) as u128) * 1_000_000_000u128) / (freq as u128)) as u64
    }

    pub fn fill_random(buf: &mut [u8]) -> PalResult<()> {
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            let status = unsafe { BCryptGenRandom(ptr::null_mut(), chunk.as_mut_ptr(), chunk.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
            if status < 0 { return Err(PalError::Os(status)); }
        }
        Ok(())
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
mod os {
    use std::sync::OnceLock;
    use std::time::Instant;
    use crate::{PalError, PalResult};

    pub fn now_ns() -> u64 {
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        EPOCH.get_or_init(Instant::now).elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    #[cfg(target_os = "wasi")]
    #[link(wasm_import_module = "wasi_snapshot_preview1")]
    extern "C" { fn random_get(buf: *mut u8, buf_len: usize) -> u16; }

    pub fn fill_random(buf: &mut [u8]) -> PalResult<()> {
        #[cfg(target_os = "wasi")]
        {
            let rc = unsafe { random_get(buf.as_mut_ptr(), buf.len()) };
            if rc == 0 { Ok(()) } else { Err(PalError::Os(rc as i32)) }
        }
        #[cfg(not(target_os = "wasi"))]
        { let _ = buf; Err(PalError::Unsupported) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn monotonic_clock_never_regresses() {
        let mut prev = now_ns();
        assert!(prev > 0);
        for _ in 0..5_000 {
            let cur = now_ns();
            assert!(cur >= prev, "clock regressed: {cur} < {prev}");
            prev = cur;
        }
        let t0 = now_ns();
        std::thread::sleep(Duration::from_millis(10));
        assert!(now_ns().saturating_sub(t0) >= 5_000_000);
    }

    #[test]
    fn hardware_cycle_counter_advances() {
        let c0 = cpu_cycles();
        let mut acc = 0u64;
        for i in 0..20_000u64 {
            acc = acc.wrapping_add(i.wrapping_mul(31));
        }
        std::hint::black_box(acc);
        assert!(cpu_cycles() >= c0);
    }

    #[test]
    fn os_entropy_is_nonzero_and_distinct() {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        fill_random(&mut a).expect("fill_random a");
        fill_random(&mut b).expect("fill_random b");
        assert!(a.iter().any(|&x| x != 0) && b.iter().any(|&x| x != 0));
        assert_ne!(a, b);
    }
}
