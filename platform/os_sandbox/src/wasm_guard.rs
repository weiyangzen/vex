//! Wasm linear-memory `PROT_NONE` hardware MMU guard cage allocator (`mmap` / `mprotect`)
//! integrated with `vuro-hardening` atomic [`SandboxQuota`].

use std::{ptr, slice};

use vuro_hardening::{ MAX_WASM_PAGES, SandboxQuota, WASM_PAGE_SIZE };
use vuro_pal::vmem::page_size;

use crate::SandboxError;

/// Full 32-bit Wasm linear address space (4 GiB) used for bounds-check-eliminated cages.
pub const WASM_32_MAX_ADDRESS_SPACE: usize = 4 * 1024 * 1024 * 1024;
/// Default leading & trailing `PROT_NONE` redzone size (2 MiB).
pub const DEFAULT_WASM_GUARD_BYTES: usize = 2 * 1024 * 1024;
/// Trailing offset-immediate guard size for full 4 GiB Wasm32 cages (64 MiB).
pub const FULL_CAGE_TRAILING_GUARD_BYTES: usize = 64 * 1024 * 1024;

/// Non-executable (`W^X`) Wasm linear-memory region bracketed by hardware `PROT_NONE` guard zones.
///
/// Layout in virtual address space:
/// `[ leading_guard (PROT_NONE) | committed (PROT_READ|PROT_WRITE) | uncommitted (PROT_NONE) | trailing_guard (PROT_NONE) ]`
pub struct WasmGuardCage {
    map_base: *mut u8,
    map_total_len: usize,
    leading_guard_len: usize,
    trailing_guard_len: usize,
    linear_base: *mut u8,
    address_space_len: usize,
    committed_pages: u32,
    max_pages: u32,
    quota: SandboxQuota,
}

// SAFETY: `WasmGuardCage` uniquely owns its virtual mapping and atomic `SandboxQuota`.
unsafe impl Send for WasmGuardCage {}

impl WasmGuardCage {
    /// Creates a Wasm linear-memory guard cage sized for up to `max_pages` (64 KiB each)
    /// surrounded by 2 MiB leading and trailing `PROT_NONE` guard zones.
    pub fn new(
        initial_pages: u32,
        max_pages: u32,
        memory_quota_bytes: u64,
    ) -> Result<Self, SandboxError> {
        Self::with_layout(
            initial_pages,
            max_pages,
            DEFAULT_WASM_GUARD_BYTES,
            DEFAULT_WASM_GUARD_BYTES,
            (max_pages as usize).saturating_mul(WASM_PAGE_SIZE),
            memory_quota_bytes,
        )
    }

    /// Creates a full 4 GiB + 64 MiB `PROT_NONE` Wasm32 bounds-check-elimination guard cage
    /// on 64-bit hosts (`MAP_NORESERVE`, consuming zero physical RSS for uncommitted pages).
    pub fn new_full_4gib_cage(
        initial_pages: u32,
        max_pages: u32,
        memory_quota_bytes: u64,
    ) -> Result<Self, SandboxError> {
        Self::with_layout(
            initial_pages,
            max_pages,
            DEFAULT_WASM_GUARD_BYTES,
            FULL_CAGE_TRAILING_GUARD_BYTES,
            WASM_32_MAX_ADDRESS_SPACE,
            memory_quota_bytes,
        )
    }

    fn with_layout(
        initial_pages: u32,
        max_pages: u32,
        leading_guard: usize,
        trailing_guard: usize,
        min_address_space: usize,
        memory_quota_bytes: u64,
    ) -> Result<Self, SandboxError> {
        if max_pages == 0 || max_pages > MAX_WASM_PAGES || initial_pages > max_pages {
            return Err(SandboxError::InvalidLimit(
                "wasm pages must satisfy 0 <= initial_pages <= max_pages <= 65536",
            ));
        }
        if memory_quota_bytes < (WASM_PAGE_SIZE as u64) && initial_pages > 0 {
            return Err(SandboxError::QuotaExceeded {
                requested: (initial_pages as u64) * (WASM_PAGE_SIZE as u64),
                limit: memory_quota_bytes,
            });
        }

        let host_ps = page_size();
        let lead = align_up(leading_guard.max(host_ps), host_ps)?;
        let trail = align_up(trailing_guard.max(host_ps), host_ps)?;
        let max_linear = (max_pages as usize)
            .checked_mul(WASM_PAGE_SIZE)
            .ok_or(SandboxError::InvalidLimit("wasm max_pages byte overflow"))?;
        let addr_space = align_up(min_address_space.max(max_linear), host_ps)?;
        let total = lead
            .checked_add(addr_space)
            .and_then(|v| v.checked_add(trail))
            .ok_or(SandboxError::InvalidLimit("wasm virtual cage size overflow"))?;

        let hard_quota = (memory_quota_bytes.min(usize::MAX as u64) as usize).max(1);
        let soft_quota = (hard_quota / 4) * 3;
        let quota = SandboxQuota::new(soft_quota.max(1), hard_quota)
            .map_err(|_| SandboxError::InvalidLimit("invalid wasm memory quota"))?;

        let init_bytes = (initial_pages as usize) * WASM_PAGE_SIZE;
        if init_bytes > 0 {
            quota.try_reserve(init_bytes).map_err(|_| SandboxError::QuotaExceeded {
                requested: init_bytes as u64,
                limit: memory_quota_bytes,
            })?;
        }

        let map_base = os_mmap::reserve_noreserve_prot_none(total)?;
        let linear_base = unsafe { map_base.add(lead) };
        if init_bytes > 0 {
            if let Err(e) = os_mmap::commit_rw(linear_base, init_bytes) {
                let _ = os_mmap::unmap_region(map_base, total);
                return Err(e);
            }
            unsafe { ptr::write_bytes(linear_base, 0, init_bytes) };
        }

        Ok(Self {
            map_base,
            map_total_len: total,
            leading_guard_len: lead,
            trailing_guard_len: trail,
            linear_base,
            address_space_len: addr_space,
            committed_pages: initial_pages,
            max_pages,
            quota,
        })
    }

    #[inline] pub const fn committed_pages(&self) -> u32 { self.committed_pages }
    #[inline] pub const fn max_pages(&self) -> u32 { self.max_pages }
    #[inline] pub const fn committed_bytes(&self) -> usize { (self.committed_pages as usize) * WASM_PAGE_SIZE }
    #[inline] pub const fn leading_guard_bytes(&self) -> usize { self.leading_guard_len }
    #[inline] pub const fn trailing_guard_bytes(&self) -> usize { self.trailing_guard_len }
    #[inline] pub const fn total_reserved_bytes(&self) -> usize { self.map_total_len }
    #[inline] pub const fn base_ptr(&self) -> *const u8 { self.linear_base as *const u8 }
    #[inline] pub const fn leading_guard_ptr(&self) -> *const u8 { self.map_base as *const u8 }

    /// Grows linear memory by `delta_pages` (64 KiB each), enforcing both `max_pages` and
    /// [`SandboxQuota`] before committing RW pages. Returns previous page count (`memory.grow`).
    pub fn grow(&mut self, delta_pages: u32) -> Result<u32, SandboxError> {
        let old_pages = self.committed_pages;
        if delta_pages == 0 {
            return Ok(old_pages);
        }
        let new_pages = old_pages
            .checked_add(delta_pages)
            .ok_or(SandboxError::QuotaExceeded {
                requested: u64::MAX,
                limit: (self.max_pages as u64) * (WASM_PAGE_SIZE as u64),
            })?;
        if new_pages > self.max_pages {
            return Err(SandboxError::QuotaExceeded {
                requested: (new_pages as u64) * (WASM_PAGE_SIZE as u64),
                limit: (self.max_pages as u64) * (WASM_PAGE_SIZE as u64),
            });
        }

        let delta_bytes = (delta_pages as usize) * WASM_PAGE_SIZE;
        let old_bytes = (old_pages as usize) * WASM_PAGE_SIZE;
        if old_bytes + delta_bytes > self.address_space_len {
            return Err(SandboxError::QuotaExceeded {
                requested: (old_bytes + delta_bytes) as u64,
                limit: self.address_space_len as u64,
            });
        }

        self.quota
            .try_reserve(delta_bytes)
            .map_err(|_| SandboxError::QuotaExceeded {
                requested: (self.quota.used_bytes() + delta_bytes) as u64,
                limit: self.quota.hard_limit() as u64,
            })?;

        let commit_ptr = unsafe { self.linear_base.add(old_bytes) };
        if let Err(e) = os_mmap::commit_rw(commit_ptr, delta_bytes) {
            self.quota.release(delta_bytes);
            return Err(e);
        }
        unsafe { ptr::write_bytes(commit_ptr, 0, delta_bytes) };
        self.committed_pages = new_pages;
        Ok(old_pages)
    }

    /// Resets linear memory between untrusted invocations: zeroes `[0, keep_pages)` and
    /// decommits `[keep_pages, committed_pages)` back to `PROT_NONE`.
    pub fn reset_and_decommit(&mut self, keep_pages: u32) -> Result<(), SandboxError> {
        if keep_pages > self.committed_pages {
            return Err(SandboxError::InvalidLimit(
                "keep_pages cannot exceed committed_pages",
            ));
        }
        let keep_bytes = (keep_pages as usize) * WASM_PAGE_SIZE;
        let cur_bytes = self.committed_bytes();
        if keep_bytes > 0 {
            unsafe { ptr::write_bytes(self.linear_base, 0, keep_bytes) };
        }
        if cur_bytes > keep_bytes {
            let decommit_len = cur_bytes - keep_bytes;
            os_mmap::decommit_prot_none(unsafe { self.linear_base.add(keep_bytes) }, decommit_len)?;
            self.quota.release(decommit_len);
            self.committed_pages = keep_pages;
        }
        Ok(())
    }

    /// Bounds-checked write into committed linear memory.
    pub fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), SandboxError> {
        let committed = self.committed_bytes();
        let end = offset
            .checked_add(src.len())
            .ok_or(SandboxError::OutOfBounds {
                offset,
                len: src.len(),
                committed,
            })?;
        if end > committed {
            return Err(SandboxError::OutOfBounds {
                offset,
                len: src.len(),
                committed,
            });
        }
        if !src.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr(), self.linear_base.add(offset), src.len());
            }
        }
        Ok(())
    }

    /// Bounds-checked read from committed linear memory.
    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), SandboxError> {
        let committed = self.committed_bytes();
        let end = offset
            .checked_add(dst.len())
            .ok_or(SandboxError::OutOfBounds {
                offset,
                len: dst.len(),
                committed,
            })?;
        if end > committed {
            return Err(SandboxError::OutOfBounds {
                offset,
                len: dst.len(),
                committed,
            });
        }
        if !dst.is_empty() {
            let view = unsafe { slice::from_raw_parts(self.linear_base.add(offset), dst.len()) };
            dst.copy_from_slice(view);
        }
        Ok(())
    }
}

impl Drop for WasmGuardCage {
    fn drop(&mut self) {
        if !self.map_base.is_null() && self.map_total_len > 0 {
            let _ = os_mmap::unmap_region(self.map_base, self.map_total_len);
        }
    }
}

#[inline]
fn align_up(val: usize, align: usize) -> Result<usize, SandboxError> {
    let mask = align - 1;
    val.checked_add(mask)
        .map(|v| v & !mask)
        .ok_or(SandboxError::InvalidLimit("guard page alignment overflow"))
}

#[cfg(unix)]
mod os_mmap {
    use std::ffi::c_void;
    use std::ptr;

    use crate::SandboxError;

    const PROT_NONE: i32 = 0;
    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const MAP_PRIVATE: i32 = 2;
    const MAP_FAILED: *mut c_void = usize::MAX as *mut c_void;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const MAP_ANON_NORESERVE: i32 = 0x20 | 0x4000;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    const MAP_ANON_NORESERVE: i32 = 0x1000 | 0x0040;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const MADV_RECLAIM: i32 = 4;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    const MADV_RECLAIM: i32 = 5;

    extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn madvise(addr: *mut c_void, len: usize, advice: i32) -> i32;
    }

    fn os_err(context: &'static str) -> SandboxError {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(12);
        SandboxError::OsError { context, errno }
    }

    pub fn reserve_noreserve_prot_none(len: usize) -> Result<*mut u8, SandboxError> {
        let p = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANON_NORESERVE,
                -1,
                0,
            )
        };
        if p == MAP_FAILED || p.is_null() {
            Err(os_err("mmap(PROT_NONE)"))
        } else {
            Ok(p as *mut u8)
        }
    }

    pub fn commit_rw(ptr: *mut u8, len: usize) -> Result<(), SandboxError> {
        if unsafe { mprotect(ptr as *mut c_void, len, PROT_READ | PROT_WRITE) } == 0 {
            Ok(())
        } else {
            Err(os_err("mprotect(PROT_READ|PROT_WRITE)"))
        }
    }

    pub fn decommit_prot_none(ptr: *mut u8, len: usize) -> Result<(), SandboxError> {
        let _ = unsafe { madvise(ptr as *mut c_void, len, MADV_RECLAIM) };
        if unsafe { mprotect(ptr as *mut c_void, len, PROT_NONE) } == 0 {
            Ok(())
        } else {
            Err(os_err("mprotect(PROT_NONE)"))
        }
    }

    pub fn unmap_region(ptr: *mut u8, len: usize) -> Result<(), SandboxError> {
        if unsafe { munmap(ptr as *mut c_void, len) } == 0 {
            Ok(())
        } else {
            Err(os_err("munmap"))
        }
    }
}

#[cfg(target_os = "windows")]
mod os_mmap {
    use std::ffi::c_void;
    use std::ptr;

    use crate::SandboxError;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_DECOMMIT: u32 = 0x4000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READWRITE: u32 = 0x04;

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualAlloc(addr: *mut c_void, size: usize, flags: u32, prot: u32) -> *mut c_void;
        fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
    }

    fn os_err(context: &'static str) -> SandboxError {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(8);
        SandboxError::OsError { context, errno }
    }

    pub fn reserve_noreserve_prot_none(len: usize) -> Result<*mut u8, SandboxError> {
        let p = unsafe { VirtualAlloc(ptr::null_mut(), len, MEM_RESERVE, PAGE_NOACCESS) };
        if p.is_null() {
            Err(os_err("VirtualAlloc(MEM_RESERVE)"))
        } else {
            Ok(p as *mut u8)
        }
    }

    pub fn commit_rw(ptr: *mut u8, len: usize) -> Result<(), SandboxError> {
        let p = unsafe { VirtualAlloc(ptr as *mut c_void, len, MEM_COMMIT, PAGE_READWRITE) };
        if p.is_null() {
            Err(os_err("VirtualAlloc(MEM_COMMIT)"))
        } else {
            Ok(())
        }
    }

    pub fn decommit_prot_none(ptr: *mut u8, len: usize) -> Result<(), SandboxError> {
        if unsafe { VirtualFree(ptr as *mut c_void, len, MEM_DECOMMIT) } != 0 {
            Ok(())
        } else {
            Err(os_err("VirtualFree(MEM_DECOMMIT)"))
        }
    }

    pub fn unmap_region(ptr: *mut u8, _len: usize) -> Result<(), SandboxError> {
        if unsafe { VirtualFree(ptr as *mut c_void, 0, MEM_RELEASE) } != 0 {
            Ok(())
        } else {
            Err(os_err("VirtualFree(MEM_RELEASE)"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_guard_cage_grow_quota_reset_and_4gib_reservation() {
        // Quota allows 3 pages (192 KiB), max_pages = 8
        let mut cage = WasmGuardCage::new(1, 8, (3 * WASM_PAGE_SIZE) as u64).unwrap();
        assert_eq!(cage.committed_pages(), 1);
        cage.write_bytes(0, b"VURO_WASM_GUARD").unwrap();
        let mut buf = [0u8; 15];
        cage.read_bytes(0, &mut buf).unwrap();
        assert_eq!(&buf, b"VURO_WASM_GUARD");
        assert!(cage.read_bytes(WASM_PAGE_SIZE, &mut buf).is_err());

        assert_eq!(cage.grow(2).unwrap(), 1);
        assert_eq!(cage.committed_pages(), 3);
        // 4th page must be rejected by SandboxQuota!
        assert!(matches!(
            cage.grow(1),
            Err(SandboxError::QuotaExceeded { .. })
        ));
        assert_eq!(cage.committed_pages(), 3);

        cage.reset_and_decommit(1).unwrap();
        assert_eq!(cage.committed_pages(), 1);
        cage.read_bytes(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        // Full 4 GiB + 64 MiB Wasm32 bounds-check-elimination reservation
        let full = WasmGuardCage::new_full_4gib_cage(1, 16, 1024 * 1024).unwrap();
        assert!(full.total_reserved_bytes() >= WASM_32_MAX_ADDRESS_SPACE + FULL_CAGE_TRAILING_GUARD_BYTES);
    }

    #[cfg(unix)]
    #[test]
    fn hardware_mmu_traps_on_leading_and_trailing_prot_none_guard_pages() {
        extern "C" {
            fn fork() -> i32;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn _exit(code: i32) -> !;
        }

        let cage = WasmGuardCage::new(1, 4, (4 * WASM_PAGE_SIZE) as u64).unwrap();
        let lead_fault_ptr = unsafe { cage.base_ptr().sub(64) };
        let trail_fault_ptr = unsafe { cage.base_ptr().add(cage.committed_bytes()) };

        for fault_ptr in [lead_fault_ptr, trail_fault_ptr] {
            let pid = unsafe { fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                let v = unsafe { ptr::read_volatile(fault_ptr) };
                std::hint::black_box(v);
                unsafe { _exit(0) };
            }
            let mut status = 0i32;
            let waited = unsafe { waitpid(pid, &mut status, 0) };
            assert_eq!(waited, pid);
            let term_sig = status & 0x7F;
            // SIGSEGV = 11 (Linux/macOS x86_64/arm64), SIGBUS = 10 (macOS Mach VM protection fault)
            assert!(
                term_sig == 10 || term_sig == 11,
                "expected hardware MMU fault signal (SIGSEGV=11 or SIGBUS=10), got status=0x{status:x} sig={term_sig}"
            );
        }
    }
}
