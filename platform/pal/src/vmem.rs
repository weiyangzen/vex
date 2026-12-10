//! Cross-OS virtual memory and cache-line-aligned allocation primitives.
//!
//! - Unix (Linux/macOS/iOS/Android/BSD): `mmap`, `munmap`, `mprotect`, `madvise`
//! - Windows: `VirtualAlloc`, `VirtualFree`
//! - WASI: aligned linear-memory fallback via `std::alloc`

use std::ptr;
use std::sync::OnceLock;

use crate::{PalError, PalResult};

/// Hardware cache line alignment used across VURO SoA slabs and synchronization primitives.
pub const CACHE_LINE_SIZE: usize = 64;

/// Default transparent hugepage granularity (2 MiB).
pub const HUGE_PAGE_SIZE: usize = 2 * 1024 * 1024;

const ALLOC_MAGIC: u64 = 0x5655_524F_5041_4C56u64; // "VUROPALV"
const HEADER_STRIDE: usize = CACHE_LINE_SIZE;

#[repr(C, align(64))]
struct AllocHeader {
    magic: u64,
    map_base: *mut u8,
    map_len: usize,
    user_size: usize,
    align: usize,
}

const _: () = assert!(std::mem::size_of::<AllocHeader>() <= HEADER_STRIDE);

#[inline]
fn align_up(value: usize, align: usize) -> PalResult<usize> {
    let mask = align - 1;
    value.checked_add(mask).map(|v| v & !mask).ok_or(PalError::OutOfMemory)
}

/// Returns the operating system virtual memory page size in bytes (cached).
pub fn page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(os::query_page_size)
}

/// Allocates `size` zero-initialized bytes aligned to at least `align` (power of two)
/// and at least [`CACHE_LINE_SIZE`] (64 bytes). Must be freed via [`free_aligned`].
pub fn alloc_aligned(size: usize, align: usize) -> PalResult<*mut u8> {
    if size == 0 || !align.is_power_of_two() {
        return Err(PalError::InvalidArgument);
    }

    let ps = page_size();
    let eff_align = align.max(HEADER_STRIDE);
    let map_len = if eff_align <= ps {
        align_up(eff_align.checked_add(size).ok_or(PalError::OutOfMemory)?, ps)?
    } else {
        let raw = size
            .checked_add(eff_align)
            .and_then(|v| v.checked_add(HEADER_STRIDE))
            .ok_or(PalError::OutOfMemory)?;
        align_up(raw, ps)?
    };

    let map_base = os::alloc_zeroed_pages(map_len)?;
    let base_addr = map_base as usize;
    let user_addr = if eff_align <= ps {
        base_addr + eff_align
    } else {
        align_up(base_addr + HEADER_STRIDE, eff_align)?
    };

    let header_ptr = (user_addr - HEADER_STRIDE) as *mut AllocHeader;
    debug_assert!((header_ptr as usize) >= base_addr && user_addr + size <= base_addr + map_len);
    debug_assert!(user_addr % align == 0 && user_addr % CACHE_LINE_SIZE == 0);

    unsafe {
        ptr::write(
            header_ptr,
            AllocHeader { magic: ALLOC_MAGIC, map_base, map_len, user_size: size, align: eff_align },
        );
    }
    Ok(user_addr as *mut u8)
}

/// Frees a block previously returned by [`alloc_aligned`]. Null pointers are a no-op.
///
/// # Safety
/// `ptr` must be null or a live pointer returned by [`alloc_aligned`].
pub unsafe fn free_aligned(ptr: *mut u8, size: usize) -> PalResult<()> {
    if ptr.is_null() {
        return Ok(());
    }
    if (ptr as usize) < HEADER_STRIDE || (ptr as usize) % HEADER_STRIDE != 0 {
        return Err(PalError::InvalidArgument);
    }
    let header_ptr = (ptr as usize - HEADER_STRIDE) as *mut AllocHeader;
    let header = unsafe { ptr::read(header_ptr) };
    if header.magic != ALLOC_MAGIC || (size != 0 && size != header.user_size) {
        return Err(PalError::InvalidArgument);
    }
    unsafe { (*header_ptr).magic = 0 };
    os::free_pages(header.map_base, header.map_len)
}

/// Reserves `size` bytes (rounded up to OS page granularity) of virtual address space (`PROT_NONE`).
pub fn reserve_pages(size: usize) -> PalResult<*mut u8> {
    if size == 0 {
        return Err(PalError::InvalidArgument);
    }
    os::reserve_pages(align_up(size, page_size())?)
}

/// Commits a reserved page range as readable and writable.
///
/// # Safety
/// `ptr` must be page-aligned inside a live virtual reservation of at least `size` bytes.
pub unsafe fn commit_pages(ptr: *mut u8, size: usize) -> PalResult<()> {
    if ptr.is_null() || size == 0 {
        return Err(PalError::InvalidArgument);
    }
    os::commit_pages(ptr, align_up(size, page_size())?)
}

/// Releases physical backing pages while preserving the virtual address reservation.
///
/// # Safety
/// `ptr` must be page-aligned inside a live reservation; no concurrent accesses may occur.
pub unsafe fn decommit_pages(ptr: *mut u8, size: usize) -> PalResult<()> {
    if ptr.is_null() || size == 0 {
        return Err(PalError::InvalidArgument);
    }
    os::decommit_pages(ptr, align_up(size, page_size())?)
}

/// Releases an entire virtual reservation created by [`reserve_pages`].
///
/// # Safety
/// `ptr` must have been returned by [`reserve_pages`] with matching `size`.
pub unsafe fn release_pages(ptr: *mut u8, size: usize) -> PalResult<()> {
    if ptr.is_null() {
        return Ok(());
    }
    if size == 0 {
        return Err(PalError::InvalidArgument);
    }
    os::free_pages(ptr, align_up(size, page_size())?)
}

/// Advises the OS kernel that `[ptr, ptr + size)` will be accessed soon (`MADV_WILLNEED`).
///
/// # Safety
/// `[ptr, ptr + size)` must refer to a valid mapped address range.
pub unsafe fn madvise_willneed(ptr: *mut u8, size: usize) -> PalResult<()> {
    if ptr.is_null() || size == 0 {
        return Err(PalError::InvalidArgument);
    }
    os::madvise_willneed(ptr, align_up(size, page_size())?)
}

/// Advises the OS kernel to back `[ptr, ptr + size)` with transparent hugepages (`MADV_HUGEPAGE`).
///
/// # Safety
/// `[ptr, ptr + size)` must refer to a valid mapped address range.
pub unsafe fn madvise_hugepages(ptr: *mut u8, size: usize) -> PalResult<()> {
    if ptr.is_null() || size == 0 {
        return Err(PalError::InvalidArgument);
    }
    os::madvise_hugepages(ptr, align_up(size, page_size())?)
}

#[cfg(unix)]
mod os {
    use std::ffi::c_void;
    use std::ptr;

    use crate::{PalError, PalResult};

    const PROT_NONE: i32 = 0;
    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const MAP_PRIVATE: i32 = 2;
    const MADV_WILLNEED: i32 = 3;
    const MAP_FAILED: *mut c_void = usize::MAX as *mut c_void;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const MAP_ANON: i32 = 0x20;
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    const MAP_ANON: i32 = 0x1000;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SC_PAGESIZE: i32 = 30;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const SC_PAGESIZE: i32 = 29;
    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    const SC_PAGESIZE: i32 = 47;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const MADV_DONTNEED: i32 = 4;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const MADV_HUGEPAGE: i32 = 14;
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    const MADV_FREE: i32 = 5;

    extern "C" {
        fn sysconf(name: i32) -> isize;
        fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn madvise(addr: *mut c_void, len: usize, advice: i32) -> i32;
    }

    pub fn query_page_size() -> usize {
        let v = unsafe { sysconf(SC_PAGESIZE) };
        if v > 0 && (v as usize).is_power_of_two() { v as usize } else { 4096 }
    }

    fn mmap_anon(len: usize, prot: i32) -> PalResult<*mut u8> {
        let p = unsafe { mmap(ptr::null_mut(), len, prot, MAP_PRIVATE | MAP_ANON, -1, 0) };
        if p == MAP_FAILED || p.is_null() { Err(PalError::last_os()) } else { Ok(p as *mut u8) }
    }

    pub fn alloc_zeroed_pages(len: usize) -> PalResult<*mut u8> { mmap_anon(len, PROT_READ | PROT_WRITE) }
    pub fn reserve_pages(len: usize) -> PalResult<*mut u8> { mmap_anon(len, PROT_NONE) }

    pub fn commit_pages(ptr: *mut u8, len: usize) -> PalResult<()> {
        if unsafe { mprotect(ptr as *mut c_void, len, PROT_READ | PROT_WRITE) } == 0 { Ok(()) } else { Err(PalError::last_os()) }
    }

    pub fn decommit_pages(ptr: *mut u8, len: usize) -> PalResult<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = unsafe { madvise(ptr as *mut c_void, len, MADV_DONTNEED) };
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
        let _ = unsafe { madvise(ptr as *mut c_void, len, MADV_FREE) };
        if unsafe { mprotect(ptr as *mut c_void, len, PROT_NONE) } == 0 { Ok(()) } else { Err(PalError::last_os()) }
    }

    pub fn free_pages(ptr: *mut u8, len: usize) -> PalResult<()> {
        if unsafe { munmap(ptr as *mut c_void, len) } == 0 { Ok(()) } else { Err(PalError::last_os()) }
    }

    pub fn madvise_willneed(ptr: *mut u8, len: usize) -> PalResult<()> {
        if unsafe { madvise(ptr as *mut c_void, len, MADV_WILLNEED) } == 0 { Ok(()) } else { Err(PalError::last_os()) }
    }

    pub fn madvise_hugepages(ptr: *mut u8, len: usize) -> PalResult<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if unsafe { madvise(ptr as *mut c_void, len, MADV_HUGEPAGE) } == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == 22 { Ok(()) } else { Err(PalError::Os(err)) }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (ptr, len);
            Ok(())
        }
    }
}

#[cfg(target_os = "windows")]
mod os {
    use std::ffi::c_void;
    use std::ptr;

    use crate::{PalError, PalResult};

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_DECOMMIT: u32 = 0x4000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READWRITE: u32 = 0x04;

    #[repr(C)]
    struct SystemInfo {
        oem_id: u32, page_size: u32, min_app: *mut c_void, max_app: *mut c_void,
        proc_mask: usize, num_procs: u32, proc_type: u32, alloc_gran: u32,
        proc_level: u16, proc_rev: u16,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemInfo(info: *mut SystemInfo);
        fn VirtualAlloc(addr: *mut c_void, size: usize, flags: u32, prot: u32) -> *mut c_void;
        fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
    }

    pub fn query_page_size() -> usize {
        let mut info = std::mem::MaybeUninit::<SystemInfo>::zeroed();
        unsafe { GetSystemInfo(info.as_mut_ptr()) };
        let ps = unsafe { info.assume_init().page_size as usize };
        if ps.is_power_of_two() && ps >= 4096 { ps } else { 4096 }
    }

    pub fn alloc_zeroed_pages(len: usize) -> PalResult<*mut u8> {
        let p = unsafe { VirtualAlloc(ptr::null_mut(), len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
        if p.is_null() { Err(PalError::last_os()) } else { Ok(p as *mut u8) }
    }

    pub fn reserve_pages(len: usize) -> PalResult<*mut u8> {
        let p = unsafe { VirtualAlloc(ptr::null_mut(), len, MEM_RESERVE, PAGE_NOACCESS) };
        if p.is_null() { Err(PalError::last_os()) } else { Ok(p as *mut u8) }
    }

    pub fn commit_pages(ptr: *mut u8, len: usize) -> PalResult<()> {
        let p = unsafe { VirtualAlloc(ptr as *mut c_void, len, MEM_COMMIT, PAGE_READWRITE) };
        if p.is_null() { Err(PalError::last_os()) } else { Ok(()) }
    }

    pub fn decommit_pages(ptr: *mut u8, len: usize) -> PalResult<()> {
        if unsafe { VirtualFree(ptr as *mut c_void, len, MEM_DECOMMIT) } != 0 { Ok(()) } else { Err(PalError::last_os()) }
    }

    pub fn free_pages(ptr: *mut u8, _len: usize) -> PalResult<()> {
        if unsafe { VirtualFree(ptr as *mut c_void, 0, MEM_RELEASE) } != 0 { Ok(()) } else { Err(PalError::last_os()) }
    }

    pub fn madvise_willneed(_ptr: *mut u8, _len: usize) -> PalResult<()> { Ok(()) }
    pub fn madvise_hugepages(_ptr: *mut u8, _len: usize) -> PalResult<()> { Ok(()) }
}

#[cfg(not(any(unix, target_os = "windows")))]
mod os {
    use std::alloc::{alloc_zeroed, dealloc, Layout};
    use crate::{PalError, PalResult};

    const WASM_PAGE: usize = 65536;
    pub fn query_page_size() -> usize { WASM_PAGE }

    pub fn alloc_zeroed_pages(len: usize) -> PalResult<*mut u8> {
        let layout = Layout::from_size_align(len, WASM_PAGE).map_err(|_| PalError::InvalidArgument)?;
        let p = unsafe { alloc_zeroed(layout) };
        if p.is_null() { Err(PalError::OutOfMemory) } else { Ok(p) }
    }

    pub fn reserve_pages(len: usize) -> PalResult<*mut u8> { alloc_zeroed_pages(len) }
    pub fn commit_pages(_ptr: *mut u8, _len: usize) -> PalResult<()> { Ok(()) }
    pub fn decommit_pages(_ptr: *mut u8, _len: usize) -> PalResult<()> { Ok(()) }

    pub fn free_pages(ptr: *mut u8, len: usize) -> PalResult<()> {
        let layout = Layout::from_size_align(len, WASM_PAGE).map_err(|_| PalError::InvalidArgument)?;
        unsafe { dealloc(ptr, layout) };
        Ok(())
    }

    pub fn madvise_willneed(_ptr: *mut u8, _len: usize) -> PalResult<()> { Ok(()) }
    pub fn madvise_hugepages(_ptr: *mut u8, _len: usize) -> PalResult<()> { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_write_read_free_64b_and_page_and_superpage_aligned() {
        let ps = page_size();
        assert!(ps >= 4096 && ps.is_power_of_two());

        for &align in &[64usize, 256, 4096, ps, HUGE_PAGE_SIZE] {
            let size = 4096 + 137;
            let ptr = alloc_aligned(size, align).expect("alloc_aligned must succeed");
            assert_eq!((ptr as usize) % align, 0, "pointer not aligned to {align}");
            assert_eq!((ptr as usize) % CACHE_LINE_SIZE, 0);

            unsafe {
                let slice = std::slice::from_raw_parts_mut(ptr, size);
                assert!(slice.iter().all(|&b| b == 0), "vmem must be zeroed");
                for (i, slot) in slice.iter_mut().enumerate() {
                    *slot = ((i * 31 + 7) & 0xFF) as u8;
                }
                for (i, &val) in slice.iter().enumerate() {
                    assert_eq!(val, ((i * 31 + 7) & 0xFF) as u8);
                }
                free_aligned(ptr, size).expect("free_aligned must succeed");
            }
        }
    }

    #[test]
    fn alloc_rejects_invalid_args() {
        assert_eq!(alloc_aligned(0, 64), Err(PalError::InvalidArgument));
        assert_eq!(alloc_aligned(128, 0), Err(PalError::InvalidArgument));
        assert_eq!(alloc_aligned(128, 48), Err(PalError::InvalidArgument));
        assert_eq!(unsafe { free_aligned(ptr::null_mut(), 0) }, Ok(()));
    }

    #[test]
    fn reserve_commit_madvise_decommit_release_lifecycle() {
        let ps = page_size();
        let bytes = ps * 4;
        let base = reserve_pages(bytes).expect("reserve_pages must succeed");
        assert_eq!((base as usize) % ps, 0);
        unsafe {
            commit_pages(base, bytes).expect("commit_pages");
            madvise_willneed(base, bytes).expect("madvise_willneed");
            madvise_hugepages(base, bytes).expect("madvise_hugepages");
            let buf = std::slice::from_raw_parts_mut(base, bytes);
            buf[0] = 0xA5;
            buf[bytes - 1] = 0x5A;
            assert_eq!((buf[0], buf[bytes - 1]), (0xA5, 0x5A));
            decommit_pages(base, bytes).expect("decommit_pages");
            commit_pages(base, bytes).expect("re-commit");
            buf[0] = 0xCC;
            assert_eq!(buf[0], 0xCC);
            release_pages(base, bytes).expect("release_pages");
        }
    }
}
