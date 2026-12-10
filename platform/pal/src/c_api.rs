//! C-ABI entry points exported into `libvuro_pal.a` for direct linking by
//! MLIR/LLVM-compiled VURO native binaries.

use std::ptr;

use crate::{clock, sync, vmem};

/// Allocates `size` zero-initialized bytes aligned to `align` (power of two, >= 64).
/// Returns null on invalid arguments or out-of-memory.
#[no_mangle]
pub unsafe extern "C" fn vuro_pal_alloc_aligned(size: usize, align: usize) -> *mut u8 {
    match vmem::alloc_aligned(size, align) {
        Ok(ptr) => ptr,
        Err(_) => ptr::null_mut(),
    }
}

/// Frees memory previously returned by [`vuro_pal_alloc_aligned`].
/// Null pointers are ignored safely.
#[no_mangle]
pub unsafe extern "C" fn vuro_pal_free_aligned(ptr: *mut u8, size: usize) {
    let _ = vmem::free_aligned(ptr, size);
}

/// Returns a monotonic timestamp in nanoseconds.
#[no_mangle]
pub extern "C" fn vuro_pal_now_ns() -> u64 {
    clock::now_ns()
}

/// Returns the number of online logical hardware threads.
#[no_mangle]
pub extern "C" fn vuro_pal_cpu_count() -> usize {
    sync::cpu_count()
}

/// Returns the OS virtual memory page size in bytes.
#[no_mangle]
pub extern "C" fn vuro_pal_page_size() -> usize {
    vmem::page_size()
}

/// Returns the raw hardware cycle/time counter (`RDTSC` / `CNTVCT_EL0` / `rdtime`).
#[no_mangle]
pub extern "C" fn vuro_pal_cpu_cycles() -> u64 {
    clock::cpu_cycles()
}

/// Fills `[buf, buf + len)` with OS CSPRNG bytes. Returns `0` on success, `-1` on error.
#[no_mangle]
pub unsafe extern "C" fn vuro_pal_fill_random(buf: *mut u8, len: usize) -> i32 {
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return -1;
    }
    let slice = std::slice::from_raw_parts_mut(buf, len);
    if clock::fill_random(slice).is_ok() {
        0
    } else {
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_exports_roundtrip() {
        assert!(vuro_pal_cpu_count() >= 1);
        assert!(vuro_pal_page_size() >= 4096);
        let t0 = vuro_pal_now_ns();
        let c0 = vuro_pal_cpu_cycles();
        assert!(t0 > 0);

        unsafe {
            let p = vuro_pal_alloc_aligned(1024, 64);
            assert!(!p.is_null());
            assert_eq!((p as usize) % 64, 0);
            ptr::write_bytes(p, 0xAB, 1024);
            assert_eq!(*p.add(1023), 0xAB);
            vuro_pal_free_aligned(p, 1024);

            // Invalid alignment returns null cleanly.
            assert!(vuro_pal_alloc_aligned(128, 3).is_null());

            let mut rnd = [0u8; 32];
            assert_eq!(vuro_pal_fill_random(rnd.as_mut_ptr(), rnd.len()), 0);
            assert!(rnd.iter().any(|&b| b != 0));
            assert_eq!(vuro_pal_fill_random(ptr::null_mut(), 16), -1);
        }

        assert!(vuro_pal_now_ns() >= t0);
        assert!(vuro_pal_cpu_cycles() >= c0);
    }
}
