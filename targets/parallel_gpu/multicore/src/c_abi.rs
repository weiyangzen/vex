//! C-ABI entry points exported in `libvuro_multicore.a` (`include/vuro_par.h`).
//!
//! Enables MLIR `scf.parallel` / `effect(pure)` compiled binaries and C/C++ hosts
//! to dispatch directly into VURO's persistent M:N lock-free work-stealing pool.

use std::ffi::c_void;
use std::sync::OnceLock;

use crate::pool::VuroPool;
use crate::pure_lower::DEFAULT_ADAPTIVE_THRESHOLD;

/// C callback signature for `vuro_par_for(len, chunk, body, ctx)`.
pub type VuroParForFn =
    Option<unsafe extern "C" fn(start: usize, end: usize, worker_id: usize, ctx: *mut c_void)>;

/// C map callback signature for `vuro_par_reduce_f64`.
pub type VuroParMapF64Fn =
    Option<unsafe extern "C" fn(start: usize, end: usize, worker_id: usize, ctx: *mut c_void) -> f64>;

/// C associative combine callback signature for `vuro_par_reduce_f64` (NULL defaults to `a + b`).
pub type VuroParCombineF64Fn =
    Option<unsafe extern "C" fn(a: f64, b: f64, ctx: *mut c_void) -> f64>;

static GLOBAL_POOL: OnceLock<VuroPool> = OnceLock::new();

#[inline]
fn global_pool() -> &'static VuroPool {
    GLOBAL_POOL.get_or_init(|| VuroPool::new(0))
}

/// Initializes the global persistent M:N work-stealing pool (`num_threads == 0` auto-detects).
/// Returns the active number of worker threads in the global pool.
#[no_mangle]
pub extern "C" fn vuro_par_init(num_threads: usize) -> usize {
    let pool = GLOBAL_POOL.get_or_init(|| VuroPool::new(num_threads));
    pool.num_threads()
}

/// Returns the active thread count of the global VURO work-stealing pool (auto-initializing if needed).
#[no_mangle]
pub extern "C" fn vuro_par_threads() -> usize {
    global_pool().num_threads()
}

/// Returns the default adaptive inline-vs-parallel threshold (4096 elements).
#[no_mangle]
pub extern "C" fn vuro_par_adaptive_threshold() -> usize {
    DEFAULT_ADAPTIVE_THRESHOLD
}

/// Dispatches an `effect(pure)` parallel loop over `[0, len)` using `libvuro_multicore.a`.
///
/// # Safety
/// `body` must be thread-safe for concurrent disjoint `[start, end)` slices and valid `ctx`.
#[no_mangle]
pub unsafe extern "C" fn vuro_par_for(
    len: usize,
    chunk: usize,
    body: VuroParForFn,
    ctx: *mut c_void,
) {
    let Some(func) = body else {
        return;
    };
    if len == 0 {
        return;
    }
    let ctx_addr = ctx as usize;
    global_pool().parallel_for_indexed(len, chunk, move |worker_id, start, end| {
        unsafe { func(start, end, worker_id, ctx_addr as *mut c_void) };
    });
}

/// Dispatches an `effect(pure)` parallel `f64` reduction over `[0, len)`.
/// If `combine_fn` is NULL, defaults to floating-point addition `a + b`.
///
/// # Safety
/// `map_fn` (and optional `combine_fn`) must be thread-safe with `ctx`.
#[no_mangle]
pub unsafe extern "C" fn vuro_par_reduce_f64(
    len: usize,
    chunk: usize,
    identity: f64,
    map_fn: VuroParMapF64Fn,
    combine_fn: VuroParCombineF64Fn,
    ctx: *mut c_void,
) -> f64 {
    let Some(map_c) = map_fn else {
        return identity;
    };
    if len == 0 {
        return identity;
    }
    let ctx_addr = ctx as usize;
    match combine_fn {
        Some(comb_c) => global_pool().parallel_reduce_f64_indexed(
            len,
            chunk,
            identity,
            move |worker_id, start, end| unsafe {
                map_c(start, end, worker_id, ctx_addr as *mut c_void)
            },
            move |a, b| unsafe { comb_c(a, b, ctx_addr as *mut c_void) },
        ),
        None => global_pool().parallel_reduce_f64_indexed(
            len,
            chunk,
            identity,
            move |worker_id, start, end| unsafe {
                map_c(start, end, worker_id, ctx_addr as *mut c_void)
            },
            |a, b| a + b,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn scale_body(start: usize, end: usize, _wid: usize, ctx: *mut c_void) {
        let out = ctx as *mut f64;
        for i in start..end {
            *out.add(i) = (i as f64) * 2.5;
        }
    }

    unsafe extern "C" fn sum_map(start: usize, end: usize, _wid: usize, ctx: *mut c_void) -> f64 {
        let arr = ctx as *const f64;
        let mut s = 0.0f64;
        for i in start..end {
            s += *arr.add(i);
        }
        s
    }

    #[test]
    fn c_abi_par_for_and_reduce_roundtrip() {
        let threads = vuro_par_init(0);
        assert!(threads >= 1);
        assert_eq!(vuro_par_threads(), threads);
        assert_eq!(vuro_par_adaptive_threshold(), 4096);

        let n = 16_384usize;
        let mut buf = vec![0.0f64; n];
        unsafe {
            vuro_par_for(n, 512, Some(scale_body), buf.as_mut_ptr().cast());
            let total = vuro_par_reduce_f64(n, 512, 0.0, Some(sum_map), None, buf.as_ptr() as *mut c_void);
            let expected = 2.5 * (n as f64) * ((n - 1) as f64) * 0.5;
            assert!((total - expected).abs() / expected < 1e-12);
        }
    }
}
