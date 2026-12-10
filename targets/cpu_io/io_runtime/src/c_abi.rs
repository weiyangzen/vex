//! C-ABI exports (`libvuro_io_runtime.a` + `include/vuro_io.h`) for direct linking
//! by MLIR/LLVM-compiled VURO `effect(io)` / `effect(async)` native executables.

use std::ptr;

use vuro_pal::io_poll::RawFdHandle;

use crate::ring::{IoReactor, PalBackend, ReactorConfig};

pub type VuroIoReactor = IoReactor<PalBackend>;

#[no_mangle]
pub extern "C" fn vuro_io_reactor_create(entries: u32, buf_count: u32, buf_size: u32) -> *mut VuroIoReactor {
    let cfg = ReactorConfig {
        ring_entries: if entries == 0 { 64 } else { entries },
        buffer_count: if buf_count == 0 { 32 } else { buf_count as usize },
        buffer_size: if buf_size == 0 { 4096 } else { buf_size as usize },
        poison_on_release: false,
    };
    IoReactor::new(cfg).map_or(ptr::null_mut(), |r| Box::into_raw(Box::new(r)))
}

#[no_mangle]
pub unsafe extern "C" fn vuro_io_reactor_tick(reactor: *mut VuroIoReactor, min_complete: u32, budget_ns: u64) -> i32 {
    let Some(r) = reactor.as_mut() else { return -22; };
    let mut dispatched = 0i32;
    match r.tick(min_complete, budget_ns, &mut |_ev| { dispatched = dispatched.saturating_add(1); }) {
        Ok(_) => dispatched,
        Err(err) => err.to_neg_code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_io_reactor_destroy(reactor: *mut VuroIoReactor) {
    if !reactor.is_null() { drop(Box::from_raw(reactor)); }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_io_reactor_acquire_buf(
    reactor: *mut VuroIoReactor, out_ptr: *mut *mut u8, out_len: *mut u32,
) -> i32 {
    let Some(r) = reactor.as_mut() else { return -1; };
    let Ok(lease) = r.acquire_buffer() else { return -1; };
    let Ok(raw_ptr) = r.slab().raw_ptr(lease) else {
        let _ = r.release_buffer(lease);
        return -1;
    };
    if !out_ptr.is_null() { *out_ptr = raw_ptr; }
    if !out_len.is_null() { *out_len = r.slab().slot_size() as u32; }
    lease.index as i32
}

#[no_mangle]
pub unsafe extern "C" fn vuro_io_reactor_release_buf(reactor: *mut VuroIoReactor, buf_id: u16) -> i32 {
    reactor.as_mut().map_or(-1, |r| if r.slab_mut().release_by_index(buf_id).is_ok() { 0 } else { -1 })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_io_reactor_submit_nop(reactor: *mut VuroIoReactor, user_tag: u64) -> i32 {
    let Some(r) = reactor.as_mut() else { return -22; };
    r.submit_nop(user_tag).map_or_else(|e| e.to_neg_code(), |_| 0)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_io_reactor_submit_read(
    reactor: *mut VuroIoReactor, fd: i32, buf_id: u16, len: u32, offset: u64, user_tag: u64,
) -> i32 {
    let Some(r) = reactor.as_mut() else { return -22; };
    let Ok(lease) = r.slab().lease_for_index(buf_id) else { return -9; };
    r.submit_read(fd as RawFdHandle, lease, len, offset, user_tag).map_or_else(|e| e.to_neg_code(), |_| 0)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_io_reactor_submit_write(
    reactor: *mut VuroIoReactor, fd: i32, buf_id: u16, len: u32, offset: u64, user_tag: u64,
) -> i32 {
    let Some(r) = reactor.as_mut() else { return -22; };
    let Ok(lease) = r.slab().lease_for_index(buf_id) else { return -9; };
    r.submit_write(fd as RawFdHandle, lease, len, offset, user_tag).map_or_else(|e| e.to_neg_code(), |_| 0)
}

#[no_mangle] pub unsafe extern "C" fn vuro_io_reactor_backend_kind(r: *const VuroIoReactor) -> u32 { r.as_ref().map_or(0, |x| x.backend_kind() as u32) }
#[no_mangle] pub unsafe extern "C" fn vuro_io_reactor_in_flight(r: *const VuroIoReactor) -> u32 { r.as_ref().map_or(0, |x| x.in_flight() as u32) }
#[no_mangle] pub unsafe extern "C" fn vuro_io_reactor_completed_total(r: *const VuroIoReactor) -> u64 { r.as_ref().map_or(0, IoReactor::total_completed) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_reactor_lifecycle_buffers_and_ticks() {
        unsafe {
            let r = vuro_io_reactor_create(64, 16, 4096);
            assert!(!r.is_null());
            #[cfg(target_os = "linux")] assert_eq!(vuro_io_reactor_backend_kind(r), 1);
            #[cfg(any(target_os = "macos", target_os = "ios"))] assert_eq!(vuro_io_reactor_backend_kind(r), 2);

            let (mut buf_ptr, mut buf_len) = (ptr::null_mut(), 0u32);
            let buf_id = vuro_io_reactor_acquire_buf(r, &mut buf_ptr, &mut buf_len);
            assert!(buf_id >= 0 && !buf_ptr.is_null() && (buf_ptr as usize) % 64 == 0 && buf_len == 4096);

            for i in 0..8u64 { assert_eq!(vuro_io_reactor_submit_nop(r, 100 + i), 0); }
            assert_eq!(vuro_io_reactor_in_flight(r), 8);
            let mut done = 0i32;
            while done < 8 {
                let n = vuro_io_reactor_tick(r, (8 - done) as u32, 0);
                assert!(n > 0);
                done += n;
            }
            assert_eq!((vuro_io_reactor_in_flight(r), vuro_io_reactor_completed_total(r)), (0, 8));
            assert_eq!(vuro_io_reactor_release_buf(r, buf_id as u16), 0);
            assert_eq!(vuro_io_reactor_release_buf(r, buf_id as u16), -1);
            vuro_io_reactor_destroy(r);
            vuro_io_reactor_destroy(ptr::null_mut());
            assert_eq!(vuro_io_reactor_tick(ptr::null_mut(), 0, 0), -22);
        }
    }
}
