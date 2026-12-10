//! Cross-OS completion-oriented I/O ring (`CompletionRing`, `IoOp`, `IoCompletion`).
//!
//! - Linux: native `io_uring` via `c_shim/pal_uring.c` linked with `-luring`
//! - macOS/iOS/BSD: native `kqueue` (`EVFILT_USER` NOPs, `EVFILT_READ` polling, `pread`/`pwrite`)
//! - Windows: native Win32 IOCP (`CreateIoCompletionPort`, `GetQueuedCompletionStatusEx`)
//! - WASI / other targets: fallback ring

use crate::{PalError, PalResult};

/// Identifies which OS kernel completion backend powers a [`CompletionRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoBackend {
    IoUring,
    Kqueue,
    Iocp,
    WasiFallback,
}

/// Platform-neutral file/socket descriptor (`i32` fd on Unix, `HANDLE` on Windows).
pub type RawFdHandle = isize;

/// Single I/O operation submitted into a [`CompletionRing`].
#[derive(Debug, Clone, Copy)]
pub enum IoOp {
    Nop { user_data: u64 },
    Read { fd: RawFdHandle, buf: *mut u8, len: u32, offset: u64, user_data: u64 },
    Write { fd: RawFdHandle, buf: *const u8, len: u32, offset: u64, user_data: u64 },
    PollReadable { fd: RawFdHandle, user_data: u64 },
}

/// Completed I/O event reaped from a [`CompletionRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoCompletion {
    pub user_data: u64,
    pub result: i32,
    pub flags: u32,
}

/// Cross-OS completion-oriented I/O queue.
pub struct CompletionRing {
    inner: backend::InnerRing,
    capacity: u32,
}

impl CompletionRing {
    /// Creates a new completion ring with at least `entries` slots.
    pub fn new(entries: u32) -> PalResult<Self> {
        if entries == 0 {
            return Err(PalError::InvalidArgument);
        }
        Ok(Self { inner: backend::InnerRing::new(entries)?, capacity: entries })
    }

    #[inline]
    pub fn backend(&self) -> IoBackend { backend::BACKEND_KIND }

    #[inline]
    pub fn capacity(&self) -> u32 { self.capacity }

    pub fn enqueue_nop(&mut self, user_data: u64) -> PalResult<()> {
        unsafe { self.submit_op(IoOp::Nop { user_data }) }
    }

    pub fn enqueue_poll_readable(&mut self, fd: RawFdHandle, user_data: u64) -> PalResult<()> {
        unsafe { self.submit_op(IoOp::PollReadable { fd, user_data }) }
    }

    /// Enqueues an [`IoOp`]. Caller must keep Read/Write buffers valid until completion is reaped.
    pub unsafe fn submit_op(&mut self, op: IoOp) -> PalResult<()> { self.inner.submit_op(op) }

    /// Submits queued ops, waits for at least `min_complete` completions, and drains into `out`.
    pub fn submit_and_wait(&mut self, min_complete: u32, out: &mut [IoCompletion]) -> PalResult<usize> {
        self.inner.submit_and_wait(min_complete, out)
    }

    /// Drains ready completions without blocking.
    pub fn poll_completions(&mut self, out: &mut [IoCompletion]) -> PalResult<usize> {
        self.inner.poll_completions(out)
    }
}

#[cfg(target_os = "linux")]
mod backend {
    use std::ffi::c_void;
    use std::ptr;

    use super::{IoBackend, IoCompletion, IoOp};
    use crate::{PalError, PalResult};

    pub const BACKEND_KIND: IoBackend = IoBackend::IoUring;
    const POLLIN: u32 = 0x0001;

    #[repr(C)]
    struct PalUringOpaque { _private: [u8; 0] }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct PalUringCqe { user_data: u64, res: i32, flags: u32 }

    extern "C" {
        fn pal_uring_init(out: *mut *mut PalUringOpaque, entries: u32) -> i32;
        fn pal_uring_destroy(u: *mut PalUringOpaque);
        fn pal_uring_prep_nop(u: *mut PalUringOpaque, user_data: u64) -> i32;
        fn pal_uring_prep_read(u: *mut PalUringOpaque, fd: i32, buf: *mut c_void, len: u32, off: u64, ud: u64) -> i32;
        fn pal_uring_prep_write(u: *mut PalUringOpaque, fd: i32, buf: *const c_void, len: u32, off: u64, ud: u64) -> i32;
        fn pal_uring_prep_poll_add(u: *mut PalUringOpaque, fd: i32, mask: u32, ud: u64) -> i32;
        fn pal_uring_submit_and_wait(u: *mut PalUringOpaque, wait_nr: u32, out: *mut PalUringCqe, max_out: u32) -> i32;
        fn pal_uring_poll_cqes(u: *mut PalUringOpaque, out: *mut PalUringCqe, max_out: u32) -> i32;
    }

    pub struct InnerRing { raw: *mut PalUringOpaque }
    unsafe impl Send for InnerRing {}

    impl InnerRing {
        pub fn new(entries: u32) -> PalResult<Self> {
            let mut raw = ptr::null_mut();
            let rc = unsafe { pal_uring_init(&mut raw, entries) };
            if rc < 0 || raw.is_null() { Err(PalError::from_neg_errno(rc)) } else { Ok(Self { raw }) }
        }

        pub unsafe fn submit_op(&mut self, op: IoOp) -> PalResult<()> {
            let rc = match op {
                IoOp::Nop { user_data } => pal_uring_prep_nop(self.raw, user_data),
                IoOp::Read { fd, buf, len, offset, user_data } => {
                    pal_uring_prep_read(self.raw, fd as i32, buf as *mut c_void, len, offset, user_data)
                }
                IoOp::Write { fd, buf, len, offset, user_data } => {
                    pal_uring_prep_write(self.raw, fd as i32, buf as *const c_void, len, offset, user_data)
                }
                IoOp::PollReadable { fd, user_data } => pal_uring_prep_poll_add(self.raw, fd as i32, POLLIN, user_data),
            };
            if rc < 0 { Err(PalError::from_neg_errno(rc)) } else { Ok(()) }
        }

        fn copy_out(tmp: &[PalUringCqe], n: usize, out: &mut [IoCompletion]) -> usize {
            for i in 0..n {
                out[i] = IoCompletion { user_data: tmp[i].user_data, result: tmp[i].res, flags: tmp[i].flags };
            }
            n
        }

        pub fn submit_and_wait(&mut self, min_complete: u32, out: &mut [IoCompletion]) -> PalResult<usize> {
            let cap = out.len().min(u32::MAX as usize);
            let mut tmp = vec![PalUringCqe::default(); cap];
            let dst = if cap == 0 { ptr::null_mut() } else { tmp.as_mut_ptr() };
            let rc = unsafe { pal_uring_submit_and_wait(self.raw, min_complete, dst, cap as u32) };
            if rc < 0 { Err(PalError::from_neg_errno(rc)) } else { Ok(Self::copy_out(&tmp, rc as usize, out)) }
        }

        pub fn poll_completions(&mut self, out: &mut [IoCompletion]) -> PalResult<usize> {
            let cap = out.len().min(u32::MAX as usize);
            if cap == 0 { return Ok(0); }
            let mut tmp = vec![PalUringCqe::default(); cap];
            let rc = unsafe { pal_uring_poll_cqes(self.raw, tmp.as_mut_ptr(), cap as u32) };
            if rc < 0 { Err(PalError::from_neg_errno(rc)) } else { Ok(Self::copy_out(&tmp, rc as usize, out)) }
        }
    }

    impl Drop for InnerRing {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                unsafe { pal_uring_destroy(self.raw) };
                self.raw = ptr::null_mut();
            }
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
mod backend {
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::ptr;

    use super::{IoBackend, IoCompletion, IoOp};
    use crate::{PalError, PalResult};

    pub const BACKEND_KIND: IoBackend = IoBackend::Kqueue;

    const EVFILT_READ: i16 = -1;
    const EVFILT_USER: i16 = -10;
    const EV_ADD: u16 = 0x0001;
    const EV_ONESHOT: u16 = 0x0010;
    const EV_ERROR: u16 = 0x4000;
    const NOTE_TRIGGER: u32 = 0x0100_0000;
    const EINTR: i32 = 4;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Kevent { ident: usize, filter: i16, flags: u16, fflags: u32, data: isize, udata: *mut c_void }

    #[repr(C)]
    struct Timespec { tv_sec: i64, tv_nsec: i64 }

    extern "C" {
        fn kqueue() -> i32;
        fn kevent(kq: i32, ch: *const Kevent, nch: i32, ev: *mut Kevent, nev: i32, ts: *const Timespec) -> i32;
        fn pread(fd: i32, buf: *mut c_void, count: usize, offset: i64) -> isize;
        fn pwrite(fd: i32, buf: *const c_void, count: usize, offset: i64) -> isize;
        fn close(fd: i32) -> i32;
    }

    enum PendingRw {
        Read { fd: i32, buf: *mut u8, len: u32, offset: u64, user_data: u64 },
        Write { fd: i32, buf: *const u8, len: u32, offset: u64, user_data: u64 },
    }

    pub struct InnerRing {
        kq: i32,
        capacity: usize,
        next_ident: usize,
        changelist: Vec<Kevent>,
        pending_rw: Vec<PendingRw>,
        in_flight_kq: usize,
        ready: VecDeque<IoCompletion>,
    }
    unsafe impl Send for InnerRing {}

    impl InnerRing {
        pub fn new(entries: u32) -> PalResult<Self> {
            let kq = unsafe { kqueue() };
            if kq < 0 { return Err(PalError::last_os()); }
            let cap = entries as usize;
            Ok(Self {
                kq, capacity: cap, next_ident: 1,
                changelist: Vec::with_capacity(cap.min(256)),
                pending_rw: Vec::with_capacity(cap.min(256)),
                in_flight_kq: 0,
                ready: VecDeque::with_capacity(cap.min(256)),
            })
        }

        pub unsafe fn submit_op(&mut self, op: IoOp) -> PalResult<()> {
            if self.changelist.len() + self.pending_rw.len() >= self.capacity {
                return Err(PalError::QueueFull);
            }
            match op {
                IoOp::Nop { user_data } => {
                    let ident = self.next_ident;
                    self.next_ident = self.next_ident.wrapping_add(1).max(1);
                    self.changelist.push(Kevent {
                        ident, filter: EVFILT_USER, flags: EV_ADD | EV_ONESHOT,
                        fflags: NOTE_TRIGGER, data: 0, udata: user_data as usize as *mut c_void,
                    });
                }
                IoOp::PollReadable { fd, user_data } => {
                    self.changelist.push(Kevent {
                        ident: fd as usize, filter: EVFILT_READ, flags: EV_ADD | EV_ONESHOT,
                        fflags: 0, data: 0, udata: user_data as usize as *mut c_void,
                    });
                }
                IoOp::Read { fd, buf, len, offset, user_data } => {
                    self.pending_rw.push(PendingRw::Read { fd: fd as i32, buf, len, offset, user_data });
                }
                IoOp::Write { fd, buf, len, offset, user_data } => {
                    self.pending_rw.push(PendingRw::Write { fd: fd as i32, buf, len, offset, user_data });
                }
            }
            Ok(())
        }

        fn flush_rw(&mut self) {
            for op in self.pending_rw.drain(..) {
                let (user_data, r) = match op {
                    PendingRw::Read { fd, buf, len, offset, user_data } => {
                        (user_data, unsafe { pread(fd, buf as *mut c_void, len as usize, offset as i64) })
                    }
                    PendingRw::Write { fd, buf, len, offset, user_data } => {
                        (user_data, unsafe { pwrite(fd, buf as *const c_void, len as usize, offset as i64) })
                    }
                };
                let result = if r >= 0 {
                    r.min(i32::MAX as isize) as i32
                } else {
                    -std::io::Error::last_os_error().raw_os_error().unwrap_or(5)
                };
                self.ready.push_back(IoCompletion { user_data, result, flags: 0 });
            }
        }

        fn poll_kqueue(&mut self, blocking: bool, max_events: usize) -> PalResult<usize> {
            let nch = self.changelist.len();
            self.in_flight_kq += nch;
            let want = max_events.max(nch).clamp(1, 256);
            let mut events = vec![Kevent { ident: 0, filter: 0, flags: 0, fflags: 0, data: 0, udata: ptr::null_mut() }; want];
            let zero_ts = Timespec { tv_sec: 0, tv_nsec: 0 };
            let ts_ptr = if blocking { ptr::null() } else { &zero_ts as *const Timespec };

            let got = loop {
                let ch_ptr = if self.changelist.is_empty() { ptr::null() } else { self.changelist.as_ptr() };
                let n = unsafe { kevent(self.kq, ch_ptr, self.changelist.len() as i32, events.as_mut_ptr(), want as i32, ts_ptr) };
                if n >= 0 {
                    self.changelist.clear();
                    break n as usize;
                }
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err != EINTR {
                    self.in_flight_kq = self.in_flight_kq.saturating_sub(nch);
                    return Err(PalError::Os(err));
                }
            };

            self.in_flight_kq = self.in_flight_kq.saturating_sub(got);
            for ev in &events[..got] {
                let result = if (ev.flags & EV_ERROR) != 0 {
                    -(ev.data as i32)
                } else if ev.filter == EVFILT_USER {
                    0
                } else {
                    ev.data.clamp(0, i32::MAX as isize) as i32
                };
                self.ready.push_back(IoCompletion { user_data: ev.udata as usize as u64, result, flags: ev.flags as u32 });
            }
            Ok(got)
        }

        fn drain_ready(&mut self, out: &mut [IoCompletion]) -> usize {
            let mut n = 0;
            while n < out.len() {
                match self.ready.pop_front() {
                    Some(c) => { out[n] = c; n += 1; }
                    None => break,
                }
            }
            n
        }

        pub fn submit_and_wait(&mut self, min_complete: u32, out: &mut [IoCompletion]) -> PalResult<usize> {
            self.flush_rw();
            let target = min_complete as usize;
            if !self.changelist.is_empty() {
                self.poll_kqueue(self.ready.len() < target, out.len().max(target))?;
            }
            while self.ready.len() < target && self.in_flight_kq > 0 {
                self.poll_kqueue(true, out.len().max(target - self.ready.len()))?;
            }
            Ok(self.drain_ready(out))
        }

        pub fn poll_completions(&mut self, out: &mut [IoCompletion]) -> PalResult<usize> {
            self.flush_rw();
            if !self.changelist.is_empty() || self.in_flight_kq > 0 {
                self.poll_kqueue(false, out.len().max(1))?;
            }
            Ok(self.drain_ready(out))
        }
    }

    impl Drop for InnerRing {
        fn drop(&mut self) {
            if self.kq >= 0 {
                unsafe { close(self.kq) };
                self.kq = -1;
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod backend {
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::ptr;

    use super::{IoBackend, IoCompletion, IoOp};
    use crate::{PalError, PalResult};

    pub const BACKEND_KIND: IoBackend = IoBackend::Iocp;
    const INVALID_HANDLE_VALUE: isize = -1;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const WAIT_TIMEOUT: i32 = 258;

    #[repr(C)]
    struct Overlapped { internal: usize, internal_high: usize, offset: u32, offset_high: u32, h_event: isize }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct OverlappedEntry { key: usize, ov: *mut Overlapped, internal: usize, bytes: u32 }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateIoCompletionPort(fh: isize, port: isize, key: usize, threads: u32) -> isize;
        fn PostQueuedCompletionStatus(port: isize, bytes: u32, key: usize, ov: *mut Overlapped) -> i32;
        fn GetQueuedCompletionStatusEx(port: isize, ent: *mut OverlappedEntry, cnt: u32, rem: *mut u32, ms: u32, alert: i32) -> i32;
        fn ReadFile(fh: isize, buf: *mut c_void, len: u32, got: *mut u32, ov: *mut Overlapped) -> i32;
        fn WriteFile(fh: isize, buf: *const c_void, len: u32, got: *mut u32, ov: *mut Overlapped) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }

    pub struct InnerRing { iocp: isize, queued: Vec<IoOp>, ready: VecDeque<IoCompletion>, in_flight: usize, capacity: usize }
    unsafe impl Send for InnerRing {}

    impl InnerRing {
        pub fn new(entries: u32) -> PalResult<Self> {
            let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 0) };
            if port == 0 { return Err(PalError::last_os()); }
            Ok(Self { iocp: port, queued: Vec::new(), ready: VecDeque::new(), in_flight: 0, capacity: entries as usize })
        }

        pub unsafe fn submit_op(&mut self, op: IoOp) -> PalResult<()> {
            if self.queued.len() >= self.capacity { return Err(PalError::QueueFull); }
            self.queued.push(op);
            Ok(())
        }

        fn flush_queued(&mut self) -> PalResult<()> {
            for op in self.queued.drain(..) {
                match op {
                    IoOp::Nop { user_data } => {
                        if unsafe { PostQueuedCompletionStatus(self.iocp, 0, user_data as usize, ptr::null_mut()) } == 0 {
                            return Err(PalError::last_os());
                        }
                        self.in_flight += 1;
                    }
                    IoOp::Read { fd, buf, len, offset, user_data } => {
                        let mut ov = Overlapped { internal: 0, internal_high: 0, offset: offset as u32, offset_high: (offset >> 32) as u32, h_event: 0 };
                        let mut n = 0u32;
                        let ok = unsafe { ReadFile(fd, buf as *mut c_void, len, &mut n, &mut ov) };
                        let result = if ok != 0 { n as i32 } else { -std::io::Error::last_os_error().raw_os_error().unwrap_or(5) };
                        self.ready.push_back(IoCompletion { user_data, result, flags: 0 });
                    }
                    IoOp::Write { fd, buf, len, offset, user_data } => {
                        let mut ov = Overlapped { internal: 0, internal_high: 0, offset: offset as u32, offset_high: (offset >> 32) as u32, h_event: 0 };
                        let mut n = 0u32;
                        let ok = unsafe { WriteFile(fd, buf as *const c_void, len, &mut n, &mut ov) };
                        let result = if ok != 0 { n as i32 } else { -std::io::Error::last_os_error().raw_os_error().unwrap_or(5) };
                        self.ready.push_back(IoCompletion { user_data, result, flags: 0 });
                    }
                    IoOp::PollReadable { user_data, .. } => {
                        self.ready.push_back(IoCompletion { user_data, result: 0, flags: 0 });
                    }
                }
            }
            Ok(())
        }

        fn drain_iocp(&mut self, timeout_ms: u32, want: usize) -> PalResult<()> {
            if self.in_flight == 0 { return Ok(()); }
            let batch = want.clamp(1, 64);
            let mut entries = vec![OverlappedEntry { key: 0, ov: ptr::null_mut(), internal: 0, bytes: 0 }; batch];
            let mut removed = 0u32;
            if unsafe { GetQueuedCompletionStatusEx(self.iocp, entries.as_mut_ptr(), batch as u32, &mut removed, timeout_ms, 0) } == 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                return if err == WAIT_TIMEOUT { Ok(()) } else { Err(PalError::Os(err)) };
            }
            let n = removed as usize;
            self.in_flight = self.in_flight.saturating_sub(n);
            for e in &entries[..n] {
                self.ready.push_back(IoCompletion { user_data: e.key as u64, result: e.bytes as i32, flags: 0 });
            }
            Ok(())
        }

        fn take_ready(&mut self, out: &mut [IoCompletion]) -> usize {
            let mut n = 0;
            while n < out.len() {
                match self.ready.pop_front() {
                    Some(c) => { out[n] = c; n += 1; }
                    None => break,
                }
            }
            n
        }

        pub fn submit_and_wait(&mut self, min_complete: u32, out: &mut [IoCompletion]) -> PalResult<usize> {
            self.flush_queued()?;
            let target = min_complete as usize;
            while self.ready.len() < target && self.in_flight > 0 {
                self.drain_iocp(INFINITE, out.len().max(target - self.ready.len()))?;
            }
            if self.in_flight > 0 {
                self.drain_iocp(0, out.len().max(1))?;
            }
            Ok(self.take_ready(out))
        }

        pub fn poll_completions(&mut self, out: &mut [IoCompletion]) -> PalResult<usize> {
            self.flush_queued()?;
            self.drain_iocp(0, out.len().max(1))?;
            Ok(self.take_ready(out))
        }
    }

    impl Drop for InnerRing {
        fn drop(&mut self) {
            if self.iocp != 0 {
                unsafe { CloseHandle(self.iocp) };
                self.iocp = 0;
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "windows")))]
mod backend {
    use std::collections::VecDeque;
    use super::{IoBackend, IoCompletion, IoOp};
    use crate::{PalError, PalResult};

    pub const BACKEND_KIND: IoBackend = IoBackend::WasiFallback;
    pub struct InnerRing { capacity: usize, queued: Vec<IoOp>, ready: VecDeque<IoCompletion> }
    unsafe impl Send for InnerRing {}

    impl InnerRing {
        pub fn new(entries: u32) -> PalResult<Self> {
            Ok(Self { capacity: entries as usize, queued: Vec::new(), ready: VecDeque::new() })
        }

        pub unsafe fn submit_op(&mut self, op: IoOp) -> PalResult<()> {
            if self.queued.len() >= self.capacity { return Err(PalError::QueueFull); }
            self.queued.push(op);
            Ok(())
        }

        pub fn submit_and_wait(&mut self, _min_complete: u32, out: &mut [IoCompletion]) -> PalResult<usize> {
            for op in self.queued.drain(..) {
                let c = match op {
                    IoOp::Nop { user_data } => IoCompletion { user_data, result: 0, flags: 0 },
                    IoOp::Read { user_data, .. } | IoOp::Write { user_data, .. } | IoOp::PollReadable { user_data, .. } => {
                        IoCompletion { user_data, result: -38, flags: 0 }
                    }
                };
                self.ready.push_back(c);
            }
            let mut n = 0;
            while n < out.len() {
                match self.ready.pop_front() {
                    Some(c) => { out[n] = c; n += 1; }
                    None => break,
                }
            }
            Ok(n)
        }

        pub fn poll_completions(&mut self, out: &mut [IoCompletion]) -> PalResult<usize> { self.submit_and_wait(0, out) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_ring_selects_native_backend_and_batches_nops() {
        let mut ring = CompletionRing::new(64).expect("CompletionRing::new");
        #[cfg(target_os = "linux")]
        assert_eq!(ring.backend(), IoBackend::IoUring);
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        assert_eq!(ring.backend(), IoBackend::Kqueue);

        const BATCH: usize = 16;
        for i in 0..BATCH {
            ring.enqueue_nop(0xBEEF_0000 + i as u64).expect("enqueue_nop");
        }
        let mut cqes = [IoCompletion::default(); BATCH];
        let mut got = 0usize;
        while got < BATCH {
            let n = ring.submit_and_wait((BATCH - got) as u32, &mut cqes[got..]).expect("submit_and_wait");
            assert!(n > 0);
            got += n;
        }
        let mut tags: Vec<u64> = cqes.iter().map(|c| c.user_data).collect();
        tags.sort_unstable();
        for (i, &tag) in tags.iter().enumerate() {
            assert_eq!(tag, 0xBEEF_0000 + i as u64);
        }
        assert!(cqes.iter().all(|c| c.result == 0));
    }

    #[cfg(unix)]
    #[test]
    fn completion_ring_file_write_and_read_roundtrip() {
        use std::fs::OpenOptions;
        use std::os::unix::io::AsRawFd;

        let path = std::env::temp_dir().join(format!("vuro_pal_io_{}_{}.bin", std::process::id(), crate::clock::now_ns()));
        let file = OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&path).expect("open");
        let fd = file.as_raw_fd() as RawFdHandle;
        let mut ring = CompletionRing::new(32).expect("ring");
        let payload = b"VURO-PAL-NATIVE-IO-ROUNDTRIP-PAYLOAD-2026!";
        let offset = 128u64;

        unsafe {
            ring.submit_op(IoOp::Write { fd, buf: payload.as_ptr(), len: payload.len() as u32, offset, user_data: 101 })
                .expect("submit write");
        }
        let mut cqes = [IoCompletion::default(); 4];
        assert_eq!(ring.submit_and_wait(1, &mut cqes).expect("wait write"), 1);
        assert_eq!((cqes[0].user_data, cqes[0].result), (101, payload.len() as i32));

        let mut read_buf = vec![0u8; payload.len()];
        unsafe {
            ring.submit_op(IoOp::Read { fd, buf: read_buf.as_mut_ptr(), len: read_buf.len() as u32, offset, user_data: 202 })
                .expect("submit read");
        }
        assert_eq!(ring.submit_and_wait(1, &mut cqes).expect("wait read"), 1);
        assert_eq!((cqes[0].user_data, cqes[0].result), (202, payload.len() as i32));
        assert_eq!(&read_buf, payload);

        drop(file);
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn completion_ring_poll_readable_on_pipe() {
        extern "C" {
            fn pipe(fds: *mut i32) -> i32;
            fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
            fn read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
            fn close(fd: i32) -> i32;
        }
        let mut fds = [-1i32; 2];
        assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
        let (rfd, wfd) = (fds[0], fds[1]);

        let mut ring = CompletionRing::new(16).expect("ring");
        ring.enqueue_poll_readable(rfd as RawFdHandle, 777).expect("enqueue_poll_readable");
        assert_eq!(unsafe { write(wfd, b"ping".as_ptr() as *const std::ffi::c_void, 4) }, 4);

        let mut cqes = [IoCompletion::default(); 4];
        assert_eq!(ring.submit_and_wait(1, &mut cqes).expect("wait poll"), 1);
        assert_eq!(cqes[0].user_data, 777);
        assert!(cqes[0].result >= 0, "poll error: {}", cqes[0].result);

        let mut recv = [0u8; 4];
        assert_eq!(unsafe { read(rfd, recv.as_mut_ptr() as *mut std::ffi::c_void, 4) }, 4);
        assert_eq!(&recv, b"ping");
        unsafe { close(rfd); close(wfd); }
    }
}
