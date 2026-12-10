//! POSIX shared-memory backing (`MAP_SHARED | MAP_ANON` across `fork()` and file-backed `mmap`)
//! implemented directly via `libc`-free raw `extern "C"` FFI declarations.

use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use std::sync::OnceLock;

use vuro_runtime_mem::{align_up, CACHE_LINE_ALIGN};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShmError {
    InvalidLength,
    AlignmentOverflow,
    OutOfBounds { offset: usize, len: usize, capacity: usize },
    UnalignedAccess { offset: usize, required_align: usize },
    OsError { syscall: &'static str, errno: i32 },
    ChildSignaled { signal: i32 },
    ChildAbnormalWait { raw_status: i32 },
}

impl std::fmt::Display for ShmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidLength => write!(f, "shared-memory mapping length must be > 0"),
            Self::AlignmentOverflow => write!(f, "shared-memory alignment overflowed"),
            Self::OutOfBounds { offset, len, capacity } => {
                write!(f, "shm range [{offset}..{}) exceeds {capacity}", offset.saturating_add(*len))
            }
            Self::UnalignedAccess { offset, required_align } => {
                write!(f, "shm offset {offset} unaligned to {required_align}")
            }
            Self::OsError { syscall, errno } => write!(f, "POSIX {syscall} failed (errno={errno})"),
            Self::ChildSignaled { signal } => write!(f, "child killed by signal {signal}"),
            Self::ChildAbnormalWait { raw_status } => write!(f, "abnormal wait status {raw_status:#x}"),
        }
    }
}

impl std::error::Error for ShmError {}

const PROT_READ: i32 = 0x01;
const PROT_WRITE: i32 = 0x02;
const MAP_SHARED: i32 = 0x01;
const MAP_FAILED_RAW: usize = usize::MAX;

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

extern "C" {
    fn sysconf(name: i32) -> isize;
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn ftruncate(fd: i32, length: i64) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(status: i32) -> !;
    fn getpid() -> i32;
}

#[inline]
fn last_os_error(syscall: &'static str) -> ShmError {
    ShmError::OsError { syscall, errno: io::Error::last_os_error().raw_os_error().unwrap_or(-1) }
}

pub fn os_page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        let raw = unsafe { sysconf(SC_PAGESIZE) };
        if raw > 0 && (raw as usize).is_power_of_two() { (raw as usize).max(CACHE_LINE_ALIGN) } else { 4096 }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkOutcome {
    Parent { child_pid: i32 },
    Child,
}

/// Forks the process via raw `extern "C" fn fork()`; child branch must exit via [`child_exit_now`].
pub unsafe fn fork_process() -> Result<ForkOutcome, ShmError> {
    let pid = fork();
    if pid < 0 { Err(last_os_error("fork")) }
    else if pid == 0 { Ok(ForkOutcome::Child) }
    else { Ok(ForkOutcome::Parent { child_pid: pid }) }
}

pub fn child_exit_now(code: i32) -> ! {
    unsafe { _exit(code) }
}

pub fn wait_for_child(child_pid: i32) -> Result<i32, ShmError> {
    let mut status: i32 = 0;
    loop {
        let rc = unsafe { waitpid(child_pid, &mut status as *mut i32, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted { continue; }
            return Err(ShmError::OsError { syscall: "waitpid", errno: err.raw_os_error().unwrap_or(-1) });
        }
        let low = status & 0x7F;
        if low == 0 { return Ok((status >> 8) & 0xFF); }
        if low != 0x7F { return Err(ShmError::ChildSignaled { signal: low }); }
        return Err(ShmError::ChildAbnormalWait { raw_status: status });
    }
}

/// POSIX `MAP_SHARED` memory region supporting anonymous (`fork()`) and file-backed IPC channels.
pub struct ShmRegion {
    base: NonNull<u8>,
    mapped_len: usize,
    requested_len: usize,
    owner_pid: i32,
    backing_path: Option<PathBuf>,
    unlink_on_drop: bool,
}

unsafe impl Send for ShmRegion {}
unsafe impl Sync for ShmRegion {}

impl ShmRegion {
    pub fn new_anonymous(min_bytes: usize) -> Result<Self, ShmError> {
        if min_bytes == 0 { return Err(ShmError::InvalidLength); }
        let mapped_len = align_up(min_bytes, os_page_size()).ok_or(ShmError::AlignmentOverflow)?;
        let raw = unsafe { mmap(ptr::null_mut(), mapped_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0) };
        if raw.is_null() || (raw as usize) == MAP_FAILED_RAW {
            return Err(last_os_error("mmap(MAP_SHARED|MAP_ANON)"));
        }
        let base = NonNull::new(raw as *mut u8).ok_or_else(|| last_os_error("mmap"))?;
        Ok(Self { base, mapped_len, requested_len: min_bytes, owner_pid: unsafe { getpid() }, backing_path: None, unlink_on_drop: false })
    }

    pub fn open_file<P: AsRef<Path>>(path: P, min_bytes: usize, create_and_resize: bool, unlink_on_drop: bool) -> Result<Self, ShmError> {
        if min_bytes == 0 { return Err(ShmError::InvalidLength); }
        let mapped_len = align_up(min_bytes, os_page_size()).ok_or(ShmError::AlignmentOverflow)?;
        if mapped_len > i64::MAX as usize { return Err(ShmError::AlignmentOverflow); }
        let path_ref = path.as_ref();
        let file = OpenOptions::new()
            .read(true).write(true).create(create_and_resize).truncate(false)
            .open(path_ref)
            .map_err(|e| ShmError::OsError { syscall: "open", errno: e.raw_os_error().unwrap_or(-1) })?;
        let fd = file.as_raw_fd();
        if create_and_resize {
            if unsafe { ftruncate(fd, mapped_len as i64) } != 0 { return Err(last_os_error("ftruncate")); }
        } else {
            let actual = file.metadata()
                .map_err(|e| ShmError::OsError { syscall: "fstat", errno: e.raw_os_error().unwrap_or(-1) })?
                .len();
            if actual < mapped_len as u64 {
                return Err(ShmError::OutOfBounds { offset: 0, len: mapped_len, capacity: actual as usize });
            }
        }
        let raw = unsafe { mmap(ptr::null_mut(), mapped_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) };
        drop(file);
        if raw.is_null() || (raw as usize) == MAP_FAILED_RAW {
            return Err(last_os_error("mmap(MAP_SHARED,file)"));
        }
        let base = NonNull::new(raw as *mut u8).ok_or_else(|| last_os_error("mmap"))?;
        Ok(Self {
            base, mapped_len, requested_len: min_bytes, owner_pid: unsafe { getpid() },
            backing_path: Some(path_ref.to_path_buf()), unlink_on_drop,
        })
    }

    #[inline] pub const fn as_ptr(&self) -> *mut u8 { self.base.as_ptr() }
    #[inline] pub const fn mapped_len(&self) -> usize { self.mapped_len }
    #[inline] pub const fn requested_len(&self) -> usize { self.requested_len }
    #[inline] pub fn backing_path(&self) -> Option<&Path> { self.backing_path.as_deref() }

    #[inline]
    pub fn validate_range(&self, offset: usize, len: usize, align: usize) -> Result<*mut u8, ShmError> {
        if align > 1 && ((offset & (align - 1)) != 0 || ((self.base.as_ptr() as usize) & (align - 1)) != 0) {
            return Err(ShmError::UnalignedAccess { offset, required_align: align });
        }
        let end = offset.checked_add(len).ok_or(ShmError::OutOfBounds { offset, len, capacity: self.mapped_len })?;
        if end > self.mapped_len {
            return Err(ShmError::OutOfBounds { offset, len, capacity: self.mapped_len });
        }
        Ok(unsafe { self.base.as_ptr().add(offset) })
    }
}

impl Drop for ShmRegion {
    fn drop(&mut self) {
        let _ = unsafe { munmap(self.base.as_ptr() as *mut c_void, self.mapped_len) };
        if self.unlink_on_drop && unsafe { getpid() } == self.owner_pid {
            if let Some(ref p) = self.backing_path { let _ = fs::remove_file(p); }
        }
    }
}
