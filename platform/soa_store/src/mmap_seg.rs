//! Persistent POSIX `MAP_SHARED` 64-byte-aligned segment with inline [`PerceusHeader`]
//! and 30-bit Perceus sticky read-pin state machine (`i32::MIN | active_pins`).

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::marker::PhantomData;
use std::mem::{align_of, offset_of, size_of};
use std::ops::Deref;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::atomic::{fence, AtomicI32, Ordering};

use vuro_host_abi_v2::os_page_size;
use vuro_runtime_mem::perceus::RC_STICKY_THRESHOLD;
use vuro_runtime_mem::{align_up, PerceusHeader, CACHE_LINE_ALIGN};

use crate::SoaError;

pub const VURO_SEG_MAGIC: u64 = 0x5655_524F_5345_4731; // "VUROSEG1"
pub const VURO_SEG_HEADER_BYTES: usize = 64;

/// Base 32-bit Perceus sticky refcount word (`i32::MIN == -2_147_483_648 == 0x8000_0000`).
/// Every valid 30-bit state `0..=0x3FFF_FFFF` ORed into `PERCEUS_STICKY_BASE` remains
/// `< RC_STICKY_THRESHOLD (-0x4000_0000)`, making `mmap` slices immortal to FBIP drop.
pub const PERCEUS_STICKY_BASE: i32 = i32::MIN;
pub const PERCEUS_PIN_MASK: u32 = 0x3FFF_FFFF;
pub const PERCEUS_WRITER_SENTINEL: u32 = 0x3FFF_FFFF;
pub const PERCEUS_MAX_READ_PINS: u32 = 0x3FFF_FFFE;

const PROT_READ: i32 = 0x01;
const PROT_WRITE: i32 = 0x02;
const MAP_SHARED: i32 = 0x01;
const MAP_FAILED_RAW: usize = usize::MAX;

#[cfg(any(target_os = "macos", target_os = "ios"))]
const MS_SYNC: i32 = 0x0010;
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
const MS_SYNC: i32 = 0x0004;

extern "C" {
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn msync(addr: *mut c_void, len: usize, flags: i32) -> i32;
    fn ftruncate(fd: i32, length: i64) -> i32;
}

/// 64-byte header at offset 0 of every `.vcol` / `.wal` mapped segment (`PerceusHeader` at `48..64`).
#[repr(C, align(64))]
pub struct MmapSegmentHeader {
    pub magic: u64,
    pub seg_kind: u16,
    pub version: u16,
    pub elem_size: u32,
    pub len_elems: u64,
    pub cap_elems: u64,
    pub checkpoint_lsn: u64,
    pub data_crc32c: u32,
    pub flags: u32,
    pub perceus: PerceusHeader,
}

const _: () = {
    assert!(size_of::<MmapSegmentHeader>() == VURO_SEG_HEADER_BYTES);
    assert!(align_of::<MmapSegmentHeader>() == CACHE_LINE_ALIGN);
    assert!(offset_of!(MmapSegmentHeader, perceus) == 48);
};

#[inline]
pub const fn encode_sticky_rc(pins_30bit: u32) -> i32 {
    ((PERCEUS_STICKY_BASE as u32) | (pins_30bit & PERCEUS_PIN_MASK)) as i32
}

#[inline]
pub const fn decode_sticky_low30(rc: i32) -> u32 {
    (rc as u32) & PERCEUS_PIN_MASK
}

#[inline]
pub fn acquire_sticky_read_pin(rc_word: &AtomicI32) -> Result<u32, SoaError> {
    let mut cur = rc_word.load(Ordering::Relaxed);
    loop {
        if cur > RC_STICKY_THRESHOLD {
            return Err(SoaError::CorruptHeader("Perceus sticky bit invariant violated"));
        }
        let low = decode_sticky_low30(cur);
        if low == PERCEUS_WRITER_SENTINEL { return Err(SoaError::WriterActive); }
        if low >= PERCEUS_MAX_READ_PINS { return Err(SoaError::PinOverflow); }
        let next = encode_sticky_rc(low + 1);
        match rc_word.compare_exchange_weak(cur, next, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return Ok(low + 1),
            Err(actual) => cur = actual,
        }
    }
}

#[inline]
pub fn release_sticky_read_pin(rc_word: &AtomicI32) {
    let prev = rc_word.fetch_sub(1, Ordering::Release);
    debug_assert!(decode_sticky_low30(prev) >= 1 && decode_sticky_low30(prev) < PERCEUS_WRITER_SENTINEL);
}

/// RAII exclusive writer guard on the store-level 30-bit Perceus control word.
pub struct StickyWriteGuard<'a> {
    rc_word: &'a AtomicI32,
}

impl<'a> StickyWriteGuard<'a> {
    #[inline]
    pub fn try_acquire(rc_word: &'a AtomicI32) -> Result<Self, SoaError> {
        let low = decode_sticky_low30(rc_word.load(Ordering::Acquire));
        if low == PERCEUS_WRITER_SENTINEL { return Err(SoaError::WriterActive); }
        if low > 0 { return Err(SoaError::StorePinned { active_pins: low }); }
        let locked = encode_sticky_rc(PERCEUS_WRITER_SENTINEL);
        match rc_word.compare_exchange(PERCEUS_STICKY_BASE, locked, Ordering::Acquire, Ordering::Acquire) {
            Ok(_) => Ok(Self { rc_word }),
            Err(actual) => {
                let actual_low = decode_sticky_low30(actual);
                if actual_low == PERCEUS_WRITER_SENTINEL { Err(SoaError::WriterActive) }
                else { Err(SoaError::StorePinned { active_pins: actual_low }) }
            }
        }
    }
}

impl Drop for StickyWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) { self.rc_word.store(PERCEUS_STICKY_BASE, Ordering::Release); }
}

/// Zero-copy read-only column/block view protected by a 30-bit Perceus sticky reference pin.
pub struct PinnedColumnView<'a, T: Copy> {
    ptr: NonNull<T>,
    len: usize,
    seg_rc: &'a AtomicI32,
    store_rc: &'a AtomicI32,
    _marker: PhantomData<&'a [T]>,
}

unsafe impl<T: Copy + Sync> Send for PinnedColumnView<'_, T> {}
unsafe impl<T: Copy + Sync> Sync for PinnedColumnView<'_, T> {}

impl<'a, T: Copy> PinnedColumnView<'a, T> {
    pub(crate) unsafe fn new_pinned(
        ptr: NonNull<T>, len: usize, seg_rc: &'a AtomicI32, store_rc: &'a AtomicI32,
    ) -> Result<Self, SoaError> {
        acquire_sticky_read_pin(seg_rc)?;
        Ok(Self { ptr, len, seg_rc, store_rc, _marker: PhantomData })
    }

    #[inline] pub fn as_slice(&self) -> &'a [T] { unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.len) } }
    #[inline] pub fn as_ptr(&self) -> *const T { self.ptr.as_ptr() }
    #[inline] pub fn len(&self) -> usize { self.len }
    #[inline] pub fn is_empty(&self) -> bool { self.len == 0 }
    #[inline] pub fn is_aligned_64(&self) -> bool { (self.ptr.as_ptr() as usize) % CACHE_LINE_ALIGN == 0 }
    #[inline] pub fn perceus_rc(&self) -> i32 { self.seg_rc.load(Ordering::Acquire) }
    #[inline] pub fn segment_active_pins(&self) -> u32 { decode_sticky_low30(self.perceus_rc()) }
    #[inline] pub fn store_active_pins(&self) -> u32 { decode_sticky_low30(self.store_rc.load(Ordering::Acquire)) }

    #[inline]
    pub fn inline_perceus_header(&self) -> &'a PerceusHeader {
        unsafe { &*((self.ptr.as_ptr() as *const u8).sub(size_of::<PerceusHeader>()) as *const PerceusHeader) }
    }
}

impl<T: Copy> Clone for PinnedColumnView<'_, T> {
    fn clone(&self) -> Self {
        acquire_sticky_read_pin(self.store_rc).expect("30-bit store read pin overflow");
        acquire_sticky_read_pin(self.seg_rc).expect("30-bit segment read pin overflow");
        Self { ptr: self.ptr, len: self.len, seg_rc: self.seg_rc, store_rc: self.store_rc, _marker: PhantomData }
    }
}

impl<T: Copy> Deref for PinnedColumnView<'_, T> {
    type Target = [T];
    #[inline] fn deref(&self) -> &[T] { self.as_slice() }
}

impl<T: Copy> Drop for PinnedColumnView<'_, T> {
    #[inline]
    fn drop(&mut self) {
        release_sticky_read_pin(self.seg_rc);
        fence(Ordering::Acquire);
        release_sticky_read_pin(self.store_rc);
    }
}

/// Growable file-backed POSIX `MAP_SHARED` segment with 64-byte header + 64-byte-aligned data.
pub struct MmapSegment {
    file: File,
    path: PathBuf,
    base: NonNull<u8>,
    mapped_len: usize,
    disk_len_on_open: usize,
    elem_size: usize,
    seg_kind: u16,
}

unsafe impl Send for MmapSegment {}
unsafe impl Sync for MmapSegment {}

#[inline]
fn os_err(syscall: &'static str) -> SoaError {
    SoaError::IoOs { syscall, errno: io::Error::last_os_error().raw_os_error().unwrap_or(-1) }
}

impl MmapSegment {
    pub fn open_or_create(path: &Path, seg_kind: u16, elem_size: usize, min_cap_elems: usize) -> Result<Self, SoaError> {
        assert!(elem_size > 0, "element size must be non-zero");
        let file = OpenOptions::new()
            .read(true).write(true).create(true).truncate(false).open(path)
            .map_err(|e| SoaError::IoOs { syscall: "open", errno: e.raw_os_error().unwrap_or(-1) })?;
        let existing_len = file.metadata()
            .map_err(|e| SoaError::IoOs { syscall: "fstat", errno: e.raw_os_error().unwrap_or(-1) })?
            .len() as usize;

        let page = os_page_size();
        let is_new = existing_len < VURO_SEG_HEADER_BYTES;
        let needed_bytes = VURO_SEG_HEADER_BYTES
            .checked_add(min_cap_elems.max(64).checked_mul(elem_size).ok_or(SoaError::CapacityOverflow)?)
            .ok_or(SoaError::CapacityOverflow)?;
        let target_len = if is_new {
            align_up(needed_bytes, page).ok_or(SoaError::CapacityOverflow)?
        } else {
            align_up(existing_len.max(needed_bytes), page).ok_or(SoaError::CapacityOverflow)?
        };
        if target_len > existing_len && unsafe { ftruncate(file.as_raw_fd(), target_len as i64) } != 0 {
            return Err(os_err("ftruncate"));
        }

        let raw = unsafe { mmap(ptr::null_mut(), target_len, PROT_READ | PROT_WRITE, MAP_SHARED, file.as_raw_fd(), 0) };
        if raw.is_null() || (raw as usize) == MAP_FAILED_RAW { return Err(os_err("mmap(MAP_SHARED)")); }
        let base = NonNull::new(raw as *mut u8).ok_or_else(|| os_err("mmap"))?;

        let mut seg = Self {
            file, path: path.to_path_buf(), base, mapped_len: target_len,
            disk_len_on_open: existing_len, elem_size, seg_kind,
        };
        let max_cap = (target_len - VURO_SEG_HEADER_BYTES) / elem_size;
        if is_new {
            seg.init_header(max_cap);
        } else {
            let hdr = seg.header_mut();
            if hdr.magic != VURO_SEG_MAGIC || hdr.elem_size as usize != elem_size || hdr.seg_kind != seg_kind {
                return Err(SoaError::CorruptHeader("segment magic, kind, or elem_size mismatch"));
            }
            hdr.cap_elems = max_cap as u64;
            hdr.perceus.rc.store(PERCEUS_STICKY_BASE, Ordering::Release);
            hdr.perceus.payload_size = (max_cap.saturating_mul(elem_size)).min(u32::MAX as usize) as u32;
            hdr.perceus.align = CACHE_LINE_ALIGN as u32;
        }
        Ok(seg)
    }

    fn init_header(&mut self, cap_elems: usize) {
        let payload_sz = (cap_elems.saturating_mul(self.elem_size)).min(u32::MAX as usize) as u32;
        unsafe {
            (self.base.as_ptr() as *mut MmapSegmentHeader).write(MmapSegmentHeader {
                magic: VURO_SEG_MAGIC, seg_kind: self.seg_kind, version: 1, elem_size: self.elem_size as u32,
                len_elems: 0, cap_elems: cap_elems as u64, checkpoint_lsn: 0, data_crc32c: 0, flags: 0,
                perceus: PerceusHeader {
                    rc: AtomicI32::new(PERCEUS_STICKY_BASE), tag: self.seg_kind, scan_fsize: 0,
                    payload_size: payload_sz, align: CACHE_LINE_ALIGN as u32,
                },
            });
        }
    }

    #[inline] pub fn header(&self) -> &MmapSegmentHeader { unsafe { &*(self.base.as_ptr() as *const MmapSegmentHeader) } }
    #[inline] pub fn header_mut(&mut self) -> &mut MmapSegmentHeader { unsafe { &mut *(self.base.as_ptr() as *mut MmapSegmentHeader) } }
    #[inline] pub fn len_elems(&self) -> usize { self.header().len_elems as usize }
    #[inline] pub fn cap_elems(&self) -> usize { self.header().cap_elems as usize }
    #[inline] pub fn elem_size(&self) -> usize { self.elem_size }
    #[inline] pub fn path(&self) -> &Path { &self.path }
    #[inline] pub fn disk_payload_bytes_on_open(&self) -> usize { self.disk_len_on_open.saturating_sub(VURO_SEG_HEADER_BYTES) }

    #[inline]
    pub fn payload_ptr<T>(&self) -> NonNull<T> {
        unsafe { NonNull::new_unchecked(self.base.as_ptr().add(VURO_SEG_HEADER_BYTES) as *mut T) }
    }

    #[inline]
    pub fn as_slice<T: Copy>(&self) -> &[T] {
        assert_eq!(size_of::<T>(), self.elem_size);
        unsafe { slice::from_raw_parts(self.payload_ptr::<T>().as_ptr(), self.len_elems()) }
    }

    #[inline]
    pub fn as_mut_slice<T: Copy>(&mut self) -> &mut [T] {
        assert_eq!(size_of::<T>(), self.elem_size);
        let n = self.len_elems();
        unsafe { slice::from_raw_parts_mut(self.payload_ptr::<T>().as_ptr(), n) }
    }

    #[inline]
    pub fn full_capacity_bytes_mut(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.payload_ptr::<u8>().as_ptr(), self.mapped_len - VURO_SEG_HEADER_BYTES) }
    }

    #[inline]
    pub fn full_capacity_bytes(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.payload_ptr::<u8>().as_ptr(), self.mapped_len - VURO_SEG_HEADER_BYTES) }
    }

    pub fn ensure_capacity(&mut self, needed_elems: usize) -> Result<(), SoaError> {
        if needed_elems <= self.cap_elems() { return Ok(()); }
        let grown_elems = self.cap_elems().saturating_mul(2).max(needed_elems).max(64);
        let raw_bytes = VURO_SEG_HEADER_BYTES
            .checked_add(grown_elems.checked_mul(self.elem_size).ok_or(SoaError::CapacityOverflow)?)
            .ok_or(SoaError::CapacityOverflow)?;
        let new_mapped_len = align_up(raw_bytes, os_page_size()).ok_or(SoaError::CapacityOverflow)?;

        if unsafe { ftruncate(self.file.as_raw_fd(), new_mapped_len as i64) } != 0 {
            return Err(os_err("ftruncate(grow)"));
        }
        let new_raw = unsafe { mmap(ptr::null_mut(), new_mapped_len, PROT_READ | PROT_WRITE, MAP_SHARED, self.file.as_raw_fd(), 0) };
        if new_raw.is_null() || (new_raw as usize) == MAP_FAILED_RAW { return Err(os_err("mmap(grow)")); }
        let (old_base, old_len, esz) = (self.base, self.mapped_len, self.elem_size);
        self.base = NonNull::new(new_raw as *mut u8).ok_or_else(|| os_err("mmap(grow)"))?;
        self.mapped_len = new_mapped_len;
        let _ = unsafe { munmap(old_base.as_ptr() as *mut c_void, old_len) };

        let new_cap = (new_mapped_len - VURO_SEG_HEADER_BYTES) / esz;
        let hdr = self.header_mut();
        hdr.cap_elems = new_cap as u64;
        hdr.perceus.payload_size = (new_cap.saturating_mul(esz)).min(u32::MAX as usize) as u32;
        Ok(())
    }

    pub fn set_len_elems(&mut self, new_len: usize) -> Result<(), SoaError> {
        self.ensure_capacity(new_len)?;
        self.header_mut().len_elems = new_len as u64;
        Ok(())
    }

    pub fn scrub_tail(&mut self, up_to_elems: usize) {
        let (cur, end) = (self.len_elems(), up_to_elems.min(self.cap_elems()));
        if end > cur {
            unsafe { ptr::write_bytes(self.payload_ptr::<u8>().as_ptr().add(cur * self.elem_size), 0, (end - cur) * self.elem_size) };
        }
    }

    pub fn sync_durable(&self) -> Result<(), SoaError> {
        let sync_bytes = VURO_SEG_HEADER_BYTES.saturating_add(self.len_elems().saturating_mul(self.elem_size)).min(self.mapped_len);
        let aligned_sync = align_up(sync_bytes.max(1), os_page_size()).unwrap_or(self.mapped_len).min(self.mapped_len);
        if unsafe { msync(self.base.as_ptr() as *mut c_void, aligned_sync, MS_SYNC) } != 0 {
            return Err(os_err("msync(MS_SYNC)"));
        }
        self.file.sync_data().map_err(|e| SoaError::IoOs { syscall: "fsync", errno: e.raw_os_error().unwrap_or(-1) })
    }
}

impl Drop for MmapSegment {
    fn drop(&mut self) { let _ = unsafe { munmap(self.base.as_ptr() as *mut c_void, self.mapped_len) }; }
}
