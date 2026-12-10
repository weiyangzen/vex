//! VURO Zero-GC Memory Substrate (`vuro-runtime-mem`).
//!
//! Pure-Rust, zero-dependency runtime substrate implementing VURO v1.0 memory
//! semantics with direct C-ABI exports (`libvuro_runtime_mem.a` + `include/vuro_rt.h`):
//! - [`arena`]: 64-byte cache-line / AVX-512 aligned lexical bump allocator with O(1) bulk reset and scoped rewind.
//! - [`pool`]: Generational `Pool<T>` / `Handle<T>` (runtime mirror of `Specs.HandleSafety`), 4-byte `RawHandle<T>`, and cold `SideTable`.
//! - [`table`]: 64-byte aligned columnar SoA `ColumnSlab<T>`, branchless SIMD `ActiveMask`, and dynamic `SoaTable`.
//! - [`perceus`]: Koka-style zero-based signed 32-bit refcounting, `ReuseToken` FBIP in-place reuse, and stackless deep drop.
//! - [`utf8`]: Native UTF-8 zero-copy `VuroStr`, 7-byte inline `SmallString`, and arena-backed `StringInterner`.

pub mod arena;
pub mod c_abi;
pub mod perceus;
pub mod pool;
pub mod table;
pub mod utf8;

use std::alloc::{alloc, alloc_zeroed, dealloc, Layout};
use std::fmt;
use std::ptr::NonNull;

/// Default cache-line and AVX-512 vector alignment (64 bytes).
pub const CACHE_LINE_ALIGN: usize = 64;

/// Maximum supported explicit allocation alignment (64 KiB).
pub const MAX_ALIGN: usize = 65_536;

/// Unified error type for VURO memory substrate operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemError {
    /// Alignment is zero, not a power of two, or exceeds [`MAX_ALIGN`].
    InvalidAlignment,
    /// Requested size or element count overflowed `usize` / `isize::MAX`.
    CapacityOverflow,
    /// Underlying allocator returned null.
    OutOfMemory,
    /// Column index or type did not match the table schema.
    InvalidColumn,
    /// Row or byte index out of bounds.
    OutOfBounds,
    /// Input bytes were not valid UTF-8.
    InvalidUtf8,
}

impl fmt::Display for MemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemError::InvalidAlignment => write!(f, "invalid alignment (must be power of two)"),
            MemError::CapacityOverflow => write!(f, "allocation size or capacity overflow"),
            MemError::OutOfMemory => write!(f, "out of memory"),
            MemError::InvalidColumn => write!(f, "invalid SoA column descriptor or type"),
            MemError::OutOfBounds => write!(f, "index out of bounds"),
            MemError::InvalidUtf8 => write!(f, "invalid UTF-8 byte sequence"),
        }
    }
}

impl std::error::Error for MemError {}

/// Convenience result alias for memory substrate operations.
pub type MemResult<T> = Result<T, MemError>;

/// Rounds `value` upward to the nearest multiple of power-of-two `align`.
#[inline]
pub const fn align_up(value: usize, align: usize) -> Option<usize> {
    let mask = align.wrapping_sub(1);
    match value.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Validates alignment and builds an overflow-safe `Layout`.
#[inline]
pub(crate) fn checked_layout(size: usize, align: usize) -> MemResult<Layout> {
    if align == 0 || !align.is_power_of_two() || align > MAX_ALIGN {
        return Err(MemError::InvalidAlignment);
    }
    if size > (isize::MAX as usize).saturating_sub(align) {
        return Err(MemError::CapacityOverflow);
    }
    Layout::from_size_align(size, align).map_err(|_| MemError::CapacityOverflow)
}

/// Allocates `size` uninitialized bytes aligned to `align`.
#[inline]
pub(crate) fn alloc_aligned(size: usize, align: usize) -> MemResult<NonNull<u8>> {
    let layout = checked_layout(size.max(1), align)?;
    // SAFETY: `layout.size() >= 1` and `layout.align()` is a valid power of two.
    let raw = unsafe { alloc(layout) };
    NonNull::new(raw).ok_or(MemError::OutOfMemory)
}

/// Allocates `size` zero-initialized bytes aligned to `align`.
#[inline]
pub(crate) fn alloc_aligned_zeroed(size: usize, align: usize) -> MemResult<NonNull<u8>> {
    let layout = checked_layout(size.max(1), align)?;
    // SAFETY: `layout.size() >= 1` and `layout.align()` is a valid power of two.
    let raw = unsafe { alloc_zeroed(layout) };
    NonNull::new(raw).ok_or(MemError::OutOfMemory)
}

/// Frees memory previously allocated with [`alloc_aligned`] or [`alloc_aligned_zeroed`].
#[inline]
pub(crate) unsafe fn dealloc_aligned(ptr: NonNull<u8>, size: usize, align: usize) {
    if let Ok(layout) = checked_layout(size.max(1), align) {
        dealloc(ptr.as_ptr(), layout);
    }
}

// Compile-time ABI & memory-density layout assertions (VURO v1.0 spec + C-SOA).
const _: () = {
    assert!(core::mem::size_of::<pool::RawHandle<u64>>() == 4);
    assert!(core::mem::size_of::<Option<pool::RawHandle<u64>>>() == 4);
    assert!(core::mem::size_of::<pool::Handle<u64>>() == 8);
    assert!(core::mem::align_of::<pool::Handle<u64>>() == 8);
    assert!(core::mem::size_of::<utf8::VuroStr>() == 16);
    assert!(core::mem::align_of::<utf8::VuroStr>() == 8);
    assert!(core::mem::size_of::<utf8::SmallString>() == 8);
    assert!(core::mem::size_of::<utf8::InternedSym>() == 4);
    assert!(core::mem::size_of::<Option<utf8::InternedSym>>() == 4);
    assert!(core::mem::size_of::<perceus::PerceusHeader>() == 16);
    assert!(core::mem::align_of::<perceus::PerceusHeader>() == 16);
};

pub use arena::{Arena, ArenaMark};
pub use perceus::{PerceusBox, PerceusHeader, PerceusList, PerceusStats, PerceusTree, ReuseToken};
pub use pool::{Handle, Pool, RawHandle, RawPool, SideTable};
pub use table::{ActiveMask, ColType, ColumnSlab, SoaTable};
pub use utf8::{InternedSym, SmallString, StringInterner, VuroStr};
