//! Native UTF-8 zero-copy [`VuroStr`], 7-byte inline [`SmallString`] (`C-SOA`),
//! and arena-backed [`StringInterner`] (`InternedSym`). Zero UTF-16 transcoding.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::num::NonZeroU32;
use std::slice;
use std::str;

use crate::arena::Arena;
use crate::{MemError, MemResult};

/// C-ABI non-owning immutable UTF-8 byte slice (`16` bytes, `8`-byte aligned on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VuroStr {
    pub ptr: *const u8,
    pub len: usize,
}

impl VuroStr {
    pub const EMPTY: Self = Self { ptr: "".as_ptr(), len: 0 };

    #[inline] pub const fn from_str(s: &str) -> Self { Self { ptr: s.as_ptr(), len: s.len() } }

    pub unsafe fn from_raw_parts(ptr: *const u8, len: usize) -> MemResult<Self> {
        if len == 0 { return Ok(Self::EMPTY); }
        if ptr.is_null() { return Err(MemError::InvalidUtf8); }
        if str::from_utf8(slice::from_raw_parts(ptr, len)).is_err() { return Err(MemError::InvalidUtf8); }
        Ok(Self { ptr, len })
    }

    #[inline] pub const unsafe fn from_raw_parts_unchecked(ptr: *const u8, len: usize) -> Self { Self { ptr, len } }
    #[inline] pub const fn byte_len(self) -> usize { self.len }
    #[inline] pub const fn is_empty(self) -> bool { self.len == 0 }

    #[inline]
    pub unsafe fn as_bytes<'a>(self) -> &'a [u8] {
        if self.len == 0 || self.ptr.is_null() { &[] } else { slice::from_raw_parts(self.ptr, self.len) }
    }

    #[inline] pub unsafe fn as_str<'a>(self) -> &'a str { str::from_utf8_unchecked(self.as_bytes()) }

    /// Counts Unicode scalar values directly on native UTF-8 bytes (`(b & 0xC0) != 0x80`).
    #[inline]
    pub unsafe fn char_count(self) -> usize {
        let mut count = 0usize;
        for &b in self.as_bytes() { count += ((b & 0xC0) != 0x80) as usize; }
        count
    }

    #[inline] pub unsafe fn is_ascii(self) -> bool { self.as_bytes().is_ascii() }
    #[inline] pub unsafe fn eq_bytes(self, other: Self) -> bool { self.as_bytes() == other.as_bytes() }
    #[inline] pub unsafe fn starts_with(self, prefix: Self) -> bool { self.as_bytes().starts_with(prefix.as_bytes()) }
    #[inline] pub unsafe fn ends_with(self, suffix: Self) -> bool { self.as_bytes().ends_with(suffix.as_bytes()) }
    #[inline] pub unsafe fn find_byte(self, needle: u8) -> Option<usize> { self.as_bytes().iter().position(|&b| b == needle) }

    pub unsafe fn find_subslice(self, needle: Self) -> Option<usize> {
        let (hay, pat) = (self.as_bytes(), needle.as_bytes());
        if pat.is_empty() { return Some(0); }
        if pat.len() > hay.len() { return None; }
        hay.windows(pat.len()).position(|w| w == pat)
    }

    #[inline]
    pub unsafe fn slice_bytes(self, start: usize, end: usize) -> Option<Self> {
        let s = self.as_str();
        if start > end || end > s.len() || !s.is_char_boundary(start) || !s.is_char_boundary(end) { return None; }
        Some(Self::from_str(&s[start..end]))
    }

    #[inline]
    pub unsafe fn trim_ascii(self) -> Self {
        let bytes = self.as_bytes();
        let (mut lo, mut hi) = (0, bytes.len());
        while lo < hi && bytes[lo].is_ascii_whitespace() { lo += 1; }
        while hi > lo && bytes[hi - 1].is_ascii_whitespace() { hi -= 1; }
        if lo == hi { Self::EMPTY } else { Self { ptr: self.ptr.add(lo), len: hi - lo } }
    }
}

/// 7-byte inline UTF-8 small string (`size_of == 8`, zero heap allocation, `C-SOA`).
#[repr(C)]
#[derive(Clone, Copy, Eq)]
pub struct SmallString { len: u8, buf: [u8; 7] }

impl SmallString {
    pub const MAX_INLINE_BYTES: usize = 7;

    #[inline]
    pub fn try_from_str(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() > Self::MAX_INLINE_BYTES { return None; }
        let mut buf = [0u8; 7];
        buf[..b.len()].copy_from_slice(b);
        Some(Self { len: b.len() as u8, buf })
    }

    #[inline] pub fn len(&self) -> usize { self.len as usize }
    #[inline] pub fn is_empty(&self) -> bool { self.len == 0 }
    #[inline] pub fn as_bytes(&self) -> &[u8] { &self.buf[..self.len as usize] }
    #[inline] pub fn as_str(&self) -> &str { unsafe { str::from_utf8_unchecked(self.as_bytes()) } }
    #[inline] pub fn as_vuro_str(&self) -> VuroStr { VuroStr::from_str(self.as_str()) }
}

impl PartialEq for SmallString { #[inline] fn eq(&self, o: &Self) -> bool { self.as_bytes() == o.as_bytes() } }
impl Hash for SmallString { #[inline] fn hash<H: Hasher>(&self, s: &mut H) { self.as_bytes().hash(s); } }
impl fmt::Debug for SmallString { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Debug::fmt(self.as_str(), f) } }

/// Compact 4-byte interned string symbol (`Option<InternedSym>` == 4 bytes).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct InternedSym(NonZeroU32);

impl InternedSym {
    #[inline] pub const fn index(self) -> usize { (self.0.get() - 1) as usize }
    #[inline] pub const fn as_raw(self) -> u32 { self.0.get() }
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes { h = (h ^ (b as u64)).wrapping_mul(0x0000_0100_0000_01b3); }
    h
}

/// Arena-backed UTF-8 string interner: zero per-string heap allocations and O(1) bulk reset.
pub struct StringInterner {
    arena: Arena,
    entries: Vec<VuroStr>,
    buckets: Vec<u32>,
}

impl Default for StringInterner { fn default() -> Self { Self::new() } }

impl StringInterner {
    pub fn new() -> Self { Self::with_capacity(64 * 1024, 128) }

    pub fn with_capacity(arena_bytes: usize, initial_strings: usize) -> Self {
        let bucket_cap = initial_strings.saturating_mul(2).next_power_of_two().max(64);
        Self { arena: Arena::with_capacity(arena_bytes), entries: Vec::with_capacity(initial_strings), buckets: vec![0u32; bucket_cap] }
    }

    fn grow_buckets(&mut self) {
        let new_len = (self.buckets.len() * 2).max(64);
        let mask = new_len - 1;
        let mut next = vec![0u32; new_len];
        for (idx, &vstr) in self.entries.iter().enumerate() {
            let mut slot = (fnv1a_64(unsafe { vstr.as_bytes() }) as usize) & mask;
            while next[slot] != 0 { slot = (slot + 1) & mask; }
            next[slot] = (idx as u32) + 1;
        }
        self.buckets = next;
    }

    pub fn intern(&mut self, s: &str) -> InternedSym {
        if (self.entries.len() + 1) * 10 >= self.buckets.len() * 7 { self.grow_buckets(); }
        let bytes = s.as_bytes();
        let mask = self.buckets.len() - 1;
        let mut slot = (fnv1a_64(bytes) as usize) & mask;
        while self.buckets[slot] != 0 {
            let raw = self.buckets[slot];
            if unsafe { self.entries[(raw - 1) as usize].as_bytes() } == bytes {
                return InternedSym(NonZeroU32::new(raw).unwrap());
            }
            slot = (slot + 1) & mask;
        }
        let vstr = VuroStr::from_str(self.arena.alloc_str(s));
        assert!(self.entries.len() < (u32::MAX as usize), "StringInterner exhausted");
        self.entries.push(vstr);
        let raw = self.entries.len() as u32;
        self.buckets[slot] = raw;
        InternedSym(NonZeroU32::new(raw).unwrap())
    }

    #[inline] pub fn resolve(&self, sym: InternedSym) -> Option<&str> { self.entries.get(sym.index()).map(|v| unsafe { v.as_str() }) }
    #[inline] pub fn resolve_vuro_str(&self, sym: InternedSym) -> Option<VuroStr> { self.entries.get(sym.index()).copied() }
    #[inline] pub fn len(&self) -> usize { self.entries.len() }
    #[inline] pub fn is_empty(&self) -> bool { self.entries.is_empty() }
    #[inline] pub fn arena_bytes_used(&self) -> usize { self.arena.bytes_used() }

    pub fn reset(&mut self) {
        self.arena.reset();
        self.entries.clear();
        self.buckets.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vuro_str_small_string_and_interner() {
        let text = "  VURO🚀零GC  ";
        let vs = VuroStr::from_str(text);
        unsafe {
            let t = vs.trim_ascii();
            assert_eq!((t.as_str(), t.char_count()), ("VURO🚀零GC", 8));
            assert!(t.starts_with(VuroStr::from_str("VURO")) && t.ends_with(VuroStr::from_str("GC")));
            assert_eq!(t.find_subslice(VuroStr::from_str("零")), Some(8));
            assert!(t.slice_bytes(4, 6).is_none());
            assert_eq!(t.slice_bytes(4, 8).unwrap().as_str(), "🚀");
        }
        assert_eq!(SmallString::try_from_str("vuro_v1").unwrap().as_str(), "vuro_v1");
        assert!(SmallString::try_from_str("too_long_8").is_none());

        let mut interner = StringInterner::new();
        let (a, b, c) = (interner.intern("physics::body"), interner.intern("physics::body"), interner.intern("math::vec3"));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(interner.resolve_vuro_str(a).unwrap().ptr, interner.resolve_vuro_str(b).unwrap().ptr);
    }
}
