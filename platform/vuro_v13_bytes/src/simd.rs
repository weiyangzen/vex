//! Vectorized byte, CRLF, multi-byte delimiter, and ASCII prefix kernels:
//! `aarch64` NEON (`core::arch::aarch64`), `x86_64` SSE2 (`core::arch::x86_64`),
//! portable 64-bit SWAR, and naive byte-by-byte scalar baseline.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimdEngine { Auto, Swar64, ScalarNaive }

impl SimdEngine {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Auto => active_simd_arch(), Self::Swar64 => "swar64", Self::ScalarNaive => "scalar-naive" }
    }
}

pub const fn active_simd_arch() -> &'static str {
    #[cfg(target_arch = "aarch64")] { "aarch64-neon" }
    #[cfg(target_arch = "x86_64")] { "x86_64-sse2" }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))] { "swar64" }
}

const LO_U64: u64 = 0x0101_0101_0101_0101;
const HI_U64: u64 = 0x8080_8080_8080_8080;

#[inline(always)] const fn splat_u64(b: u8) -> u64 { (b as u64).wrapping_mul(LO_U64) }
#[inline(always)] const fn has_zero_byte_mask(x: u64) -> u64 { x.wrapping_sub(LO_U64) & !x & HI_U64 }
#[inline(always)]
fn load_u64_le(slice: &[u8], offset: usize) -> u64 {
    let mut tmp = [0u8; 8];
    tmp.copy_from_slice(&slice[offset..offset + 8]);
    u64::from_le_bytes(tmp)
}

#[inline]
fn select_second_anchor(needle: &[u8]) -> usize {
    let first = needle[0];
    for idx in (1..needle.len()).rev() {
        if needle[idx] != first { return idx; }
    }
    needle.len() - 1
}

// --- 1. Scalar Naive Baseline ---

#[inline(never)]
pub fn find_byte_naive(haystack: &[u8], needle: u8) -> Option<usize> {
    for (i, &b) in haystack.iter().enumerate() { if b == needle { return Some(i); } }
    None
}

#[inline(never)]
pub fn find_byte2_naive(haystack: &[u8], b0: u8, b1: u8) -> Option<usize> {
    for (i, &b) in haystack.iter().enumerate() { if b == b0 || b == b1 { return Some(i); } }
    None
}

#[inline(never)]
pub fn find_crlf_naive(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < 2 { return None; }
    for i in 0..(haystack.len() - 1) {
        if haystack[i] == b'\r' && haystack[i + 1] == b'\n' { return Some(i); }
    }
    None
}

#[inline(never)]
pub fn find_delimiter_naive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let k = needle.len();
    if k == 0 { return Some(0); }
    if haystack.len() < k { return None; }
    'outer: for i in 0..=(haystack.len() - k) {
        for j in 0..k { if haystack[i + j] != needle[j] { continue 'outer; } }
        return Some(i);
    }
    None
}

#[inline(never)]
pub fn ascii_prefix_len_naive(buf: &[u8]) -> usize {
    for (i, &b) in buf.iter().enumerate() { if b >= 0x80 { return i; } }
    buf.len()
}

// --- 2. Portable 64-Bit SWAR Kernels ---

#[inline]
pub fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
    let (len, sn, mut i) = (haystack.len(), splat_u64(needle), 0usize);
    while i + 32 <= len {
        let m0 = has_zero_byte_mask(load_u64_le(haystack, i) ^ sn);
        let m1 = has_zero_byte_mask(load_u64_le(haystack, i + 8) ^ sn);
        let m2 = has_zero_byte_mask(load_u64_le(haystack, i + 16) ^ sn);
        let m3 = has_zero_byte_mask(load_u64_le(haystack, i + 24) ^ sn);
        if (m0 | m1 | m2 | m3) != 0 {
            for (off, m) in [(0, m0), (8, m1), (16, m2), (24, m3)] {
                if m != 0 { return Some(i + off + (m.trailing_zeros() >> 3) as usize); }
            }
        }
        i += 32;
    }
    while i + 8 <= len {
        let m = has_zero_byte_mask(load_u64_le(haystack, i) ^ sn);
        if m != 0 { return Some(i + (m.trailing_zeros() >> 3) as usize); }
        i += 8;
    }
    while i < len { if haystack[i] == needle { return Some(i); } i += 1; }
    None
}

#[inline]
pub fn find_byte2_swar(haystack: &[u8], b0: u8, b1: u8) -> Option<usize> {
    if b0 == b1 { return find_byte_swar(haystack, b0); }
    let (len, s0, s1, mut i) = (haystack.len(), splat_u64(b0), splat_u64(b1), 0usize);
    while i + 8 <= len {
        let w = load_u64_le(haystack, i);
        let m = has_zero_byte_mask(w ^ s0) | has_zero_byte_mask(w ^ s1);
        if m != 0 { return Some(i + (m.trailing_zeros() >> 3) as usize); }
        i += 8;
    }
    while i < len { if haystack[i] == b0 || haystack[i] == b1 { return Some(i); } i += 1; }
    None
}

#[inline]
pub fn find_crlf_swar(haystack: &[u8]) -> Option<usize> {
    let len = haystack.len();
    if len < 2 { return None; }
    let (s_cr, mut i) = (splat_u64(b'\r'), 0usize);
    while i + 8 <= len {
        let mut m = has_zero_byte_mask(load_u64_le(haystack, i) ^ s_cr);
        while m != 0 {
            let pos = i + (m.trailing_zeros() >> 3) as usize;
            if pos + 1 < len && haystack[pos + 1] == b'\n' { return Some(pos); }
            m &= m - 1;
        }
        i += 8;
    }
    while i + 1 < len {
        if haystack[i] == b'\r' && haystack[i + 1] == b'\n' { return Some(i); }
        i += 1;
    }
    None
}

#[inline]
pub fn find_delimiter_swar(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let k = needle.len();
    if k == 0 { return Some(0); }
    if k == 1 { return find_byte_swar(haystack, needle[0]); }
    if k == 2 && needle == b"\r\n" { return find_crlf_swar(haystack); }
    let len = haystack.len();
    if len < k { return None; }
    let aoff = select_second_anchor(needle);
    let (sf, sa, mut i) = (splat_u64(needle[0]), splat_u64(needle[aoff]), 0usize);
    while i + 8 + k <= len {
        let mut m = has_zero_byte_mask(load_u64_le(haystack, i) ^ sf)
            & has_zero_byte_mask(load_u64_le(haystack, i + aoff) ^ sa);
        while m != 0 {
            let pos = i + (m.trailing_zeros() >> 3) as usize;
            if &haystack[pos..pos + k] == needle { return Some(pos); }
            m &= m - 1;
        }
        i += 8;
    }
    while i + k <= len {
        if haystack[i] == needle[0] && haystack[i + aoff] == needle[aoff] && &haystack[i..i + k] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
pub fn ascii_prefix_len_swar(buf: &[u8]) -> usize {
    let (len, mut i) = (buf.len(), 0usize);
    while i + 32 <= len {
        let or4 = load_u64_le(buf, i) | load_u64_le(buf, i + 8) | load_u64_le(buf, i + 16) | load_u64_le(buf, i + 24);
        if (or4 & HI_U64) != 0 { break; }
        i += 32;
    }
    while i + 8 <= len {
        let m = load_u64_le(buf, i) & HI_U64;
        if m != 0 { return i + (m.trailing_zeros() >> 3) as usize; }
        i += 8;
    }
    while i < len { if buf[i] >= 0x80 { return i; } i += 1; }
    len
}

// --- 3A. Apple Silicon / ARM64 NEON Kernels ---

#[cfg(target_arch = "aarch64")]
mod arch_hw {
    use core::arch::aarch64::*;
    use super::*;

    #[inline(always)]
    unsafe fn nibble_mask(cmp: uint8x16_t) -> u64 {
        vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(cmp), 4)), 0)
    }

    #[inline]
    pub fn find_byte_hw(haystack: &[u8], needle: u8) -> Option<usize> {
        let (len, ptr, mut i) = (haystack.len(), haystack.as_ptr(), 0usize);
        if len < 16 { return find_byte_swar(haystack, needle); }
        unsafe {
            let vn = vdupq_n_u8(needle);
            while i + 64 <= len {
                let c0 = vceqq_u8(vld1q_u8(ptr.add(i)), vn);
                let c1 = vceqq_u8(vld1q_u8(ptr.add(i + 16)), vn);
                let c2 = vceqq_u8(vld1q_u8(ptr.add(i + 32)), vn);
                let c3 = vceqq_u8(vld1q_u8(ptr.add(i + 48)), vn);
                if vmaxvq_u8(vorrq_u8(vorrq_u8(c0, c1), vorrq_u8(c2, c3))) != 0 {
                    for (off, cv) in [(0, c0), (16, c1), (32, c2), (48, c3)] {
                        let m = nibble_mask(cv);
                        if m != 0 { return Some(i + off + (m.trailing_zeros() >> 2) as usize); }
                    }
                }
                i += 64;
            }
            while i + 16 <= len {
                let c = vceqq_u8(vld1q_u8(ptr.add(i)), vn);
                if vmaxvq_u8(c) != 0 { return Some(i + (nibble_mask(c).trailing_zeros() >> 2) as usize); }
                i += 16;
            }
        }
        find_byte_swar(&haystack[i..], needle).map(|r| i + r)
    }

    #[inline]
    pub fn find_byte2_hw(haystack: &[u8], b0: u8, b1: u8) -> Option<usize> {
        if b0 == b1 { return find_byte_hw(haystack, b0); }
        let (len, ptr, mut i) = (haystack.len(), haystack.as_ptr(), 0usize);
        if len < 16 { return find_byte2_swar(haystack, b0, b1); }
        unsafe {
            let (v0, v1) = (vdupq_n_u8(b0), vdupq_n_u8(b1));
            while i + 16 <= len {
                let ch = vld1q_u8(ptr.add(i));
                let hit = vorrq_u8(vceqq_u8(ch, v0), vceqq_u8(ch, v1));
                if vmaxvq_u8(hit) != 0 { return Some(i + (nibble_mask(hit).trailing_zeros() >> 2) as usize); }
                i += 16;
            }
        }
        find_byte2_swar(&haystack[i..], b0, b1).map(|r| i + r)
    }

    #[inline]
    pub fn find_crlf_hw(haystack: &[u8]) -> Option<usize> {
        let (len, ptr, mut i) = (haystack.len(), haystack.as_ptr(), 0usize);
        if len < 17 { return find_crlf_swar(haystack); }
        unsafe {
            let (vcr, vlf) = (vdupq_n_u8(b'\r'), vdupq_n_u8(b'\n'));
            while i + 65 <= len {
                let (a0, a1, a2, a3) = (vld1q_u8(ptr.add(i)), vld1q_u8(ptr.add(i + 16)), vld1q_u8(ptr.add(i + 32)), vld1q_u8(ptr.add(i + 48)));
                let (b0, b1, b2, b3) = (vextq_u8(a0, a1, 1), vextq_u8(a1, a2, 1), vextq_u8(a2, a3, 1), vld1q_u8(ptr.add(i + 49)));
                let m0 = vandq_u8(vceqq_u8(a0, vcr), vceqq_u8(b0, vlf));
                let m1 = vandq_u8(vceqq_u8(a1, vcr), vceqq_u8(b1, vlf));
                let m2 = vandq_u8(vceqq_u8(a2, vcr), vceqq_u8(b2, vlf));
                let m3 = vandq_u8(vceqq_u8(a3, vcr), vceqq_u8(b3, vlf));
                if vmaxvq_u8(vorrq_u8(vorrq_u8(m0, m1), vorrq_u8(m2, m3))) != 0 {
                    for (off, mv) in [(0, m0), (16, m1), (32, m2), (48, m3)] {
                        let n = nibble_mask(mv);
                        if n != 0 { return Some(i + off + (n.trailing_zeros() >> 2) as usize); }
                    }
                }
                i += 64;
            }
            while i + 17 <= len {
                let m = vandq_u8(vceqq_u8(vld1q_u8(ptr.add(i)), vcr), vceqq_u8(vld1q_u8(ptr.add(i + 1)), vlf));
                if vmaxvq_u8(m) != 0 { return Some(i + (nibble_mask(m).trailing_zeros() >> 2) as usize); }
                i += 16;
            }
        }
        find_crlf_swar(&haystack[i..]).map(|r| i + r)
    }

    #[inline]
    pub fn find_delimiter_hw(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let k = needle.len();
        if k == 0 { return Some(0); }
        if k == 1 { return find_byte_hw(haystack, needle[0]); }
        if k == 2 && needle == b"\r\n" { return find_crlf_hw(haystack); }
        let (len, ptr, mut i) = (haystack.len(), haystack.as_ptr(), 0usize);
        if len < k + 16 { return find_delimiter_swar(haystack, needle); }
        let aoff = select_second_anchor(needle);
        unsafe {
            let (vf, va) = (vdupq_n_u8(needle[0]), vdupq_n_u8(needle[aoff]));
            while i + 64 + k <= len {
                let m0 = vandq_u8(vceqq_u8(vld1q_u8(ptr.add(i)), vf), vceqq_u8(vld1q_u8(ptr.add(i + aoff)), va));
                let m1 = vandq_u8(vceqq_u8(vld1q_u8(ptr.add(i + 16)), vf), vceqq_u8(vld1q_u8(ptr.add(i + 16 + aoff)), va));
                let m2 = vandq_u8(vceqq_u8(vld1q_u8(ptr.add(i + 32)), vf), vceqq_u8(vld1q_u8(ptr.add(i + 32 + aoff)), va));
                let m3 = vandq_u8(vceqq_u8(vld1q_u8(ptr.add(i + 48)), vf), vceqq_u8(vld1q_u8(ptr.add(i + 48 + aoff)), va));
                if vmaxvq_u8(vorrq_u8(vorrq_u8(m0, m1), vorrq_u8(m2, m3))) != 0 {
                    for (off, mv) in [(0, m0), (16, m1), (32, m2), (48, m3)] {
                        let mut bits = nibble_mask(mv) & 0x1111_1111_1111_1111;
                        while bits != 0 {
                            let pos = i + off + (bits.trailing_zeros() >> 2) as usize;
                            if &haystack[pos..pos + k] == needle { return Some(pos); }
                            bits &= bits - 1;
                        }
                    }
                }
                i += 64;
            }
            while i + 16 + k <= len {
                let m = vandq_u8(vceqq_u8(vld1q_u8(ptr.add(i)), vf), vceqq_u8(vld1q_u8(ptr.add(i + aoff)), va));
                if vmaxvq_u8(m) != 0 {
                    let mut bits = nibble_mask(m) & 0x1111_1111_1111_1111;
                    while bits != 0 {
                        let pos = i + (bits.trailing_zeros() >> 2) as usize;
                        if &haystack[pos..pos + k] == needle { return Some(pos); }
                        bits &= bits - 1;
                    }
                }
                i += 16;
            }
        }
        find_delimiter_swar(&haystack[i..], needle).map(|r| i + r)
    }

    #[inline]
    pub fn ascii_prefix_len_hw(buf: &[u8]) -> usize {
        let (len, ptr, mut i) = (buf.len(), buf.as_ptr(), 0usize);
        if len < 16 { return ascii_prefix_len_swar(buf); }
        unsafe {
            while i + 64 <= len {
                let or4 = vorrq_u8(
                    vorrq_u8(vld1q_u8(ptr.add(i)), vld1q_u8(ptr.add(i + 16))),
                    vorrq_u8(vld1q_u8(ptr.add(i + 32)), vld1q_u8(ptr.add(i + 48))),
                );
                if vmaxvq_u8(or4) >= 0x80 { break; }
                i += 64;
            }
            let hi = vdupq_n_u8(0x80);
            while i + 16 <= len {
                let v = vld1q_u8(ptr.add(i));
                if vmaxvq_u8(v) >= 0x80 {
                    return i + (nibble_mask(vcgeq_u8(v, hi)).trailing_zeros() >> 2) as usize;
                }
                i += 16;
            }
        }
        i + ascii_prefix_len_swar(&buf[i..])
    }
}

// --- 3B. x86_64 SSE2 Kernels ---

#[cfg(target_arch = "x86_64")]
mod arch_hw {
    use core::arch::x86_64::*;
    use super::*;

    #[inline]
    pub fn find_byte_hw(haystack: &[u8], needle: u8) -> Option<usize> {
        let (len, ptr, mut i) = (haystack.len(), haystack.as_ptr(), 0usize);
        if len < 16 { return find_byte_swar(haystack, needle); }
        unsafe {
            let vn = _mm_set1_epi8(needle as i8);
            while i + 64 <= len {
                let c0 = _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i) as *const __m128i), vn);
                let c1 = _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 16) as *const __m128i), vn);
                let c2 = _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 32) as *const __m128i), vn);
                let c3 = _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 48) as *const __m128i), vn);
                if _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(c0, c1), _mm_or_si128(c2, c3))) != 0 {
                    for (off, cv) in [(0, c0), (16, c1), (32, c2), (48, c3)] {
                        let m = _mm_movemask_epi8(cv) as u32;
                        if m != 0 { return Some(i + off + m.trailing_zeros() as usize); }
                    }
                }
                i += 64;
            }
            while i + 16 <= len {
                let m = _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i) as *const __m128i), vn)) as u32;
                if m != 0 { return Some(i + m.trailing_zeros() as usize); }
                i += 16;
            }
        }
        find_byte_swar(&haystack[i..], needle).map(|r| i + r)
    }

    #[inline]
    pub fn find_byte2_hw(haystack: &[u8], b0: u8, b1: u8) -> Option<usize> {
        if b0 == b1 { return find_byte_hw(haystack, b0); }
        let (len, ptr, mut i) = (haystack.len(), haystack.as_ptr(), 0usize);
        if len < 16 { return find_byte2_swar(haystack, b0, b1); }
        unsafe {
            let (v0, v1) = (_mm_set1_epi8(b0 as i8), _mm_set1_epi8(b1 as i8));
            while i + 16 <= len {
                let ch = _mm_loadu_si128(ptr.add(i) as *const __m128i);
                let m = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(ch, v0), _mm_cmpeq_epi8(ch, v1))) as u32;
                if m != 0 { return Some(i + m.trailing_zeros() as usize); }
                i += 16;
            }
        }
        find_byte2_swar(&haystack[i..], b0, b1).map(|r| i + r)
    }

    #[inline]
    pub fn find_crlf_hw(haystack: &[u8]) -> Option<usize> {
        let (len, ptr, mut i) = (haystack.len(), haystack.as_ptr(), 0usize);
        if len < 17 { return find_crlf_swar(haystack); }
        unsafe {
            let (vcr, vlf) = (_mm_set1_epi8(b'\r' as i8), _mm_set1_epi8(b'\n' as i8));
            while i + 65 <= len {
                let m0 = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i) as *const __m128i), vcr), _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 1) as *const __m128i), vlf));
                let m1 = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 16) as *const __m128i), vcr), _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 17) as *const __m128i), vlf));
                let m2 = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 32) as *const __m128i), vcr), _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 33) as *const __m128i), vlf));
                let m3 = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 48) as *const __m128i), vcr), _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 49) as *const __m128i), vlf));
                if _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(m0, m1), _mm_or_si128(m2, m3))) != 0 {
                    for (off, mv) in [(0, m0), (16, m1), (32, m2), (48, m3)] {
                        let b = _mm_movemask_epi8(mv) as u32;
                        if b != 0 { return Some(i + off + b.trailing_zeros() as usize); }
                    }
                }
                i += 64;
            }
            while i + 17 <= len {
                let m = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i) as *const __m128i), vcr), _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 1) as *const __m128i), vlf));
                let b = _mm_movemask_epi8(m) as u32;
                if b != 0 { return Some(i + b.trailing_zeros() as usize); }
                i += 16;
            }
        }
        find_crlf_swar(&haystack[i..]).map(|r| i + r)
    }

    #[inline]
    pub fn find_delimiter_hw(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let k = needle.len();
        if k == 0 { return Some(0); }
        if k == 1 { return find_byte_hw(haystack, needle[0]); }
        if k == 2 && needle == b"\r\n" { return find_crlf_hw(haystack); }
        let (len, ptr, mut i) = (haystack.len(), haystack.as_ptr(), 0usize);
        if len < k + 16 { return find_delimiter_swar(haystack, needle); }
        let aoff = select_second_anchor(needle);
        unsafe {
            let (vf, va) = (_mm_set1_epi8(needle[0] as i8), _mm_set1_epi8(needle[aoff] as i8));
            while i + 64 + k <= len {
                let m0 = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i) as *const __m128i), vf), _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + aoff) as *const __m128i), va));
                let m1 = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 16) as *const __m128i), vf), _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 16 + aoff) as *const __m128i), va));
                let m2 = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 32) as *const __m128i), vf), _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 32 + aoff) as *const __m128i), va));
                let m3 = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 48) as *const __m128i), vf), _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + 48 + aoff) as *const __m128i), va));
                if _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(m0, m1), _mm_or_si128(m2, m3))) != 0 {
                    for (off, mv) in [(0, m0), (16, m1), (32, m2), (48, m3)] {
                        let mut bits = _mm_movemask_epi8(mv) as u32;
                        while bits != 0 {
                            let pos = i + off + bits.trailing_zeros() as usize;
                            if &haystack[pos..pos + k] == needle { return Some(pos); }
                            bits &= bits - 1;
                        }
                    }
                }
                i += 64;
            }
            while i + 16 + k <= len {
                let m = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i) as *const __m128i), vf), _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i + aoff) as *const __m128i), va));
                let mut bits = _mm_movemask_epi8(m) as u32;
                while bits != 0 {
                    let pos = i + bits.trailing_zeros() as usize;
                    if &haystack[pos..pos + k] == needle { return Some(pos); }
                    bits &= bits - 1;
                }
                i += 16;
            }
        }
        find_delimiter_swar(&haystack[i..], needle).map(|r| i + r)
    }

    #[inline]
    pub fn ascii_prefix_len_hw(buf: &[u8]) -> usize {
        let (len, ptr, mut i) = (buf.len(), buf.as_ptr(), 0usize);
        if len < 16 { return ascii_prefix_len_swar(buf); }
        unsafe {
            while i + 64 <= len {
                let or4 = _mm_or_si128(
                    _mm_or_si128(_mm_loadu_si128(ptr.add(i) as *const __m128i), _mm_loadu_si128(ptr.add(i + 16) as *const __m128i)),
                    _mm_or_si128(_mm_loadu_si128(ptr.add(i + 32) as *const __m128i), _mm_loadu_si128(ptr.add(i + 48) as *const __m128i)),
                );
                if _mm_movemask_epi8(or4) != 0 { break; }
                i += 64;
            }
            while i + 16 <= len {
                let m = _mm_movemask_epi8(_mm_loadu_si128(ptr.add(i) as *const __m128i)) as u32;
                if m != 0 { return i + m.trailing_zeros() as usize; }
                i += 16;
            }
        }
        i + ascii_prefix_len_swar(&buf[i..])
    }
}

// --- 4. Unified Dispatchers & Hashes ---

#[inline]
pub fn find_byte(haystack: &[u8], needle: u8, engine: SimdEngine) -> Option<usize> {
    match engine {
        SimdEngine::Auto => {
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))] { arch_hw::find_byte_hw(haystack, needle) }
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))] { find_byte_swar(haystack, needle) }
        }
        SimdEngine::Swar64 => find_byte_swar(haystack, needle),
        SimdEngine::ScalarNaive => find_byte_naive(haystack, needle),
    }
}

#[inline]
pub fn find_byte2(haystack: &[u8], b0: u8, b1: u8, engine: SimdEngine) -> Option<usize> {
    match engine {
        SimdEngine::Auto => {
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))] { arch_hw::find_byte2_hw(haystack, b0, b1) }
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))] { find_byte2_swar(haystack, b0, b1) }
        }
        SimdEngine::Swar64 => find_byte2_swar(haystack, b0, b1),
        SimdEngine::ScalarNaive => find_byte2_naive(haystack, b0, b1),
    }
}

#[inline]
pub fn find_crlf(haystack: &[u8], engine: SimdEngine) -> Option<usize> {
    match engine {
        SimdEngine::Auto => {
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))] { arch_hw::find_crlf_hw(haystack) }
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))] { find_crlf_swar(haystack) }
        }
        SimdEngine::Swar64 => find_crlf_swar(haystack),
        SimdEngine::ScalarNaive => find_crlf_naive(haystack),
    }
}

#[inline]
pub fn find_delimiter(haystack: &[u8], needle: &[u8], engine: SimdEngine) -> Option<usize> {
    match engine {
        SimdEngine::Auto => {
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))] { arch_hw::find_delimiter_hw(haystack, needle) }
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))] { find_delimiter_swar(haystack, needle) }
        }
        SimdEngine::Swar64 => find_delimiter_swar(haystack, needle),
        SimdEngine::ScalarNaive => find_delimiter_naive(haystack, needle),
    }
}

#[inline]
pub fn ascii_prefix_len(buf: &[u8], engine: SimdEngine) -> usize {
    match engine {
        SimdEngine::Auto => {
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))] { arch_hw::ascii_prefix_len_hw(buf) }
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))] { ascii_prefix_len_swar(buf) }
        }
        SimdEngine::Swar64 => ascii_prefix_len_swar(buf),
        SimdEngine::ScalarNaive => ascii_prefix_len_naive(buf),
    }
}

#[inline]
pub fn fnv1a64_ascii_ci(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        let lower = if b.is_ascii_uppercase() { b | 0x20 } else { b };
        h = (h ^ (lower as u64)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[inline]
pub fn fnv1a64_bytes(bytes: &[u8], seed: u64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ seed;
    for &b in bytes { h = (h ^ (b as u64)).wrapping_mul(0x0100_0000_01b3); }
    h
}
