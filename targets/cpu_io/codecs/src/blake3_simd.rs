//! Spec-exact, zero-dependency BLAKE3 cryptographic hash with hardware SIMD:
//! - `x86_64` AVX-512 (16-way parallel chunk compression + in-register 16x16 transpose)
//! - `x86_64` AVX2 (8-way parallel chunk + parent compression)
//! - `aarch64` NEON (4-way parallel chunk compression)
//! - Portable scalar fallback

pub const BLOCK_LEN: usize = 64;
pub const CHUNK_LEN: usize = 1024;
pub const OUT_LEN: usize = 32;

const IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];
const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

const MSG_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

// ---------------------------------------------------------------------------
// Scalar reference compression & helpers
// ---------------------------------------------------------------------------

#[inline(always)]
fn g_scalar(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    st[a] = st[a].wrapping_add(st[b]).wrapping_add(mx);
    st[d] = (st[d] ^ st[a]).rotate_right(16);
    st[c] = st[c].wrapping_add(st[d]);
    st[b] = (st[b] ^ st[c]).rotate_right(12);
    st[a] = st[a].wrapping_add(st[b]).wrapping_add(my);
    st[d] = (st[d] ^ st[a]).rotate_right(8);
    st[c] = st[c].wrapping_add(st[d]);
    st[b] = (st[b] ^ st[c]).rotate_right(7);
}

#[inline]
pub fn compress_scalar(cv: &[u32; 8], m: &[u32; 16], counter: u64, block_len: u32, flags: u32) -> [u32; 8] {
    let mut st = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        IV[0], IV[1], IV[2], IV[3], counter as u32, (counter >> 32) as u32, block_len, flags,
    ];
    for s in &MSG_SCHEDULE {
        g_scalar(&mut st, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g_scalar(&mut st, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g_scalar(&mut st, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g_scalar(&mut st, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g_scalar(&mut st, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g_scalar(&mut st, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g_scalar(&mut st, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g_scalar(&mut st, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    core::array::from_fn(|i| st[i] ^ st[i + 8])
}

#[inline]
fn load_block_words(block: &[u8]) -> [u32; 16] {
    let mut words = [0u32; 16];
    let full = block.len() / 4;
    for i in 0..full {
        words[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let rem = block.len() & 3;
    if rem > 0 {
        let mut w = 0u32;
        for k in 0..rem { w |= (block[full * 4 + k] as u32) << (8 * k); }
        words[full] = w;
    }
    words
}

#[inline]
fn hash_chunk_scalar(chunk: &[u8], counter: u64, is_root: bool) -> [u32; 8] {
    let mut cv = IV;
    if chunk.is_empty() {
        return compress_scalar(&cv, &[0u32; 16], counter, 0, CHUNK_START | CHUNK_END | if is_root { ROOT } else { 0 });
    }
    let n = chunk.len().div_ceil(BLOCK_LEN);
    for b in 0..n {
        let off = b * BLOCK_LEN;
        let end = (off + BLOCK_LEN).min(chunk.len());
        let mut flags = if b == 0 { CHUNK_START } else { 0 };
        if b + 1 == n { flags |= CHUNK_END | if is_root { ROOT } else { 0 }; }
        cv = compress_scalar(&cv, &load_block_words(&chunk[off..end]), counter, (end - off) as u32, flags);
    }
    cv
}

#[inline]
fn parent_cv_scalar(left: &[u32; 8], right: &[u32; 8], is_root: bool) -> [u32; 8] {
    let mut words = [0u32; 16];
    words[..8].copy_from_slice(left);
    words[8..16].copy_from_slice(right);
    compress_scalar(&IV, &words, 0, BLOCK_LEN as u32, PARENT | if is_root { ROOT } else { 0 })
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn merge_8_parents_scalar(cvs: &[[u32; 8]; 8]) -> [u32; 8] {
    let p4 = core::array::from_fn::<[u32; 8], 4, _>(|i| parent_cv_scalar(&cvs[i * 2], &cvs[i * 2 + 1], false));
    let p2_0 = parent_cv_scalar(&p4[0], &p4[1], false);
    let p2_1 = parent_cv_scalar(&p4[2], &p4[3], false);
    parent_cv_scalar(&p2_0, &p2_1, false)
}

#[inline]
fn cv_to_bytes(cv: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 { out[i * 4..i * 4 + 4].copy_from_slice(&cv[i].to_le_bytes()); }
    out
}

pub fn digest_to_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 64];
    for i in 0..32 { buf[i * 2] = HEX[(digest[i] >> 4) as usize]; buf[i * 2 + 1] = HEX[(digest[i] & 0x0f) as usize]; }
    unsafe { String::from_utf8_unchecked(buf.to_vec()) }
}

// ---------------------------------------------------------------------------
// x86_64 AVX-512 16-way parallel chunk compression
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vl")]
#[inline]
unsafe fn transpose_16x16_u32_avx512(r: [std::arch::x86_64::__m512i; 16]) -> [std::arch::x86_64::__m512i; 16] {
    use std::arch::x86_64::*;
    let t0: [__m512i; 16] = core::array::from_fn(|i| {
        let p = i & !1;
        if (i & 1) == 0 { _mm512_unpacklo_epi32(r[p], r[p + 1]) } else { _mm512_unpackhi_epi32(r[p], r[p + 1]) }
    });
    let t1: [__m512i; 16] = core::array::from_fn(|i| {
        let g = (i & !3) + ((i >> 1) & 1);
        if (i & 1) == 0 { _mm512_unpacklo_epi64(t0[g], t0[g + 2]) } else { _mm512_unpackhi_epi64(t0[g], t0[g + 2]) }
    });
    let mut out = [_mm512_setzero_si512(); 16];
    for c in 0..4usize {
        let (ab01, ab23) = (_mm512_shuffle_i32x4::<0x44>(t1[c], t1[4 + c]), _mm512_shuffle_i32x4::<0xEE>(t1[c], t1[4 + c]));
        let (cd01, cd23) = (_mm512_shuffle_i32x4::<0x44>(t1[8 + c], t1[12 + c]), _mm512_shuffle_i32x4::<0xEE>(t1[8 + c], t1[12 + c]));
        out[c] = _mm512_shuffle_i32x4::<0x88>(ab01, cd01);
        out[4 + c] = _mm512_shuffle_i32x4::<0xDD>(ab01, cd01);
        out[8 + c] = _mm512_shuffle_i32x4::<0x88>(ab23, cd23);
        out[12 + c] = _mm512_shuffle_i32x4::<0xDD>(ab23, cd23);
    }
    out
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vl")]
unsafe fn hash16_chunks_avx512(chunks: &[u8], first_counter: u64) -> [[u32; 8]; 16] {
    use std::arch::x86_64::*;
    debug_assert_eq!(chunks.len(), 16 * CHUNK_LEN);
    let mut cv: [__m512i; 8] = core::array::from_fn(|i| _mm512_set1_epi32(IV[i] as i32));
    let lo: [i32; 16] = core::array::from_fn(|k| (first_counter + k as u64) as u32 as i32);
    let hi: [i32; 16] = core::array::from_fn(|k| ((first_counter + k as u64) >> 32) as u32 as i32);
    let (ctr_lo, ctr_hi) = (_mm512_loadu_si512(lo.as_ptr() as *const _), _mm512_loadu_si512(hi.as_ptr() as *const _));
    let (v_iv0, v_iv1, v_iv2, v_iv3, v_blen) = (_mm512_set1_epi32(IV[0] as i32), _mm512_set1_epi32(IV[1] as i32), _mm512_set1_epi32(IV[2] as i32), _mm512_set1_epi32(IV[3] as i32), _mm512_set1_epi32(BLOCK_LEN as i32));
    let base = chunks.as_ptr();

    for block_idx in 0..16usize {
        let boff = block_idx * BLOCK_LEN;
        let rows: [__m512i; 16] = core::array::from_fn(|k| _mm512_loadu_si512(base.add(k * CHUNK_LEN + boff) as *const _));
        let m = transpose_16x16_u32_avx512(rows);
        let flags = if block_idx == 0 { CHUNK_START } else if block_idx == 15 { CHUNK_END } else { 0 };
        let mut v = [cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], v_iv0, v_iv1, v_iv2, v_iv3, ctr_lo, ctr_hi, v_blen, _mm512_set1_epi32(flags as i32)];
        macro_rules! g16 {
            ($a:expr, $b:expr, $c:expr, $d:expr, $mx:expr, $my:expr) => {{
                v[$a] = _mm512_add_epi32(_mm512_add_epi32(v[$a], v[$b]), $mx);
                v[$d] = _mm512_ror_epi32::<16>(_mm512_xor_epi32(v[$d], v[$a]));
                v[$c] = _mm512_add_epi32(v[$c], v[$d]);
                v[$b] = _mm512_ror_epi32::<12>(_mm512_xor_epi32(v[$b], v[$c]));
                v[$a] = _mm512_add_epi32(_mm512_add_epi32(v[$a], v[$b]), $my);
                v[$d] = _mm512_ror_epi32::<8>(_mm512_xor_epi32(v[$d], v[$a]));
                v[$c] = _mm512_add_epi32(v[$c], v[$d]);
                v[$b] = _mm512_ror_epi32::<7>(_mm512_xor_epi32(v[$b], v[$c]));
            }};
        }
        macro_rules! r16 {
            ($i0:literal,$i1:literal,$i2:literal,$i3:literal,$i4:literal,$i5:literal,$i6:literal,$i7:literal,
             $i8:literal,$i9:literal,$i10:literal,$i11:literal,$i12:literal,$i13:literal,$i14:literal,$i15:literal) => {{
                g16!(0,4,8,12,m[$i0],m[$i1]); g16!(1,5,9,13,m[$i2],m[$i3]); g16!(2,6,10,14,m[$i4],m[$i5]); g16!(3,7,11,15,m[$i6],m[$i7]);
                g16!(0,5,10,15,m[$i8],m[$i9]); g16!(1,6,11,12,m[$i10],m[$i11]); g16!(2,7,8,13,m[$i12],m[$i13]); g16!(3,4,9,14,m[$i14],m[$i15]);
            }};
        }
        r16!(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15);
        r16!(2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8);
        r16!(3,4,10,12,13,2,7,14,6,5,9,0,11,15,8,1);
        r16!(10,7,12,9,14,3,13,15,4,0,11,2,5,8,1,6);
        r16!(12,13,9,11,15,10,14,8,7,2,5,3,0,1,6,4);
        r16!(9,14,11,5,8,12,15,1,13,3,0,10,2,6,4,7);
        r16!(11,15,5,0,1,9,8,6,14,10,2,12,3,4,7,13);
        for i in 0..8 { cv[i] = _mm512_xor_epi32(v[i], v[i + 8]); }
    }
    let mut tmp = [[0u32; 16]; 8];
    for w in 0..8 { _mm512_storeu_si512(tmp[w].as_mut_ptr() as *mut _, cv[w]); }
    core::array::from_fn(|lane| core::array::from_fn(|w| tmp[w][lane]))
}

// ---------------------------------------------------------------------------
// x86_64 AVX2 8-way parallel chunk & parent compression
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn transpose_8x8_u32_avx2(r: [std::arch::x86_64::__m256i; 8]) -> [std::arch::x86_64::__m256i; 8] {
    use std::arch::x86_64::*;
    let t: [__m256i; 8] = core::array::from_fn(|i| {
        let p = i & !1;
        if (i & 1) == 0 { _mm256_unpacklo_epi32(r[p], r[p + 1]) } else { _mm256_unpackhi_epi32(r[p], r[p + 1]) }
    });
    let u: [__m256i; 8] = core::array::from_fn(|i| {
        let g = (i & !3) + ((i >> 1) & 1);
        if (i & 1) == 0 { _mm256_unpacklo_epi64(t[g], t[g + 2]) } else { _mm256_unpackhi_epi64(t[g], t[g + 2]) }
    });
    [
        _mm256_permute2x128_si256::<0x20>(u[0], u[4]), _mm256_permute2x128_si256::<0x20>(u[1], u[5]),
        _mm256_permute2x128_si256::<0x20>(u[2], u[6]), _mm256_permute2x128_si256::<0x20>(u[3], u[7]),
        _mm256_permute2x128_si256::<0x31>(u[0], u[4]), _mm256_permute2x128_si256::<0x31>(u[1], u[5]),
        _mm256_permute2x128_si256::<0x31>(u[2], u[6]), _mm256_permute2x128_si256::<0x31>(u[3], u[7]),
    ]
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn compress8_block_avx2(cv: &mut [std::arch::x86_64::__m256i; 8], m: &[std::arch::x86_64::__m256i; 16], ctr_lo: std::arch::x86_64::__m256i, ctr_hi: std::arch::x86_64::__m256i, flags: u32) {
    use std::arch::x86_64::*;
    let rot16 = _mm256_setr_epi8(2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13,2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13);
    let rot8 = _mm256_setr_epi8(1,2,3,0,5,6,7,4,9,10,11,8,13,14,15,12,1,2,3,0,5,6,7,4,9,10,11,8,13,14,15,12);
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _mm256_set1_epi32(IV[0] as i32), _mm256_set1_epi32(IV[1] as i32), _mm256_set1_epi32(IV[2] as i32), _mm256_set1_epi32(IV[3] as i32),
        ctr_lo, ctr_hi, _mm256_set1_epi32(BLOCK_LEN as i32), _mm256_set1_epi32(flags as i32),
    ];
    macro_rules! g8 {
        ($a:expr, $b:expr, $c:expr, $d:expr, $mx:expr, $my:expr) => {{
            v[$a] = _mm256_add_epi32(_mm256_add_epi32(v[$a], v[$b]), $mx);
            v[$d] = _mm256_shuffle_epi8(_mm256_xor_epi32(v[$d], v[$a]), rot16);
            v[$c] = _mm256_add_epi32(v[$c], v[$d]);
            let x1 = _mm256_xor_epi32(v[$b], v[$c]);
            v[$b] = _mm256_or_si256(_mm256_srli_epi32::<12>(x1), _mm256_slli_epi32::<20>(x1));
            v[$a] = _mm256_add_epi32(_mm256_add_epi32(v[$a], v[$b]), $my);
            v[$d] = _mm256_shuffle_epi8(_mm256_xor_epi32(v[$d], v[$a]), rot8);
            v[$c] = _mm256_add_epi32(v[$c], v[$d]);
            let x2 = _mm256_xor_epi32(v[$b], v[$c]);
            v[$b] = _mm256_or_si256(_mm256_srli_epi32::<7>(x2), _mm256_slli_epi32::<25>(x2));
        }};
    }
    for s in &MSG_SCHEDULE {
        g8!(0,4,8,12,m[s[0]],m[s[1]]); g8!(1,5,9,13,m[s[2]],m[s[3]]); g8!(2,6,10,14,m[s[4]],m[s[5]]); g8!(3,7,11,15,m[s[6]],m[s[7]]);
        g8!(0,5,10,15,m[s[8]],m[s[9]]); g8!(1,6,11,12,m[s[10]],m[s[11]]); g8!(2,7,8,13,m[s[12]],m[s[13]]); g8!(3,4,9,14,m[s[14]],m[s[15]]);
    }
    for i in 0..8 { cv[i] = _mm256_xor_epi32(v[i], v[i + 8]); }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn hash8_chunks_avx2(chunks: &[u8], first_counter: u64) -> [[u32; 8]; 8] {
    use std::arch::x86_64::*;
    let mut cv: [__m256i; 8] = core::array::from_fn(|i| _mm256_set1_epi32(IV[i] as i32));
    let lo: [i32; 8] = core::array::from_fn(|k| (first_counter + k as u64) as u32 as i32);
    let hi: [i32; 8] = core::array::from_fn(|k| ((first_counter + k as u64) >> 32) as u32 as i32);
    let (ctr_lo, ctr_hi, base) = (_mm256_loadu_si256(lo.as_ptr() as *const __m256i), _mm256_loadu_si256(hi.as_ptr() as *const __m256i), chunks.as_ptr());
    for block_idx in 0..16usize {
        let boff = block_idx * BLOCK_LEN;
        let m_lo = transpose_8x8_u32_avx2(core::array::from_fn(|k| _mm256_loadu_si256(base.add(k * CHUNK_LEN + boff) as *const __m256i)));
        let m_hi = transpose_8x8_u32_avx2(core::array::from_fn(|k| _mm256_loadu_si256(base.add(k * CHUNK_LEN + boff + 32) as *const __m256i)));
        let m: [__m256i; 16] = core::array::from_fn(|i| if i < 8 { m_lo[i] } else { m_hi[i - 8] });
        let flags = if block_idx == 0 { CHUNK_START } else if block_idx == 15 { CHUNK_END } else { 0 };
        compress8_block_avx2(&mut cv, &m, ctr_lo, ctr_hi, flags);
    }
    let mut tmp = [[0u32; 8]; 8];
    for w in 0..8 { _mm256_storeu_si256(tmp[w].as_mut_ptr() as *mut __m256i, cv[w]); }
    core::array::from_fn(|lane| core::array::from_fn(|w| tmp[w][lane]))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn compress8_parents_avx2(children: &[[u32; 8]; 16]) -> [[u32; 8]; 8] {
    use std::arch::x86_64::*;
    let m_lo = transpose_8x8_u32_avx2(core::array::from_fn(|k| _mm256_loadu_si256(children[k * 2].as_ptr() as *const __m256i)));
    let m_hi = transpose_8x8_u32_avx2(core::array::from_fn(|k| _mm256_loadu_si256(children[k * 2 + 1].as_ptr() as *const __m256i)));
    let m: [__m256i; 16] = core::array::from_fn(|i| if i < 8 { m_lo[i] } else { m_hi[i - 8] });
    let mut cv: [__m256i; 8] = core::array::from_fn(|i| _mm256_set1_epi32(IV[i] as i32));
    let zero = _mm256_setzero_si256();
    compress8_block_avx2(&mut cv, &m, zero, zero, PARENT);
    let mut tmp = [[0u32; 8]; 8];
    for w in 0..8 { _mm256_storeu_si256(tmp[w].as_mut_ptr() as *mut __m256i, cv[w]); }
    core::array::from_fn(|lane| core::array::from_fn(|w| tmp[w][lane]))
}

// ---------------------------------------------------------------------------
// aarch64 NEON 4-way parallel chunk compression
// ---------------------------------------------------------------------------

#[cfg(target_arch = "aarch64")]
unsafe fn hash4_chunks_neon(chunks: &[u8], first_counter: u64) -> [[u32; 8]; 4] {
    use std::arch::aarch64::*;
    let mut cv: [uint32x4_t; 8] = core::array::from_fn(|i| vdupq_n_u32(IV[i]));
    let lo_arr: [u32; 4] = core::array::from_fn(|k| (first_counter + k as u64) as u32);
    let hi_arr: [u32; 4] = core::array::from_fn(|k| ((first_counter + k as u64) >> 32) as u32);
    let (ctr_lo, ctr_hi, base) = (vld1q_u32(lo_arr.as_ptr()), vld1q_u32(hi_arr.as_ptr()), chunks.as_ptr());
    let (v_iv0, v_iv1, v_iv2, v_iv3, v_blen) = (vdupq_n_u32(IV[0]), vdupq_n_u32(IV[1]), vdupq_n_u32(IV[2]), vdupq_n_u32(IV[3]), vdupq_n_u32(BLOCK_LEN as u32));
    for block_idx in 0..16usize {
        let boff = block_idx * BLOCK_LEN;
        let mut m = [vdupq_n_u32(0); 16];
        for g in 0..4usize {
            let goff = boff + g * 16;
            let (r0, r1) = (vreinterpretq_u32_u8(vld1q_u8(base.add(goff))), vreinterpretq_u32_u8(vld1q_u8(base.add(CHUNK_LEN + goff))));
            let (r2, r3) = (vreinterpretq_u32_u8(vld1q_u8(base.add(2 * CHUNK_LEN + goff))), vreinterpretq_u32_u8(vld1q_u8(base.add(3 * CHUNK_LEN + goff))));
            let (t0, t1, t2, t3) = (vtrn1q_u32(r0, r1), vtrn2q_u32(r0, r1), vtrn1q_u32(r2, r3), vtrn2q_u32(r2, r3));
            m[g * 4] = vreinterpretq_u32_u64(vtrn1q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2)));
            m[g * 4 + 1] = vreinterpretq_u32_u64(vtrn1q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3)));
            m[g * 4 + 2] = vreinterpretq_u32_u64(vtrn2q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2)));
            m[g * 4 + 3] = vreinterpretq_u32_u64(vtrn2q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3)));
        }
        let flags = if block_idx == 0 { CHUNK_START } else if block_idx == 15 { CHUNK_END } else { 0 };
        let mut v = [cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], v_iv0, v_iv1, v_iv2, v_iv3, ctr_lo, ctr_hi, v_blen, vdupq_n_u32(flags)];
        macro_rules! g4 {
            ($a:expr, $b:expr, $c:expr, $d:expr, $mx:expr, $my:expr) => {{
                v[$a] = vaddq_u32(vaddq_u32(v[$a], v[$b]), $mx);
                v[$d] = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(veorq_u32(v[$d], v[$a]))));
                v[$c] = vaddq_u32(v[$c], v[$d]);
                let xb1 = veorq_u32(v[$b], v[$c]);
                v[$b] = vsliq_n_u32::<20>(vshrq_n_u32::<12>(xb1), xb1);
                v[$a] = vaddq_u32(vaddq_u32(v[$a], v[$b]), $my);
                let xd2 = veorq_u32(v[$d], v[$a]);
                v[$d] = vsliq_n_u32::<24>(vshrq_n_u32::<8>(xd2), xd2);
                v[$c] = vaddq_u32(v[$c], v[$d]);
                let xb2 = veorq_u32(v[$b], v[$c]);
                v[$b] = vsliq_n_u32::<25>(vshrq_n_u32::<7>(xb2), xb2);
            }};
        }
        for s in &MSG_SCHEDULE {
            g4!(0,4,8,12,m[s[0]],m[s[1]]); g4!(1,5,9,13,m[s[2]],m[s[3]]); g4!(2,6,10,14,m[s[4]],m[s[5]]); g4!(3,7,11,15,m[s[6]],m[s[7]]);
            g4!(0,5,10,15,m[s[8]],m[s[9]]); g4!(1,6,11,12,m[s[10]],m[s[11]]); g4!(2,7,8,13,m[s[12]],m[s[13]]); g4!(3,4,9,14,m[s[14]],m[s[15]]);
        }
        for i in 0..8 { cv[i] = veorq_u32(v[i], v[i + 8]); }
    }
    let mut tmp = [[0u32; 4]; 8];
    for w in 0..8 { vst1q_u32(tmp[w].as_mut_ptr(), cv[w]); }
    core::array::from_fn(|lane| core::array::from_fn(|w| tmp[w][lane]))
}

// ---------------------------------------------------------------------------
// Streaming / One-Shot BLAKE3 Hasher with SIMD Multi-Chunk Merkle Tree
// ---------------------------------------------------------------------------

pub struct Blake3Hasher {
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: usize,
    chunk_buf: [u8; CHUNK_LEN],
    chunk_buf_len: usize,
    chunk_counter: u64,
    #[cfg(target_arch = "x86_64")] has_avx512: bool,
    #[cfg(target_arch = "x86_64")] has_avx2: bool,
}

impl Default for Blake3Hasher { fn default() -> Self { Self::new() } }

impl Blake3Hasher {
    pub fn new() -> Self {
        Self {
            cv_stack: [[0u32; 8]; 54], cv_stack_len: 0,
            chunk_buf: [0u8; CHUNK_LEN], chunk_buf_len: 0, chunk_counter: 0,
            #[cfg(target_arch = "x86_64")]
            has_avx512: std::arch::is_x86_feature_detected!("avx512f") && std::arch::is_x86_feature_detected!("avx512vl"),
            #[cfg(target_arch = "x86_64")]
            has_avx2: std::arch::is_x86_feature_detected!("avx2"),
        }
    }

    #[inline]
    fn push_subtree_cv(&mut self, mut cv: [u32; 8], mut merge_count: u64) {
        while (merge_count & 1) == 0 {
            self.cv_stack_len -= 1;
            cv = parent_cv_scalar(&self.cv_stack[self.cv_stack_len], &cv, false);
            merge_count >>= 1;
        }
        self.cv_stack[self.cv_stack_len] = cv;
        self.cv_stack_len += 1;
    }

    #[inline]
    fn flush_chunk_buf(&mut self) {
        let cv = hash_chunk_scalar(&self.chunk_buf, self.chunk_counter, false);
        self.chunk_counter += 1;
        self.chunk_buf_len = 0;
        self.push_subtree_cv(cv, self.chunk_counter);
    }

    pub fn update(&mut self, input: &[u8]) { self.update_with_hint(input, false); }

    /// Feeds `input`; `more_coming == true` enables full-width 16KiB/8KiB/4KiB L1-tiled SIMD.
    pub fn update_with_hint(&mut self, mut input: &[u8], more_coming: bool) {
        if input.is_empty() { return; }
        if self.chunk_buf_len == CHUNK_LEN { self.flush_chunk_buf(); }
        if self.chunk_buf_len > 0 {
            let take = (CHUNK_LEN - self.chunk_buf_len).min(input.len());
            self.chunk_buf[self.chunk_buf_len..self.chunk_buf_len + take].copy_from_slice(&input[..take]);
            self.chunk_buf_len += take;
            input = &input[take..];
            if self.chunk_buf_len == CHUNK_LEN && (!input.is_empty() || more_coming) { self.flush_chunk_buf(); }
        }

        #[cfg(target_arch = "x86_64")]
        if self.has_avx512 {
            while self.chunk_buf_len == 0 && (input.len() > 16 * CHUNK_LEN || (input.len() == 16 * CHUNK_LEN && more_coming)) {
                let cvs = unsafe { hash16_chunks_avx512(&input[..16 * CHUNK_LEN], self.chunk_counter) };
                if (self.chunk_counter & 15) == 0 {
                    let p8 = if self.has_avx2 { unsafe { compress8_parents_avx2(&cvs) } }
                             else { core::array::from_fn(|i| parent_cv_scalar(&cvs[i * 2], &cvs[i * 2 + 1], false)) };
                    let sub = merge_8_parents_scalar(&p8);
                    self.chunk_counter += 16;
                    self.push_subtree_cv(sub, self.chunk_counter >> 4);
                } else {
                    for cv in cvs { self.chunk_counter += 1; self.push_subtree_cv(cv, self.chunk_counter); }
                }
                input = &input[16 * CHUNK_LEN..];
            }
        }

        #[cfg(target_arch = "x86_64")]
        if self.has_avx2 {
            while self.chunk_buf_len == 0 && (input.len() > 8 * CHUNK_LEN || (input.len() == 8 * CHUNK_LEN && more_coming)) {
                let cvs = unsafe { hash8_chunks_avx2(&input[..8 * CHUNK_LEN], self.chunk_counter) };
                if (self.chunk_counter & 7) == 0 {
                    let sub = merge_8_parents_scalar(&cvs);
                    self.chunk_counter += 8;
                    self.push_subtree_cv(sub, self.chunk_counter >> 3);
                } else {
                    for cv in cvs { self.chunk_counter += 1; self.push_subtree_cv(cv, self.chunk_counter); }
                }
                input = &input[8 * CHUNK_LEN..];
            }
        }

        #[cfg(target_arch = "aarch64")]
        while self.chunk_buf_len == 0 && (input.len() > 4 * CHUNK_LEN || (input.len() == 4 * CHUNK_LEN && more_coming)) {
            let cvs = unsafe { hash4_chunks_neon(&input[..4 * CHUNK_LEN], self.chunk_counter) };
            if (self.chunk_counter & 3) == 0 {
                let sub = parent_cv_scalar(&parent_cv_scalar(&cvs[0], &cvs[1], false), &parent_cv_scalar(&cvs[2], &cvs[3], false), false);
                self.chunk_counter += 4;
                self.push_subtree_cv(sub, self.chunk_counter >> 2);
            } else {
                for cv in cvs { self.chunk_counter += 1; self.push_subtree_cv(cv, self.chunk_counter); }
            }
            input = &input[4 * CHUNK_LEN..];
        }

        while self.chunk_buf_len == 0 && (input.len() > CHUNK_LEN || (input.len() == CHUNK_LEN && more_coming)) {
            let cv = hash_chunk_scalar(&input[..CHUNK_LEN], self.chunk_counter, false);
            self.chunk_counter += 1;
            self.push_subtree_cv(cv, self.chunk_counter);
            input = &input[CHUNK_LEN..];
        }
        if !input.is_empty() {
            self.chunk_buf[..input.len()].copy_from_slice(input);
            self.chunk_buf_len = input.len();
        }
    }

    pub fn finalize(&self) -> [u8; 32] {
        if self.chunk_counter == 0 {
            return cv_to_bytes(&hash_chunk_scalar(&self.chunk_buf[..self.chunk_buf_len], 0, true));
        }
        let mut cv = hash_chunk_scalar(&self.chunk_buf[..self.chunk_buf_len], self.chunk_counter, false);
        let mut i = self.cv_stack_len;
        while i > 0 { i -= 1; cv = parent_cv_scalar(&self.cv_stack[i], &cv, i == 0); }
        cv_to_bytes(&cv)
    }

    pub fn finalize_hex(&self) -> String { digest_to_hex(&self.finalize()) }
}

pub fn blake3_hash(input: &[u8]) -> [u8; 32] { let mut h = Blake3Hasher::new(); h.update(input); h.finalize() }
pub fn blake3_hex(input: &[u8]) -> String { digest_to_hex(&blake3_hash(input)) }

pub fn blake3_hash_scalar(input: &[u8]) -> [u8; 32] {
    if input.len() <= CHUNK_LEN { return cv_to_bytes(&hash_chunk_scalar(input, 0, true)); }
    let (mut stack, mut chunk_idx, mut off) = (Vec::with_capacity(54), 0u64, 0usize);
    while off < input.len() {
        let end = (off + CHUNK_LEN).min(input.len());
        let mut cv = hash_chunk_scalar(&input[off..end], chunk_idx, false);
        chunk_idx += 1;
        if end < input.len() {
            let mut total = chunk_idx;
            while (total & 1) == 0 {
                let left = stack.pop().unwrap();
                cv = parent_cv_scalar(&left, &cv, false);
                total >>= 1;
            }
        }
        stack.push(cv);
        off = end;
    }
    while stack.len() > 1 {
        let (r, l) = (stack.pop().unwrap(), stack.pop().unwrap());
        stack.push(parent_cv_scalar(&l, &r, stack.is_empty()));
    }
    cv_to_bytes(&stack[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pattern(len: usize) -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() }

    #[test]
    fn blake3_official_test_vectors() {
        assert_eq!(blake3_hex(b""), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
        assert_eq!(blake3_hex(b"abc"), "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
        assert_eq!(blake3_hex(&test_pattern(1024)), "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7");
        assert_eq!(blake3_hex(&test_pattern(1025)), "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444");
        assert_eq!(blake3_hex(&test_pattern(2048)), "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a");
        assert_eq!(blake3_hex(&test_pattern(2049)), "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030");
    }

    #[test]
    fn blake3_simd_matches_scalar_across_all_lengths_and_streaming() {
        for &len in &[0usize, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 2049, 4096, 4097, 8192, 8193, 16384, 16385, 32768, 32769, 65536, 131072] {
            let data = test_pattern(len);
            let exp = blake3_hash_scalar(&data);
            assert_eq!(blake3_hash(&data), exp, "len={len}");
            let (mut h16, mut off) = (Blake3Hasher::new(), 0);
            while off < data.len() {
                let end = (off + 16 * 1024).min(data.len());
                h16.update_with_hint(&data[off..end], end < data.len());
                off = end;
            }
            assert_eq!(h16.finalize(), exp, "tiled len={len}");
            let mut h_odd = Blake3Hasher::new();
            for c in data.chunks(1337) { h_odd.update(c); }
            assert_eq!(h_odd.finalize(), exp, "odd len={len}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx512_and_avx2_transposes_exact() {
        use std::arch::x86_64::*;
        if std::arch::is_x86_feature_detected!("avx2") {
            let mat: [[u32; 8]; 8] = core::array::from_fn(|r| core::array::from_fn(|c| (r * 100 + c) as u32));
            unsafe {
                let tr = transpose_8x8_u32_avx2(core::array::from_fn(|r| _mm256_loadu_si256(mat[r].as_ptr() as *const __m256i)));
                for c in 0..8 {
                    let mut col = [0u32; 8];
                    _mm256_storeu_si256(col.as_mut_ptr() as *mut __m256i, tr[c]);
                    for r in 0..8 { assert_eq!(col[r], mat[r][c]); }
                }
            }
        }
        if std::arch::is_x86_feature_detected!("avx512f") && std::arch::is_x86_feature_detected!("avx512vl") {
            let mat: [[u32; 16]; 16] = core::array::from_fn(|r| core::array::from_fn(|c| (r * 100 + c) as u32));
            unsafe {
                let tr = transpose_16x16_u32_avx512(core::array::from_fn(|r| _mm512_loadu_si512(mat[r].as_ptr() as *const _)));
                for c in 0..16 {
                    let mut col = [0u32; 16];
                    _mm512_storeu_si512(col.as_mut_ptr() as *mut _, tr[c]);
                    for r in 0..16 { assert_eq!(col[r], mat[r][c]); }
                }
            }
        }
    }
}
