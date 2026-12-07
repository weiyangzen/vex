//! Hardware SIMD scanning & zero-allocation ASCII formatting/parsing kernels.
//! Dispatched across x86_64 AVX-512BW (64B), AVX2 (32B), aarch64 NEON (16B), and SWAR (8B).

use crate::CodecError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimdIsa { Avx512, Avx2, Neon, Swar }

#[inline]
pub fn detect_isa() -> SimdIsa {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vl")
        { return SimdIsa::Avx512; }
        if std::arch::is_x86_feature_detected!("avx2") { return SimdIsa::Avx2; }
        SimdIsa::Swar
    }
    #[cfg(target_arch = "aarch64")] { SimdIsa::Neon }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))] { SimdIsa::Swar }
}

/// Bitmasks for JSON structural characters across a 64-byte input block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JsonStructuralMask {
    pub struct_mask: u64,
    pub quote_mask: u64,
    pub backslash_mask: u64,
    pub whitespace_mask: u64,
}

#[inline]
pub fn scan_json_block64(block: &[u8; 64]) -> JsonStructuralMask {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512bw") && std::arch::is_x86_feature_detected!("avx512f") {
            return unsafe { scan_json_block64_avx512(block) };
        }
        if std::arch::is_x86_feature_detected!("avx2") { return unsafe { scan_json_block64_avx2(block) }; }
    }
    #[cfg(target_arch = "aarch64")] { return unsafe { scan_json_block64_neon(block) }; }
    #[allow(unreachable_code)]
    scan_json_block64_swar(block)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn scan_json_block64_avx512(block: &[u8; 64]) -> JsonStructuralMask {
    use std::arch::x86_64::*;
    let v = _mm512_loadu_si512(block.as_ptr() as *const _);
    macro_rules! eq { ($c:expr) => { _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8($c as i8)) }; }
    JsonStructuralMask {
        struct_mask: eq!(b'{') | eq!(b'}') | eq!(b'[') | eq!(b']') | eq!(b':') | eq!(b','),
        quote_mask: eq!(b'"'),
        backslash_mask: eq!(b'\\'),
        whitespace_mask: eq!(b' ') | eq!(b'\n') | eq!(b'\r') | eq!(b'\t'),
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_json_block64_avx2(block: &[u8; 64]) -> JsonStructuralMask {
    use std::arch::x86_64::*;
    #[inline(always)]
    unsafe fn half(ptr: *const u8) -> (u32, u32, u32, u32) {
        let v = _mm256_loadu_si256(ptr as *const __m256i);
        macro_rules! eq { ($c:expr) => { _mm256_cmpeq_epi8(v, _mm256_set1_epi8($c as i8)) }; }
        let s = _mm256_or_si256(
            _mm256_or_si256(_mm256_or_si256(eq!(b'{'), eq!(b'}')), _mm256_or_si256(eq!(b'['), eq!(b']'))),
            _mm256_or_si256(eq!(b':'), eq!(b',')),
        );
        let w = _mm256_or_si256(_mm256_or_si256(eq!(b' '), eq!(b'\n')), _mm256_or_si256(eq!(b'\r'), eq!(b'\t')));
        (
            _mm256_movemask_epi8(s) as u32,
            _mm256_movemask_epi8(eq!(b'"')) as u32,
            _mm256_movemask_epi8(eq!(b'\\')) as u32,
            _mm256_movemask_epi8(w) as u32,
        )
    }
    let ((s0, q0, b0, w0), (s1, q1, b1, w1)) = (half(block.as_ptr()), half(block.as_ptr().add(32)));
    JsonStructuralMask {
        struct_mask: (s0 as u64) | ((s1 as u64) << 32),
        quote_mask: (q0 as u64) | ((q1 as u64) << 32),
        backslash_mask: (b0 as u64) | ((b1 as u64) << 32),
        whitespace_mask: (w0 as u64) | ((w1 as u64) << 32),
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn neon_movemask(v: std::arch::aarch64::uint8x16_t) -> u16 {
    use std::arch::aarch64::*;
    const BITS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    let masked = vandq_u8(v, vld1q_u8(BITS.as_ptr()));
    (vaddv_u8(vget_low_u8(masked)) as u16) | ((vaddv_u8(vget_high_u8(masked)) as u16) << 8)
}

#[cfg(target_arch = "aarch64")]
unsafe fn scan_json_block64_neon(block: &[u8; 64]) -> JsonStructuralMask {
    use std::arch::aarch64::*;
    let (mut sm, mut qm, mut bm, mut wm) = (0u64, 0u64, 0u64, 0u64);
    for lane in 0..4usize {
        let v = vld1q_u8(block.as_ptr().add(lane * 16));
        macro_rules! eq { ($c:expr) => { vceqq_u8(v, vdupq_n_u8($c)) }; }
        let s = vorrq_u8(
            vorrq_u8(vorrq_u8(eq!(b'{'), eq!(b'}')), vorrq_u8(eq!(b'['), eq!(b']'))),
            vorrq_u8(eq!(b':'), eq!(b',')),
        );
        let w = vorrq_u8(vorrq_u8(eq!(b' '), eq!(b'\n')), vorrq_u8(eq!(b'\r'), eq!(b'\t')));
        let sh = lane * 16;
        sm |= (neon_movemask(s) as u64) << sh;
        qm |= (neon_movemask(eq!(b'"')) as u64) << sh;
        bm |= (neon_movemask(eq!(b'\\')) as u64) << sh;
        wm |= (neon_movemask(w) as u64) << sh;
    }
    JsonStructuralMask { struct_mask: sm, quote_mask: qm, backslash_mask: bm, whitespace_mask: wm }
}

pub fn scan_json_block64_swar(block: &[u8; 64]) -> JsonStructuralMask {
    #[inline(always)]
    fn eq8(word: u64, byte: u8) -> u64 {
        let x = word ^ (0x0101_0101_0101_0101u64 * (byte as u64));
        (x.wrapping_sub(0x0101_0101_0101_0101u64)) & !x & 0x8080_8080_8080_8080u64
    }
    #[inline(always)]
    fn pack8(msb: u64) -> u64 { ((msb >> 7).wrapping_mul(0x0102_0408_1020_4080u64)) >> 56 }
    let (mut sm, mut qm, mut bm, mut wm) = (0u64, 0u64, 0u64, 0u64);
    for k in 0..8usize {
        let w = u64::from_le_bytes(block[k * 8..k * 8 + 8].try_into().unwrap());
        let s = eq8(w, b'{') | eq8(w, b'}') | eq8(w, b'[') | eq8(w, b']') | eq8(w, b':') | eq8(w, b',');
        let ws = eq8(w, b' ') | eq8(w, b'\n') | eq8(w, b'\r') | eq8(w, b'\t');
        let sh = k * 8;
        sm |= pack8(s) << sh;
        qm |= pack8(eq8(w, b'"')) << sh;
        bm |= pack8(eq8(w, b'\\')) << sh;
        wm |= pack8(ws) << sh;
    }
    JsonStructuralMask { struct_mask: sm, quote_mask: qm, backslash_mask: bm, whitespace_mask: wm }
}

#[inline]
fn prefix_xor_u64(mut x: u64) -> u64 {
    x ^= x << 1; x ^= x << 2; x ^= x << 4; x ^= x << 8; x ^= x << 16; x ^= x << 32; x
}

#[inline]
fn compute_escaped_mask(bs: u64, prev_escaped: &mut u64) -> u64 {
    if bs == 0 { let esc = *prev_escaped; *prev_escaped = 0; return esc; }
    let mut escaped = *prev_escaped;
    let mut cur = bs & !escaped;
    let mut carry = 0u64;
    while cur != 0 {
        let s = cur.trailing_zeros();
        let len = (!(cur >> s)).trailing_zeros();
        if s + len >= 64 { cur = 0; } else { cur &= !(((1u64 << len) - 1) << s); }
        let within = if len >= 64 { u64::MAX } else { (1u64 << len) - 1 };
        let mut local = 0xAAAA_AAAA_AAAA_AAAAu64 & within;
        if (len & 1) == 1 { if s + len < 64 { local |= 1u64 << len; } else { carry = 1; } }
        escaped |= local << s;
    }
    *prev_escaped = carry;
    escaped
}

/// Builds a SIMD structural tape of JSON structural tokens outside string literals plus quotes.
pub fn index_json_structural(input: &[u8], out_positions: &mut Vec<u32>) -> usize {
    out_positions.clear();
    let (mut prev_esc, mut prev_in_str, mut off) = (0u64, 0u64, 0usize);
    while off < input.len() {
        let rem = input.len() - off;
        let mask = if rem >= 64 {
            scan_json_block64(input[off..off + 64].try_into().unwrap())
        } else {
            let mut tmp = [b' '; 64];
            tmp[..rem].copy_from_slice(&input[off..]);
            scan_json_block64(&tmp)
        };
        let valid = if rem >= 64 { u64::MAX } else { (1u64 << rem) - 1 };
        let escaped = compute_escaped_mask(mask.backslash_mask & valid, &mut prev_esc);
        let quotes = (mask.quote_mask & valid) & !escaped;
        let in_str = prefix_xor_u64(quotes) ^ prev_in_str;
        prev_in_str = ((in_str as i64) >> 63) as u64;
        let mut hits = ((mask.struct_mask & !in_str) | quotes) & valid;
        while hits != 0 {
            let tz = hits.trailing_zeros() as usize;
            hits &= hits - 1;
            out_positions.push((off + tz) as u32);
        }
        off += 64;
    }
    out_positions.len()
}

/// Counts occurrences of `needle` inside `buf` using SIMD.
#[inline]
pub fn count_byte_simd(buf: &[u8], needle: u8) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512bw") && std::arch::is_x86_feature_detected!("avx512f") {
            return unsafe { count_byte_avx512(buf, needle) };
        }
        if std::arch::is_x86_feature_detected!("avx2") { return unsafe { count_byte_avx2(buf, needle) }; }
    }
    #[cfg(target_arch = "aarch64")] { return unsafe { count_byte_neon(buf, needle) }; }
    #[allow(unreachable_code)]
    buf.iter().filter(|&&b| b == needle).count()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn count_byte_avx512(buf: &[u8], needle: u8) -> usize {
    use std::arch::x86_64::*;
    let (vn, mut pos, mut count) = (_mm512_set1_epi8(needle as i8), 0usize, 0usize);
    while pos + 64 <= buf.len() {
        let v = _mm512_loadu_si512(buf.as_ptr().add(pos) as *const _);
        count += _mm512_cmpeq_epi8_mask(v, vn).count_ones() as usize;
        pos += 64;
    }
    count + buf[pos..].iter().filter(|&&b| b == needle).count()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn count_byte_avx2(buf: &[u8], needle: u8) -> usize {
    use std::arch::x86_64::*;
    let (vn, mut pos, mut count) = (_mm256_set1_epi8(needle as i8), 0usize, 0usize);
    while pos + 32 <= buf.len() {
        let v = _mm256_loadu_si256(buf.as_ptr().add(pos) as *const __m256i);
        count += (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, vn)) as u32).count_ones() as usize;
        pos += 32;
    }
    count + buf[pos..].iter().filter(|&&b| b == needle).count()
}

#[cfg(target_arch = "aarch64")]
unsafe fn count_byte_neon(buf: &[u8], needle: u8) -> usize {
    use std::arch::aarch64::*;
    let (vn, mut pos, mut count) = (vdupq_n_u8(needle), 0usize, 0usize);
    while pos + 16 <= buf.len() {
        count += vaddvq_u8(vshrq_n_u8::<7>(vceqq_u8(vld1q_u8(buf.as_ptr().add(pos)), vn))) as usize;
        pos += 16;
    }
    count + buf[pos..].iter().filter(|&&b| b == needle).count()
}

/// SIMD-accelerated search for `\r\n\r\n` HTTP/1.1 header terminator.
#[inline]
pub fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 { return None; }
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") { return unsafe { find_crlfcrlf_avx2(buf) }; }
    #[cfg(target_arch = "aarch64")] { return unsafe { find_crlfcrlf_neon(buf) }; }
    #[allow(unreachable_code)]
    find_crlfcrlf_tail(buf, 0)
}

#[inline]
fn find_crlfcrlf_tail(buf: &[u8], mut i: usize) -> Option<usize> {
    let (limit, target) = (buf.len() - 3, u32::from_le_bytes(*b"\r\n\r\n"));
    while i < limit {
        if buf[i] == b'\r' && unsafe { (buf.as_ptr().add(i) as *const u32).read_unaligned() } == target {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_crlfcrlf_avx2(buf: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let (vr, target, limit, mut i) = (_mm256_set1_epi8(b'\r' as i8), u32::from_le_bytes(*b"\r\n\r\n"), buf.len() - 3, 0usize);
    while i + 32 <= limit {
        let mut m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_loadu_si256(buf.as_ptr().add(i) as *const __m256i), vr)) as u32;
        while m != 0 {
            let pos = i + m.trailing_zeros() as usize;
            m &= m - 1;
            if (buf.as_ptr().add(pos) as *const u32).read_unaligned() == target { return Some(pos); }
        }
        i += 32;
    }
    find_crlfcrlf_tail(buf, i)
}

#[cfg(target_arch = "aarch64")]
unsafe fn find_crlfcrlf_neon(buf: &[u8]) -> Option<usize> {
    use std::arch::aarch64::*;
    let (vr, target, limit, mut i) = (vdupq_n_u8(b'\r'), u32::from_le_bytes(*b"\r\n\r\n"), buf.len() - 3, 0usize);
    while i + 16 <= limit {
        let mut m = neon_movemask(vceqq_u8(vld1q_u8(buf.as_ptr().add(i)), vr));
        while m != 0 {
            let pos = i + m.trailing_zeros() as usize;
            m &= m - 1;
            if (buf.as_ptr().add(pos) as *const u32).read_unaligned() == target { return Some(pos); }
        }
        i += 16;
    }
    find_crlfcrlf_tail(buf, i)
}

/// Statistics collected by `scan_utf8_logs` — bit-exact mirror of `W5_utf8_hash.mjs`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Utf8LogStats {
    pub lines: u64,
    pub tokens: u64,
    pub codepoints: u64,
    pub err_count: u64,
    pub latency_sum: u64,
}

/// Streaming state for L1-cache-tiled UTF-8 validation + tokenization + log field extraction.
#[derive(Debug, Clone, Copy, Default)]
pub struct Utf8ScanState {
    utf8_carry: u8,
    prev_non_delim: u8,
    prev_was_s: u8,
    stats: Utf8LogStats,
}

impl Utf8ScanState {
    #[inline]
    pub const fn new() -> Self {
        Self { utf8_carry: 0, prev_non_delim: 0, prev_was_s: 0, stats: Utf8LogStats { lines: 0, tokens: 0, codepoints: 0, err_count: 0, latency_sum: 0 } }
    }

    #[inline]
    pub fn finish(self) -> Result<Utf8LogStats, CodecError> {
        if self.utf8_carry != 0 { return Err(CodecError::InvalidUtf8(self.stats.codepoints as usize)); }
        Ok(self.stats)
    }
}

pub fn scan_utf8_logs(buf: &[u8]) -> Result<Utf8LogStats, CodecError> {
    let mut state = Utf8ScanState::new();
    scan_utf8_log_range(buf, 0, buf.len(), &mut state)?;
    state.finish()
}

pub fn validate_utf8(buf: &[u8]) -> Result<u64, CodecError> { Ok(scan_utf8_logs(buf)?.codepoints) }

/// Scans `buf[start..end]` updating `state` (dispatches AVX-512BW / AVX2 / NEON / scalar).
pub fn scan_utf8_log_range(buf: &[u8], start: usize, end: usize, state: &mut Utf8ScanState) -> Result<(), CodecError> {
    debug_assert!(start <= end && end <= buf.len());
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vl")
        { return unsafe { scan_utf8_log_range_avx512(buf, start, end, state) }; }
        if std::arch::is_x86_feature_detected!("avx2") {
            return unsafe { scan_utf8_log_range_avx2(buf, start, end, state) };
        }
    }
    #[cfg(target_arch = "aarch64")] { return unsafe { scan_utf8_log_range_neon(buf, start, end, state) }; }
    #[allow(unreachable_code)]
    scan_utf8_log_range_scalar(buf, start, end, state)
}

#[inline(always)]
fn handle_s_eq(buf: &[u8], p: usize, err_count: &mut u64, latency_sum: &mut u64) {
    let ptr = buf.as_ptr();
    if p >= 6 {
        let w4 = unsafe { (ptr.add(p - 6) as *const u32).read_unaligned() };
        if w4 == u32::from_le_bytes(*b"stat") && unsafe { *ptr.add(p - 2) } == b'u' {
            if parse_digits_inline(buf, p + 1) >= 500 { *err_count += 1; }
            return;
        }
    }
    if p >= 10 && unsafe { (ptr.add(p - 5) as *const u32).read_unaligned() } == u32::from_le_bytes(*b"cy_u") {
        *latency_sum += parse_digits_inline(buf, p + 1);
    }
}

#[inline(always)]
fn parse_digits_inline(buf: &[u8], j: usize) -> u64 {
    let (n, ptr) = (buf.len(), buf.as_ptr());
    if j + 5 <= n && unsafe { *ptr.add(j + 4) }.wrapping_sub(b'0') >= 10 {
        let d0 = unsafe { *ptr.add(j) }.wrapping_sub(b'0');
        let d1 = unsafe { *ptr.add(j + 1) }.wrapping_sub(b'0');
        let d2 = unsafe { *ptr.add(j + 2) }.wrapping_sub(b'0');
        let d3 = unsafe { *ptr.add(j + 3) }.wrapping_sub(b'0');
        let m0 = d0 < 10;
        let m1 = m0 & (d1 < 10);
        let m2 = m1 & (d2 < 10);
        let m3 = m2 & (d3 < 10);
        let mut val = if m0 { d0 as u64 } else { 0 };
        if m1 { val = val * 10 + d1 as u64; }
        if m2 { val = val * 10 + d2 as u64; }
        if m3 { val = val * 10 + d3 as u64; }
        return val;
    }
    let (mut k, mut val) = (j, 0u64);
    while k < n {
        let d = unsafe { *ptr.add(k) }.wrapping_sub(b'0');
        if d >= 10 { break; }
        val = val * 10 + d as u64;
        k += 1;
    }
    val
}

/// Scalar reference UTF-8 log scanner (also finishes SIMD tail bytes).
pub fn scan_utf8_log_range_scalar(buf: &[u8], start: usize, end: usize, state: &mut Utf8ScanState) -> Result<(), CodecError> {
    let (mut carry, mut prev_non, mut prev_s) = (state.utf8_carry, state.prev_non_delim, state.prev_was_s);
    let (mut lines, mut tokens, mut codepoints) = (state.stats.lines, state.stats.tokens, state.stats.codepoints);
    let (mut err_count, mut latency_sum) = (state.stats.err_count, state.stats.latency_sum);
    for p in start..end {
        let b = unsafe { *buf.get_unchecked(p) };
        let is_cont = (b & 0xc0) == 0x80;
        if is_cont != ((carry & 1) != 0) { return Err(CodecError::InvalidUtf8(p)); }
        carry >>= 1;
        if !is_cont {
            codepoints += 1;
            if b >= 0xf8 { return Err(CodecError::InvalidUtf8(p)); }
            else if b >= 0xf0 { carry = 0b111; }
            else if b >= 0xe0 { carry = 0b011; }
            else if b >= 0xc0 { carry = 0b001; }
        }
        if b == b'\n' { lines += 1; prev_non = 0; prev_s = 0; }
        else if b == b' ' { prev_non = 0; prev_s = 0; }
        else {
            if prev_non == 0 { tokens += 1; prev_non = 1; }
            if b == b'=' && prev_s != 0 { handle_s_eq(buf, p, &mut err_count, &mut latency_sum); }
            prev_s = (b == b's') as u8;
        }
    }
    state.utf8_carry = carry; state.prev_non_delim = prev_non; state.prev_was_s = prev_s;
    state.stats = Utf8LogStats { lines, tokens, codepoints, err_count, latency_sum };
    Ok(())
}

/// Shared bitmask reduction step for 16B / 32B / 64B SIMD UTF-8 log scan loops.
macro_rules! step_utf8_mask {
    ($bits:expr, $mask_ty:ty, $buf:expr, $pos:expr,
     $m_nl:expr, $m_sp:expr, $m_eq:expr, $m_s:expr, $mc:expr, $m234:expr, $m34:expr, $m4:expr, $mbad:expr,
     $carry:expr, $prev_non:expr, $prev_s:expr, $err_acc:expr,
     $lines:expr, $tokens:expr, $codepoints:expr, $err_count:expr, $latency_sum:expr) => {{
        let expected: $mask_ty = ($m234 << 1) | ($m34 << 2) | ($m4 << 3) | $carry;
        $carry = ($m234 >> ($bits - 1)) | ($m34 >> ($bits - 2)) | ($m4 >> ($bits - 3));
        $err_acc |= (expected ^ $mc) | $mbad;
        $lines += $m_nl.count_ones() as u64;
        $codepoints += ($bits as u64) - ($mc.count_ones() as u64);
        let m_non: $mask_ty = !($m_nl | $m_sp);
        $tokens += (m_non & !((m_non << 1) | $prev_non)).count_ones() as u64;
        $prev_non = m_non >> ($bits - 1);
        let mut m_seq: $mask_ty = $m_eq & (($m_s << 1) | $prev_s);
        $prev_s = $m_s >> ($bits - 1);
        while m_seq != 0 {
            let tz = m_seq.trailing_zeros() as usize;
            m_seq &= m_seq - 1;
            handle_s_eq($buf, $pos + tz, &mut $err_count, &mut $latency_sum);
        }
    }};
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn scan_utf8_log_range_avx512(buf: &[u8], start: usize, end: usize, state: &mut Utf8ScanState) -> Result<(), CodecError> {
    use std::arch::x86_64::*;
    let (v_nl, v_sp, v_eq, v_s) = (_mm512_set1_epi8(b'\n' as i8), _mm512_set1_epi8(b' ' as i8), _mm512_set1_epi8(b'=' as i8), _mm512_set1_epi8(b's' as i8));
    let (v_n64, v_c0, v_e0, v_f0, v_f8) = (_mm512_set1_epi8(-64i8), _mm512_set1_epi8(0xc0u8 as i8), _mm512_set1_epi8(0xe0u8 as i8), _mm512_set1_epi8(0xf0u8 as i8), _mm512_set1_epi8(0xf8u8 as i8));
    let (mut carry, mut prev_non, mut prev_s, mut err_acc) = (state.utf8_carry as u64, state.prev_non_delim as u64, state.prev_was_s as u64, 0u64);
    let (mut lines, mut tokens, mut codepoints, mut err_count, mut latency_sum) = (state.stats.lines, state.stats.tokens, state.stats.codepoints, state.stats.err_count, state.stats.latency_sum);
    let (ptr, mut pos) = (buf.as_ptr(), start);
    while pos + 64 <= end {
        let v = _mm512_loadu_si512(ptr.add(pos) as *const _);
        let (m_nl, m_sp, m_eq, m_s) = (_mm512_cmpeq_epi8_mask(v, v_nl), _mm512_cmpeq_epi8_mask(v, v_sp), _mm512_cmpeq_epi8_mask(v, v_eq), _mm512_cmpeq_epi8_mask(v, v_s));
        let (mc, m234, m34, m4, mbad) = (_mm512_cmplt_epi8_mask(v, v_n64), _mm512_cmpge_epu8_mask(v, v_c0), _mm512_cmpge_epu8_mask(v, v_e0), _mm512_cmpge_epu8_mask(v, v_f0), _mm512_cmpge_epu8_mask(v, v_f8));
        step_utf8_mask!(64, u64, buf, pos, m_nl, m_sp, m_eq, m_s, mc, m234, m34, m4, mbad, carry, prev_non, prev_s, err_acc, lines, tokens, codepoints, err_count, latency_sum);
        pos += 64;
    }
    if err_acc != 0 { return Err(CodecError::InvalidUtf8(start)); }
    state.utf8_carry = carry as u8; state.prev_non_delim = prev_non as u8; state.prev_was_s = prev_s as u8;
    state.stats = Utf8LogStats { lines, tokens, codepoints, err_count, latency_sum };
    if pos < end { scan_utf8_log_range_scalar(buf, pos, end, state)?; }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_utf8_log_range_avx2(buf: &[u8], start: usize, end: usize, state: &mut Utf8ScanState) -> Result<(), CodecError> {
    use std::arch::x86_64::*;
    let (v_nl, v_sp, v_eq, v_s) = (_mm256_set1_epi8(b'\n' as i8), _mm256_set1_epi8(b' ' as i8), _mm256_set1_epi8(b'=' as i8), _mm256_set1_epi8(b's' as i8));
    let (v_n64, v_x80, v_63, v_95, v_111, v_119) = (_mm256_set1_epi8(-64i8), _mm256_set1_epi8(0x80u8 as i8), _mm256_set1_epi8(63), _mm256_set1_epi8(95), _mm256_set1_epi8(111), _mm256_set1_epi8(119));
    let (mut carry, mut prev_non, mut prev_s, mut err_acc) = (state.utf8_carry as u32, state.prev_non_delim as u32, state.prev_was_s as u32, 0u32);
    let (mut lines, mut tokens, mut codepoints, mut err_count, mut latency_sum) = (state.stats.lines, state.stats.tokens, state.stats.codepoints, state.stats.err_count, state.stats.latency_sum);
    let (ptr, mut pos) = (buf.as_ptr(), start);
    while pos + 32 <= end {
        let v = _mm256_loadu_si256(ptr.add(pos) as *const __m256i);
        let m_nl = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_nl)) as u32;
        let m_sp = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_sp)) as u32;
        let m_eq = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_eq)) as u32;
        let m_s = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_s)) as u32;
        let mc = _mm256_movemask_epi8(_mm256_cmpgt_epi8(v_n64, v)) as u32;
        let vo = _mm256_xor_si256(v, v_x80);
        let m234 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(vo, v_63)) as u32;
        let m34 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(vo, v_95)) as u32;
        let m4 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(vo, v_111)) as u32;
        let mbad = _mm256_movemask_epi8(_mm256_cmpgt_epi8(vo, v_119)) as u32;
        step_utf8_mask!(32, u32, buf, pos, m_nl, m_sp, m_eq, m_s, mc, m234, m34, m4, mbad, carry, prev_non, prev_s, err_acc, lines, tokens, codepoints, err_count, latency_sum);
        pos += 32;
    }
    if err_acc != 0 { return Err(CodecError::InvalidUtf8(start)); }
    state.utf8_carry = carry as u8; state.prev_non_delim = prev_non as u8; state.prev_was_s = prev_s as u8;
    state.stats = Utf8LogStats { lines, tokens, codepoints, err_count, latency_sum };
    if pos < end { scan_utf8_log_range_scalar(buf, pos, end, state)?; }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
unsafe fn scan_utf8_log_range_neon(buf: &[u8], start: usize, end: usize, state: &mut Utf8ScanState) -> Result<(), CodecError> {
    use std::arch::aarch64::*;
    let (v_nl, v_sp, v_eq, v_s) = (vdupq_n_u8(b'\n'), vdupq_n_u8(b' '), vdupq_n_u8(b'='), vdupq_n_u8(b's'));
    let (v_n64, v_c0, v_e0, v_f0, v_f8) = (vdupq_n_s8(-64), vdupq_n_u8(0xc0), vdupq_n_u8(0xe0), vdupq_n_u8(0xf0), vdupq_n_u8(0xf8));
    let (mut carry, mut prev_non, mut prev_s, mut err_acc) = (state.utf8_carry as u16, state.prev_non_delim as u16, state.prev_was_s as u16, 0u16);
    let (mut lines, mut tokens, mut codepoints, mut err_count, mut latency_sum) = (state.stats.lines, state.stats.tokens, state.stats.codepoints, state.stats.err_count, state.stats.latency_sum);
    let (ptr, mut pos) = (buf.as_ptr(), start);
    while pos + 16 <= end {
        let v = vld1q_u8(ptr.add(pos));
        let (m_nl, m_sp, m_eq, m_s) = (neon_movemask(vceqq_u8(v, v_nl)), neon_movemask(vceqq_u8(v, v_sp)), neon_movemask(vceqq_u8(v, v_eq)), neon_movemask(vceqq_u8(v, v_s)));
        let (mc, m234, m34, m4, mbad) = (neon_movemask(vcltq_s8(vreinterpretq_s8_u8(v), v_n64)), neon_movemask(vcgeq_u8(v, v_c0)), neon_movemask(vcgeq_u8(v, v_e0)), neon_movemask(vcgeq_u8(v, v_f0)), neon_movemask(vcgeq_u8(v, v_f8)));
        step_utf8_mask!(16, u16, buf, pos, m_nl, m_sp, m_eq, m_s, mc, m234, m34, m4, mbad, carry, prev_non, prev_s, err_acc, lines, tokens, codepoints, err_count, latency_sum);
        pos += 16;
    }
    if err_acc != 0 { return Err(CodecError::InvalidUtf8(start)); }
    state.utf8_carry = carry as u8; state.prev_non_delim = prev_non as u8; state.prev_was_s = prev_s as u8;
    state.stats = Utf8LogStats { lines, tokens, codepoints, err_count, latency_sum };
    if pos < end { scan_utf8_log_range_scalar(buf, pos, end, state)?; }
    Ok(())
}

// ---------------------------------------------------------------------------
// Zero-allocation fast ASCII integer & float parsing / formatting
// ---------------------------------------------------------------------------

const DIGIT_PAIRS: &[u8; 200] = b"\
0001020304050607080910111213141516171819202122232425262728293031323334353637383940414243444546474849\
5051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
pub fn write_u64_fast(mut n: u64, dst: &mut [u8]) -> Result<usize, CodecError> {
    let (mut tmp, mut cur) = ([0u8; 20], 20usize);
    while n >= 10_000 {
        let rem = (n % 10_000) as usize;
        n /= 10_000;
        let (d1, d2) = ((rem / 100) * 2, (rem % 100) * 2);
        cur -= 4;
        tmp[cur..cur + 2].copy_from_slice(&DIGIT_PAIRS[d1..d1 + 2]);
        tmp[cur + 2..cur + 4].copy_from_slice(&DIGIT_PAIRS[d2..d2 + 2]);
    }
    let mut rem = n as usize;
    if rem >= 100 {
        let d = (rem % 100) * 2;
        rem /= 100;
        cur -= 2;
        tmp[cur..cur + 2].copy_from_slice(&DIGIT_PAIRS[d..d + 2]);
    }
    if rem >= 10 {
        cur -= 2;
        tmp[cur..cur + 2].copy_from_slice(&DIGIT_PAIRS[rem * 2..rem * 2 + 2]);
    } else {
        cur -= 1;
        tmp[cur] = b'0' + rem as u8;
    }
    let len = 20 - cur;
    if dst.len() < len { return Err(CodecError::BufferTooSmall); }
    dst[..len].copy_from_slice(&tmp[cur..]);
    Ok(len)
}

#[inline]
pub fn write_i64_fast(n: i64, dst: &mut [u8]) -> Result<usize, CodecError> {
    if n < 0 {
        if dst.is_empty() { return Err(CodecError::BufferTooSmall); }
        dst[0] = b'-';
        Ok(1 + write_u64_fast(n.unsigned_abs(), &mut dst[1..])?)
    } else {
        write_u64_fast(n as u64, dst)
    }
}

#[inline]
pub fn parse_u64_fast(bytes: &[u8]) -> Option<(u64, usize)> {
    let d0 = bytes.first()?.wrapping_sub(b'0');
    if d0 >= 10 { return None; }
    let (mut val, mut i) = (d0 as u64, 1usize);
    while i < bytes.len() {
        let d = bytes[i].wrapping_sub(b'0');
        if d >= 10 { break; }
        val = val.checked_mul(10)?.checked_add(d as u64)?;
        i += 1;
    }
    Some((val, i))
}

#[inline]
pub fn parse_i64_fast(bytes: &[u8]) -> Option<(i64, usize)> {
    if *bytes.first()? == b'-' {
        let (mag, n) = parse_u64_fast(&bytes[1..])?;
        let v = if mag == (i64::MIN as u64) { i64::MIN }
                else if mag <= (i64::MAX as u64) { -(mag as i64) }
                else { return None; };
        Some((v, n + 1))
    } else {
        let (mag, n) = parse_u64_fast(bytes)?;
        if mag > (i64::MAX as u64) { return None; }
        Some((mag as i64, n))
    }
}

pub fn parse_f64_fast(bytes: &[u8]) -> Option<(f64, usize)> {
    let mut i = 0usize;
    let neg = if *bytes.first()? == b'-' { i = 1; true } else { false };
    if i >= bytes.len() || !bytes[i].is_ascii_digit() { return None; }
    let (mut mant, mut digits, mut exp10) = (0u64, 0usize, 0i32);
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        if digits < 18 { mant = mant * 10 + (bytes[i] - b'0') as u64; digits += 1; } else { exp10 += 1; }
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        if i >= bytes.len() || !bytes[i].is_ascii_digit() { return None; }
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            if digits < 18 { mant = mant * 10 + (bytes[i] - b'0') as u64; digits += 1; exp10 -= 1; }
            i += 1;
        }
    }
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        i += 1;
        let eneg = if i < bytes.len() && matches!(bytes[i], b'-' | b'+') { let r = bytes[i] == b'-'; i += 1; r } else { false };
        let (em, el) = parse_u64_fast(&bytes[i..])?;
        i += el;
        exp10 += (em.min(400) as i32) * if eneg { -1 } else { 1 };
    }
    const POW10: [f64; 23] = [1e0,1e1,1e2,1e3,1e4,1e5,1e6,1e7,1e8,1e9,1e10,1e11,1e12,1e13,1e14,1e15,1e16,1e17,1e18,1e19,1e20,1e21,1e22];
    let v = if digits <= 15 && (-22..=22).contains(&exp10) {
        let s = if exp10 >= 0 { (mant as f64) * POW10[exp10 as usize] } else { (mant as f64) / POW10[(-exp10) as usize] };
        if neg { -s } else { s }
    } else {
        std::str::from_utf8(&bytes[..i]).ok()?.parse::<f64>().ok()?
    };
    Some((v, i))
}

pub fn write_f64_fast(val: f64, frac_digits: u32, dst: &mut [u8]) -> Result<usize, CodecError> {
    if !val.is_finite() { return Err(CodecError::InvalidJson(0)); }
    let mut pos = 0usize;
    let abs = if val.is_sign_negative() && val != 0.0 {
        if dst.is_empty() { return Err(CodecError::BufferTooSmall); }
        dst[0] = b'-'; pos = 1; -val
    } else { val.abs() };
    let fd = frac_digits.min(9);
    let scale = 10u64.pow(fd);
    let scaled = (abs * (scale as f64) + 0.5).floor() as u64;
    pos += write_u64_fast(scaled / scale, &mut dst[pos..])?;
    let frac = scaled % scale;
    if fd > 0 && frac > 0 {
        if pos >= dst.len() { return Err(CodecError::BufferTooSmall); }
        dst[pos] = b'.'; pos += 1;
        let (mut fbuf, mut rem) = ([b'0'; 10], frac);
        for k in (0..fd as usize).rev() { fbuf[k] = b'0' + (rem % 10) as u8; rem /= 10; }
        let mut trim = fd as usize;
        while trim > 1 && fbuf[trim - 1] == b'0' { trim -= 1; }
        if pos + trim > dst.len() { return Err(CodecError::BufferTooSmall); }
        dst[pos..pos + trim].copy_from_slice(&fbuf[..trim]);
        pos += trim;
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_structural_simd_matches_swar_and_escapes() {
        let sample = br#"{"a":"x\"y\\z","b":[1,2,{"c":"hello\\\"world\\\\"}],"d":true}  "#;
        let mut blk = [b' '; 64];
        blk[..sample.len().min(64)].copy_from_slice(&sample[..sample.len().min(64)]);
        assert_eq!(scan_json_block64(&blk), scan_json_block64_swar(&blk));
        let mut pos = Vec::new();
        index_json_structural(sample, &mut pos);
        let chars: Vec<u8> = pos.iter().map(|&i| sample[i as usize]).collect();
        assert_eq!(chars.as_slice(), br#"{"":"","":[,,{"":""}],"":}"#);
        let mut b2 = vec![b' '; 62];
        b2.extend_from_slice(br#""\"x""#);
        index_json_structural(&b2, &mut pos);
        assert_eq!(pos, vec![62, 66]);
    }

    #[test]
    fn utf8_log_scanner_simd_matches_scalar_on_boundaries() {
        let mut data = Vec::new();
        for i in 0..200 {
            data.extend_from_slice(format!(
                "2026-12-08T01:02:03.123Z level=INFO svc=api-gw latency_us={} status={} user=u_{} msg=\"ok 请求处理完成 café 日本語 \u{1F680}\"\n",
                100 + i * 7, if i % 5 == 0 { 503 } else { 200 }, i
            ).as_bytes());
        }
        let simd_stats = scan_utf8_logs(&data).unwrap();
        let mut sc = Utf8ScanState::new();
        scan_utf8_log_range_scalar(&data, 0, data.len(), &mut sc).unwrap();
        let scalar_stats = sc.finish().unwrap();
        assert_eq!(simd_stats, scalar_stats);
        assert_eq!((simd_stats.lines, simd_stats.err_count), (200, 40));
        for step in [17usize, 63, 64, 65, 257, 1024] {
            let mut st = Utf8ScanState::new();
            let mut off = 0;
            while off < data.len() {
                let end = (off + step).min(data.len());
                scan_utf8_log_range(&data, off, end, &mut st).unwrap();
                off = end;
            }
            assert_eq!(st.finish().unwrap(), scalar_stats);
        }
        assert!(scan_utf8_logs(b"abc\x80def").is_err());
        assert!(scan_utf8_logs(b"abc\xe4\xb8").is_err());
        assert!(scan_utf8_logs(b"abc\xffdef").is_err());
    }

    #[test]
    fn fast_number_parse_and_format_roundtrip() {
        let mut buf = [0u8; 64];
        for v in [0u64, 9, 10, 99, 100, 9999, 10000, 123_456_789, u64::MAX] {
            let n = write_u64_fast(v, &mut buf).unwrap();
            assert_eq!(&buf[..n], v.to_string().as_bytes());
            assert_eq!(parse_u64_fast(&buf[..n]), Some((v, n)));
        }
        for v in [0i64, -1, -42, 42, i64::MIN, i64::MAX] {
            let n = write_i64_fast(v, &mut buf).unwrap();
            assert_eq!(&buf[..n], v.to_string().as_bytes());
            assert_eq!(parse_i64_fast(&buf[..n]), Some((v, n)));
        }
        let n = write_f64_fast(-123.4567, 4, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"-123.4567");
        let (parsed, used) = parse_f64_fast(b"-123.4567e0").unwrap();
        assert_eq!(used, 11);
        assert!((parsed + 123.4567).abs() < 1e-12);
    }
}
