//! SIMD quantized `i8` dot-product Top-K vector search (`aarch64` NEON + `x86_64` SSE2 +
//! 16-way unrolled scalar) and Reciprocal Rank Fusion (`RRF`) hybrid query executor.

use vuro_runtime_mem::ActiveMask;

use crate::fts::FtsHit;

pub const SEG_KIND_VECTOR_I8: u16 = 0x5638; // "V8"
pub const SEG_KIND_VECTOR_SCALE: u16 = 0x5653; // "VS"
pub const DEFAULT_RRF_K: f32 = 60.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VectorHit { pub row_id: u32, pub score: f32, pub raw_dot: i32 }

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HybridHit {
    pub row_id: u32,
    pub rrf_score: f32,
    pub bm25_score: f32,
    pub vector_score: f32,
    pub fts_rank: Option<u32>,
    pub vec_rank: Option<u32>,
}

/// Symmetrically quantizes an `f32` embedding into `[-127, 127]` `i8` components, returning `scale`.
pub fn quantize_f32_to_i8(src: &[f32], dst: &mut [i8]) -> f32 {
    assert_eq!(src.len(), dst.len(), "vector dimension mismatch");
    let max_abs = src.iter().fold(0.0f32, |m, &v| m.max(v.abs()));
    if max_abs <= 1e-12 || !max_abs.is_finite() {
        dst.fill(0);
        return 1.0;
    }
    let (scale, inv) = (max_abs / 127.0, 127.0 / max_abs);
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = (s * inv).round().clamp(-127.0, 127.0) as i8;
    }
    scale
}

/// Exact portable scalar `i8 -> i32` dot product reference (100% overflow-free up to `2^17` dims).
#[inline]
pub fn dot_i8_scalar(a: &[i8], b: &[i8]) -> i32 {
    let n = a.len().min(b.len());
    let (mut acc0, mut acc1, mut acc2, mut acc3) = (0i32, 0i32, 0i32, 0i32);
    let chunks = n / 16;
    for c in 0..chunks {
        let base = c * 16;
        acc0 += (a[base] as i32) * (b[base] as i32) + (a[base + 1] as i32) * (b[base + 1] as i32)
            + (a[base + 2] as i32) * (b[base + 2] as i32) + (a[base + 3] as i32) * (b[base + 3] as i32);
        acc1 += (a[base + 4] as i32) * (b[base + 4] as i32) + (a[base + 5] as i32) * (b[base + 5] as i32)
            + (a[base + 6] as i32) * (b[base + 6] as i32) + (a[base + 7] as i32) * (b[base + 7] as i32);
        acc2 += (a[base + 8] as i32) * (b[base + 8] as i32) + (a[base + 9] as i32) * (b[base + 9] as i32)
            + (a[base + 10] as i32) * (b[base + 10] as i32) + (a[base + 11] as i32) * (b[base + 11] as i32);
        acc3 += (a[base + 12] as i32) * (b[base + 12] as i32) + (a[base + 13] as i32) * (b[base + 13] as i32)
            + (a[base + 14] as i32) * (b[base + 14] as i32) + (a[base + 15] as i32) * (b[base + 15] as i32);
    }
    let mut rem = (acc0 + acc1) + (acc2 + acc3);
    for i in (chunks * 16)..n { rem += (a[i] as i32) * (b[i] as i32); }
    rem
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn neon_dot32_ptr(row_ptr: *const i8, q0: std::arch::aarch64::int8x16_t, q1: std::arch::aarch64::int8x16_t) -> i32 {
    use std::arch::aarch64::*;
    let (v0, v1) = (vld1q_s8(row_ptr), vld1q_s8(row_ptr.add(16)));
    let mut acc = vpaddlq_s16(vmull_s8(vget_low_s8(v0), vget_low_s8(q0)));
    acc = vpadalq_s16(acc, vmull_high_s8(v0, q0));
    acc = vpadalq_s16(acc, vmull_s8(vget_low_s8(v1), vget_low_s8(q1)));
    acc = vpadalq_s16(acc, vmull_high_s8(v1, q1));
    vaddvq_s32(acc)
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn dot_i8_neon(a: &[i8], b: &[i8]) -> i32 {
    use std::arch::aarch64::*;
    let (n, ap, bp) = (a.len().min(b.len()), a.as_ptr(), b.as_ptr());
    let (mut acc, mut i) = (vdupq_n_s32(0), 0usize);
    while i + 32 <= n {
        let (va0, vb0) = (vld1q_s8(ap.add(i)), vld1q_s8(bp.add(i)));
        let (va1, vb1) = (vld1q_s8(ap.add(i + 16)), vld1q_s8(bp.add(i + 16)));
        acc = vpadalq_s16(acc, vmull_s8(vget_low_s8(va0), vget_low_s8(vb0)));
        acc = vpadalq_s16(acc, vmull_high_s8(va0, vb0));
        acc = vpadalq_s16(acc, vmull_s8(vget_low_s8(va1), vget_low_s8(vb1)));
        acc = vpadalq_s16(acc, vmull_high_s8(va1, vb1));
        i += 32;
    }
    while i + 16 <= n {
        let (va, vb) = (vld1q_s8(ap.add(i)), vld1q_s8(bp.add(i)));
        acc = vpadalq_s16(acc, vmull_s8(vget_low_s8(va), vget_low_s8(vb)));
        acc = vpadalq_s16(acc, vmull_high_s8(va, vb));
        i += 16;
    }
    let mut sum = vaddvq_s32(acc);
    while i < n { sum += (*ap.add(i) as i32) * (*bp.add(i) as i32); i += 1; }
    sum
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn dot_i8_sse2(a: &[i8], b: &[i8]) -> i32 {
    use std::arch::x86_64::*;
    let (n, ap, bp) = (a.len().min(b.len()), a.as_ptr(), b.as_ptr());
    let (mut acc, zero, mut i) = (_mm_setzero_si128(), _mm_setzero_si128(), 0usize);
    while i + 16 <= n {
        let va = _mm_loadu_si128(ap.add(i) as *const __m128i);
        let vb = _mm_loadu_si128(bp.add(i) as *const __m128i);
        let (sa, sb) = (_mm_cmpgt_epi8(zero, va), _mm_cmpgt_epi8(zero, vb));
        acc = _mm_add_epi32(acc, _mm_madd_epi16(_mm_unpacklo_epi8(va, sa), _mm_unpacklo_epi8(vb, sb)));
        acc = _mm_add_epi32(acc, _mm_madd_epi16(_mm_unpackhi_epi8(va, sa), _mm_unpackhi_epi8(vb, sb)));
        i += 16;
    }
    let sum64 = _mm_add_epi32(acc, _mm_shuffle_epi32(acc, 0b01_00_11_10));
    let mut sum = _mm_cvtsi128_si32(_mm_add_epi32(sum64, _mm_shuffle_epi32(sum64, 0b10_11_00_01)));
    while i < n { sum += (*ap.add(i) as i32) * (*bp.add(i) as i32); i += 1; }
    sum
}

#[inline]
pub fn dot_i8_simd(a: &[i8], b: &[i8]) -> i32 {
    #[cfg(target_arch = "aarch64")] { return unsafe { dot_i8_neon(a, b) }; }
    #[cfg(target_arch = "x86_64")] { return unsafe { dot_i8_sse2(a, b) }; }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))] { dot_i8_scalar(a, b) }
}

/// Scans a contiguous 64-byte-aligned `[i8; row_count * dim]` column slab for the Top-K highest
/// inner-product vectors, keeping query registers pinned in SIMD registers across rows.
pub fn search_vector_topk_i8(
    vectors_col: &[i8], scales_col: &[f32], row_count: usize, dim: usize,
    query_i8: &[i8], query_scale: f32, uniform_unit_scales: bool, top_k: usize, filter: Option<&ActiveMask>,
) -> Vec<VectorHit> {
    if top_k == 0 || row_count == 0 || dim == 0 || query_i8.len() != dim { return Vec::new(); }
    assert!(vectors_col.len() >= row_count * dim && (uniform_unit_scales || scales_col.len() >= row_count));

    let mut heap: Vec<VectorHit> = Vec::with_capacity(top_k + 1);
    let q_mult = if query_scale > 0.0 { query_scale } else { 1.0 };

    if filter.is_none() && uniform_unit_scales {
        let mut min_dot = i32::MIN;
        #[cfg(target_arch = "aarch64")]
        if dim == 32 {
            unsafe {
                use std::arch::aarch64::vld1q_s8;
                let (q0, q1) = (vld1q_s8(query_i8.as_ptr()), vld1q_s8(query_i8.as_ptr().add(16)));
                let (base_ptr, mut r) = (vectors_col.as_ptr(), 0usize);
                while r + 4 <= row_count {
                    let p = base_ptr.add(r * 32);
                    let dots = [
                        neon_dot32_ptr(p, q0, q1), neon_dot32_ptr(p.add(32), q0, q1),
                        neon_dot32_ptr(p.add(64), q0, q1), neon_dot32_ptr(p.add(96), q0, q1),
                    ];
                    for (off, dot) in dots.into_iter().enumerate() {
                        if heap.len() < top_k || dot > min_dot {
                            push_vec_topk(&mut heap, top_k, VectorHit { row_id: (r + off) as u32, score: (dot as f32) * q_mult, raw_dot: dot });
                            if heap.len() == top_k { min_dot = heap[0].raw_dot; }
                        }
                    }
                    r += 4;
                }
                while r < row_count {
                    let dot = neon_dot32_ptr(base_ptr.add(r * 32), q0, q1);
                    if heap.len() < top_k || dot > min_dot {
                        push_vec_topk(&mut heap, top_k, VectorHit { row_id: r as u32, score: (dot as f32) * q_mult, raw_dot: dot });
                        if heap.len() == top_k { min_dot = heap[0].raw_dot; }
                    }
                    r += 1;
                }
            }
            sort_vec_hits_desc(&mut heap);
            return heap;
        }

        for r in 0..row_count {
            let dot = dot_i8_simd(&vectors_col[r * dim..(r + 1) * dim], query_i8);
            if heap.len() < top_k || dot > min_dot {
                push_vec_topk(&mut heap, top_k, VectorHit { row_id: r as u32, score: (dot as f32) * q_mult, raw_dot: dot });
                if heap.len() == top_k { min_dot = heap[0].raw_dot; }
            }
        }
        sort_vec_hits_desc(&mut heap);
        return heap;
    }

    let mut min_score = f32::NEG_INFINITY;
    let mut eval_row = |r: usize| {
        let dot = dot_i8_simd(&vectors_col[r * dim..(r + 1) * dim], query_i8);
        let score = (dot as f32) * q_mult * if uniform_unit_scales { 1.0 } else { scales_col[r] };
        if heap.len() < top_k || score > min_score {
            push_vec_topk(&mut heap, top_k, VectorHit { row_id: r as u32, score, raw_dot: dot });
            if heap.len() == top_k { min_score = heap[0].score; }
        }
    };
    if let Some(mask) = filter {
        for r in mask.iter_active() { if r >= row_count { break; } eval_row(r); }
    } else {
        for r in 0..row_count { eval_row(r); }
    }
    sort_vec_hits_desc(&mut heap);
    heap
}

/// Fuses ranked FTS BM25 hits and SIMD `i8` vector hits via Reciprocal Rank Fusion (`RRF`).
pub fn fuse_hybrid_rrf(
    fts_hits: &[FtsHit], vec_hits: &[VectorHit], top_k: usize, rrf_k: f32, fts_weight: f32, vec_weight: f32,
) -> Vec<HybridHit> {
    if top_k == 0 || (fts_hits.is_empty() && vec_hits.is_empty()) { return Vec::new(); }
    let k_const = if rrf_k > 0.0 { rrf_k } else { DEFAULT_RRF_K };
    let mut merged: Vec<HybridHit> = Vec::with_capacity(fts_hits.len() + vec_hits.len());

    for (idx, h) in fts_hits.iter().enumerate() {
        let rank = (idx + 1) as u32;
        merged.push(HybridHit {
            row_id: h.row_id, rrf_score: fts_weight / (k_const + rank as f32),
            bm25_score: h.bm25_score, vector_score: 0.0, fts_rank: Some(rank), vec_rank: None,
        });
    }
    for (idx, v) in vec_hits.iter().enumerate() {
        let rank = (idx + 1) as u32;
        merged.push(HybridHit {
            row_id: v.row_id, rrf_score: vec_weight / (k_const + rank as f32),
            bm25_score: 0.0, vector_score: v.score, fts_rank: None, vec_rank: Some(rank),
        });
    }

    merged.sort_unstable_by_key(|h| h.row_id);
    let mut write_idx = 0usize;
    for read_idx in 0..merged.len() {
        if write_idx > 0 && merged[write_idx - 1].row_id == merged[read_idx].row_id {
            let cur = merged[read_idx];
            let prev = &mut merged[write_idx - 1];
            prev.rrf_score += cur.rrf_score;
            if cur.fts_rank.is_some() { prev.fts_rank = cur.fts_rank; prev.bm25_score = cur.bm25_score; }
            if cur.vec_rank.is_some() { prev.vec_rank = cur.vec_rank; prev.vector_score = cur.vector_score; }
        } else {
            merged[write_idx] = merged[read_idx];
            write_idx += 1;
        }
    }
    merged.truncate(write_idx);
    merged.sort_unstable_by(|a, b| {
        b.rrf_score.total_cmp(&a.rrf_score)
            .then_with(|| (b.bm25_score + b.vector_score).total_cmp(&(a.bm25_score + a.vector_score)))
            .then_with(|| a.row_id.cmp(&b.row_id))
    });
    merged.truncate(top_k);
    merged
}

#[inline]
fn vec_hit_worse(a: &VectorHit, b: &VectorHit) -> bool {
    a.score.total_cmp(&b.score).then_with(|| b.row_id.cmp(&a.row_id)).is_lt()
}

#[inline]
fn push_vec_topk(heap: &mut Vec<VectorHit>, k: usize, hit: VectorHit) {
    if heap.len() < k {
        heap.push(hit);
        let mut idx = heap.len() - 1;
        while idx > 0 {
            let p = (idx - 1) >> 1;
            if vec_hit_worse(&heap[idx], &heap[p]) { heap.swap(idx, p); idx = p; } else { break; }
        }
    } else if vec_hit_worse(&heap[0], &hit) {
        heap[0] = hit;
        let (n, mut idx) = (heap.len(), 0usize);
        loop {
            let l = (idx << 1) + 1;
            if l >= n { break; }
            let s = if l + 1 < n && vec_hit_worse(&heap[l + 1], &heap[l]) { l + 1 } else { l };
            if vec_hit_worse(&heap[s], &heap[idx]) { heap.swap(idx, s); idx = s; } else { break; }
        }
    }
}

fn sort_vec_hits_desc(hits: &mut [VectorHit]) {
    hits.sort_unstable_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.row_id.cmp(&b.row_id)));
}
