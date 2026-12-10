//! Built-in inverted token + 3-char trigram Full-Text Search (`FTS`) engine with
//! 16-bit chunked Roaring posting containers (`Array` <-> `Bitmap`), MaxScore Okapi BM25
//! ranking, and `mmap` posting-block serialization.

use std::collections::HashMap;

use vuro_hardening::SeededBuildHasher;
use vuro_runtime_mem::ActiveMask;

use crate::mmap_seg::MmapSegment;
use crate::SoaError;

pub const SEG_KIND_FTS: u16 = 0x4654; // "FT"
pub const ROARING_ARRAY_MAX: usize = 4096;
const BITMAP_WORDS: usize = 1024; // 65,536 bits = 1024 * u64 (8 KiB)
const FTS_SEED_K0: u64 = 0x5645_585F_4654_5331;
const FTS_SEED_K1: u64 = 0x424D_3235_524F_4152;

type FtsMap<K, V> = HashMap<K, V, SeededBuildHasher>;

#[inline]
const fn fts_hasher() -> SeededBuildHasher { SeededBuildHasher::with_seed(FTS_SEED_K0, FTS_SEED_K1) }

#[derive(Clone)]
enum Container16 {
    Array { docs: Vec<u16>, tfs: Vec<u8> },
    Bitmap { cardinality: u32, bits: Box<[u64; BITMAP_WORDS]>, multi_tf: Vec<(u16, u8)> },
}

impl Container16 {
    fn new_array() -> Self { Self::Array { docs: Vec::new(), tfs: Vec::new() } }

    #[inline]
    fn cardinality(&self) -> u32 {
        match self { Self::Array { docs, .. } => docs.len() as u32, Self::Bitmap { cardinality, .. } => *cardinality }
    }

    #[inline] fn is_bitmap(&self) -> bool { matches!(self, Self::Bitmap { .. }) }

    fn promote_to_bitmap(&mut self) {
        let Self::Array { docs, tfs } = self else { return };
        let mut bits = Box::new([0u64; BITMAP_WORDS]);
        let mut multi_tf = Vec::new();
        for (&low, &tf) in docs.iter().zip(tfs.iter()) {
            bits[(low >> 6) as usize] |= 1u64 << (low & 63);
            if tf > 1 { multi_tf.push((low, tf)); }
        }
        *self = Self::Bitmap { cardinality: docs.len() as u32, bits, multi_tf };
    }

    fn insert_or_add(&mut self, low16: u16, tf_add: u8) -> bool {
        let tf_val = tf_add.max(1);
        match self {
            Self::Array { docs, tfs } => {
                if let Some(&last) = docs.last() {
                    if low16 > last {
                        docs.push(low16); tfs.push(tf_val);
                        if docs.len() >= ROARING_ARRAY_MAX { self.promote_to_bitmap(); }
                        return true;
                    }
                    if low16 == last {
                        let last_tf = tfs.last_mut().unwrap();
                        *last_tf = last_tf.saturating_add(tf_val);
                        return false;
                    }
                } else {
                    docs.push(low16); tfs.push(tf_val);
                    return true;
                }
                match docs.binary_search(&low16) {
                    Ok(idx) => { tfs[idx] = tfs[idx].saturating_add(tf_val); false }
                    Err(idx) => {
                        docs.insert(idx, low16); tfs.insert(idx, tf_val);
                        if docs.len() >= ROARING_ARRAY_MAX { self.promote_to_bitmap(); }
                        true
                    }
                }
            }
            Self::Bitmap { cardinality, bits, multi_tf } => {
                let w = &mut bits[(low16 >> 6) as usize];
                let mask = 1u64 << (low16 & 63);
                if (*w & mask) == 0 {
                    *w |= mask;
                    *cardinality += 1;
                    if tf_val > 1 {
                        if multi_tf.last().is_none_or(|&(d, _)| low16 > d) {
                            multi_tf.push((low16, tf_val));
                        } else if let Err(pos) = multi_tf.binary_search_by_key(&low16, |&(d, _)| d) {
                            multi_tf.insert(pos, (low16, tf_val));
                        }
                    }
                    true
                } else {
                    match multi_tf.binary_search_by_key(&low16, |&(d, _)| d) {
                        Ok(pos) => multi_tf[pos].1 = multi_tf[pos].1.saturating_add(tf_val),
                        Err(pos) => multi_tf.insert(pos, (low16, 1u8.saturating_add(tf_val))),
                    }
                    false
                }
            }
        }
    }

    #[inline]
    fn get_tf(&self, low16: u16) -> u8 {
        match self {
            Self::Array { docs, tfs } => docs.binary_search(&low16).map_or(0, |i| tfs[i]),
            Self::Bitmap { bits, multi_tf, .. } => {
                if ((bits[(low16 >> 6) as usize] >> (low16 & 63)) & 1) == 0 { return 0; }
                if multi_tf.is_empty() { return 1; }
                multi_tf.binary_search_by_key(&low16, |&(d, _)| d).map_or(1, |i| multi_tf[i].1)
            }
        }
    }

    fn for_each<F: FnMut(u16, u8)>(&self, mut f: F) {
        match self {
            Self::Array { docs, tfs } => { for (&d, &tf) in docs.iter().zip(tfs.iter()) { f(d, tf); } }
            Self::Bitmap { bits, multi_tf, .. } => {
                let mut m_idx = 0usize;
                for (w_idx, &word) in bits.iter().enumerate() {
                    let (base, mut w) = ((w_idx as u16) << 6, word);
                    while w != 0 {
                        let low = base + (w.trailing_zeros() as u16);
                        w &= w - 1;
                        while m_idx < multi_tf.len() && multi_tf[m_idx].0 < low { m_idx += 1; }
                        let tf = if m_idx < multi_tf.len() && multi_tf[m_idx].0 == low { multi_tf[m_idx].1 } else { 1 };
                        f(low, tf);
                    }
                }
            }
        }
    }

    fn from_sorted_docs_unit(docs: Vec<u16>) -> Self {
        let len = docs.len();
        if len >= ROARING_ARRAY_MAX {
            let mut bits = Box::new([0u64; BITMAP_WORDS]);
            for &low in &docs { bits[(low >> 6) as usize] |= 1u64 << (low & 63); }
            Self::Bitmap { cardinality: len as u32, bits, multi_tf: Vec::new() }
        } else {
            Self::Array { docs, tfs: vec![1u8; len] }
        }
    }

    fn intersect(&self, other: &Self) -> Option<Self> {
        match (self, other) {
            (Self::Array { docs: a, .. }, Self::Array { docs: b, .. }) => {
                let mut out = Vec::with_capacity(a.len().min(b.len()));
                let (mut i, mut j) = (0usize, 0usize);
                while i < a.len() && j < b.len() {
                    if a[i] == b[j] { out.push(a[i]); i += 1; j += 1; }
                    else if a[i] < b[j] { i += 1; } else { j += 1; }
                }
                (!out.is_empty()).then(|| Self::from_sorted_docs_unit(out))
            }
            (Self::Array { docs, .. }, Self::Bitmap { bits, .. })
            | (Self::Bitmap { bits, .. }, Self::Array { docs, .. }) => {
                let out: Vec<u16> = docs.iter().copied().filter(|&d| ((bits[(d >> 6) as usize] >> (d & 63)) & 1) != 0).collect();
                (!out.is_empty()).then(|| Self::from_sorted_docs_unit(out))
            }
            (Self::Bitmap { bits: a, .. }, Self::Bitmap { bits: b, .. }) => {
                let mut bits = Box::new([0u64; BITMAP_WORDS]);
                let mut card = 0u32;
                for i in 0..BITMAP_WORDS { bits[i] = a[i] & b[i]; card += bits[i].count_ones(); }
                if card == 0 { None }
                else if (card as usize) < ROARING_ARRAY_MAX {
                    let mut out = Vec::with_capacity(card as usize);
                    for (w_idx, &word) in bits.iter().enumerate() {
                        let mut w = word;
                        while w != 0 { out.push(((w_idx as u16) << 6) + (w.trailing_zeros() as u16)); w &= w - 1; }
                    }
                    Some(Self::from_sorted_docs_unit(out))
                } else {
                    Some(Self::Bitmap { cardinality: card, bits, multi_tf: Vec::new() })
                }
            }
        }
    }
}

#[derive(Clone)]
struct Chunk16 { hi: u16, container: Container16 }

/// 16-bit chunked Roaring Bitmap posting list (`Array` `< 4096` <-> `Bitmap` `>= 4096`).
#[derive(Clone, Default)]
pub struct RoaringPostings {
    chunks: Vec<Chunk16>,
    total_docs: u32,
}

impl RoaringPostings {
    #[inline] pub const fn new() -> Self { Self { chunks: Vec::new(), total_docs: 0 } }
    #[inline] pub fn cardinality(&self) -> u32 { self.total_docs }
    #[inline] pub fn is_empty(&self) -> bool { self.total_docs == 0 }
    #[inline] pub fn has_bitmap_container(&self) -> bool { self.chunks.iter().any(|c| c.container.is_bitmap()) }
    #[inline] pub fn insert(&mut self, doc_id: u32) { self.insert_with_tf(doc_id, 1); }
    #[inline] pub fn contains(&self, doc_id: u32) -> bool { self.get_tf(doc_id) > 0 }

    pub fn insert_with_tf(&mut self, doc_id: u32, tf: u8) {
        let (hi, lo) = ((doc_id >> 16) as u16, (doc_id & 0xFFFF) as u16);
        if let Some(last) = self.chunks.last_mut() {
            if last.hi == hi {
                if last.container.insert_or_add(lo, tf) { self.total_docs += 1; }
                return;
            }
            if hi > last.hi {
                let mut c = Container16::new_array();
                c.insert_or_add(lo, tf);
                self.chunks.push(Chunk16 { hi, container: c });
                self.total_docs += 1;
                return;
            }
        }
        match self.chunks.binary_search_by_key(&hi, |c| c.hi) {
            Ok(idx) => { if self.chunks[idx].container.insert_or_add(lo, tf) { self.total_docs += 1; } }
            Err(idx) => {
                let mut c = Container16::new_array();
                c.insert_or_add(lo, tf);
                self.chunks.insert(idx, Chunk16 { hi, container: c });
                self.total_docs += 1;
            }
        }
    }

    #[inline]
    pub fn get_tf(&self, doc_id: u32) -> u8 {
        let (hi, lo) = ((doc_id >> 16) as u16, (doc_id & 0xFFFF) as u16);
        self.chunks.binary_search_by_key(&hi, |c| c.hi).map_or(0, |idx| self.chunks[idx].container.get_tf(lo))
    }

    pub fn for_each_posting<F: FnMut(u32, u8)>(&self, mut f: F) {
        for chunk in &self.chunks {
            let base = (chunk.hi as u32) << 16;
            chunk.container.for_each(|lo, tf| f(base | (lo as u32), tf));
        }
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let mut chunks = Vec::with_capacity(self.chunks.len().min(other.chunks.len()));
        let (mut total_docs, mut i, mut j) = (0u32, 0usize, 0usize);
        while i < self.chunks.len() && j < other.chunks.len() {
            let (ca, cb) = (&self.chunks[i], &other.chunks[j]);
            if ca.hi == cb.hi {
                if let Some(inter) = ca.container.intersect(&cb.container) {
                    total_docs += inter.cardinality();
                    chunks.push(Chunk16 { hi: ca.hi, container: inter });
                }
                i += 1; j += 1;
            } else if ca.hi < cb.hi { i += 1; } else { j += 1; }
        }
        Self { chunks, total_docs }
    }

    pub fn to_active_mask(&self, total_rows: usize) -> Result<ActiveMask, SoaError> {
        let mut mask = ActiveMask::all_inactive(total_rows).map_err(|_| SoaError::CapacityOverflow)?;
        self.for_each_posting(|doc_id, _| { if (doc_id as usize) < total_rows { mask.set(doc_id as usize); } });
        Ok(mask)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FtsHit { pub row_id: u32, pub bm25_score: f32 }

/// Inverted Token + 3-Char Trigram FTS index with MaxScore Okapi BM25 ranking.
pub struct FtsIndex {
    term_dict: FtsMap<Box<str>, u32>,
    vocab_terms: Vec<Box<str>>,
    term_postings: Vec<RoaringPostings>,
    trigram_vocab: FtsMap<[u8; 3], RoaringPostings>,
    doc_lens: Vec<u16>,
    total_doc_tokens: u64,
    pub k1: f32,
    pub b: f32,
}

impl Default for FtsIndex { fn default() -> Self { Self::new() } }

impl FtsIndex {
    pub fn new() -> Self {
        Self {
            term_dict: HashMap::with_hasher(fts_hasher()), vocab_terms: Vec::new(),
            term_postings: Vec::new(), trigram_vocab: HashMap::with_hasher(fts_hasher()),
            doc_lens: Vec::new(), total_doc_tokens: 0, k1: 1.2, b: 0.75,
        }
    }

    pub fn clear(&mut self) {
        self.term_dict.clear(); self.vocab_terms.clear(); self.term_postings.clear();
        self.trigram_vocab.clear(); self.doc_lens.clear(); self.total_doc_tokens = 0;
    }

    #[inline] pub fn indexed_docs(&self) -> usize { self.doc_lens.len() }
    #[inline] pub fn vocab_size(&self) -> usize { self.vocab_terms.len() }

    #[inline]
    pub fn postings_for_term(&self, term: &str) -> Option<&RoaringPostings> {
        let mut lower_buf = [0u8; 64];
        let id = *self.term_dict.get(normalize_ascii_stack(term.as_bytes(), &mut lower_buf))?;
        self.term_postings.get(id as usize)
    }

    fn intern_term(&mut self, token: &str) -> u32 {
        if let Some(&id) = self.term_dict.get(token) { return id; }
        let id = self.vocab_terms.len() as u32;
        let boxed: Box<str> = token.into();
        if boxed.len() >= 3 {
            for win in boxed.as_bytes().windows(3) {
                self.trigram_vocab.entry([win[0], win[1], win[2]]).or_default().insert(id);
            }
        }
        self.vocab_terms.push(boxed.clone());
        self.term_postings.push(RoaringPostings::new());
        self.term_dict.insert(boxed, id);
        id
    }

    pub fn index_document(&mut self, doc_id: u32, text: &str) {
        let idx = doc_id as usize;
        if idx >= self.doc_lens.len() { self.doc_lens.resize(idx + 1, 0); }

        let (mut stack_pairs, mut stack_len) = ([(0u32, 0u8); 32], 0usize);
        let mut spill_pairs: Option<Vec<(u32, u8)>> = None;
        let mut doc_tok_count = 0u32;

        let mut record_tid = |tid: u32| {
            doc_tok_count += 1;
            if let Some(ref mut vec) = spill_pairs {
                if let Some(entry) = vec.iter_mut().find(|e| e.0 == tid) { entry.1 = entry.1.saturating_add(1); }
                else { vec.push((tid, 1)); }
            } else {
                for slot in &mut stack_pairs[..stack_len] {
                    if slot.0 == tid { slot.1 = slot.1.saturating_add(1); return; }
                }
                if stack_len < stack_pairs.len() {
                    stack_pairs[stack_len] = (tid, 1); stack_len += 1;
                } else {
                    let mut v = Vec::with_capacity(64);
                    v.extend_from_slice(&stack_pairs); v.push((tid, 1));
                    spill_pairs = Some(v);
                }
            }
        };

        let (bytes, mut i, mut tok_buf) = (text.as_bytes(), 0usize, [0u8; 64]);
        while i < bytes.len() {
            if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
                let norm = normalize_ascii_stack(&bytes[start..i], &mut tok_buf);
                if !norm.is_empty() { let tid = self.intern_term(norm); record_tid(tid); }
            } else if bytes[i] >= 0x80 {
                if let Some(ch) = text[i..].chars().next() {
                    let clen = ch.len_utf8();
                    if !ch.is_whitespace() { let tid = self.intern_term(&text[i..i + clen]); record_tid(tid); }
                    i += clen;
                } else { i += 1; }
            } else { i += 1; }
        }

        let prev_len = self.doc_lens[idx] as u64;
        let clamped_len = doc_tok_count.min(u16::MAX as u32) as u16;
        self.doc_lens[idx] = clamped_len;
        self.total_doc_tokens = self.total_doc_tokens.saturating_sub(prev_len).wrapping_add(clamped_len as u64);

        let pairs = spill_pairs.as_deref().unwrap_or(&stack_pairs[..stack_len]);
        for &(tid, tf) in pairs { self.term_postings[tid as usize].insert_with_tf(doc_id, tf); }
    }

    pub fn matching_trigram_terms(&self, pattern: &str, max_terms: usize) -> Vec<u32> {
        let mut lower_buf = [0u8; 64];
        let pat = normalize_ascii_stack(pattern.as_bytes(), &mut lower_buf);
        if pat.len() < 3 || max_terms == 0 { return Vec::new(); }

        let mut lists: Vec<&RoaringPostings> = Vec::with_capacity(pat.len() - 2);
        for win in pat.as_bytes().windows(3) {
            let Some(p) = self.trigram_vocab.get(&[win[0], win[1], win[2]]) else { return Vec::new(); };
            lists.push(p);
        }
        lists.sort_unstable_by_key(|p| p.cardinality());
        let mut acc = lists[0].clone();
        for &lst in &lists[1..] {
            acc = acc.intersect(lst);
            if acc.is_empty() { return Vec::new(); }
        }
        let mut out = Vec::new();
        acc.for_each_posting(|term_id, _| {
            if out.len() < max_terms && self.vocab_terms[term_id as usize].contains(pat) { out.push(term_id); }
        });
        out
    }

    pub fn search_bm25(
        &self, query: &str, top_k: usize, active_rows: usize, trigram_fallback: bool, filter: Option<&ActiveMask>,
    ) -> Vec<FtsHit> {
        let n_docs = active_rows.min(self.doc_lens.len());
        if top_k == 0 || n_docs == 0 { return Vec::new(); }

        let mut q_terms: Vec<(u32, f32)> = Vec::with_capacity(8);
        let (qbytes, mut i, mut tok_buf) = (query.as_bytes(), 0usize, [0u8; 64]);
        while i < qbytes.len() {
            if qbytes[i].is_ascii_alphanumeric() || qbytes[i] == b'_' {
                let start = i;
                i += 1;
                while i < qbytes.len() && (qbytes[i].is_ascii_alphanumeric() || qbytes[i] == b'_') { i += 1; }
                let norm = normalize_ascii_stack(&qbytes[start..i], &mut tok_buf);
                if let Some(&tid) = self.term_dict.get(norm) {
                    if !q_terms.iter().any(|&(id, _)| id == tid) { q_terms.push((tid, 1.0)); }
                } else if trigram_fallback && norm.len() >= 3 {
                    for tid in self.matching_trigram_terms(norm, 8) {
                        if !q_terms.iter().any(|&(id, _)| id == tid) { q_terms.push((tid, 0.85)); }
                    }
                }
            } else if qbytes[i] >= 0x80 {
                if let Some(ch) = query[i..].chars().next() {
                    let clen = ch.len_utf8();
                    if let Some(&tid) = self.term_dict.get(&query[i..i + clen]) {
                        if !q_terms.iter().any(|&(id, _)| id == tid) { q_terms.push((tid, 1.0)); }
                    }
                    i += clen;
                } else { i += 1; }
            } else { i += 1; }
        }
        if q_terms.is_empty() { return Vec::new(); }

        let avgdl = (self.total_doc_tokens as f32 / (self.doc_lens.len().max(1) as f32)).max(1.0);
        let (n_f, k1, b) = (n_docs as f32, self.k1, self.b);

        struct TermEval<'a> { postings: &'a RoaringPostings, idf: f32, max_score: f32 }
        let mut evals: Vec<TermEval<'_>> = Vec::with_capacity(q_terms.len());
        for (tid, weight) in q_terms {
            let p = &self.term_postings[tid as usize];
            let df = (p.cardinality() as f32).min(n_f);
            if df <= 0.0 { continue; }
            let idf = weight * (1.0 + (n_f - df + 0.5) / (df + 0.5)).ln();
            evals.push(TermEval { postings: p, idf, max_score: idf * (k1 + 1.0) });
        }
        if evals.is_empty() { return Vec::new(); }

        if evals.len() == 1 {
            let ev = &evals[0];
            let (mut heap, mut min_score) = (Vec::<FtsHit>::with_capacity(top_k + 1), f32::NEG_INFINITY);
            ev.postings.for_each_posting(|doc_id, tf| {
                let d_idx = doc_id as usize;
                if d_idx >= n_docs || filter.is_some_and(|m| !m.test(d_idx)) { return; }
                let (dl, tf_f) = (self.doc_lens[d_idx] as f32, tf as f32);
                let score = ev.idf * (tf_f * (k1 + 1.0)) / (tf_f + k1 * (1.0 - b + b * (dl / avgdl)));
                if heap.len() < top_k || score > min_score {
                    push_fts_topk(&mut heap, top_k, FtsHit { row_id: doc_id, bm25_score: score });
                    if heap.len() == top_k { min_score = heap[0].bm25_score; }
                }
            });
            sort_fts_hits_desc(&mut heap);
            return heap;
        }

        evals.sort_unstable_by(|a, b_ev| b_ev.max_score.total_cmp(&a.max_score));
        let mut suffix_ub = vec![0.0f32; evals.len()];
        for idx in (0..evals.len() - 1).rev() { suffix_ub[idx] = suffix_ub[idx + 1] + evals[idx + 1].max_score; }

        let mut candidates: FtsMap<u32, f32> = HashMap::with_capacity_and_hasher(1024, fts_hasher());
        let (mut split_idx, mut running_topk) = (evals.len(), Vec::<FtsHit>::with_capacity(top_k + 1));

        for (t_idx, ev) in evals.iter().enumerate() {
            let threshold = if running_topk.len() == top_k { running_topk[0].bm25_score } else { f32::NEG_INFINITY };
            if t_idx > 0 && (ev.max_score + suffix_ub[t_idx]) <= threshold { split_idx = t_idx; break; }
            ev.postings.for_each_posting(|doc_id, tf| {
                let d_idx = doc_id as usize;
                if d_idx >= n_docs || filter.is_some_and(|m| !m.test(d_idx)) { return; }
                let (dl, tf_f) = (self.doc_lens[d_idx] as f32, tf as f32);
                let contrib = ev.idf * (tf_f * (k1 + 1.0)) / (tf_f + k1 * (1.0 - b + b * (dl / avgdl)));
                *candidates.entry(doc_id).or_insert(0.0) += contrib;
            });
            if candidates.len() >= top_k && t_idx + 1 < evals.len() {
                running_topk.clear();
                for (&doc_id, &sc) in &candidates {
                    if running_topk.len() < top_k || sc > running_topk[0].bm25_score {
                        push_fts_topk(&mut running_topk, top_k, FtsHit { row_id: doc_id, bm25_score: sc });
                    }
                }
            }
        }

        let (mut heap, mut min_score) = (Vec::<FtsHit>::with_capacity(top_k + 1), f32::NEG_INFINITY);
        let non_essential = &evals[split_idx..];
        let max_non_ess = if split_idx < evals.len() { evals[split_idx].max_score + suffix_ub[split_idx] } else { 0.0 };

        for (doc_id, mut score) in candidates {
            if heap.len() == top_k && score + max_non_ess <= min_score { continue; }
            if !non_essential.is_empty() {
                let norm_denom = k1 * (1.0 - b + b * ((self.doc_lens[doc_id as usize] as f32) / avgdl));
                for (off, ev) in non_essential.iter().enumerate() {
                    let tf = ev.postings.get_tf(doc_id);
                    if tf > 0 {
                        let tf_f = tf as f32;
                        score += ev.idf * (tf_f * (k1 + 1.0)) / (tf_f + norm_denom);
                    }
                    if heap.len() == top_k && score + suffix_ub[split_idx + off] <= min_score { break; }
                }
            }
            if heap.len() < top_k || score > min_score || (score == min_score && doc_id < heap[0].row_id) {
                push_fts_topk(&mut heap, top_k, FtsHit { row_id: doc_id, bm25_score: score });
                if heap.len() == top_k { min_score = heap[0].bm25_score; }
            }
        }
        sort_fts_hits_desc(&mut heap);
        heap
    }

    pub fn write_postings_to_segment(&self, seg: &mut MmapSegment) -> Result<(), SoaError> {
        let term_count = self.term_postings.len();
        let total_postings: usize = self.term_postings.iter().map(|p| p.cardinality() as usize).sum();
        let dir_words = 1 + term_count * 2;
        let total_u32 = dir_words + total_postings;
        seg.set_len_elems(total_u32)?;
        let out = seg.as_mut_slice::<u32>();
        out[0] = term_count as u32;
        let mut write_pos = dir_words;
        for (tid, postings) in self.term_postings.iter().enumerate() {
            out[1 + tid * 2] = write_pos as u32;
            out[1 + tid * 2 + 1] = postings.cardinality();
            postings.for_each_posting(|doc_id, _| { out[write_pos] = doc_id; write_pos += 1; });
        }
        debug_assert_eq!(write_pos, total_u32);
        Ok(())
    }
}

#[inline]
fn normalize_ascii_stack<'a>(raw: &'a [u8], buf: &'a mut [u8; 64]) -> &'a str {
    let n = raw.len().min(64);
    if raw[..n].iter().all(|b| !b.is_ascii_uppercase()) {
        unsafe { std::str::from_utf8_unchecked(&raw[..n]) }
    } else {
        for j in 0..n { buf[j] = raw[j].to_ascii_lowercase(); }
        unsafe { std::str::from_utf8_unchecked(&buf[..n]) }
    }
}

#[inline]
fn fts_hit_worse(a: &FtsHit, b: &FtsHit) -> bool {
    a.bm25_score.total_cmp(&b.bm25_score).then_with(|| b.row_id.cmp(&a.row_id)).is_lt()
}

fn push_fts_topk(heap: &mut Vec<FtsHit>, k: usize, hit: FtsHit) {
    if heap.len() < k {
        heap.push(hit);
        let mut idx = heap.len() - 1;
        while idx > 0 {
            let p = (idx - 1) >> 1;
            if fts_hit_worse(&heap[idx], &heap[p]) { heap.swap(idx, p); idx = p; } else { break; }
        }
    } else if fts_hit_worse(&heap[0], &hit) {
        heap[0] = hit;
        let (n, mut idx) = (heap.len(), 0usize);
        loop {
            let l = (idx << 1) + 1;
            if l >= n { break; }
            let s = if l + 1 < n && fts_hit_worse(&heap[l + 1], &heap[l]) { l + 1 } else { l };
            if fts_hit_worse(&heap[s], &heap[idx]) { heap.swap(idx, s); idx = s; } else { break; }
        }
    }
}

fn sort_fts_hits_desc(hits: &mut [FtsHit]) {
    hits.sort_unstable_by(|a, b| b.bm25_score.total_cmp(&a.bm25_score).then_with(|| a.row_id.cmp(&b.row_id)));
}
