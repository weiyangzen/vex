//! Persistent `mmap`-backed [`SoaStore<T>`] and zero-copy [`Table<'a, T>`] views over
//! 64-byte-aligned scalar columns, `BlobRef` arena, WAL frames, FTS posting blocks, and
//! SIMD quantized `i8` vector slabs with 30-bit Perceus sticky read pinning.

use std::cell::UnsafeCell;
use std::fs;
use std::marker::PhantomData;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::slice;
use std::sync::atomic::{AtomicI32, Ordering};

use vuro_runtime_mem::{ActiveMask, CACHE_LINE_ALIGN};

use crate::crc32c::{crc32c, crc32c_update};
use crate::fts::{FtsHit, FtsIndex, SEG_KIND_FTS};
use crate::mmap_seg::{
    acquire_sticky_read_pin, decode_sticky_low30, release_sticky_read_pin, MmapSegment,
    PinnedColumnView, StickyWriteGuard, PERCEUS_STICKY_BASE, PERCEUS_WRITER_SENTINEL,
};
use crate::vector::{
    fuse_hybrid_rrf, search_vector_topk_i8, HybridHit, VectorHit, DEFAULT_RRF_K,
    SEG_KIND_VECTOR_I8, SEG_KIND_VECTOR_SCALE,
};
use crate::wal::{CheckpointMeta, RecoveryStats, WalFrameView, WalOpKind, WalSegment};
use crate::{BlobRef, ColKind, ColScalar, ColumnSpec, RowEncoder, SoaError, SoaSchema};

const SEG_KIND_BLOBS: u16 = 0x424C; // "BL"

/// Parameters for a hybrid FTS (BM25 + optional trigram) + SIMD `i8` Vector RRF query.
#[derive(Clone, Copy)]
pub struct HybridQuery<'a> {
    pub text: &'a str,
    pub query_vec_i8: &'a [i8],
    pub query_vec_scale: f32,
    pub top_k: usize,
    pub candidate_depth: usize,
    pub rrf_k: f32,
    pub fts_weight: f32,
    pub vec_weight: f32,
    pub trigram_fallback: bool,
    pub filter: Option<&'a ActiveMask>,
}

impl<'a> HybridQuery<'a> {
    pub fn new(text: &'a str, query_vec_i8: &'a [i8], top_k: usize) -> Self {
        Self {
            text, query_vec_i8, query_vec_scale: 1.0, top_k,
            candidate_depth: (top_k * 4).max(32), rrf_k: DEFAULT_RRF_K,
            fts_weight: 1.0, vec_weight: 1.0, trigram_fallback: true, filter: None,
        }
    }
}

/// Zero-copy `Table<'a, T>` snapshot holding 30-bit Perceus sticky read pins across all
/// persistent `mmap` segments (columns, `BlobRef` arena, vector slab, FTS postings, and WAL).
pub struct Table<'a, T: SoaSchema> {
    col_pins: Vec<(ColKind, PinnedColumnView<'a, u8>, usize)>,
    blobs_pin: PinnedColumnView<'a, u8>,
    vectors_pin: PinnedColumnView<'a, i8>,
    vec_scales_pin: PinnedColumnView<'a, f32>,
    fts_postings_pin: PinnedColumnView<'a, u32>,
    wal_pin: PinnedColumnView<'a, u8>,
    row_count: usize,
    vector_dim: usize,
    _marker: PhantomData<&'a T>,
}

impl<'a, T: SoaSchema> Table<'a, T> {
    #[inline] pub fn len(&self) -> usize { self.row_count }
    #[inline] pub fn is_empty(&self) -> bool { self.row_count == 0 }
    #[inline] pub fn col_count(&self) -> usize { self.col_pins.len() }
    #[inline] pub fn vector_dim(&self) -> usize { self.vector_dim }
    #[inline] pub fn store_active_pins(&self) -> u32 { self.blobs_pin.store_active_pins() }
    #[inline] pub fn vector_block(&self) -> &'a [i8] { self.vectors_pin.as_slice() }
    #[inline] pub fn vector_scales(&self) -> &'a [f32] { self.vec_scales_pin.as_slice() }
    #[inline] pub fn fts_postings_block(&self) -> &'a [u32] { self.fts_postings_pin.as_slice() }
    #[inline] pub fn wal_bytes(&self) -> &'a [u8] { self.wal_pin.as_slice() }

    pub fn all_blocks_aligned_64(&self) -> bool {
        self.blobs_pin.is_aligned_64()
            && self.vectors_pin.is_aligned_64()
            && self.vec_scales_pin.is_aligned_64()
            && self.fts_postings_pin.is_aligned_64()
            && self.wal_pin.is_aligned_64()
            && self.col_pins.iter().all(|(_, p, _)| p.is_aligned_64())
    }

    #[inline]
    pub fn col_slice<C: ColScalar>(&self, col_idx: usize) -> Result<&'a [C], SoaError> {
        let &(kind, ref byte_pin, elem_count) = self.col_pins
            .get(col_idx)
            .ok_or(SoaError::InvalidColumn { index: col_idx, count: self.col_pins.len() })?;
        if kind != C::KIND {
            return Err(SoaError::TypeMismatch { expected: C::KIND, actual: kind });
        }
        debug_assert_eq!((byte_pin.as_ptr() as usize) % CACHE_LINE_ALIGN, 0);
        Ok(unsafe { slice::from_raw_parts(byte_pin.as_slice().as_ptr() as *const C, elem_count) })
    }

    #[inline]
    pub fn blob_bytes(&self, bref: BlobRef) -> Result<&'a [u8], SoaError> {
        let start = bref.offset as usize;
        let end = start.checked_add(bref.len as usize).ok_or(SoaError::CapacityOverflow)?;
        let arena = self.blobs_pin.as_slice();
        if end > arena.len() { return Err(SoaError::OutOfBounds { index: end, len: arena.len() }); }
        Ok(&arena[start..end])
    }

    #[inline]
    pub fn blob_bytes_verified(&self, bref: BlobRef) -> Result<&'a [u8], SoaError> {
        let slice = self.blob_bytes(bref)?;
        let actual = crc32c(slice);
        if actual != bref.crc32c {
            return Err(SoaError::Crc32cMismatch { context: "BlobRef", expected: bref.crc32c, actual });
        }
        Ok(slice)
    }

    #[inline]
    pub fn blob_str(&self, bref: BlobRef) -> Result<&'a str, SoaError> {
        std::str::from_utf8(self.blob_bytes(bref)?).map_err(|_| SoaError::InvalidUtf8)
    }

    #[inline]
    pub fn vector_row(&self, row_id: usize) -> Result<&'a [i8], SoaError> {
        if row_id >= self.row_count {
            return Err(SoaError::OutOfBounds { index: row_id, len: self.row_count });
        }
        if self.vector_dim == 0 { return Ok(&[]); }
        let start = row_id * self.vector_dim;
        Ok(&self.vectors_pin.as_slice()[start..start + self.vector_dim])
    }

    pub fn get_row(&self, row_id: usize) -> Result<T, SoaError> {
        if row_id >= self.row_count {
            return Err(SoaError::OutOfBounds { index: row_id, len: self.row_count });
        }
        T::decode_row(self, row_id)
    }
}

pub(crate) struct StoreEngine {
    dir: PathBuf,
    schema: Vec<ColumnSpec>,
    vector_dim: usize,
    fts_col_idx: Option<usize>,
    columns: Vec<MmapSegment>,
    blobs: MmapSegment,
    vectors: MmapSegment,
    vec_scales: MmapSegment,
    fts_seg: MmapSegment,
    wal: WalSegment,
    fts: FtsIndex,
    ckpt: CheckpointMeta,
    row_count: usize,
    uniform_unit_scales: bool,
    recovery_stats: RecoveryStats,
    wal_scratch: Vec<u8>,
}

/// Persistent `mmap`-backed Columnar Store (`SoaStore<T>`) with 30-bit Perceus sticky read
/// pinning, CRC32C WAL, atomic checkpointing, Roaring BM25 FTS, and SIMD `i8` hybrid RRF search.
pub struct SoaStore<T: SoaSchema> {
    store_rc: AtomicI32,
    engine: UnsafeCell<StoreEngine>,
    _marker: PhantomData<T>,
}

unsafe impl<T: SoaSchema + Send + Sync> Send for SoaStore<T> {}
unsafe impl<T: SoaSchema + Send + Sync> Sync for SoaStore<T> {}

impl<T: SoaSchema> SoaStore<T> {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, SoaError> {
        Self::open_with_capacity(dir, 1024)
    }

    pub fn open_with_capacity<P: AsRef<Path>>(dir: P, min_initial_rows: usize) -> Result<Self, SoaError> {
        let dir_path = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir_path)
            .map_err(|e| SoaError::IoOs { syscall: "create_dir_all", errno: e.raw_os_error().unwrap_or(-1) })?;

        let (schema, vector_dim, fts_col) = (T::schema().to_vec(), T::vector_dim(), T::fts_text_col());
        if fts_col.is_some_and(|fidx| fidx >= schema.len() || schema[fidx].kind != ColKind::BlobRef) {
            return Err(SoaError::InvalidSchema("fts_text_col must reference a BlobRef column"));
        }

        let expected_ckpt = CheckpointMeta::new_initial(&schema, vector_dim, fts_col)?;
        let ckpt = match CheckpointMeta::read_if_exists(&dir_path)? {
            Some(existing) => {
                if existing.schema_digest != expected_ckpt.schema_digest
                    || existing.col_count != expected_ckpt.col_count
                    || existing.vector_dim != expected_ckpt.vector_dim
                {
                    return Err(SoaError::SchemaMismatch);
                }
                existing
            }
            None => {
                expected_ckpt.write_atomic(&dir_path)?;
                expected_ckpt
            }
        };

        let init_rows = min_initial_rows.max(ckpt.committed_rows as usize).max(64);
        let mut columns = Vec::with_capacity(schema.len());
        for (idx, spec) in schema.iter().enumerate() {
            let mut seg = MmapSegment::open_or_create(
                &dir_path.join(format!("col_{idx}.vcol")),
                spec.kind.seg_tag(), spec.kind.elem_size(), init_rows,
            )?;
            seg.set_len_elems(ckpt.committed_rows as usize)?;
            columns.push(seg);
        }

        let mut blobs = MmapSegment::open_or_create(
            &dir_path.join("blobs.vcol"), SEG_KIND_BLOBS, 1,
            (ckpt.committed_blob_bytes as usize).max(init_rows * 32).max(4096),
        )?;
        blobs.set_len_elems(ckpt.committed_blob_bytes as usize)?;

        let mut vectors = MmapSegment::open_or_create(
            &dir_path.join("vectors.vcol"), SEG_KIND_VECTOR_I8, 1, (init_rows * vector_dim.max(1)).max(64),
        )?;
        vectors.set_len_elems((ckpt.committed_rows as usize) * vector_dim)?;

        let mut vec_scales = MmapSegment::open_or_create(
            &dir_path.join("vec_scales.vcol"), SEG_KIND_VECTOR_SCALE, size_of::<f32>(), init_rows,
        )?;
        vec_scales.set_len_elems(ckpt.committed_rows as usize)?;

        let fts_seg = MmapSegment::open_or_create(&dir_path.join("fts.vcol"), SEG_KIND_FTS, size_of::<u32>(), 1024)?;
        let wal = WalSegment::open(&dir_path, ckpt.checkpoint_lsn)?;

        let mut engine = StoreEngine {
            dir: dir_path, schema, vector_dim, fts_col_idx: fts_col, columns, blobs, vectors,
            vec_scales, fts_seg, wal, fts: FtsIndex::new(), ckpt,
            row_count: ckpt.committed_rows as usize, uniform_unit_scales: true,
            recovery_stats: RecoveryStats::default(), wal_scratch: Vec::with_capacity(65_536),
        };
        engine.recover_from_wal()?;
        engine.rebuild_derived_state()?;
        if engine.fts_seg.len_elems() == 0 {
            engine.fts.write_postings_to_segment(&mut engine.fts_seg)?;
        }

        Ok(Self { store_rc: AtomicI32::new(PERCEUS_STICKY_BASE), engine: UnsafeCell::new(engine), _marker: PhantomData })
    }

    #[inline]
    pub fn active_pins(&self) -> u32 {
        let low = decode_sticky_low30(self.store_rc.load(Ordering::Acquire));
        if low == PERCEUS_WRITER_SENTINEL { 0 } else { low }
    }

    #[inline] pub fn store_perceus_rc(&self) -> i32 { self.store_rc.load(Ordering::Acquire) }
    #[inline] pub fn is_empty(&self) -> bool { self.len() == 0 }

    pub fn len(&self) -> usize {
        acquire_sticky_read_pin(&self.store_rc).expect("store read pin failed");
        let n = unsafe { (*self.engine.get()).row_count };
        release_sticky_read_pin(&self.store_rc);
        n
    }

    pub fn last_recovery_stats(&self) -> RecoveryStats {
        acquire_sticky_read_pin(&self.store_rc).expect("store read pin failed");
        let st = unsafe { (*self.engine.get()).recovery_stats };
        release_sticky_read_pin(&self.store_rc);
        st
    }

    pub fn reserve_rows(&self, target_rows: usize) -> Result<(), SoaError> {
        let _guard = StickyWriteGuard::try_acquire(&self.store_rc)?;
        unsafe { (*self.engine.get()).ensure_row_capacity(target_rows) }
    }

    #[inline]
    pub fn append(&self, record: &T) -> Result<u32, SoaError> {
        self.append_batch(slice::from_ref(record))
    }

    #[inline]
    pub fn append_batch(&self, records: &[T]) -> Result<u32, SoaError> {
        self.append_generated(records.len(), |idx, enc| records[idx].encode_row(enc))
    }

    pub fn append_generated<F>(&self, count: usize, mut gen_fn: F) -> Result<u32, SoaError>
    where
        F: FnMut(usize, &mut RowEncoder<'_>),
    {
        let _guard = StickyWriteGuard::try_acquire(&self.store_rc)?;
        let eng = unsafe { &mut *self.engine.get() };
        let first_row = u32::try_from(eng.row_count).map_err(|_| SoaError::CapacityOverflow)?;
        if count == 0 { return Ok(first_row); }
        let total_after = eng.row_count.checked_add(count).ok_or(SoaError::CapacityOverflow)?;
        let _ = u32::try_from(total_after).map_err(|_| SoaError::CapacityOverflow)?;
        eng.ensure_row_capacity(total_after)?;

        let (mut remaining, mut gen_idx) = (count, 0usize);
        while remaining > 0 {
            let batch = remaining.min(4096);
            let chunk_start = eng.row_count as u32;
            let blob_base = eng.blobs.len_elems() as u64;
            eng.wal_scratch.clear();
            eng.wal_scratch.extend_from_slice(&blob_base.to_le_bytes());
            for _ in 0..batch {
                let mut enc = RowEncoder::new(&mut eng.wal_scratch, &eng.schema, eng.vector_dim);
                gen_fn(gen_idx, &mut enc);
                enc.assert_complete();
                gen_idx += 1;
            }
            eng.wal.append_frame(WalOpKind::AppendBatch, chunk_start, batch as u32, &eng.wal_scratch)?;
            let payload = unsafe { slice::from_raw_parts(eng.wal_scratch.as_ptr(), eng.wal_scratch.len()) };
            eng.apply_append_batch_payload(chunk_start, batch as u32, payload, true)?;
            remaining -= batch;
        }
        Ok(first_row)
    }

    pub fn update_scalar<C: ColScalar>(&self, col_idx: usize, row_id: usize, val: C) -> Result<(), SoaError> {
        if C::KIND == ColKind::BlobRef {
            return Err(SoaError::InvalidSchema("update_scalar applies only to fixed-width scalars"));
        }
        let _guard = StickyWriteGuard::try_acquire(&self.store_rc)?;
        let eng = unsafe { &mut *self.engine.get() };
        if col_idx >= eng.schema.len() {
            return Err(SoaError::InvalidColumn { index: col_idx, count: eng.schema.len() });
        }
        if eng.schema[col_idx].kind != C::KIND {
            return Err(SoaError::TypeMismatch { expected: eng.schema[col_idx].kind, actual: C::KIND });
        }
        if row_id >= eng.row_count {
            return Err(SoaError::OutOfBounds { index: row_id, len: eng.row_count });
        }
        let mut payload = [0u8; 12];
        payload[0..4].copy_from_slice(&(col_idx as u32).to_le_bytes());
        unsafe { std::ptr::copy_nonoverlapping(&val as *const C as *const u8, payload.as_mut_ptr().add(4), size_of::<C>()); }
        eng.wal.append_frame(WalOpKind::UpdateScalar, row_id as u32, 1, &payload)?;
        eng.apply_update_scalar(row_id as u32, &payload)
    }

    pub fn truncate(&self, new_row_count: usize) -> Result<(), SoaError> {
        let _guard = StickyWriteGuard::try_acquire(&self.store_rc)?;
        let eng = unsafe { &mut *self.engine.get() };
        if new_row_count > eng.row_count {
            return Err(SoaError::OutOfBounds { index: new_row_count, len: eng.row_count });
        }
        let new_blob_len = eng
            .compute_blob_extent_for_rows(new_row_count)
            .max(eng.ckpt.committed_blob_bytes as usize);
        eng.wal.append_frame(WalOpKind::TruncateRows, new_row_count as u32, 0, &(new_blob_len as u64).to_le_bytes())?;
        eng.apply_truncate(new_row_count, new_blob_len, true)
    }

    pub fn checkpoint(&self) -> Result<u64, SoaError> {
        let _guard = StickyWriteGuard::try_acquire(&self.store_rc)?;
        let eng = unsafe { &mut *self.engine.get() };
        eng.fts.write_postings_to_segment(&mut eng.fts_seg)?;
        let lsn = eng.wal.last_lsn();
        for col in &mut eng.columns {
            col.header_mut().checkpoint_lsn = lsn;
            col.sync_durable()?;
        }
        for seg in [&mut eng.blobs, &mut eng.vectors, &mut eng.vec_scales, &mut eng.fts_seg] {
            seg.header_mut().checkpoint_lsn = lsn;
            seg.sync_durable()?;
        }
        eng.ckpt.checkpoint_lsn = lsn;
        eng.ckpt.committed_rows = eng.row_count as u64;
        eng.ckpt.committed_blob_bytes = eng.blobs.len_elems() as u64;
        eng.ckpt.write_atomic(&eng.dir)?;
        eng.wal.reset_after_checkpoint(lsn)?;
        Ok(lsn)
    }

    pub fn sync_wal(&self) -> Result<(), SoaError> {
        acquire_sticky_read_pin(&self.store_rc)?;
        let res = unsafe { (*self.engine.get()).wal.sync_durable() };
        release_sticky_read_pin(&self.store_rc);
        res
    }

    pub fn pin_column<C: ColScalar>(&self, col_idx: usize) -> Result<PinnedColumnView<'_, C>, SoaError> {
        acquire_sticky_read_pin(&self.store_rc)?;
        let eng = unsafe { &*self.engine.get() };
        if col_idx >= eng.schema.len() {
            release_sticky_read_pin(&self.store_rc);
            return Err(SoaError::InvalidColumn { index: col_idx, count: eng.schema.len() });
        }
        if eng.schema[col_idx].kind != C::KIND {
            let actual = eng.schema[col_idx].kind;
            release_sticky_read_pin(&self.store_rc);
            return Err(SoaError::TypeMismatch { expected: C::KIND, actual });
        }
        let seg = &eng.columns[col_idx];
        unsafe {
            PinnedColumnView::new_pinned(seg.payload_ptr::<C>(), eng.row_count, &seg.header().perceus.rc, &self.store_rc)
                .inspect_err(|_| release_sticky_read_pin(&self.store_rc))
        }
    }

    pub fn pin_blob_arena(&self) -> Result<PinnedColumnView<'_, u8>, SoaError> {
        self.pin_raw_seg(|eng| (&eng.blobs, eng.blobs.len_elems()))
    }
    pub fn pin_vector_block(&self) -> Result<PinnedColumnView<'_, i8>, SoaError> {
        self.pin_raw_seg(|eng| (&eng.vectors, eng.row_count * eng.vector_dim))
    }
    pub fn pin_vector_scales(&self) -> Result<PinnedColumnView<'_, f32>, SoaError> {
        self.pin_raw_seg(|eng| (&eng.vec_scales, eng.row_count))
    }
    pub fn pin_fts_postings_block(&self) -> Result<PinnedColumnView<'_, u32>, SoaError> {
        self.pin_raw_seg(|eng| (&eng.fts_seg, eng.fts_seg.len_elems()))
    }
    pub fn pin_wal_block(&self) -> Result<PinnedColumnView<'_, u8>, SoaError> {
        self.pin_raw_seg(|eng| (eng.wal.mmap_segment(), eng.wal.committed_bytes()))
    }

    fn pin_raw_seg<E: Copy>(&self, pick: impl FnOnce(&StoreEngine) -> (&MmapSegment, usize)) -> Result<PinnedColumnView<'_, E>, SoaError> {
        acquire_sticky_read_pin(&self.store_rc)?;
        let (seg, len) = pick(unsafe { &*self.engine.get() });
        unsafe {
            PinnedColumnView::new_pinned(seg.payload_ptr::<E>(), len, &seg.header().perceus.rc, &self.store_rc)
                .inspect_err(|_| release_sticky_read_pin(&self.store_rc))
        }
    }

    pub fn table_view(&self) -> Result<Table<'_, T>, SoaError> {
        let blobs_pin = self.pin_blob_arena()?;
        let vectors_pin = self.pin_vector_block()?;
        let vec_scales_pin = self.pin_vector_scales()?;
        let fts_postings_pin = self.pin_fts_postings_block()?;
        let wal_pin = self.pin_wal_block()?;

        let eng = unsafe { &*self.engine.get() };
        let (row_count, vector_dim) = (eng.row_count, eng.vector_dim);
        let mut col_pins = Vec::with_capacity(eng.columns.len());
        for (idx, spec) in eng.schema.iter().enumerate() {
            acquire_sticky_read_pin(&self.store_rc)?;
            let seg = &eng.columns[idx];
            let pin = unsafe {
                PinnedColumnView::new_pinned(
                    seg.payload_ptr::<u8>(), row_count * spec.kind.elem_size(),
                    &seg.header().perceus.rc, &self.store_rc,
                ).inspect_err(|_| release_sticky_read_pin(&self.store_rc))?
            };
            col_pins.push((spec.kind, pin, row_count));
        }
        Ok(Table {
            col_pins, blobs_pin, vectors_pin, vec_scales_pin,
            fts_postings_pin, wal_pin, row_count, vector_dim, _marker: PhantomData,
        })
    }

    pub fn search_fts(&self, query: &str, top_k: usize, trigram_fallback: bool, filter: Option<&ActiveMask>) -> Result<Vec<FtsHit>, SoaError> {
        acquire_sticky_read_pin(&self.store_rc)?;
        let eng = unsafe { &*self.engine.get() };
        let hits = eng.fts.search_bm25(query, top_k, eng.row_count, trigram_fallback, filter);
        release_sticky_read_pin(&self.store_rc);
        Ok(hits)
    }

    pub fn search_vector_topk(&self, query_i8: &[i8], query_scale: f32, top_k: usize, filter: Option<&ActiveMask>) -> Result<Vec<VectorHit>, SoaError> {
        acquire_sticky_read_pin(&self.store_rc)?;
        let eng = unsafe { &*self.engine.get() };
        if query_i8.len() != eng.vector_dim {
            release_sticky_read_pin(&self.store_rc);
            return Err(SoaError::VectorDimMismatch { expected: eng.vector_dim, actual: query_i8.len() });
        }
        let v_bytes = eng.vectors.as_slice::<u8>();
        let v_i8 = unsafe { slice::from_raw_parts(v_bytes.as_ptr() as *const i8, v_bytes.len()) };
        let hits = search_vector_topk_i8(
            v_i8, eng.vec_scales.as_slice::<f32>(), eng.row_count, eng.vector_dim,
            query_i8, query_scale, eng.uniform_unit_scales, top_k, filter,
        );
        release_sticky_read_pin(&self.store_rc);
        Ok(hits)
    }

    pub fn query_hybrid_rrf(&self, q: HybridQuery<'_>) -> Result<Vec<HybridHit>, SoaError> {
        acquire_sticky_read_pin(&self.store_rc)?;
        let eng = unsafe { &*self.engine.get() };
        if !q.query_vec_i8.is_empty() && q.query_vec_i8.len() != eng.vector_dim {
            release_sticky_read_pin(&self.store_rc);
            return Err(SoaError::VectorDimMismatch { expected: eng.vector_dim, actual: q.query_vec_i8.len() });
        }
        let cand_k = q.candidate_depth.max(q.top_k);
        let fts_hits = if !q.text.is_empty() && q.fts_weight > 0.0 {
            eng.fts.search_bm25(q.text, cand_k, eng.row_count, q.trigram_fallback, q.filter)
        } else { Vec::new() };
        let vec_hits = if !q.query_vec_i8.is_empty() && eng.vector_dim > 0 && q.vec_weight > 0.0 {
            let v_bytes = eng.vectors.as_slice::<u8>();
            let v_i8 = unsafe { slice::from_raw_parts(v_bytes.as_ptr() as *const i8, v_bytes.len()) };
            search_vector_topk_i8(
                v_i8, eng.vec_scales.as_slice::<f32>(), eng.row_count, eng.vector_dim,
                q.query_vec_i8, q.query_vec_scale, eng.uniform_unit_scales, cand_k, q.filter,
            )
        } else { Vec::new() };
        release_sticky_read_pin(&self.store_rc);
        Ok(fuse_hybrid_rrf(&fts_hits, &vec_hits, q.top_k, q.rrf_k, q.fts_weight, q.vec_weight))
    }

    pub fn compute_state_crc32c(&self) -> Result<u32, SoaError> {
        let tbl = self.table_view()?;
        let mut crc = crc32c(&(tbl.len() as u64).to_le_bytes());
        for (idx, &(kind, ref pin, count)) in tbl.col_pins.iter().enumerate() {
            crc = crc32c_update(crc, &[idx as u8, kind as u8]);
            if kind == ColKind::BlobRef {
                for &b in tbl.col_slice::<BlobRef>(idx)? {
                    let data = tbl.blob_bytes_verified(b)?;
                    crc = crc32c_update(crc32c_update(crc, &(data.len() as u32).to_le_bytes()), data);
                }
            } else {
                crc = crc32c_update(crc, &pin.as_slice()[..count * kind.elem_size()]);
            }
        }
        if tbl.vector_dim() > 0 {
            let vb = &tbl.vector_block()[..tbl.len() * tbl.vector_dim()];
            crc = crc32c_update(crc, unsafe { slice::from_raw_parts(vb.as_ptr() as *const u8, vb.len()) });
            let sb = &tbl.vector_scales()[..tbl.len()];
            crc = crc32c_update(crc, unsafe { slice::from_raw_parts(sb.as_ptr() as *const u8, sb.len() * 4) });
        }
        Ok(crc)
    }
}

impl StoreEngine {
    fn ensure_row_capacity(&mut self, needed_rows: usize) -> Result<(), SoaError> {
        for col in &mut self.columns { col.ensure_capacity(needed_rows)?; }
        if self.vector_dim > 0 {
            self.vectors.ensure_capacity(needed_rows * self.vector_dim)?;
            self.vec_scales.ensure_capacity(needed_rows)?;
        }
        Ok(())
    }

    fn compute_blob_extent_for_rows(&self, rows: usize) -> usize {
        if rows == 0 { return 0; }
        let mut max_end = 0usize;
        for (idx, spec) in self.schema.iter().enumerate() {
            if spec.kind == ColKind::BlobRef {
                for b in self.columns[idx].as_slice::<BlobRef>()[..rows].iter().rev().take(64) {
                    max_end = max_end.max((b.offset as usize) + (b.len as usize));
                    if b.len > 0 { break; }
                }
            }
        }
        max_end
    }

    fn rebuild_derived_state(&mut self) -> Result<(), SoaError> {
        self.fts.clear();
        self.uniform_unit_scales = self.vector_dim == 0
            || self.vec_scales.as_slice::<f32>()[..self.row_count].iter().all(|&sc| (sc - 1.0).abs() <= 1e-6);
        if let Some(fcol) = self.fts_col_idx {
            let brefs = &self.columns[fcol].as_slice::<BlobRef>()[..self.row_count];
            let arena = self.blobs.as_slice::<u8>();
            for (r, &bref) in brefs.iter().enumerate() {
                let start = bref.offset as usize;
                let end = start.checked_add(bref.len as usize).ok_or(SoaError::CapacityOverflow)?;
                if end > arena.len() { return Err(SoaError::CorruptHeader("BlobRef exceeds checkpointed blob arena")); }
                let slice = &arena[start..end];
                if crc32c(slice) != bref.crc32c {
                    return Err(SoaError::Crc32cMismatch { context: "checkpointed BlobRef", expected: bref.crc32c, actual: crc32c(slice) });
                }
                if let Ok(text) = std::str::from_utf8(slice) { self.fts.index_document(r as u32, text); }
            }
        }
        Ok(())
    }

    fn recover_from_wal(&mut self) -> Result<(), SoaError> {
        let mut frames_buf: Vec<(WalOpKind, u32, u32, Vec<u8>)> = Vec::new();
        let stats = self.wal.recover_and_replay(self.ckpt.checkpoint_lsn, |f: WalFrameView<'_>| {
            frames_buf.push((f.op, f.row_start, f.row_count, f.payload.to_vec()));
            Ok(())
        })?;
        for (op, row_start, row_count, payload) in frames_buf {
            match op {
                WalOpKind::AppendBatch => self.apply_append_batch_payload(row_start, row_count, &payload, false)?,
                WalOpKind::UpdateScalar => self.apply_update_scalar(row_start, &payload)?,
                WalOpKind::TruncateRows => {
                    if payload.len() < 8 { return Err(SoaError::CorruptHeader("WAL truncate payload < 8 bytes")); }
                    self.apply_truncate(row_start as usize, u64::from_le_bytes(payload[0..8].try_into().unwrap()) as usize, false)?;
                }
            }
        }
        let scrub_rows = self.row_count + 64;
        for col in &mut self.columns { col.scrub_tail(scrub_rows); }
        if self.vector_dim > 0 {
            self.vectors.scrub_tail(scrub_rows * self.vector_dim);
            self.vec_scales.scrub_tail(scrub_rows);
        }
        self.recovery_stats = stats;
        Ok(())
    }

    fn apply_append_batch_payload(&mut self, row_start: u32, batch_rows: u32, payload: &[u8], index_fts_live: bool) -> Result<(), SoaError> {
        if payload.len() < 8 { return Err(SoaError::CorruptHeader("WAL append payload < 8 bytes")); }
        let (start_idx, count) = (row_start as usize, batch_rows as usize);
        let end_rows = start_idx.checked_add(count).ok_or(SoaError::CapacityOverflow)?;
        self.ensure_row_capacity(end_rows)?;
        for col in &mut self.columns { if col.len_elems() < end_rows { col.set_len_elems(end_rows)?; } }
        if self.vector_dim > 0 {
            if self.vectors.len_elems() < end_rows * self.vector_dim { self.vectors.set_len_elems(end_rows * self.vector_dim)?; }
            if self.vec_scales.len_elems() < end_rows { self.vec_scales.set_len_elems(end_rows)?; }
        }

        let (mut blob_cursor, mut p_off) = (u64::from_le_bytes(payload[0..8].try_into().unwrap()) as usize, 8usize);
        for r_off in 0..count {
            let row_id = start_idx + r_off;
            for c_idx in 0..self.schema.len() {
                match self.schema[c_idx].kind {
                    ColKind::U64 => {
                        self.columns[c_idx].as_mut_slice::<u64>()[row_id] = u64::from_le_bytes(payload[p_off..p_off + 8].try_into().unwrap());
                        p_off += 8;
                    }
                    ColKind::I64 => {
                        self.columns[c_idx].as_mut_slice::<i64>()[row_id] = i64::from_le_bytes(payload[p_off..p_off + 8].try_into().unwrap());
                        p_off += 8;
                    }
                    ColKind::F32 => {
                        self.columns[c_idx].as_mut_slice::<f32>()[row_id] = f32::from_bits(u32::from_le_bytes(payload[p_off..p_off + 4].try_into().unwrap()));
                        p_off += 4;
                    }
                    ColKind::U32 => {
                        self.columns[c_idx].as_mut_slice::<u32>()[row_id] = u32::from_le_bytes(payload[p_off..p_off + 4].try_into().unwrap());
                        p_off += 4;
                    }
                    ColKind::BlobRef => {
                        let blen = u32::from_le_bytes(payload[p_off..p_off + 4].try_into().unwrap()) as usize;
                        let bdata = &payload[p_off + 4..p_off + 4 + blen];
                        p_off += 4 + blen;
                        let bend = blob_cursor.checked_add(blen).ok_or(SoaError::CapacityOverflow)?;
                        if self.blobs.len_elems() < bend { self.blobs.set_len_elems(bend)?; }
                        if blen > 0 { self.blobs.as_mut_slice::<u8>()[blob_cursor..bend].copy_from_slice(bdata); }
                        self.columns[c_idx].as_mut_slice::<BlobRef>()[row_id] = BlobRef {
                            offset: blob_cursor as u64, len: blen as u32, crc32c: crc32c(bdata),
                        };
                        if index_fts_live && self.fts_col_idx == Some(c_idx) {
                            if let Ok(text) = std::str::from_utf8(bdata) { self.fts.index_document(row_id as u32, text); }
                        }
                        blob_cursor = bend;
                    }
                }
            }
            if self.vector_dim > 0 {
                let scale = f32::from_bits(u32::from_le_bytes(payload[p_off..p_off + 4].try_into().unwrap()));
                if (scale - 1.0).abs() > 1e-6 { self.uniform_unit_scales = false; }
                self.vec_scales.as_mut_slice::<f32>()[row_id] = scale;
                let vdata = &payload[p_off + 4..p_off + 4 + self.vector_dim];
                p_off += 4 + self.vector_dim;
                self.vectors.as_mut_slice::<u8>()[row_id * self.vector_dim..(row_id + 1) * self.vector_dim].copy_from_slice(vdata);
            }
        }
        self.blobs.set_len_elems(blob_cursor)?;
        self.row_count = end_rows;
        Ok(())
    }

    fn apply_update_scalar(&mut self, row_id: u32, payload: &[u8]) -> Result<(), SoaError> {
        if payload.len() < 12 { return Err(SoaError::CorruptHeader("WAL update payload < 12 bytes")); }
        let (col_idx, r) = (u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize, row_id as usize);
        if col_idx >= self.schema.len() || r >= self.row_count {
            return Err(SoaError::OutOfBounds { index: r, len: self.row_count });
        }
        match self.schema[col_idx].kind {
            ColKind::U64 => self.columns[col_idx].as_mut_slice::<u64>()[r] = u64::from_le_bytes(payload[4..12].try_into().unwrap()),
            ColKind::I64 => self.columns[col_idx].as_mut_slice::<i64>()[r] = i64::from_le_bytes(payload[4..12].try_into().unwrap()),
            ColKind::F32 => self.columns[col_idx].as_mut_slice::<f32>()[r] = f32::from_bits(u32::from_le_bytes(payload[4..8].try_into().unwrap())),
            ColKind::U32 => self.columns[col_idx].as_mut_slice::<u32>()[r] = u32::from_le_bytes(payload[4..8].try_into().unwrap()),
            ColKind::BlobRef => return Err(SoaError::InvalidSchema("cannot apply scalar update to BlobRef")),
        }
        Ok(())
    }

    fn apply_truncate(&mut self, new_rows: usize, new_blob_len: usize, rebuild_live: bool) -> Result<(), SoaError> {
        for col in &mut self.columns { col.set_len_elems(new_rows)?; }
        self.blobs.set_len_elems(new_blob_len)?;
        if self.vector_dim > 0 {
            self.vectors.set_len_elems(new_rows * self.vector_dim)?;
            self.vec_scales.set_len_elems(new_rows)?;
        }
        self.row_count = new_rows;
        if rebuild_live { self.rebuild_derived_state() } else { Ok(()) }
    }
}
