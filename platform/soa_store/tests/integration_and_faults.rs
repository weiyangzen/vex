//! Unit, adversarial, torn-WAL fault-injection, 30-bit Perceus sticky pin-safety,
//! Roaring BM25 + trigram FTS, SIMD `i8` dot-product, and Hybrid RRF tests (`[PLT-016]`).

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;

use vuro_runtime_mem::perceus::RC_STICKY_THRESHOLD;
use vuro_soa_store::wal::WAL_FRAME_MAGIC;
use vuro_soa_store::{
    crc32c, dot_i8_scalar, dot_i8_simd, quantize_f32_to_i8, BlobRef, ColKind, ColumnSpec,
    HybridQuery, RoaringPostings, RowEncoder, SoaError, SoaSchema, SoaStore, StandardDoc32, Table,
    PERCEUS_STICKY_BASE, ROARING_ARRAY_MAX,
};

fn temp_test_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("vuro_soa_test_{}_{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}

#[derive(Debug, Clone, PartialEq)]
struct CustomMetricRow {
    key: u64,
    delta: i64,
    ratio: f32,
    code: u32,
    note: String,
    vec16: [f32; 16],
}

const CUSTOM_COLS: [ColumnSpec; 5] = [
    ColumnSpec::new("key", ColKind::U64),
    ColumnSpec::new("delta", ColKind::I64),
    ColumnSpec::new("ratio", ColKind::F32),
    ColumnSpec::new("code", ColKind::U32),
    ColumnSpec::new("note", ColKind::BlobRef),
];

impl SoaSchema for CustomMetricRow {
    fn schema() -> &'static [ColumnSpec] {
        &CUSTOM_COLS
    }
    fn vector_dim() -> usize {
        16
    }
    fn fts_text_col() -> Option<usize> {
        Some(4)
    }
    fn encode_row(&self, enc: &mut RowEncoder<'_>) {
        enc.put_u64(self.key);
        enc.put_i64(self.delta);
        enc.put_f32(self.ratio);
        enc.put_u32(self.code);
        enc.put_str(&self.note);
        enc.put_vector_f32(&self.vec16);
    }
    fn decode_row(table: &Table<'_, Self>, row_id: usize) -> Result<Self, SoaError> {
        let key = table.col_slice::<u64>(0)?[row_id];
        let delta = table.col_slice::<i64>(1)?[row_id];
        let ratio = table.col_slice::<f32>(2)?[row_id];
        let code = table.col_slice::<u32>(3)?[row_id];
        let bref = table.col_slice::<BlobRef>(4)?[row_id];
        let note = table.blob_str(bref)?.to_owned();
        let qv = table.vector_row(row_id)?;
        let sc = table.vector_scales()[row_id];
        let mut vec16 = [0.0f32; 16];
        for i in 0..16 {
            vec16[i] = (qv[i] as f32) * sc;
        }
        Ok(Self {
            key,
            delta,
            ratio,
            code,
            note,
            vec16,
        })
    }
}

#[test]
fn perceus_30bit_sticky_pin_safety_and_multithreaded_views() {
    let dir = temp_test_dir("perceus_pins");
    let store = Arc::new(SoaStore::<CustomMetricRow>::open(&dir).unwrap());

    for i in 0..128usize {
        let mut v = [0.0f32; 16];
        v[i % 16] = 1.0;
        store
            .append(&CustomMetricRow {
                key: 1000 + i as u64,
                delta: -(i as i64) * 3,
                ratio: i as f32 * 0.5,
                code: (i as u32) ^ 0xA5,
                note: format!("custom columnar record_{i} perceus sticky view"),
                vec16: v,
            })
            .unwrap();
    }
    assert_eq!(store.active_pins(), 0);
    assert_eq!(store.store_perceus_rc(), PERCEUS_STICKY_BASE);

    // Type mismatch & out-of-bounds column checks
    assert!(matches!(
        store.pin_column::<u32>(0),
        Err(SoaError::TypeMismatch {
            expected: ColKind::U32,
            actual: ColKind::U64
        })
    ));
    assert!(matches!(
        store.pin_column::<u64>(99),
        Err(SoaError::InvalidColumn { index: 99, count: 5 })
    ));

    // Pin column 0 and verify inline PerceusHeader at `payload_ptr - 16`
    let pin0 = store.pin_column::<u64>(0).unwrap();
    assert!(pin0.is_aligned_64());
    assert_eq!(pin0.len(), 128);
    assert_eq!(pin0[0], 1000);
    assert_eq!(pin0[127], 1127);
    assert_eq!(pin0.segment_active_pins(), 1);
    assert_eq!(store.active_pins(), 1);

    let inline_hdr = pin0.inline_perceus_header();
    assert_eq!(inline_hdr.align, 64);
    assert!(pin0.perceus_rc() < RC_STICKY_THRESHOLD);

    // Cloning pin increments 30-bit Perceus sticky counter while staying < RC_STICKY_THRESHOLD
    let pin0_clone = pin0.clone();
    assert_eq!(pin0.segment_active_pins(), 2);
    assert_eq!(store.active_pins(), 2);
    assert!(pin0_clone.perceus_rc() < RC_STICKY_THRESHOLD);

    // Every mutating operation MUST fail with `StorePinned` while `active_pins > 0`
    let dummy = CustomMetricRow {
        key: 9999,
        delta: 0,
        ratio: 0.0,
        code: 0,
        note: "blocked".to_owned(),
        vec16: [0.0; 16],
    };
    assert_eq!(store.append(&dummy), Err(SoaError::StorePinned { active_pins: 2 }));
    assert_eq!(store.update_scalar::<u64>(0, 0, 42), Err(SoaError::StorePinned { active_pins: 2 }));
    assert_eq!(store.truncate(64), Err(SoaError::StorePinned { active_pins: 2 }));
    assert_eq!(store.checkpoint(), Err(SoaError::StorePinned { active_pins: 2 }));
    assert_eq!(store.reserve_rows(1_000_000), Err(SoaError::StorePinned { active_pins: 2 }));

    drop(pin0_clone);
    assert_eq!(store.active_pins(), 1);
    drop(pin0);
    assert_eq!(store.active_pins(), 0);
    assert_eq!(store.store_perceus_rc(), PERCEUS_STICKY_BASE);

    // Concurrent multi-threaded zero-copy `Table<T>` pinning over columns + WAL + FTS + vectors
    store.checkpoint().unwrap();
    let handles: Vec<_> = (0..8)
        .map(|t_id| {
            let st = Arc::clone(&store);
            std::thread::spawn(move || {
                let tbl = st.table_view().unwrap();
                assert!(tbl.all_blocks_aligned_64());
                assert!(tbl.fts_postings_block().len() > 1);
                let row = tbl.get_row(t_id * 10).unwrap();
                assert_eq!(row.key, 1000 + (t_id * 10) as u64);
                assert!(row.note.contains("perceus sticky"));
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(store.active_pins(), 0);

    // Unpinned scalar update & grow succeed cleanly
    store.update_scalar::<u64>(0, 0, 777_777).unwrap();
    assert_eq!(store.pin_column::<u64>(0).unwrap()[0], 777_777);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn torn_wal_truncation_bitflip_and_schema_guard_recovery() {
    let dir = temp_test_dir("wal_faults");
    let make_doc = |i: usize| {
        let mut emb = [0i8; 32];
        emb[i % 32] = 100;
        StandardDoc32 {
            doc_id: 5000 + i as u64,
            timestamp: 1_700_000_000 + i as i64,
            weight: (i as f32) * 1.5,
            flags: (i % 7) as u32,
            body: format!("durable wal record_{i} castagnoli_checksum token_alpha"),
            embedding_i8: emb,
            embedding_scale: 1.0,
        }
    };

    // 1. Write 100 rows, checkpoint, then append 75 rows + update row 3 in WAL
    let expected_crc_175: u32;
    let wal_end_175: usize;
    {
        let store = SoaStore::<StandardDoc32>::open(&dir).unwrap();
        let batch1: Vec<_> = (0..100).map(make_doc).collect();
        store.append_batch(&batch1).unwrap();
        let lsn = store.checkpoint().unwrap();
        assert!(lsn >= 1);

        let batch2: Vec<_> = (100..175).map(make_doc).collect();
        store.append_batch(&batch2).unwrap();
        store.update_scalar::<u32>(3, 3, 0xCAFE_BABE).unwrap();
        store.sync_wal().unwrap();

        expected_crc_175 = store.compute_state_crc32c().unwrap();
        wal_end_175 = 64 + store.pin_wal_block().unwrap().len();
    }

    // Fault A: Append a torn mid-header/mid-payload WAL frame & truncate file mid-frame
    {
        let wal_path = dir.join("store.wal");
        let mut f = OpenOptions::new().read(true).write(true).open(&wal_path).unwrap();
        f.seek(SeekFrom::Start(wal_end_175 as u64)).unwrap();
        let mut partial = [0u8; 29]; // < 32-byte WAL frame header!
        partial[0..4].copy_from_slice(&WAL_FRAME_MAGIC.to_le_bytes());
        partial[4..29].fill(0xAB);
        f.write_all(&partial).unwrap();
        f.set_len((wal_end_175 + partial.len()) as u64).unwrap();
        f.sync_all().unwrap();
    }

    // Recovery A: must discard 29-byte torn header and recover all 175 rows + row 3 update bit-for-bit
    let wal_frame_start_for_bitflip: usize;
    {
        let store = SoaStore::<StandardDoc32>::open(&dir).unwrap();
        let st = store.last_recovery_stats();
        assert_eq!(store.len(), 175);
        assert_eq!(st.torn_or_corrupt_frames, 1);
        assert_eq!(st.replayed_frames, 2);
        assert_eq!(store.pin_column::<u32>(3).unwrap()[3], 0xCAFE_BABE);
        assert_eq!(store.compute_state_crc32c().unwrap(), expected_crc_175);

        // Append one more frame (row 175), record offset, then we will flip 1 bit inside its payload!
        wal_frame_start_for_bitflip = 64 + store.pin_wal_block().unwrap().len();
        store.append(&make_doc(175)).unwrap();
        store.sync_wal().unwrap();
        assert_eq!(store.len(), 176);
    }

    // Fault B: Flip 1 bit inside frame 175's payload on disk
    {
        let wal_path = dir.join("store.wal");
        let mut f = OpenOptions::new().read(true).write(true).open(&wal_path).unwrap();
        let corrupt_pos = (wal_frame_start_for_bitflip + 40) as u64;
        f.seek(SeekFrom::Start(corrupt_pos)).unwrap();
        let mut byte = [0u8; 1];
        f.read_exact(&mut byte).unwrap();
        byte[0] ^= 0x04;
        f.seek(SeekFrom::Start(corrupt_pos)).unwrap();
        f.write_all(&byte).unwrap();
        f.sync_all().unwrap();
    }

    // Recovery B: Castagnoli CRC32C catches the 1-bit flip and rolls back cleanly to 175 rows!
    {
        let store = SoaStore::<StandardDoc32>::open(&dir).unwrap();
        let st = store.last_recovery_stats();
        assert_eq!(store.len(), 175);
        assert_eq!(st.torn_or_corrupt_frames, 1);
        assert_eq!(store.compute_state_crc32c().unwrap(), expected_crc_175);
    }

    // Fault C: Schema mismatch rejection when opening a StandardDoc32 store as CustomMetricRow
    assert!(matches!(
        SoaStore::<CustomMetricRow>::open(&dir),
        Err(SoaError::SchemaMismatch)
    ));

    // Fault D: Corrupt `checkpoint.meta` CRC32C rejection
    {
        let meta_path = dir.join("checkpoint.meta");
        let mut bytes = fs::read(&meta_path).unwrap();
        bytes[33] ^= 0x01;
        fs::write(&meta_path, &bytes).unwrap();
        assert!(matches!(
            SoaStore::<StandardDoc32>::open(&dir),
            Err(SoaError::Crc32cMismatch { .. })
        ));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn roaring_bitmap_promotion_simd_parity_bm25_trigram_and_hybrid_rrf() {
    // 1. Castagnoli CRC32C check vector
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);

    // 2. SIMD `i8` dot-product parity against scalar reference across all lengths & extremes
    for dim in [1usize, 7, 15, 16, 17, 31, 32, 33, 48, 64, 95, 128, 131] {
        let a: Vec<i8> = (0..dim)
            .map(|i| if i % 5 == 0 { -128 } else if i % 3 == 0 { 127 } else { ((i * 37) as i8).wrapping_sub(50) })
            .collect();
        let b: Vec<i8> = (0..dim)
            .map(|i| if i % 7 == 0 { -128 } else if i % 4 == 0 { 127 } else { ((i * 53) as i8).wrapping_add(19) })
            .collect();
        assert_eq!(dot_i8_simd(&a, &b), dot_i8_scalar(&a, &b), "SIMD mismatch at dim={dim}");
    }

    // 3. Roaring 16-bit container promotion (< 4096 Array -> >= 4096 Bitmap) + intersection + ActiveMask
    let mut r_dense = RoaringPostings::new();
    let mut r_sparse = RoaringPostings::new();
    for d in 0..(ROARING_ARRAY_MAX as u32 + 600) {
        let tf = if d % 11 == 0 { 5 } else { 1 };
        r_dense.insert_with_tf(d, tf);
        if d % 50 == 0 {
            r_sparse.insert_with_tf(d, 2);
        }
    }
    // Also insert into high chunk `hi = 1` (doc_id >= 65536)
    r_dense.insert_with_tf(70_000, 9);
    r_sparse.insert_with_tf(70_000, 3);
    assert!(r_dense.has_bitmap_container());
    assert!(!r_sparse.has_bitmap_container());
    assert_eq!(r_dense.get_tf(0), 5);
    assert_eq!(r_dense.get_tf(1), 1);
    assert_eq!(r_dense.get_tf(70_000), 9);

    let inter = r_dense.intersect(&r_sparse);
    assert!(inter.contains(0) && inter.contains(2500) && inter.contains(70_000));
    assert!(!inter.contains(1));
    let mask = inter.to_active_mask(70_100).unwrap();
    assert_eq!(mask.count_ones() as u32, inter.cardinality());
    assert!(mask.test(70_000));

    // 4. End-to-end BM25 + 3-char Trigram + Multilingual UTF-8 + Hybrid RRF fusion
    let dir = temp_test_dir("hybrid_rrf");
    let store = SoaStore::<StandardDoc32>::open(&dir).unwrap();

    for i in 0..200usize {
        let mut emb = [0i8; 32];
        emb[0] = 10;
        emb[1] = (i % 20) as i8;
        let body = match i {
            42 => "perceus columnar zero_copy_bridge 向量检索 perceus".to_owned(),
            77 => "perceus lexical match only without semantic alignment".to_owned(),
            105 => "unrelated text payload but aligned semantic embedding".to_owned(),
            _ => format!("background corpus filler document_{i} routine_log"),
        };
        if i == 42 || i == 105 {
            emb = [0i8; 32];
            for k in 0..32 {
                emb[k] = 120;
            }
        }
        store
            .append(&StandardDoc32 {
                doc_id: i as u64,
                timestamp: i as i64,
                weight: 1.0,
                flags: 1,
                body,
                embedding_i8: emb,
                embedding_scale: 1.0,
            })
            .unwrap();
    }

    // Exact BM25: row 42 has tf("perceus") == 2 vs row 77 tf("perceus") == 1 -> row 42 ranks #1!
    let fts_exact = store.search_fts("perceus", 5, false, None).unwrap();
    assert_eq!(fts_exact.len(), 2);
    assert_eq!(fts_exact[0].row_id, 42);
    assert_eq!(fts_exact[1].row_id, 77);
    assert!(fts_exact[0].bm25_score > fts_exact[1].bm25_score);

    // 3-char trigram substring search: "zero_cop" matches "zero_copy_bridge" in row 42!
    let fts_tri = store.search_fts("zero_cop", 5, true, None).unwrap();
    assert!(!fts_tri.is_empty() && fts_tri[0].row_id == 42);

    // UTF-8 CJK search: "向量" matches row 42!
    let fts_cjk = store.search_fts("向量", 5, false, None).unwrap();
    assert!(!fts_cjk.is_empty() && fts_cjk[0].row_id == 42);

    // Hybrid RRF: row 42 matches BOTH FTS ("perceus") AND vector `[120; 32]`, outranking 77 & 105!
    let mut q_f32 = [0.95f32; 32];
    q_f32[0] = 1.0;
    let mut q_i8 = [0i8; 32];
    let q_scale = quantize_f32_to_i8(&q_f32, &mut q_i8);
    let mut hq = HybridQuery::new("perceus", &q_i8, 5);
    hq.query_vec_scale = q_scale;
    let rrf_hits = store.query_hybrid_rrf(hq).unwrap();
    assert!(rrf_hits.len() >= 3);
    assert_eq!(rrf_hits[0].row_id, 42);
    assert!(rrf_hits[0].fts_rank.is_some() && rrf_hits[0].vec_rank.is_some());
    assert!(rrf_hits[0].rrf_score > rrf_hits[1].rrf_score);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn truncate_persistence_and_wal_replay_after_truncate() {
    let dir = temp_test_dir("truncate_replay");
    let mk = |id: u64, tag: &str| StandardDoc32 {
        doc_id: id,
        timestamp: id as i64 * 100,
        weight: id as f32,
        flags: id as u32,
        body: format!("truncate_test {tag} doc_{id}"),
        embedding_i8: [id as i8; 32],
        embedding_scale: 1.0,
    };

    let expected_crc: u32;
    {
        let store = SoaStore::<StandardDoc32>::open(&dir).unwrap();
        for i in 0..50u64 {
            store.append(&mk(i, "initial")).unwrap();
        }
        store.checkpoint().unwrap();
        for i in 50..80u64 {
            store.append(&mk(i, "pre_trunc")).unwrap();
        }
        // Truncate back down into checkpointed prefix (20 rows), then append 15 fresh rows in WAL
        store.truncate(20).unwrap();
        assert_eq!(store.len(), 20);
        assert!(store.search_fts("pre_trunc", 10, false, None).unwrap().is_empty());

        for i in 20..35u64 {
            store.append(&mk(1000 + i, "post_trunc_fresh")).unwrap();
        }
        store.sync_wal().unwrap();
        assert_eq!(store.len(), 35);
        expected_crc = store.compute_state_crc32c().unwrap();
    }

    // Reopen without checkpointing: WAL replay must execute Append(50..80) -> Truncate(20) -> Append(20..35)
    {
        let reopened = SoaStore::<StandardDoc32>::open(&dir).unwrap();
        assert_eq!(reopened.len(), 35);
        assert_eq!(reopened.compute_state_crc32c().unwrap(), expected_crc);
        assert!(reopened.search_fts("pre_trunc", 10, false, None).unwrap().is_empty());
        let fresh = reopened.search_fts("post_trunc_fresh", 20, false, None).unwrap();
        assert_eq!(fresh.len(), 15);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn maxscore_multiterm_bm25_matches_exhaustive_oracle() {
    let mut fts = vuro_soa_store::FtsIndex::new();
    let n_docs = 5200usize; // > ROARING_ARRAY_MAX (4096) so `common_tok` uses Bitmap container
    let mut doc_texts = Vec::with_capacity(n_docs);
    for d in 0..n_docs {
        let txt = if d == 1337 {
            "common_tok rare_needle mid_signal rare_needle extra".to_owned()
        } else if d % 250 == 0 {
            "common_tok rare_needle filler_a filler_b".to_owned()
        } else if d % 17 == 0 {
            "common_tok mid_signal filler_a filler_b filler_c".to_owned()
        } else {
            format!("common_tok background_{} pad_word", d % 97)
        };
        fts.index_document(d as u32, &txt);
        doc_texts.push(txt);
    }
    assert!(fts.postings_for_term("common_tok").unwrap().has_bitmap_container());

    let hits = fts.search_bm25("common_tok rare_needle mid_signal", 10, n_docs, false, None);
    assert_eq!(hits.len(), 10);
    assert_eq!(hits[0].row_id, 1337);

    // Exhaustive single-term oracle sum over all 5,200 docs: single-term path uses zero MaxScore pruning!
    let mut oracle = vec![0.0f32; n_docs];
    for term in ["common_tok", "rare_needle", "mid_signal"] {
        for h in fts.search_bm25(term, n_docs, n_docs, false, None) {
            oracle[h.row_id as usize] += h.bm25_score;
        }
    }
    let mut expected: Vec<(u32, f32)> = oracle
        .into_iter()
        .enumerate()
        .filter(|&(_, s)| s > 0.0)
        .map(|(i, s)| (i as u32, s))
        .collect();
    expected.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    for k in 0..10 {
        assert_eq!(hits[k].row_id, expected[k].0, "MaxScore rank {k} mismatch");
        assert!(
            (hits[k].bm25_score - expected[k].1).abs() < 1e-4,
            "MaxScore score mismatch at rank {k}: {} vs {}",
            hits[k].bm25_score,
            expected[k].1
        );
    }
}

#[test]
fn active_mask_filtered_fts_vector_and_hybrid_rrf() {
    let dir = temp_test_dir("active_mask_filter");
    let store = SoaStore::<StandardDoc32>::open(&dir).unwrap();
    for i in 0..32usize {
        store
            .append(&StandardDoc32 {
                doc_id: i as u64,
                timestamp: 0,
                weight: 1.0,
                flags: (i & 1) as u32,
                body: if i == 4 || i == 5 {
                    "target_keyword target_keyword".to_owned()
                } else {
                    "other_keyword".to_owned()
                },
                embedding_i8: if i == 4 || i == 5 { [100i8; 32] } else { [1i8; 32] },
                embedding_scale: 1.0,
            })
            .unwrap();
    }

    // Mask allowing ONLY odd rows (row 4 excluded, row 5 allowed!)
    let tbl = store.table_view().unwrap();
    let flags = tbl.col_slice::<u32>(3).unwrap();
    let odd_mask = vuro_runtime_mem::ActiveMask::from_predicate(flags, |&f| f == 1).unwrap();
    drop(tbl);

    let fts_hits = store.search_fts("target_keyword", 5, false, Some(&odd_mask)).unwrap();
    assert_eq!(fts_hits.len(), 1);
    assert_eq!(fts_hits[0].row_id, 5);

    let vec_hits = store.search_vector_topk(&[100i8; 32], 1.0, 5, Some(&odd_mask)).unwrap();
    assert_eq!(vec_hits[0].row_id, 5);
    assert!(vec_hits.iter().all(|h| h.row_id % 2 == 1));

    let mut hq = HybridQuery::new("target_keyword", &[100i8; 32], 5);
    hq.filter = Some(&odd_mask);
    let rrf_hits = store.query_hybrid_rrf(hq).unwrap();
    assert_eq!(rrf_hits[0].row_id, 5);
    assert!(rrf_hits.iter().all(|h| h.row_id % 2 == 1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn adversarial_inputs_oob_blobref_and_zero_vector_quantization() {
    // All-zero f32 vector quantization must never divide by zero or emit NaN
    let zeros = [0.0f32; 16];
    let mut q = [99i8; 16];
    let scale = quantize_f32_to_i8(&zeros, &mut q);
    assert_eq!(scale, 1.0);
    assert_eq!(q, [0i8; 16]);

    let dir = temp_test_dir("adversarial_bounds");
    let store = SoaStore::<StandardDoc32>::open(&dir).unwrap();
    store
        .append(&StandardDoc32 {
            doc_id: 1,
            timestamp: 2,
            weight: 3.0,
            flags: 4,
            body: "verified blob payload".to_owned(),
            embedding_i8: [7i8; 32],
            embedding_scale: 1.0,
        })
        .unwrap();

    // Dimension mismatch rejection
    assert_eq!(
        store.search_vector_topk(&[1i8; 16], 1.0, 5, None),
        Err(SoaError::VectorDimMismatch {
            expected: 32,
            actual: 16
        })
    );

    let tbl = store.table_view().unwrap();
    assert!(matches!(tbl.get_row(1), Err(SoaError::OutOfBounds { index: 1, len: 1 })));
    assert!(matches!(tbl.vector_row(99), Err(SoaError::OutOfBounds { index: 99, len: 1 })));
    assert!(matches!(
        tbl.blob_bytes(BlobRef { offset: 0, len: 9999, crc32c: 0 }),
        Err(SoaError::OutOfBounds { .. })
    ));
    let real_bref = tbl.col_slice::<BlobRef>(4).unwrap()[0];
    assert_eq!(tbl.blob_bytes_verified(real_bref).unwrap(), b"verified blob payload");
    let tampered_bref = BlobRef {
        crc32c: real_bref.crc32c ^ 1,
        ..real_bref
    };
    assert!(matches!(
        tbl.blob_bytes_verified(tampered_bref),
        Err(SoaError::Crc32cMismatch { .. })
    ));
    drop(tbl);

    let _ = fs::remove_dir_all(&dir);
}
