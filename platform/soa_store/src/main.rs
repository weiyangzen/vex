//! `vuro-soa-bench` — Persistent `mmap`-backed `SoaStore<T>` benchmark & crash-recovery witness:
//! 1. Indexes 250,000+ structured records (`u64`, `i64`, `f32`, `u32`, `BlobRef` + 32-dim `i8` vectors).
//! 2. Checkpoints 80%, appends 20% to CRC32C WAL, injects a torn uncommitted WAL tail frame,
//!    reopens from disk, and verifies 100% bit-exact CRC32C state & Hybrid RRF recall parity.
//! 3. Scales to 1,000,000 rows, executes a zero-copy Perceus-pinned `Table<T>` columnar scan,
//!    and proves P99 Hybrid RRF (BM25/trigram FTS + SIMD `i8` Top-K) latency `< 3.0 ms`.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::Instant;

use vuro_runtime_mem::perceus::RC_STICKY_THRESHOLD;
use vuro_runtime_mem::ActiveMask;
use vuro_soa_store::wal::WAL_FRAME_MAGIC;
use vuro_soa_store::{HybridQuery, RowEncoder, SoaError, SoaStore, StandardDoc32};

struct BenchConfig {
    records: usize,
    scan_rows: usize,
    queries: usize,
    top_k: usize,
    max_p99_ms: f64,
    custom_dir: Option<PathBuf>,
}

fn parse_args() -> Result<BenchConfig, String> {
    let mut cfg = BenchConfig {
        records: 250_000,
        scan_rows: 1_000_000,
        queries: 200,
        top_k: 10,
        max_p99_ms: 3.0,
        custom_dir: None,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--records" => {
                i += 1;
                cfg.records = args.get(i).ok_or("missing --records value")?.parse().map_err(|_| "invalid --records")?;
            }
            "--scan-rows" => {
                i += 1;
                cfg.scan_rows = args.get(i).ok_or("missing --scan-rows value")?.parse().map_err(|_| "invalid --scan-rows")?;
            }
            "--queries" => {
                i += 1;
                cfg.queries = args.get(i).ok_or("missing --queries value")?.parse().map_err(|_| "invalid --queries")?;
            }
            "--top-k" => {
                i += 1;
                cfg.top_k = args.get(i).ok_or("missing --top-k value")?.parse().map_err(|_| "invalid --top-k")?;
            }
            "--max-p99-ms" => {
                i += 1;
                cfg.max_p99_ms = args.get(i).ok_or("missing --max-p99-ms value")?.parse().map_err(|_| "invalid --max-p99-ms")?;
            }
            "--dir" => {
                i += 1;
                cfg.custom_dir = Some(PathBuf::from(args.get(i).ok_or("missing --dir value")?));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if cfg.records == 0 || cfg.queries == 0 || cfg.top_k == 0 {
        return Err("--records, --queries, and --top-k must be >= 1".to_owned());
    }
    if cfg.scan_rows < cfg.records {
        return Err("--scan-rows must be >= --records".to_owned());
    }
    Ok(cfg)
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn synth_vector32(row_idx: usize) -> [i8; 32] {
    let mut out = [0i8; 32];
    let mut s0 = splitmix64(row_idx as u64 ^ 0x5645_5833_3244_494D);
    for chunk in 0..4 {
        s0 = splitmix64(s0);
        let bytes = s0.to_le_bytes();
        for b in 0..8 {
            // Symmetric [-127, 127] component range
            out[chunk * 8 + b] = ((bytes[b] as i16) - 128).clamp(-127, 127) as i8;
        }
    }
    out
}

/// Formats synthetic document text directly onto a 96-byte stack buffer (zero heap allocations).
#[inline]
fn format_doc_stack(row_idx: usize, buf: &mut [u8; 96]) -> usize {
    const DOMAINS: [&[u8]; 8] = [
        b"columnar ", b"storage ", b"perceus ", b"quantized ",
        b"pipeline ", b"telemetry ", b"indexing ", b"consensus ",
    ];
    let dom = DOMAINS[row_idx & 7];
    let mut pos = 0usize;
    buf[pos..pos + dom.len()].copy_from_slice(dom);
    pos += dom.len();

    // Selective anchor token (~50-200 docs per bucket across 250k-1M rows)
    let bucket = (row_idx * 2654435761) % 4096;
    pos += write_prefixed_dec(&mut buf[pos..], b"anchor_", bucket);
    buf[pos] = b' ';
    pos += 1;

    // Medium-selectivity topic token (~1,000-4,000 docs per topic)
    let topic = (row_idx / 7) % 256;
    pos += write_prefixed_dec(&mut buf[pos..], b"topic_", topic);
    pos
}

#[inline]
fn write_prefixed_dec(dst: &mut [u8], prefix: &[u8], mut val: usize) -> usize {
    dst[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut digits = [0u8; 20];
    let mut dlen = 0usize;
    if val == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while val > 0 {
            digits[dlen] = b'0' + (val % 10) as u8;
            val /= 10;
            dlen += 1;
        }
    }
    for j in (0..dlen).rev() {
        dst[pos] = digits[j];
        pos += 1;
    }
    pos
}

#[inline]
fn encode_synth_row(global_row: usize, enc: &mut RowEncoder<'_>) {
    let mut text_buf = [0u8; 96];
    let tlen = format_doc_stack(global_row, &mut text_buf);
    let vec_i8 = synth_vector32(global_row);
    enc.put_u64(100_000_000 + global_row as u64);
    enc.put_i64(1_700_000_000 + (global_row as i64) * 10);
    enc.put_f32(((global_row % 1000) as f32) * 0.125);
    enc.put_u32((global_row & 0xFF) as u32);
    enc.put_blob(&text_buf[..tlen]);
    enc.put_vector_i8(1.0, &vec_i8);
}

fn measure_hybrid_percentiles(
    store: &SoaStore<StandardDoc32>,
    queries: usize,
    top_k: usize,
    active_rows: usize,
) -> Result<(f64, f64, f64, usize), SoaError> {
    // Warm up 8 queries so instruction/page caches reflect steady-state serving.
    for w in 0..8 {
        let qvec = synth_vector32((w * 997) % active_rows);
        let qtxt = format!("anchor_{}", (w * 131) % 4096);
        let _ = store.query_hybrid_rrf(HybridQuery::new(&qtxt, &qvec, top_k))?;
    }

    let mut samples_ms: Vec<f64> = Vec::with_capacity(queries);
    let mut total_hits = 0usize;
    for q_idx in 0..queries {
        let target_row = (q_idx * 7919 + 17) % active_rows;
        let qvec = synth_vector32(target_row);
        // Every 10th query exercises 3-char trigram substring fallback ("quantiz", "perceu").
        let qtxt = if q_idx % 10 == 9 {
            "quantiz anchor_42".to_owned()
        } else {
            let bucket = (target_row * 2654435761) % 4096;
            format!("anchor_{bucket}")
        };
        let mut hq = HybridQuery::new(&qtxt, &qvec, top_k);
        hq.candidate_depth = (top_k * 4).max(32);

        let t0 = Instant::now();
        let hits = store.query_hybrid_rrf(hq)?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        total_hits += hits.len();
        samples_ms.push(elapsed_ms);
    }
    samples_ms.sort_by(|a, b| a.total_cmp(b));
    let p50 = samples_ms[(samples_ms.len() * 50 / 100).min(samples_ms.len() - 1)];
    let p95 = samples_ms[(samples_ms.len() * 95 / 100).min(samples_ms.len() - 1)];
    let p99_idx = ((samples_ms.len() * 99) / 100).min(samples_ms.len() - 1);
    let p99 = samples_ms[p99_idx];
    Ok((p50, p95, p99, total_hits))
}

fn run_bench(cfg: BenchConfig) -> Result<(), String> {
    let auto_cleanup = cfg.custom_dir.is_none();
    let work_dir = match cfg.custom_dir {
        Some(d) => d,
        None => std::env::temp_dir().join(format!("vuro_soa_bench_{}", std::process::id())),
    };
    if work_dir.exists() && auto_cleanup {
        let _ = fs::remove_dir_all(&work_dir);
    }

    let result = (|| -> Result<(), String> {
        let t_ingest = Instant::now();
        let store = SoaStore::<StandardDoc32>::open_with_capacity(&work_dir, cfg.scan_rows)
            .map_err(|e| format!("open failed: {e}"))?;

        let ckpt_rows = (cfg.records * 4) / 5;
        let wal_tail_rows = cfg.records - ckpt_rows;
        store
            .append_generated(ckpt_rows, |i, enc| encode_synth_row(i, enc))
            .map_err(|e| format!("ingest phase 1 failed: {e}"))?;
        let ckpt_lsn = store.checkpoint().map_err(|e| format!("checkpoint failed: {e}"))?;

        store
            .append_generated(wal_tail_rows, |i, enc| encode_synth_row(ckpt_rows + i, enc))
            .map_err(|e| format!("ingest WAL delta failed: {e}"))?;
        store.sync_wal().map_err(|e| format!("sync_wal failed: {e}"))?;
        let ingest_secs = t_ingest.elapsed().as_secs_f64();

        // Verify 30-bit Perceus sticky read pinning and 64-byte zero-copy Table<T> alignment.
        {
            let tbl = store.table_view().map_err(|e| format!("table_view failed: {e}"))?;
            if !tbl.all_blocks_aligned_64() {
                return Err("zero-copy Table<T> failed 64-byte cache-line alignment check".to_owned());
            }
            if store.store_perceus_rc() > RC_STICKY_THRESHOLD || tbl.store_active_pins() == 0 {
                return Err("Perceus 30-bit sticky read-pin invariant violated".to_owned());
            }
            match store.truncate(0) {
                Err(SoaError::StorePinned { active_pins }) if active_pins > 0 => {}
                other => return Err(format!("expected StorePinned rejection, got {other:?}")),
            }
        }

        let expected_crc = store.compute_state_crc32c().map_err(|e| format!("crc32c failed: {e}"))?;
        let witness_vec = synth_vector32(cfg.records / 2);
        let witness_hits_before = store
            .query_hybrid_rrf(HybridQuery::new("anchor_42", &witness_vec, cfg.top_k))
            .map_err(|e| format!("witness query failed: {e}"))?;

        let wal_committed_offset = {
            let wal_pin = store.pin_wal_block().map_err(|e| format!("pin_wal failed: {e}"))?;
            64 + wal_pin.len()
        };
        drop(store);

        // Inject a torn uncommitted WAL frame at the exact tail of `store.wal`.
        {
            let wal_path = work_dir.join("store.wal");
            let mut wf = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&wal_path)
                .map_err(|e| format!("open store.wal for fault injection failed: {e}"))?;
            wf.seek(SeekFrom::Start(wal_committed_offset as u64))
                .map_err(|e| e.to_string())?;
            let mut torn = [0u8; 44];
            torn[0..4].copy_from_slice(&WAL_FRAME_MAGIC.to_le_bytes());
            torn[4..6].copy_from_slice(&1u16.to_le_bytes()); // AppendBatch
            torn[8..16].copy_from_slice(&999_999u64.to_le_bytes());
            torn[24..28].copy_from_slice(&4096u32.to_le_bytes()); // claims 4096-byte payload
            torn[28..32].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // corrupt CRC32C
            torn[32..44].copy_from_slice(b"TORN_TAIL!!!");
            wf.write_all(&torn).map_err(|e| e.to_string())?;
            wf.set_len((wal_committed_offset + torn.len()) as u64)
                .map_err(|e| e.to_string())?;
            wf.sync_all().map_err(|e| e.to_string())?;
        }

        // Reopen store: must discard torn tail, replay WAL delta after `ckpt_lsn`, and match CRC32C bit-for-bit!
        let recovered = SoaStore::<StandardDoc32>::open_with_capacity(&work_dir, cfg.scan_rows)
            .map_err(|e| format!("crash recovery open failed: {e}"))?;
        let rstats = recovered.last_recovery_stats();
        if recovered.len() != cfg.records || rstats.torn_or_corrupt_frames == 0 {
            return Err(format!(
                "recovery mismatch: rows={} (expected {}), stats={rstats:?}",
                recovered.len(),
                cfg.records
            ));
        }
        let recovered_crc = recovered
            .compute_state_crc32c()
            .map_err(|e| format!("recovered crc32c failed: {e}"))?;
        if recovered_crc != expected_crc {
            return Err(format!(
                "crash-recovery bit-exactness FAILED: pre={expected_crc:#010x} != post={recovered_crc:#010x}"
            ));
        }
        let witness_hits_after = recovered
            .query_hybrid_rrf(HybridQuery::new("anchor_42", &witness_vec, cfg.top_k))
            .map_err(|e| format!("post-recovery query failed: {e}"))?;
        if witness_hits_before != witness_hits_after {
            return Err("post-recovery Hybrid RRF results differed from pre-crash witness".to_owned());
        }

        let (p50_rec, p95_rec, p99_rec, hits_rec) =
            measure_hybrid_percentiles(&recovered, cfg.queries, cfg.top_k, cfg.records)
                .map_err(|e| format!("250k benchmark failed: {e}"))?;

        // Extend store to `scan_rows` (default 1,000,000 rows) for 1M zero-copy scan & 1M Hybrid RRF P99 test!
        let extra_rows = cfg.scan_rows - cfg.records;
        if extra_rows > 0 {
            let base = cfg.records;
            recovered
                .append_generated(extra_rows, |i, enc| encode_synth_row(base + i, enc))
                .map_err(|e| format!("scale to {} rows failed: {e}", cfg.scan_rows))?;
        }

        // Zero-copy 1,000,000-row columnar scan over Perceus-pinned Table<StandardDoc32>.
        let t_scan = Instant::now();
        let (scan_checksum, active_matches) = {
            let tbl = recovered.table_view().map_err(|e| e.to_string())?;
            let ids = tbl.col_slice::<u64>(0).map_err(|e| e.to_string())?;
            let ts = tbl.col_slice::<i64>(1).map_err(|e| e.to_string())?;
            let weights = tbl.col_slice::<f32>(2).map_err(|e| e.to_string())?;
            let flags = tbl.col_slice::<u32>(3).map_err(|e| e.to_string())?;
            let mask = ActiveMask::from_predicate(flags, |&fl| (fl & 3) == 0)
                .map_err(|e| format!("ActiveMask failed: {e}"))?;
            let mut acc = 0u64;
            let mut weight_sum = 0.0f64;
            for idx in 0..tbl.len() {
                acc = acc.wrapping_add(ids[idx] ^ (ts[idx] as u64));
                weight_sum += weights[idx] as f64;
            }
            (acc ^ (weight_sum as u64), mask.count_ones())
        };
        let scan_ms = t_scan.elapsed().as_secs_f64() * 1000.0;

        let (p50_1m, p95_1m, p99_1m, hits_1m) =
            measure_hybrid_percentiles(&recovered, cfg.queries, cfg.top_k, cfg.scan_rows)
                .map_err(|e| format!("1M hybrid benchmark failed: {e}"))?;

        println!(
            "[INFO] Ingest {} rows ({:.1}k rows/s) | ckpt_lsn={} | WAL replayed={} frames, torn_discarded={}",
            cfg.records,
            (cfg.records as f64 / ingest_secs.max(1e-6)) / 1000.0,
            ckpt_lsn,
            rstats.replayed_frames,
            rstats.torn_or_corrupt_frames
        );
        println!(
            "[INFO] Zero-copy {}-row columnar scan: {:.3} ms ({:.2}M rows/s, active_mask_hits={}, parity={:#x})",
            cfg.scan_rows,
            scan_ms,
            (cfg.scan_rows as f64 / (scan_ms / 1000.0).max(1e-9)) / 1_000_000.0,
            active_matches,
            scan_checksum
        );
        println!(
            "[INFO] Hybrid RRF @ {} rows ({} queries, top-{}): P50={:.3} ms P95={:.3} ms P99={:.3} ms (hits={})",
            cfg.records, cfg.queries, cfg.top_k, p50_rec, p95_rec, p99_rec, hits_rec
        );
        println!(
            "[INFO] Hybrid RRF @ {} rows ({} queries, top-{}): P50={:.3} ms P95={:.3} ms P99={:.3} ms (hits={})",
            cfg.scan_rows, cfg.queries, cfg.top_k, p50_1m, p95_1m, p99_1m, hits_1m
        );

        if p99_rec >= cfg.max_p99_ms || p99_1m >= cfg.max_p99_ms {
            return Err(format!(
                "P99 latency gate exceeded (< {:.3} ms required): p99_records={:.3} ms, p99_scan_rows={:.3} ms",
                cfg.max_p99_ms, p99_rec, p99_1m
            ));
        }

        println!(
            "vuro-soa-bench PASS: records={} scan_rows={} recovery_crc32c={:#010x} p99_records_ms={:.3} p99_scan_ms={:.3}",
            cfg.records, cfg.scan_rows, recovered_crc, p99_rec, p99_1m
        );
        Ok(())
    })();

    if auto_cleanup {
        let _ = fs::remove_dir_all(&work_dir);
    }
    result
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            std::process::exit(2);
        }
    };
    if let Err(err) = run_bench(cfg) {
        eprintln!("vuro-soa-bench FAIL: {err}");
        std::process::exit(1);
    }
}
