//! Integration tests for `vuro-codecs`: Arena zero-growth steady state, W3 schema JSON +
//! binary + HTTP/1.1 codecs, W5 UTF-8 + SIMD BLAKE3 differential parity, and throughput telemetry.

use std::time::Instant;

use vuro_codecs::blake3_simd::blake3_hash_scalar;
use vuro_codecs::simd_scan::{detect_isa, scan_utf8_log_range_scalar};
use vuro_codecs::{
    blake3_hash, decode_records_binary_into_arena, encode_batch_summary_json,
    encode_records_binary, encode_records_json, index_json_structural,
    parse_and_aggregate_records_json, parse_batch_summary_json, parse_records_json_into_arena,
    scan_utf8_log_range, scan_utf8_logs, Blake3Hasher, Fnv1a64, SchemaRecord, SplitMix32,
    Utf8ScanState,
};
use vuro_runtime_mem::Arena;

#[test]
fn w3_schema_codec_zero_arena_growth_and_binary_parity() {
    let mut rng = SplitMix32::new(4242);
    let mut arena = Arena::with_capacity(64 * 1024);
    let mut json_buf = Vec::with_capacity(24 * 1024);
    let mut bin_buf = vec![0u8; 16 + 200 * 20];
    let mut out_json = [0u8; 1024];

    let mut fnv_json = Fnv1a64::new();
    let mut fnv_bin = Fnv1a64::new();

    for batch in 0..50usize {
        let recs: Vec<SchemaRecord> = (0..200usize)
            .map(|j| {
                let r1 = rng.next_u32();
                let r2 = rng.next_u32();
                SchemaRecord {
                    id: (batch * 200 + j) as u64,
                    user_id: r1 & 0x3ffff,
                    region_idx: (r1 >> 29) as u8,
                    amount_cents: ((r2 % 25000) + 100) as i32,
                    active: (r2 & 3) != 0,
                    tier: (r2 & 7) as u8,
                    _pad: 0,
                }
            })
            .collect();

        encode_records_json(&recs, &mut json_buf);
        let bin_len = encode_records_binary(&recs, &mut bin_buf).unwrap();

        arena.reset();
        let sum_json = parse_and_aggregate_records_json(&json_buf, &mut arena).unwrap();
        assert_eq!(arena.slab_count(), 1, "Arena grew beyond initial slab in JSON path");
        let n1 = encode_batch_summary_json(&sum_json, &mut out_json).unwrap();
        fnv_json.update_bytes(&out_json[..n1]);
        assert_eq!(parse_batch_summary_json(&out_json[..n1]).unwrap(), sum_json);

        arena.reset();
        let dec_bin = decode_records_binary_into_arena(&bin_buf[..bin_len], &mut arena).unwrap();
        assert_eq!(dec_bin, recs.as_slice());
        let sum_bin = vuro_codecs::json_schema::aggregate_records(dec_bin);
        assert_eq!(arena.slab_count(), 1, "Arena grew beyond initial slab in binary path");
        assert_eq!(sum_bin, sum_json);
        let n2 = encode_batch_summary_json(&sum_bin, &mut out_json).unwrap();
        fnv_bin.update_bytes(&out_json[..n2]);
    }
    assert_eq!(fnv_json.hex(), fnv_bin.hex());
}

#[test]
fn json_structural_indexer_and_schema_parser_edge_cases() {
    let payload = br#"[
        {"id": 1, "user_id": 2, "region": "r7", "amount_cents": 1000, "active": true, "tier": 0},
        {"tier": 7, "active": false, "amount_cents": 9999, "region": "r0", "user_id": 3, "id": 2}
    ]"#;
    let mut tape = Vec::new();
    let n = index_json_structural(payload, &mut tape);
    assert!(n > 20);

    let mut arena = Arena::with_capacity(8 * 1024);
    let recs = parse_records_json_into_arena(payload, &mut arena).unwrap();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].region_idx, 7);
    assert_eq!(recs[1].region_idx, 0);
    assert!(!recs[1].active);

    // Empty array
    arena.reset();
    let empty = parse_records_json_into_arena(b" [ \n\t ] ", &mut arena).unwrap();
    assert!(empty.is_empty());
}

#[test]
fn w5_simd_utf8_and_blake3_differential_and_telemetry() {
    let mut buf = Vec::with_capacity(16 * 1024 * 1024);
    let mut rng = SplitMix32::new(7777);
    let line_template = |r1: u32, r2: u32| -> String {
        format!(
            "2026-12-08T01:{:02}:{:02}.123Z level=INFO svc=edge latency_us={} status={} user=u_{} msg=\"retry 队列重试 résumé\"\n",
            r1 % 60,
            (r1 >> 6) % 60,
            (r2 % 9500) + 10,
            if (r2 & 7) == 0 { 503 } else { 200 },
            (r2 >> 20) & 0xfff,
        )
    };
    let mut lines_pool = Vec::with_capacity(256);
    for _ in 0..256 {
        lines_pool.push(line_template(rng.next_u32(), rng.next_u32()).into_bytes());
    }
    let mut idx = 0usize;
    while buf.len() + 256 < 4 * 1024 * 1024 {
        buf.extend_from_slice(&lines_pool[idx & 255]);
        idx += 1;
    }

    // Verify SIMD UTF-8 scan == scalar reference
    let t_scan = Instant::now();
    let simd_stats = scan_utf8_logs(&buf).unwrap();
    let scan_ms = t_scan.elapsed().as_secs_f64() * 1000.0;

    let mut sc = Utf8ScanState::new();
    scan_utf8_log_range_scalar(&buf, 0, buf.len(), &mut sc).unwrap();
    assert_eq!(simd_stats, sc.finish().unwrap());

    // Verify SIMD BLAKE3 == scalar reference (one-shot + 16KiB tiled)
    let t_b3 = Instant::now();
    let simd_hash = blake3_hash(&buf);
    let b3_ms = t_b3.elapsed().as_secs_f64() * 1000.0;

    let scalar_hash = blake3_hash_scalar(&buf);
    assert_eq!(simd_hash, scalar_hash);

    let t_fused = Instant::now();
    let mut st = Utf8ScanState::new();
    let mut hasher = Blake3Hasher::new();
    let mut off = 0usize;
    while off < buf.len() {
        let end = (off + 16 * 1024).min(buf.len());
        scan_utf8_log_range(&buf, off, end, &mut st).unwrap();
        hasher.update_with_hint(&buf[off..end], end < buf.len());
        off = end;
    }
    assert_eq!(st.finish().unwrap(), simd_stats);
    assert_eq!(hasher.finalize(), scalar_hash);
    let fused_ms = t_fused.elapsed().as_secs_f64() * 1000.0;

    let mib = (buf.len() as f64) / (1024.0 * 1024.0);
    eprintln!(
        "[ISA={:?}] 4MiB telemetry: scan={:.2}ms ({:.0} MiB/s), blake3={:.2}ms ({:.0} MiB/s), fused={:.2}ms ({:.0} MiB/s)",
        detect_isa(),
        scan_ms,
        mib / (scan_ms / 1000.0),
        b3_ms,
        mib / (b3_ms / 1000.0),
        fused_ms,
        mib / (fused_ms / 1000.0),
    );
}
