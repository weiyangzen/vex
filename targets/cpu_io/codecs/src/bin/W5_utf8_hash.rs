//! W5: Parsing / UTF-8 / BLAKE3 Pipeline — Native VURO GB/s AVX-512/AVX2/NEON
//! L1-cache-tiled UTF-8 log validation, tokenization, field extraction, and multi-chunk BLAKE3.
//! Bit-exact checksum parity with `benchmarks/v8/W5_utf8_hash.mjs`.

use std::slice;
use std::time::Instant;

use vuro_codecs::{
    blake3_hex, peak_rss_kb, scan_utf8_log_range, BenchOpts, Blake3Hasher, SplitMix32,
    Utf8ScanState,
};
use vuro_runtime_mem::Arena;

const LEVELS: [&str; 4] = ["INFO", "WARN", "ERROR", "DEBUG"];
const SVCS: [&str; 6] = ["api-gw", "auth", "ledger", "search", "edge", "worker"];
const MSGS: [&str; 4] = [
    "ok 请求处理完成 café",
    "cache_hit 数据命中 naïve",
    "retry 队列重试 résumé",
    "timeout 上游超时 日本語",
];
const STATUSES: [u32; 10] = [200, 200, 200, 201, 204, 400, 404, 500, 502, 503];

fn build_utf8_log_buffer<'a>(seed: u32, target_bytes: usize, arena: &'a mut Arena) -> &'a [u8] {
    let mut rng = SplitMix32::new(seed);
    let templates: Vec<Vec<u8>> = (0..4096)
        .map(|_| {
            let (r1, r2) = (rng.next_u32(), rng.next_u32());
            format!(
                "2026-12-08T01:{:02}:{:02}.123Z level={} svc={} latency_us={} status={} user=u_{} msg=\"{}\"\n",
                r1 % 60, (r1 >> 6) % 60, LEVELS[(r1 & 3) as usize],
                SVCS[((r1 >> 2) as usize) % SVCS.len()], (r2 % 9500) + 10,
                STATUSES[((r2 >> 14) as usize) % STATUSES.len()],
                (r2 >> 20) & 0xfff, MSGS[((r1 >> 12) & 3) as usize],
            ).into_bytes()
        })
        .collect();

    let ptr = arena.alloc_aligned64(target_bytes).expect("arena alloc").as_ptr();
    let buf = unsafe { slice::from_raw_parts_mut(ptr, target_bytes) };
    let (mut pos, mut idx) = (0usize, 0usize);
    while pos < target_bytes {
        let line = &templates[idx & 4095];
        idx += 1;
        if pos + line.len() <= target_bytes {
            buf[pos..pos + line.len()].copy_from_slice(line);
            pos += line.len();
        } else {
            buf[pos..target_bytes - 1].fill(0x20);
            buf[target_bytes - 1] = 0x0a;
            pos = target_bytes;
        }
    }
    buf
}

fn main() {
    let opts = BenchOpts::parse_env_args().unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(1); });
    let target_bytes: usize = (if opts.is_full { 128 } else { 16 }) * 1024 * 1024;
    let mut arena = Arena::with_capacity(target_bytes + 64);
    let log_buf = build_utf8_log_buffer(opts.seed, target_bytes, &mut arena);

    const TILE_BYTES: usize = 16 * 1024; // 16 BLAKE3 chunks; stays L1d-resident
    let t0 = Instant::now();
    let (mut scan_state, mut hasher, mut off) = (Utf8ScanState::new(), Blake3Hasher::new(), 0usize);
    while off < log_buf.len() {
        let end = (off + TILE_BYTES).min(log_buf.len());
        scan_utf8_log_range(log_buf, off, end, &mut scan_state).expect("UTF-8 scan");
        hasher.update_with_hint(&log_buf[off..end], end < log_buf.len());
        off = end;
    }
    let stats = scan_state.finish().expect("UTF-8 finalize");
    let data_hash = hasher.finalize_hex();
    let summary = format!("{data_hash}:{}:{}:{}:{}:{}", stats.lines, stats.tokens, stats.codepoints, stats.err_count, stats.latency_sum);
    let checksum = blake3_hex(summary.as_bytes());
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let throughput_mb_s = ((target_bytes as f64) / (1024.0 * 1024.0)) / (elapsed_ms / 1000.0);

    println!(
        "{{\"checksum\":\"{}\",\"elapsed_ms\":{:.4},\"rss_kb\":{},\"workload\":\"W5\",\"mode\":\"{}\",\"seed\":{},\"data_blake3\":\"{}\",\"bytes\":{},\"throughput_mb_s\":{:.2},\"lines\":{},\"tokens\":{},\"codepoints\":{},\"errCount\":{},\"latencySum\":{}}}",
        checksum, elapsed_ms, peak_rss_kb(), opts.mode_str(), opts.seed, data_hash, target_bytes,
        throughput_mb_s, stats.lines, stats.tokens, stats.codepoints, stats.err_count, stats.latency_sum
    );
}
