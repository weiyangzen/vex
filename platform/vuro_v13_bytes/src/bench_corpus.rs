//! Deterministic 16 MiB synthetic MIME/HTTP corpus builder and paired `ABBA/BAAB`
//! throughput benchmark comparing vectorized SIMD/SWAR scanning against a naive
//! byte-by-byte scalar parser with bit-exact token digest verification.

use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Instant;

use crate::cursor::{ByteCursor, ScanError, ScanLimits};
use crate::headers::{scan_rfc5322_headers_with_engine, HeaderField};
use crate::simd::{fnv1a64_ascii_ci, fnv1a64_bytes, SimdEngine};
use crate::utf8::Utf8StreamValidator;

pub const BENCH_BOUNDARY: &[u8] = b"VuroOpenCoreBoundary_7a9c4e2f1b";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorpusScanTokens {
    pub part_count: usize,
    pub close_count: usize,
    pub header_count: usize,
    pub folded_header_count: usize,
    pub body_bytes: usize,
    pub utf8_codepoints: usize,
    pub token_digest: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct PairedRoundSample {
    pub round_idx: usize,
    pub schedule: &'static str,
    pub naive_mib_s: f64,
    pub vectorized_mib_s: f64,
    pub speedup: f64,
}

#[derive(Debug, Clone)]
pub struct AbbaBenchReport {
    pub corpus_bytes: usize,
    pub rounds: usize,
    pub engine_name: &'static str,
    pub tokens: CorpusScanTokens,
    pub bit_exact_match: bool,
    pub median_naive_mib_s: f64,
    pub median_vectorized_mib_s: f64,
    pub median_speedup: f64,
    pub min_speedup: f64,
    pub max_speedup: f64,
    pub samples: Vec<PairedRoundSample>,
}

impl AbbaBenchReport {
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(768);
        let _ = write!(
            s,
            "{{\n  \"corpus_bytes\": {},\n  \"rounds\": {},\n  \"schedule\": \"ABBA/BAAB\",\n  \
             \"engine\": \"{}\",\n  \"bit_exact_match\": {},\n  \"median_naive_mib_s\": {:.2},\n  \
             \"median_vectorized_mib_s\": {:.2},\n  \"median_speedup\": {:.3},\n  \
             \"min_speedup\": {:.3},\n  \"max_speedup\": {:.3},\n  \
             \"tokens\": {{ \"parts\": {}, \"closes\": {}, \"headers\": {}, \"folds\": {}, \
             \"body_bytes\": {}, \"utf8_codepoints\": {}, \"digest_hex\": \"0x{:016x}\" }}\n}}",
            self.corpus_bytes, self.rounds, self.engine_name, self.bit_exact_match,
            self.median_naive_mib_s, self.median_vectorized_mib_s, self.median_speedup,
            self.min_speedup, self.max_speedup, self.tokens.part_count, self.tokens.close_count,
            self.tokens.header_count, self.tokens.folded_header_count, self.tokens.body_bytes,
            self.tokens.utf8_codepoints, self.tokens.token_digest
        );
        s
    }
}

pub fn build_synthetic_mime_http_corpus(target_bytes: usize) -> Vec<u8> {
    let target = target_bytes.max(1024);
    let mut out = Vec::with_capacity(target + 4096);
    let closing_len = 8 + BENCH_BOUNDARY.len();
    let mut part_idx = 0usize;

    while out.len() + closing_len < target {
        out.extend_from_slice(if part_idx == 0 { b"--" } else { b"\r\n--" });
        out.extend_from_slice(BENCH_BOUNDARY);
        out.extend_from_slice(b"\r\n");

        let mut hdr = String::with_capacity(320);
        let _ = write!(
            hdr,
            "Content-Type: application/json; charset=\"utf-8\"\r\n\
             Content-Disposition: inline; filename=\"chunk_{part_idx:05}.json\"\r\n\
             X-Vuro-Stream-Seq: {part_idx}\r\n\
             Subject: =?UTF-8?B?VlVSTy12MS4z?= =?UTF-8?Q?_frame_{part_idx}?=\r\n\
             X-Folded-Trace: span-{part_idx:05}-alpha\r\n\
             \x20continuation-beta-{part_idx:05}\r\n\r\n"
        );
        out.extend_from_slice(hdr.as_bytes());

        let avail = target.saturating_sub(out.len() + closing_len);
        if avail == 0 { break; }
        let (body_goal, body_start) = (avail.min(4096), out.len());
        let line_tpl = b"{\"ok\":true,\"engine\":\"vuro-v13\",\"note\":\"stream--check \xC3\xA9 \xCE\xBB \xF0\x9F\x9A\x80\",\"seq\":1024}\n";
        while out.len() - body_start + line_tpl.len() <= body_goal { out.extend_from_slice(line_tpl); }
        for k in 0..(body_goal - (out.len() - body_start)) { out.push(b'a' + ((k + part_idx) % 26) as u8); }
        part_idx += 1;
    }

    out.extend_from_slice(b"\r\n--");
    out.extend_from_slice(BENCH_BOUNDARY);
    out.extend_from_slice(b"--\r\n");
    out
}

#[inline]
fn fold_part_digest(d0: u64, off: usize, hcnt: usize, folds: usize, hsum: u64, blen: usize, cps: usize) -> u64 {
    let mut d = (d0 ^ (off as u64)).wrapping_mul(0x0100_0000_01b3);
    d = (d ^ (hcnt as u64)).wrapping_mul(0x0100_0000_01b3);
    d = (d ^ (folds as u64)).wrapping_mul(0x0100_0000_01b3);
    d = (d ^ hsum).wrapping_mul(0x0100_0000_01b3);
    d = fnv1a64_bytes(&blen.to_le_bytes(), d);
    (d ^ (cps as u64)).wrapping_mul(0x0100_0000_01b3)
}

pub fn scan_corpus_vectorized(corpus: &[u8], boundary: &[u8], engine: SimdEngine) -> Result<CorpusScanTokens, ScanError> {
    let limits = ScanLimits { max_mime_parts: usize::MAX / 2, ..ScanLimits::default() };
    let mut cur = ByteCursor::with_engine(corpus, engine);

    let mut open_prefix = [0u8; 74];
    open_prefix[..2].copy_from_slice(b"--");
    open_prefix[2..2 + boundary.len()].copy_from_slice(boundary);
    let lead_marker = &open_prefix[..2 + boundary.len()];

    let mut crlf_buf = [0u8; 76];
    crlf_buf[..4].copy_from_slice(b"\r\n--");
    crlf_buf[4..4 + boundary.len()].copy_from_slice(boundary);
    let crlf_marker = &crlf_buf[..4 + boundary.len()];

    if !cur.consume_prefix(lead_marker) {
        cur.take_until_delimiter(crlf_marker).ok_or(ScanError::MalformedMimeFraming { offset: 0 })?;
        let _ = cur.advance(crlf_marker.len())?;
    }
    cur.skip_lwsp();
    if !cur.consume_prefix(b"\r\n") { return Err(ScanError::TruncatedCrlf { offset: cur.position() }); }

    let (mut part_count, mut close_count, mut header_count, mut folded_header_count) = (0usize, 0usize, 0usize, 0usize);
    let (mut body_bytes, mut utf8_codepoints, mut digest) = (0usize, 0usize, 0xcbf2_9ce4_8422_2325u64);
    let mut hdr_scratch = [HeaderField::EMPTY; 16];

    loop {
        let part_start = cur.position();
        let mut scur = cur.fork();
        let (delim_abs, is_close, after_abs) = loop {
            let rel = scur.find_delimiter(crlf_marker).ok_or(ScanError::MalformedMimeFraming { offset: scur.position() })?;
            let hit = scur.position() + rel;
            let _ = scur.advance(rel + crlf_marker.len())?;
            if scur.consume_prefix(b"--") {
                scur.skip_lwsp();
                let _ = scur.consume_prefix(b"\r\n");
                break (hit, true, scur.position());
            }
            scur.skip_lwsp();
            if scur.consume_prefix(b"\r\n") { break (hit, false, scur.position()); }
        };

        let raw_part = &corpus[part_start..delim_abs];
        let hdr_rep = scan_rfc5322_headers_with_engine(raw_part, &limits, &mut hdr_scratch, engine)?;
        let body = &raw_part[hdr_rep.body_offset..];
        let mut utf8 = Utf8StreamValidator::with_engine(engine);
        utf8.push_chunk(body)?;
        let urep = utf8.finish()?;

        part_count += 1;
        header_count += hdr_rep.header_count;
        folded_header_count += hdr_rep.total_folds;
        body_bytes += body.len();
        utf8_codepoints += urep.codepoints;
        digest = fold_part_digest(digest, part_start, hdr_rep.header_count, hdr_rep.total_folds, hdr_rep.header_checksum, body.len(), urep.codepoints);

        cur.seek(after_abs)?;
        if is_close { close_count += 1; break; }
    }

    Ok(CorpusScanTokens { part_count, close_count, header_count, folded_header_count, body_bytes, utf8_codepoints, token_digest: digest })
}

#[inline(never)]
fn read_byte_scalar(buf: &[u8], idx: usize) -> u8 { black_box(buf)[idx] }

#[inline(never)]
fn naive_utf8_codepoints(buf: &[u8], start: usize, end: usize) -> Result<usize, ScanError> {
    let (mut i, mut cps) = (start, 0usize);
    while i < end {
        let b0 = read_byte_scalar(buf, i);
        if b0 < 0x80 { cps += 1; i += 1; }
        else if (0xC2..=0xDF).contains(&b0) {
            if i + 1 >= end || (read_byte_scalar(buf, i + 1) & 0xC0) != 0x80 { return Err(ScanError::InvalidUtf8 { offset: i, seq_len: 1 }); }
            cps += 1; i += 2;
        } else if (0xE0..=0xEF).contains(&b0) {
            if i + 2 >= end { return Err(ScanError::InvalidUtf8 { offset: i, seq_len: 1 }); }
            let (b1, b2) = (read_byte_scalar(buf, i + 1), read_byte_scalar(buf, i + 2));
            let ok1 = match b0 { 0xE0 => (0xA0..=0xBF).contains(&b1), 0xED => (0x80..=0x9F).contains(&b1), _ => (b1 & 0xC0) == 0x80 };
            if !ok1 || (b2 & 0xC0) != 0x80 { return Err(ScanError::InvalidUtf8 { offset: i, seq_len: 2 }); }
            cps += 1; i += 3;
        } else if (0xF0..=0xF4).contains(&b0) {
            if i + 3 >= end { return Err(ScanError::InvalidUtf8 { offset: i, seq_len: 1 }); }
            let (b1, b2, b3) = (read_byte_scalar(buf, i + 1), read_byte_scalar(buf, i + 2), read_byte_scalar(buf, i + 3));
            let ok1 = match b0 { 0xF0 => (0x90..=0xBF).contains(&b1), 0xF4 => (0x80..=0x8F).contains(&b1), _ => (b1 & 0xC0) == 0x80 };
            if !ok1 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 { return Err(ScanError::InvalidUtf8 { offset: i, seq_len: 3 }); }
            cps += 1; i += 4;
        } else { return Err(ScanError::InvalidUtf8 { offset: i, seq_len: 1 }); }
    }
    Ok(cps)
}

#[inline(never)]
pub fn scan_corpus_naive_byte_by_byte(corpus: &[u8], boundary: &[u8]) -> Result<CorpusScanTokens, ScanError> {
    let (n, mut i) = (corpus.len(), 0usize);
    let match_bytes = |pos: usize, pat: &[u8]| -> bool {
        pos + pat.len() <= n && (0..pat.len()).all(|k| read_byte_scalar(corpus, pos + k) == pat[k])
    };

    if match_bytes(0, b"--") && match_bytes(2, boundary) { i = 2 + boundary.len(); }
    else {
        while i + 4 + boundary.len() <= n {
            if match_bytes(i, b"\r\n--") && match_bytes(i + 4, boundary) { i += 4 + boundary.len(); break; }
            i += 1;
        }
    }
    while i < n && matches!(read_byte_scalar(corpus, i), b' ' | b'\t') { i += 1; }
    if !match_bytes(i, b"\r\n") { return Err(ScanError::TruncatedCrlf { offset: i }); }
    i += 2;

    let (mut part_count, mut close_count, mut header_count, mut folded_header_count) = (0usize, 0usize, 0usize, 0usize);
    let (mut body_bytes, mut utf8_codepoints, mut digest) = (0usize, 0usize, 0xcbf2_9ce4_8422_2325u64);

    loop {
        let (part_start, mut p, mut hdr_cnt, mut fold_cnt, mut hdr_checksum) = (i, i, 0usize, 0usize, 0xcbf2_9ce4_8422_2325u64);
        let body_start = loop {
            let line_start = p;
            while p + 1 < n && !(read_byte_scalar(corpus, p) == b'\r' && read_byte_scalar(corpus, p + 1) == b'\n') { p += 1; }
            if p + 1 >= n { return Err(ScanError::TruncatedCrlf { offset: line_start }); }
            let line_end = p;
            p += 2;
            if line_end == line_start { break p; }

            let mut colon = line_start;
            while colon < line_end && read_byte_scalar(corpus, colon) != b':' { colon += 1; }
            if colon == line_start || colon >= line_end { return Err(ScanError::MalformedMimeFraming { offset: line_start }); }

            let mut logical_end = line_end;
            while p < n && matches!(read_byte_scalar(corpus, p), b' ' | b'\t') {
                while p + 1 < n && !(read_byte_scalar(corpus, p) == b'\r' && read_byte_scalar(corpus, p + 1) == b'\n') { p += 1; }
                if p + 1 >= n { return Err(ScanError::TruncatedCrlf { offset: p }); }
                logical_end = p;
                p += 2;
                fold_cnt += 1;
            }
            let (mut vs, mut ve) = (colon + 1, logical_end);
            while vs < ve && matches!(read_byte_scalar(corpus, vs), b' ' | b'\t') { vs += 1; }
            while ve > vs && matches!(read_byte_scalar(corpus, ve - 1), b' ' | b'\t') { ve -= 1; }

            hdr_checksum = (hdr_checksum ^ fnv1a64_ascii_ci(&corpus[line_start..colon])).wrapping_mul(0x0100_0000_01b3);
            hdr_checksum = (hdr_checksum ^ ((ve - vs) as u64)).wrapping_mul(0x0100_0000_01b3);
            hdr_cnt += 1;
        };

        let mut bpos = body_start;
        let (delim_off, is_close, next_i) = loop {
            if bpos + 4 + boundary.len() > n { return Err(ScanError::MalformedMimeFraming { offset: body_start }); }
            if match_bytes(bpos, b"\r\n--") && match_bytes(bpos + 4, boundary) {
                let mut t = bpos + 4 + boundary.len();
                if match_bytes(t, b"--") {
                    t += 2;
                    while t < n && matches!(read_byte_scalar(corpus, t), b' ' | b'\t') { t += 1; }
                    if match_bytes(t, b"\r\n") { t += 2; }
                    break (bpos, true, t);
                }
                while t < n && matches!(read_byte_scalar(corpus, t), b' ' | b'\t') { t += 1; }
                if match_bytes(t, b"\r\n") { break (bpos, false, t + 2); }
            }
            bpos += 1;
        };

        let (cps, blen) = (naive_utf8_codepoints(corpus, body_start, delim_off)?, delim_off - body_start);
        part_count += 1;
        header_count += hdr_cnt;
        folded_header_count += fold_cnt;
        body_bytes += blen;
        utf8_codepoints += cps;
        digest = fold_part_digest(digest, part_start, hdr_cnt, fold_cnt, hdr_checksum, blen, cps);
        i = next_i;
        if is_close { close_count += 1; break; }
    }

    Ok(CorpusScanTokens { part_count, close_count, header_count, folded_header_count, body_bytes, utf8_codepoints, token_digest: digest })
}

fn median_f64(vals: &[f64]) -> f64 {
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(core::cmp::Ordering::Equal));
    if s.len() % 2 == 1 { s[s.len() / 2] } else { 0.5 * (s[s.len() / 2 - 1] + s[s.len() / 2]) }
}

pub fn run_abba_baab_benchmark(corpus: &[u8], rounds: usize, engine: SimdEngine) -> Result<AbbaBenchReport, String> {
    let (n_rounds, mib) = (rounds.max(1), (corpus.len() as f64) / (1024.0 * 1024.0));
    let tok_a = scan_corpus_naive_byte_by_byte(black_box(corpus), BENCH_BOUNDARY).map_err(|e| format!("naive: {e:?}"))?;
    let tok_b = scan_corpus_vectorized(black_box(corpus), BENCH_BOUNDARY, engine).map_err(|e| format!("vec: {e:?}"))?;
    if tok_a != tok_b { return Err(format!("token mismatch: {tok_a:?} vs {tok_b:?}")); }

    let measure_a = || -> Result<f64, String> {
        let t0 = Instant::now();
        let r = black_box(scan_corpus_naive_byte_by_byte(black_box(corpus), BENCH_BOUNDARY).map_err(|e| format!("{e:?}"))?);
        if r != tok_a { return Err("naive token drift".into()); }
        Ok(t0.elapsed().as_secs_f64())
    };
    let measure_b = || -> Result<f64, String> {
        let t0 = Instant::now();
        let r = black_box(scan_corpus_vectorized(black_box(corpus), BENCH_BOUNDARY, engine).map_err(|e| format!("{e:?}"))?);
        if r != tok_a { return Err("vectorized token drift".into()); }
        Ok(t0.elapsed().as_secs_f64())
    };

    let (mut samples, mut n_rates, mut v_rates, mut speedups) = (Vec::with_capacity(n_rounds), Vec::new(), Vec::new(), Vec::new());
    for r in 0..n_rounds {
        let (schedule, a_s, b_s) = if r % 2 == 0 {
            let (a1, b1, b2, a2) = (measure_a()?, measure_b()?, measure_b()?, measure_a()?);
            ("ABBA", 0.5 * (a1 + a2), 0.5 * (b1 + b2))
        } else {
            let (b1, a1, a2, b2) = (measure_b()?, measure_a()?, measure_a()?, measure_b()?);
            ("BAAB", 0.5 * (a1 + a2), 0.5 * (b1 + b2))
        };
        let (nm, vm, sp) = (mib / a_s.max(1e-9), mib / b_s.max(1e-9), a_s / b_s.max(1e-9));
        n_rates.push(nm); v_rates.push(vm); speedups.push(sp);
        samples.push(PairedRoundSample { round_idx: r + 1, schedule, naive_mib_s: nm, vectorized_mib_s: vm, speedup: sp });
    }

    Ok(AbbaBenchReport {
        corpus_bytes: corpus.len(), rounds: n_rounds, engine_name: engine.as_str(), tokens: tok_a,
        bit_exact_match: true, median_naive_mib_s: median_f64(&n_rates), median_vectorized_mib_s: median_f64(&v_rates),
        median_speedup: median_f64(&speedups),
        min_speedup: speedups.iter().copied().fold(f64::INFINITY, f64::min),
        max_speedup: speedups.iter().copied().fold(0.0, f64::max),
        samples,
    })
}
