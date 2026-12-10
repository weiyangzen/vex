//! `vuro-v13-bytes` — VURO v1.3 Zero-Copy Streaming `ByteCursor<'a>`, Vectorized SWAR / NEON / SSE2
//! Header & MIME Boundary Scanners, RFC 2047 Encoded-Word Decoder, Streaming UTF-8 Validator,
//! ISO C11 FFI Exports, and `VuroHIR v1.2` + Lean 4 Translation Validation Byte Kernels
//! (Apache-2.0 Open Core).

pub mod bench_corpus;
pub mod c_abi;
pub mod cursor;
pub mod headers;
pub mod mime;
pub mod rfc2047;
pub mod simd;
pub mod utf8;
pub mod vuro_bridge;

pub use cursor::{ByteCursor, HeaderErrorKind, ScanError, ScanLimits};
pub use headers::{
    scan_rfc5322_headers, scan_rfc5322_headers_with_engine, validate_rfc5322_headers, HeaderField,
    HeaderScanReport,
};
pub use mime::{
    scan_mime_boundaries, scan_mime_boundaries_with_engine, validate_mime_boundaries,
    validate_mime_boundary, MimePartSpan, MimeScanReport,
};
pub use rfc2047::{
    decode_rfc2047_words, decode_rfc2047_words_with_engine, Rfc2047DecodeReport, Rfc2047Encoding,
    Rfc2047Token,
};
pub use simd::{active_simd_arch, fnv1a64_ascii_ci, fnv1a64_bytes, SimdEngine};
pub use utf8::{
    validate_utf8_slice, validate_utf8_stream, validate_utf8_stream_with_engine,
    Utf8StreamValidator, Utf8ValidationReport,
};
pub use vuro_bridge::{
    compile_and_verify_vx_kernel, compile_and_verify_vx_source, VxKernelVerification,
    BYTE_SCANNER_VX_SOURCE,
};

#[cfg(test)]
mod tests {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::path::Path;

    use super::*;
    use crate::bench_corpus::{
        build_synthetic_mime_http_corpus, run_abba_baab_benchmark, scan_corpus_naive_byte_by_byte,
        scan_corpus_vectorized, BENCH_BOUNDARY,
    };
    use crate::c_abi::{
        vuro_bytes_decode_rfc2047, vuro_bytes_find_crlf, vuro_bytes_find_delimiter,
        vuro_bytes_scan_headers, vuro_bytes_scan_mime, vuro_bytes_validate_utf8, VURO_BYTES_ERR_LIMIT,
        VURO_BYTES_ERR_NULL, VURO_BYTES_ERR_UTF8, VURO_BYTES_NOT_FOUND, VURO_BYTES_OK,
    };

    struct CountingAllocator;
    thread_local! {
        static TLS_ALLOC_WATCH: Cell<(bool, usize)> = const { Cell::new((false, 0)) };
    }

    unsafe impl GlobalAlloc for CountingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let _ = TLS_ALLOC_WATCH.try_with(|c| {
                let (armed, cnt) = c.get();
                if armed { c.set((true, cnt + 1)); }
            });
            System.alloc(layout)
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { System.dealloc(ptr, layout) }
    }

    #[global_allocator]
    static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

    #[test]
    fn test_byte_cursor_bounds_and_overflow_guards() {
        let data = b"GET /v1/stream HTTP/1.1\r\nHost: vurolang.com\r\n\r\nBODY";
        let mut cur = ByteCursor::new(data);
        assert_eq!((cur.len(), cur.remaining(), cur.peek(), cur.peek_at(4)), (data.len(), data.len(), Some(b'G'), Some(b'/')));
        assert_eq!(cur.peek_at(usize::MAX), None);
        assert_eq!(cur.advance(usize::MAX), Err(ScanError::UnexpectedEof { needed: usize::MAX, remaining: data.len() }));
        assert_eq!(cur.position(), 0);
        assert!(cur.subslice(8, usize::MAX).is_err());

        assert_eq!(cur.take_until_byte(b' ').unwrap(), b"GET");
        assert_eq!(cur.advance(1).unwrap(), b" ");
        assert_eq!(cur.find_crlf(), Some(19));
        assert_eq!(cur.take_crlf_line().unwrap(), b"/v1/stream HTTP/1.1");
        assert_eq!(cur.find_double_crlf(), Some(18));
        assert_eq!(cur.take_crlf_line().unwrap(), b"Host: vurolang.com");
        assert_eq!(cur.take_crlf_line().unwrap(), b"");
        assert_eq!((cur.take_until_byte(b'?'), cur.remaining_slice()), (None, &b"BODY"[..]));
    }

    #[test]
    fn test_simd_swar_naive_3way_parity_and_64kb_boundary_crossings() {
        let mut arena = vec![b'.'; 65536 + 256];
        for pos in (0..=131).chain([65519, 65520, 65534, 65535, 65536, 65537, 65551, 65552]) {
            arena.fill(b'.');
            if pos >= 5 { arena[pos - 5] = b'\r'; arena[pos - 3] = b'-'; arena[pos - 2] = b'-'; }
            arena[pos] = b'\r';
            arena[pos + 1] = b'\n';
            for eng in [SimdEngine::Auto, SimdEngine::Swar64, SimdEngine::ScalarNaive] {
                assert_eq!(simd::find_crlf(&arena, eng), Some(pos), "CRLF pos={pos} eng={eng:?}");
            }
            let delim = b"\r\n--VuroBoundary64K";
            arena[pos..pos + delim.len()].copy_from_slice(delim);
            for eng in [SimdEngine::Auto, SimdEngine::Swar64, SimdEngine::ScalarNaive] {
                assert_eq!(simd::find_delimiter(&arena, delim, eng), Some(pos), "delim pos={pos} eng={eng:?}");
            }
        }
    }

    #[test]
    fn test_rfc5322_headers_valid_folding_and_adversarial_smuggling() {
        let raw = b"From: alice@vurolang.com\r\nSubject: Streaming\r\n SIMD\r\n\tKernels\r\nX-Empty:\r\n\r\nBodyBytes";
        let limits = ScanLimits::strict_rfc5322();
        let mut fields = [HeaderField::EMPTY; 8];
        let rep = scan_rfc5322_headers(raw, &limits, &mut fields).unwrap();
        assert_eq!((rep.header_count, rep.total_folds, &raw[rep.body_offset..]), (3, 2, &b"BodyBytes"[..]));
        assert!(fields[0].name_eq_ignore_ascii_case(b"from") && fields[0].raw_value == b"alice@vurolang.com");
        let mut unfolded = [0u8; 64];
        let n = fields[1].unfold_into(&mut unfolded).unwrap();
        assert_eq!((&unfolded[..n], fields[2].raw_value), (&b"Streaming SIMD\tKernels"[..], &b""[..]));

        assert_eq!(
            scan_rfc5322_headers(b"Transfer-Encoding : chunked\r\n\r\n", &limits, &mut fields),
            Err(ScanError::MalformedHeader { offset: 17, kind: HeaderErrorKind::InvalidFieldNameByte(b' ') })
        );
        assert_eq!(
            scan_rfc5322_headers(b" FoldFirst: bad\r\n\r\n", &limits, &mut fields),
            Err(ScanError::MalformedHeader { offset: 0, kind: HeaderErrorKind::OrphanContinuationFold })
        );
        assert!(matches!(scan_rfc5322_headers(b"Host: vurolang.com\r\n", &limits, &mut fields), Err(ScanError::TruncatedCrlf { .. })));
        assert!(matches!(scan_rfc5322_headers(b"Host: vurolang.com\r", &limits, &mut fields), Err(ScanError::TruncatedCrlf { .. })));
        assert!(matches!(scan_rfc5322_headers(b"Host: vuro\nInj: 1\r\n\r\n", &limits, &mut fields), Err(ScanError::BareLfInHeader { .. })));
        assert!(matches!(scan_rfc5322_headers(b"Host: vuro\rInj: 1\r\n\r\n", &limits, &mut fields), Err(ScanError::BareCrInStream { .. })));
        assert!(matches!(scan_rfc5322_headers(b"Host: vuro\0evil\r\n\r\n", &limits, &mut fields), Err(ScanError::MalformedHeader { kind: HeaderErrorKind::InvalidControlByte(0), .. })));

        assert_eq!(
            scan_rfc5322_headers(raw, &ScanLimits { max_headers: 2, ..limits }, &mut fields),
            Err(ScanError::HeaderCountExceeded { limit: 2 })
        );
        assert!(matches!(
            scan_rfc5322_headers(raw, &ScanLimits { max_folds_per_header: 1, ..limits }, &mut fields),
            Err(ScanError::FoldLimitExceeded { limit: 1, .. })
        ));
        let mut overlong = Vec::from(&b"X-Long: "[..]);
        overlong.extend(std::iter::repeat(b'A').take(1000));
        overlong.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(scan_rfc5322_headers(&overlong, &limits, &mut fields), Err(ScanError::LineTooLong { limit: 998, .. })));
    }

    #[test]
    fn test_mime_boundaries_nested_multipart_and_zip_bomb_limits() {
        let msg = b"Preamble\r\n--root_bnd\r\nContent-Type: text/plain\r\n\r\n\
                    Hello --root_bnd_decoy_prefix!\r\n\
                    --root_bnd \t\r\nContent-Type: multipart/alternative;\r\n boundary=\"alt_bnd\"\r\n\r\n\
                    --alt_bnd\r\nContent-Type: text/plain\r\n\r\nPlain leaf\r\n\
                    --alt_bnd\r\nContent-Type: text/html\r\n\r\n<b>HTML leaf</b>\r\n\
                    --alt_bnd--\r\n--root_bnd--\r\nEpilogue";
        let limits = ScanLimits::default();
        let (mut parts, mut parts_swar) = ([MimePartSpan::EMPTY; 16], [MimePartSpan::EMPTY; 16]);
        let rep = scan_mime_boundaries(msg, b"root_bnd", &limits, &mut parts).unwrap();
        let rep_swar = scan_mime_boundaries_with_engine(msg, b"root_bnd", &limits, &mut parts_swar, SimdEngine::Swar64).unwrap();
        assert_eq!((rep.part_count, rep.max_depth_observed, rep.close_boundaries), (4, 1, 2));
        assert_eq!(parts[0].body, b"Hello --root_bnd_decoy_prefix!");
        assert!(parts[1].is_multipart_container && parts[2].depth == 1 && parts[2].body == b"Plain leaf" && parts[3].body == b"<b>HTML leaf</b>");
        assert_eq!((rep, &parts[..4]), (rep_swar, &parts_swar[..4]));

        let mut bomb = Vec::new();
        for d in 0..10 {
            bomb.extend_from_slice(format!("--b_{d}\r\nContent-Type: multipart/mixed; boundary=\"b_{}\"\r\n\r\n", d + 1).as_bytes());
        }
        bomb.extend_from_slice(b"--b_10\r\nContent-Type: text/plain\r\n\r\ncore\r\n--b_10--\r\n");
        for d in (0..10).rev() { bomb.extend_from_slice(format!("--b_{d}--\r\n").as_bytes()); }
        let mut bomb_out = [MimePartSpan::EMPTY; 32];
        assert_eq!(
            scan_mime_boundaries(&bomb, b"b_0", &ScanLimits { max_mime_nesting: 4, ..limits }, &mut bomb_out),
            Err(ScanError::MimeNestingExceeded { limit: 4, observed: 5 })
        );
        assert!(validate_mime_boundary(b"", &limits).is_err());
        assert!(validate_mime_boundary(b"trailing_space ", &limits).is_err());
        assert!(validate_mime_boundary(&[b'x'; 71], &limits).is_err());
    }

    #[test]
    fn test_rfc2047_encoded_words_adjacent_lwsp_latin1_and_malformed() {
        let src = b"Prefix =?UTF-8*en?Q?Hello_World=21?= \r\n \t =?ISO-8859-1?B?Y2Fm6Q==?= Suffix";
        let limits = ScanLimits::default();
        let (mut dst, mut toks) = ([0u8; 128], [Rfc2047Token::EMPTY; 16]);
        let rep = decode_rfc2047_words(src, &limits, &mut dst, &mut toks).unwrap();
        assert!(rep.utf8_valid && rep.encoded_word_count == 2);
        assert_eq!(core::str::from_utf8(&dst[..rep.bytes_written]).unwrap(), "Prefix Hello World!caf\u{00e9} Suffix");

        for bad in [&b"=?UTF-8?Q?bad=ZZ?="[..], &b"=?UTF-8?Q?trunc=?="[..], &b"=?UTF-8?B?abc?="[..], &b"=?UTF-8?B?ab=c?="[..], &b"=?UTF-8?X?abcd?="[..], &b"=?US-ASCII?Q?=FF?="[..]] {
            assert!(matches!(decode_rfc2047_words(bad, &limits, &mut dst, &mut toks), Err(ScanError::MalformedRfc2047 { .. })));
        }
    }

    #[test]
    fn test_utf8_stream_64kb_splits_surrogates_and_overlongs() {
        let mut stream = vec![b'x'; 131_200];
        stream[65534..65538].copy_from_slice("🚀".as_bytes());
        stream[131_071..131_074].copy_from_slice("€".as_bytes());
        let expected_cps = core::str::from_utf8(&stream).unwrap().chars().count();

        let rep = validate_utf8_stream(&[&stream[..65536], &stream[65536..131_072], &stream[131_072..]]).unwrap();
        assert_eq!((rep.total_bytes, rep.codepoints), (stream.len(), expected_cps));

        let mut v_drip = Utf8StreamValidator::new();
        for ch in stream.chunks(7) { v_drip.push_chunk(ch).unwrap(); }
        assert_eq!(v_drip.finish().unwrap().codepoints, expected_cps);

        let bad_vectors: &[(&[u8], usize)] = &[
            (&[b'a', 0xED, 0xA0, 0x80, b'b'], 1), (&[b'a', b'b', 0xED, 0xBF, 0xBF], 2),
            (&[0xC0, 0xAF], 0), (&[0xC1, 0xBF], 0), (&[b'z', 0xE0, 0x80, 0xAF], 1),
            (&[b'z', 0xF0, 0x80, 0x80, 0xAF], 1), (&[0xF4, 0x90, 0x80, 0x80], 0),
            (&[0xF5, 0x80, 0x80, 0x80], 0), (&[b'o', b'k', 0x80], 2), (&[b'o', b'k', 0xF0, 0x9F, 0x9A], 2),
        ];
        for &(vec_bytes, expected_off) in bad_vectors {
            assert!(core::str::from_utf8(vec_bytes).is_err());
            match validate_utf8_stream(&[&vec_bytes[..1], &vec_bytes[1..]]).unwrap_err() {
                ScanError::InvalidUtf8 { offset, .. } => assert_eq!(offset, expected_off),
                other => panic!("unexpected error {other:?}"),
            }
        }
    }

    #[test]
    fn test_zero_heap_allocation_on_borrowed_slices() {
        let msg = b"--bnd\r\nContent-Type: multipart/mixed; boundary=\"sub\"\r\nSubject: =?UTF-8?Q?Zero_Alloc?=\r\n\r\n\
                    --sub\r\nContent-Type: text/plain\r\n\r\nHello \xF0\x9F\x9A\x80 zero-copy slice!\r\n--sub--\r\n--bnd--\r\n";
        let limits = ScanLimits::default();
        let (mut hdrs, mut parts, mut decoded, mut toks) = ([HeaderField::EMPTY; 8], [MimePartSpan::EMPTY; 8], [0u8; 64], [Rfc2047Token::EMPTY; 8]);

        TLS_ALLOC_WATCH.with(|c| c.set((true, 0)));
        let mrep = scan_mime_boundaries(msg, b"bnd", &limits, &mut parts).unwrap();
        let hrep = scan_rfc5322_headers(parts[0].headers_raw, &limits, &mut hdrs).unwrap();
        let erep = decode_rfc2047_words(hdrs[1].raw_value, &limits, &mut decoded, &mut toks).unwrap();
        let urep = validate_utf8_stream(&[parts[1].body]).unwrap();
        let allocs = TLS_ALLOC_WATCH.with(|c| { let (_, cnt) = c.get(); c.set((false, 0)); cnt });

        assert_eq!((mrep.part_count, hrep.header_count, &decoded[..erep.bytes_written], allocs), (2, 2, &b"Zero Alloc"[..], 0));
        assert!(urep.codepoints > 10);
    }

    #[test]
    fn test_differential_fuzz_simd_swar_naive_256_seeds() {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || -> u64 { state ^= state << 13; state ^= state >> 7; state ^= state << 17; state };
        let mut buf = vec![0u8; 320];
        for _ in 0..256 {
            let len = (next_u64() as usize) % 300;
            for b in &mut buf[..len] {
                let r = (next_u64() & 0xFF) as u8;
                *b = match r & 0x0F { 0 => b'\r', 1 => b'\n', 2 => b'-', 3 => b':', 4 => b'?', 5 => b'=', _ => b'a' + (r % 26) };
            }
            let s = &buf[..len];
            for needle in [b'\r', b'\n', b':', b'-', b'='] {
                let n = simd::find_byte(s, needle, SimdEngine::ScalarNaive);
                assert_eq!((simd::find_byte(s, needle, SimdEngine::Auto), simd::find_byte(s, needle, SimdEngine::Swar64)), (n, n));
            }
            let crlf_n = simd::find_crlf(s, SimdEngine::ScalarNaive);
            assert_eq!((simd::find_crlf(s, SimdEngine::Auto), simd::find_crlf(s, SimdEngine::Swar64)), (crlf_n, crlf_n));
            for pat in [&b"\r\n\r\n"[..], &b"--aa"[..], &b"=?"[..], &b"----"[..]] {
                let dn = simd::find_delimiter(s, pat, SimdEngine::ScalarNaive);
                assert_eq!((simd::find_delimiter(s, pat, SimdEngine::Auto), simd::find_delimiter(s, pat, SimdEngine::Swar64)), (dn, dn));
            }
        }
    }

    #[test]
    fn test_c_abi_direct_adversarial_and_positive() {
        unsafe {
            let mut off = 0usize;
            assert_eq!(vuro_bytes_find_crlf(core::ptr::null(), 8, &mut off), VURO_BYTES_ERR_NULL);
            assert_eq!(vuro_bytes_find_crlf(b"no_newline".as_ptr(), 10, &mut off), VURO_BYTES_NOT_FOUND);
            assert_eq!(vuro_bytes_find_delimiter(b"abc--xyz".as_ptr(), 8, b"--".as_ptr(), 2, &mut off), VURO_BYTES_OK);
            assert_eq!(off, 3);

            let hdr = b"A: 1\r\nB: 2\r\nC: 3\r\n\r\n";
            let (mut cnt, mut boff, mut csum) = (0usize, 0usize, 0u64);
            assert_eq!(vuro_bytes_scan_headers(hdr.as_ptr(), hdr.len(), 2, 998, &mut cnt, &mut boff, &mut csum), VURO_BYTES_ERR_LIMIT);
            assert_eq!(vuro_bytes_scan_headers(hdr.as_ptr(), hdr.len(), 8, 998, &mut cnt, &mut boff, &mut csum), VURO_BYTES_OK);
            assert_eq!((cnt, boff), (3, hdr.len()));

            let mime = b"--k\r\nContent-Type: text/plain\r\n\r\nbody\r\n--k--\r\n";
            let (mut pcnt, mut mdepth, mut mdig) = (0usize, 0usize, 0u64);
            assert_eq!(vuro_bytes_scan_mime(mime.as_ptr(), mime.len(), b"k".as_ptr(), 1, 16, 4, &mut pcnt, &mut mdepth, &mut mdig), VURO_BYTES_OK);
            assert_eq!((pcnt, mdepth), (1, 0));

            let (mut out_buf, mut written, mut words) = ([0u8; 32], 0usize, 0usize);
            assert_eq!(vuro_bytes_decode_rfc2047(b"=?UTF-8?Q?VURO=5F13?=".as_ptr(), 21, out_buf.as_mut_ptr(), out_buf.len(), &mut written, &mut words), VURO_BYTES_OK);
            assert_eq!(&out_buf[..written], b"VURO_13");

            let (bad_utf8, mut cps, mut eoff) = ([b'x', 0xED, 0xA0, 0x80], 0usize, 0usize);
            assert_eq!(vuro_bytes_validate_utf8(bad_utf8.as_ptr(), bad_utf8.len(), &mut cps, &mut eoff), VURO_BYTES_ERR_UTF8);
            assert_eq!(eoff, 1);
        }
    }

    #[test]
    fn test_abba_baab_smoke_round_bit_exact() {
        let corpus = build_synthetic_mime_http_corpus(1024 * 1024);
        let rep = run_abba_baab_benchmark(&corpus, 2, SimdEngine::Auto).unwrap();
        assert!(rep.bit_exact_match && rep.tokens.part_count > 100 && rep.median_speedup > 1.5);
    }

    #[test]
    fn test_vx_kernel_c11_and_lean4_tv_and_corpus_bit_exact() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let tv_candidate = repo_root.join("formal/.lake/build/bin/vuro_hir_tv");
        let tv_opt = if tv_candidate.is_file() { Some(tv_candidate.as_path()) } else { None };

        let ver = compile_and_verify_vx_kernel(tv_opt).expect("verify byte_scanner.vuro");
        assert_eq!((ver.module_name.as_str(), ver.native_stdout.as_str(), ver.witnesses_emitted), ("vuro::v13_bytes::byte_scanner", "2199023256431", 3));
        if tv_opt.is_some() {
            assert_eq!(ver.tv_banners.len(), 3);
            assert!(ver.tv_banners.iter().all(|b| b.starts_with("TV_PASS:")));
        }

        let corpus = build_synthetic_mime_http_corpus(256 * 1024);
        let t_naive = scan_corpus_naive_byte_by_byte(&corpus, BENCH_BOUNDARY).unwrap();
        assert_eq!(t_naive, scan_corpus_vectorized(&corpus, BENCH_BOUNDARY, SimdEngine::Swar64).unwrap());
        assert_eq!(t_naive, scan_corpus_vectorized(&corpus, BENCH_BOUNDARY, SimdEngine::Auto).unwrap());
    }
}
