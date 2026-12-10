// SPDX-License-Identifier: Apache-2.0
//! Comprehensive functional and adversarial test suite for `vuro-v14-stdlib`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::{Duration as StdDuration, Instant};
use vuro_v14_stdlib::*;

fn decode_hex_arr<const N: usize>(s: &str) -> [u8; N] {
    hex_decode(s).expect("valid hex literal").try_into().expect("exact array len")
}

#[test]
fn fbip_vec_unique_in_place_reuse_preserves_pointer() {
    let mut v = FbipVec::with_capacity(16);
    assert!(v.is_unique());
    assert_eq!(v.strong_count(), 1);
    let rc0 = v.rc_ptr();
    let buf0 = v.data_ptr();

    for i in 0..12i64 {
        v = v.push(i * 3);
    }
    v = v.set(4, 999).expect("valid index");
    let (v, popped) = v.pop();
    assert_eq!(popped, Some(33));
    assert_eq!(v.rc_ptr(), rc0);
    assert_eq!(v.data_ptr(), buf0);
    assert_eq!(v.stats(), FbipStats { in_place_reuses: 14, cow_clones: 0 });
    assert_eq!(v.get(4), Some(&999));

    let raw = v.into_vec();
    assert_eq!(raw.as_ptr() as usize, buf0);
    assert_eq!(raw.len(), 11);
}

#[test]
fn fbip_vec_shared_cow_clones_and_isolates_siblings() {
    let base = FbipVec::from_vec(vec![10, 20, 30, 40]);
    let sibling = base.clone();
    assert!(!base.is_unique());
    assert_eq!(base.strong_count(), 2);
    let shared_rc = base.rc_ptr();

    let updated = base.set(1, 200).expect("valid set");
    assert_ne!(updated.rc_ptr(), shared_rc);
    assert_eq!(sibling.rc_ptr(), shared_rc);
    assert_eq!(sibling.as_slice(), &[10, 20, 30, 40]);
    assert_eq!(updated.as_slice(), &[10, 200, 30, 40]);
    assert!(updated.is_unique());
    assert!(sibling.is_unique());

    // Subsequent mutation on detached unique owner returns to zero-copy in-place reuse.
    let detached_rc = updated.rc_ptr();
    let updated2 = updated.push(50);
    assert_eq!(updated2.rc_ptr(), detached_rc);
    assert_eq!(updated2.stats(), FbipStats { in_place_reuses: 1, cow_clones: 1 });
}

#[test]
fn fbip_vec_transforms_swap_remove_and_oob_no_cow() {
    let v: FbipVec<i32> = (1..=6).collect();
    let v = v.update_in_place(|x| *x *= 2).filter_in_place(|x| *x % 4 == 0).reverse();
    assert_eq!(v.as_slice(), &[12, 8, 4]);
    let (v, removed) = v.swap_remove(0).expect("in bounds");
    assert_eq!(removed, 12);
    assert_eq!(v.as_slice(), &[4, 8]);
    let v = v.map_in_place(|x| x + 1).extend_from_slice(&[20, 30]);
    assert_eq!(v.as_slice(), &[5, 9, 20, 30]);

    let shared = v.clone();
    let before = shared.stats();
    assert_eq!(v.set(99, 1), Err(CollectionError::IndexOutOfBounds { index: 99, len: 4 }));
    assert_eq!(shared.stats(), before, "out-of-bounds set must not trigger CoW clone");
    let cleared = shared.clear();
    assert!(cleared.is_empty());
}

#[test]
fn fbip_string_unique_reuse_vs_shared_cow_isolation() {
    let mut s = FbipString::with_capacity(64);
    let rc0 = s.rc_ptr();
    let buf0 = s.data_ptr();
    s = s.push_str("hello").push_char(' ').push_str("world");
    assert_eq!(s.rc_ptr(), rc0);
    assert_eq!(s.data_ptr(), buf0);
    assert_eq!(s.stats(), FbipStats { in_place_reuses: 3, cow_clones: 0 });

    let snap = s.clone();
    let branched = s.push_str("!");
    assert_ne!(branched.rc_ptr(), rc0);
    assert_eq!(snap.as_str(), "hello world");
    assert_eq!(branched.as_str(), "hello world!");
    assert_eq!(branched.stats(), FbipStats { in_place_reuses: 3, cow_clones: 1 });
}

#[test]
fn fbip_string_ascii_transforms_and_utf8_truncate() {
    let s = FbipString::from("  \tFoo_Bar_Baz\n ")
        .trim_in_place()
        .to_ascii_lowercase()
        .replace_ascii_byte(b'_', b'-')
        .expect("ascii");
    assert_eq!(s.as_str(), "foo-bar-baz");
    assert_eq!(s.clone().to_ascii_uppercase().as_str(), "FOO-BAR-BAZ");
    assert_eq!(
        s.replace_ascii_byte(0x80, b'-'),
        Err(CollectionError::NonAsciiByte { byte: 0x80 })
    );

    let utf8 = FbipString::from("αβγ😀δ").truncate_chars(4);
    assert_eq!(utf8.as_str(), "αβγ😀");
    assert_eq!(utf8.char_count(), 4);
}

#[test]
fn fbip_map_robin_hood_unique_reuse_vs_cow_isolation() {
    let mut m = FbipMap::with_capacity(16);
    let rc0 = m.rc_ptr();
    for i in 0..8 {
        (m, _) = m.insert(format!("key-{i}"), i * 10);
    }
    assert_eq!(m.rc_ptr(), rc0);
    assert_eq!(m.stats(), FbipStats { in_place_reuses: 8, cow_clones: 0 });

    let shared = m.clone();
    let (m2, old) = m.insert("key-3".to_owned(), 333);
    assert_eq!(old, Some(30));
    assert_ne!(m2.rc_ptr(), rc0);
    assert_eq!(shared.get(&"key-3".to_owned()), Some(&30));
    assert_eq!(m2.get(&"key-3".to_owned()), Some(&333));
    assert_eq!(m2.stats(), FbipStats { in_place_reuses: 8, cow_clones: 1 });
}

#[test]
fn fbip_map_backward_shift_delete_resize_and_absent_remove() {
    let mut m = FbipMap::new();
    for i in 0..250u32 {
        assert_eq!(m.insert_mut(i, i.wrapping_mul(17)), None);
    }
    assert_eq!(m.len(), 250);
    assert!(m.max_probe_distance() < 12, "excessive probe distance: {}", m.max_probe_distance());

    for i in 0..180u32 {
        assert_eq!(m.remove_mut(&i), Some(i.wrapping_mul(17)));
    }
    assert_eq!(m.len(), 70);
    for i in 0..180u32 {
        assert_eq!(m.get(&i), None);
    }
    for i in 180..250u32 {
        assert_eq!(m.get(&i), Some(&i.wrapping_mul(17)));
    }

    let snap = m.clone();
    let before = snap.stats();
    let (m_after, removed) = m.remove(&999_999);
    assert_eq!(removed, None);
    assert_eq!(m_after.stats(), before, "removing absent key must skip CoW clone");
    assert_eq!(m_after, snap);
}

#[test]
fn regex_literals_classes_escapes_anchors_and_alternation() {
    let re = Regex::compile(r"^[a-z_][a-z0-9_]*:\s+\d+(?:ms|us|s)$").expect("valid");
    assert!(re.is_full_match("latency_p99:   42us"));
    assert!(re.is_full_match("_ok0:\t7s"));
    assert!(!re.is_full_match("9bad: 1ms"));
    assert!(!re.is_full_match("latency: 42ns"));

    let neg = Regex::compile(r"^[^0-9]+$").expect("valid");
    assert!(neg.is_full_match("hello_world"));
    assert!(!neg.is_full_match("hello2world"));

    let dot = Regex::compile(r"^a.c$").expect("valid");
    assert!(dot.is_full_match("axc"));
    assert!(!dot.is_full_match("a\nc"));

    let lit_class = Regex::compile(r"^[]a-]+$").expect("valid bracket & dash literal");
    assert!(lit_class.is_full_match("]-a-"));

    let esc = Regex::compile(r"^\w+\s+\S+\D$").expect("valid");
    assert!(esc.is_full_match("id_1 tok!"));
    assert!(!esc.is_full_match("id_1 tok9"));
}

#[test]
fn regex_quantifiers_ranges_and_nullable_epsilon_loops() {
    let range = Regex::compile(r"^v\d{1,3}\.\d{2}\.\d{0,}$").expect("valid");
    assert!(range.is_full_match("v1.04."));
    assert!(range.is_full_match("v123.99.4567"));
    assert!(!range.is_full_match("v1234.00.1"));
    assert!(!range.is_full_match("v1.4.0"));

    let zero = Regex::compile(r"^ab{0}c$").expect("valid");
    assert!(zero.is_full_match("ac"));
    assert!(!zero.is_full_match("abc"));

    // Epsilon loops must never spin infinitely under generation-stamped simulation.
    let nullable = Regex::compile(r"^(a*)*(|b*)*$").expect("valid");
    assert!(nullable.is_full_match(""));
    assert!(nullable.is_full_match("aaabbb"));
    assert!(!nullable.is_full_match("aaac"));
}

#[test]
fn regex_find_leftmost_longest_and_find_all_utf8() {
    let alt = Regex::compile(r"ab|a|abc").expect("valid");
    let m = alt.find("zzabcd").expect("match");
    assert_eq!(m.as_str("zzabcd"), "abc");

    let nums = Regex::compile(r"\d+").expect("valid");
    let text = "α=12, β=345, 😀=6789";
    let found: Vec<&str> = nums.find_all(text).into_iter().map(|s| s.as_str(text)).collect();
    assert_eq!(found, vec!["12", "345", "6789"]);

    let anchored = Regex::compile(r"^foo").expect("valid");
    assert_eq!(anchored.find("foo bar foo"), Some(MatchSpan { start: 0, end: 3 }));
    assert_eq!(anchored.find("bar foo"), None);
}

#[test]
fn regex_redos_optional_25_completes_under_5ms() {
    let re = Regex::compile("(a?){25}a{25}").expect("compile ReDoS-25");
    let input = "a".repeat(25);
    let t0 = Instant::now();
    let matched = black_box(re.is_full_match(black_box(&input)));
    let elapsed = t0.elapsed();
    assert!(matched);
    assert!(elapsed < StdDuration::from_millis(5), "took {elapsed:?}, expected < 5ms");
}

#[test]
fn regex_redos_nested_plus_500_completes_under_5ms() {
    let re = Regex::compile("(a+)+b").expect("compile ReDoS-500");
    let input = format!("{}c", "a".repeat(500));
    let t0 = Instant::now();
    let matched = black_box(re.is_match(black_box(&input)));
    let elapsed = t0.elapsed();
    assert!(!matched);
    assert!(elapsed < StdDuration::from_millis(5), "took {elapsed:?}, expected < 5ms");

    let re2 = Regex::compile("(a|a?)+b").expect("compile alt-ReDoS-500");
    let t1 = Instant::now();
    assert!(!black_box(re2.is_match(black_box(&input))));
    assert!(t1.elapsed() < StdDuration::from_millis(5));
}

#[test]
fn regex_rejects_malformed_and_oversized_patterns() {
    for bad in ["(abc", "abc)", "[abc", "[z-a]", "[]", "*abc", "a**", "^+", "a{5,2}", "a{x}", r"abc\", r"\q"] {
        assert!(Regex::compile(bad).is_err(), "pattern `{bad}` should fail to compile");
    }
    assert!(matches!(Regex::compile("a{257}"), Err(RegexError::PatternTooLarge { .. })));
    assert!(matches!(Regex::compile("((a{20}){20}){20}"), Err(RegexError::PatternTooLarge { .. })));
}

#[test]
fn json_parses_all_types_pointer_and_canonical_order() {
    let src = " { \"z\": true, \"a\": [null, false, -42, 3.5, -0, {\"k/1~2\": \"ok\"}], \"m\": 9007199254740993 } ";
    let val = parse_json(src).expect("valid RFC 8259");
    assert_eq!(val.get("m").and_then(JsonValue::as_i64), Some(9_007_199_254_740_993));
    assert_eq!(val.pointer("/a/5/k~11~02").and_then(JsonValue::as_str), Some("ok"));
    assert_eq!(val.pointer("/a/01"), None, "RFC 6901 forbids leading zeros in array indices");
    let canon = val.to_canonical_string().expect("canonical");
    assert_eq!(canon, r#"{"a":[null,false,-42,3.5,0,{"k/1~2":"ok"}],"m":9007199254740993,"z":true}"#);
    assert_eq!(JsonValue::Float(f64::NAN).to_canonical_string(), Err(JsonError::NonFiniteNumber));
    assert_eq!(JsonValue::Float(f64::INFINITY).to_canonical_string(), Err(JsonError::NonFiniteNumber));
}

#[test]
fn json_handles_surrogate_pair_and_control_escapes() {
    let val = parse_json(r#""hi \uD83D\uDE00 \b\f\n\r\t \" \\ \/ \u0001""#).expect("valid escapes");
    assert_eq!(val.as_str(), Some("hi 😀 \x08\x0c\n\r\t \" \\ / \x01"));
    let re_enc = val.to_canonical_string().expect("encode");
    assert_eq!(parse_json(&re_enc).expect("roundtrip"), val);
    assert!(re_enc.contains(r"\u0001"));
}

#[test]
fn json_rejects_lone_surrogates_and_unescaped_controls() {
    assert!(matches!(parse_json(r#""\uD83D""#), Err(JsonError::LoneSurrogate { code_unit: 0xD83D, .. })));
    assert!(matches!(parse_json(r#""\uD83Dabc""#), Err(JsonError::LoneSurrogate { code_unit: 0xD83D, .. })));
    assert!(matches!(parse_json(r#""\uD83D\u0041""#), Err(JsonError::LoneSurrogate { code_unit: 0xD83D, .. })));
    assert!(matches!(parse_json(r#""\uDE00""#), Err(JsonError::LoneSurrogate { code_unit: 0xDE00, .. })));
    assert!(matches!(parse_json("\"line1\nline2\""), Err(JsonError::UnescapedControlChar { byte: 0x0a, .. })));
    assert!(matches!(parse_json("\"tab\there\""), Err(JsonError::UnescapedControlChar { byte: 0x09, .. })));
    assert!(matches!(parse_json(r#""\x41""#), Err(JsonError::InvalidEscape { .. })));
}

#[test]
fn json_rejects_invalid_numbers_commas_whitespace_and_trailing() {
    for bad in [
        "", "   ", "00", "01", "-01", "+1", "1.", ".5", "1e", "1e+", "1e-", "-",
        "NaN", "Infinity", "1e9999", "[1,]", r#"{"a":1,}"#, "{'a':1}", "{a:1}",
        "{} trailing", "123 456", "\x0b1", "\x0c1", "tru", "fals", "nul",
    ] {
        assert!(parse_json(bad).is_err(), "JSON `{bad:?}` should be rejected");
    }
}

#[test]
fn json_duplicate_key_strict_default_vs_last_wins_option() {
    let dup = r#"{"a":1,"b":2,"a":3}"#;
    assert!(matches!(parse_json(dup), Err(JsonError::DuplicateKey { ref key, .. }) if key == "a"));

    let nested_dup = r#"{"outer":{"x":true,"x":false}}"#;
    assert!(matches!(parse_json(nested_dup), Err(JsonError::DuplicateKey { ref key, .. }) if key == "x"));

    let relaxed = JsonOptions { reject_duplicate_keys: false, max_depth: MAX_DEPTH };
    let val = parse_json_with_options(dup, relaxed).expect("allowed when strict dup disabled");
    assert_eq!(val.get("a").and_then(JsonValue::as_i64), Some(3));
}

#[test]
fn json_enforces_max_depth_64() {
    let ok64 = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
    assert!(parse_json(&ok64).is_ok());

    let bad65 = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
    assert!(matches!(parse_json(&bad65), Err(JsonError::MaxDepthExceeded { limit: 64, .. })));
}

#[test]
fn datetime_leap_years_and_landmark_epochs() {
    assert!(!is_leap_year(1900));
    assert!(is_leap_year(2000));
    assert!(is_leap_year(2024));
    assert!(!is_leap_year(2025));
    assert!(!is_leap_year(2100));
    assert_eq!(days_in_month(1900, 2), 28);
    assert_eq!(days_in_month(2000, 2), 29);

    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(DateTime::UNIX_EPOCH.parts().weekday, 4); // Thursday

    let pre = DateTime::from_unix_millis(-500).expect("pre-epoch");
    assert_eq!(pre.unix_secs(), -1);
    assert_eq!(pre.format_rfc3339(), "1969-12-31T23:59:59.500Z");

    let y2038 = DateTime::from_unix_secs(i64::from(i32::MAX)).expect("y2038");
    assert_eq!(y2038.format_rfc3339(), "2038-01-19T03:14:07Z");
    let post2038 = DateTime::from_unix_secs(i64::from(i32::MAX) + 1).expect("post-y2038");
    assert_eq!(post2038.format_rfc3339(), "2038-01-19T03:14:08Z");

    let c2000 = DateTime::from_utc_ymd_hms_ms(2000, 2, 29, 12, 0, 0, 0).expect("leap day");
    assert_eq!(c2000.format_rfc3339_millis(), "2000-02-29T12:00:00.000Z");
}

#[test]
fn datetime_rfc3339_fractional_and_offset_normalization() {
    let dt1 = DateTime::parse_rfc3339("2024-01-01T01:30:00+02:00").expect("positive offset");
    assert_eq!(dt1.format_rfc3339(), "2023-12-31T23:30:00Z");

    let dt2 = DateTime::parse_rfc3339("2023-12-31t22:15:30.5-03:00").expect("negative offset");
    assert_eq!(dt2.format_rfc3339(), "2024-01-01T01:15:30.500Z");

    let dt3 = DateTime::parse_rfc3339("2026-06-15T08:09:10.047999z").expect("sub-ms truncated");
    assert_eq!(dt3.parts().millis, 47);
    assert_eq!(DateTime::parse_rfc3339(&dt3.format_rfc3339()).expect("roundtrip"), dt3);
}

#[test]
fn datetime_rejects_invalid_calendar_and_rfc3339_strings() {
    for bad in [
        "1900-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2024-04-31T00:00:00Z",
        "2024-13-01T00:00:00Z",
        "2024-00-10T00:00:00Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:60:00Z",
        "2024-01-01T00:00:60Z",
        "2024-01-01 00:00:00Z",
        "2024-01-01T00:00:00.Z",
        "2024-01-01T00:00:00+24:00",
        "2024-01-01T00:00:00-00:60",
        "2024-01-01T00:00:00",
        "2024-01-01T00:00:00Zextra",
        "0000-01-01T00:00:00+01:00",
        "9999-12-31T23:59:59-01:00",
    ] {
        assert!(DateTime::parse_rfc3339(bad).is_err(), "timestamp `{bad}` should fail");
    }
}

#[test]
fn datetime_checked_arithmetic_and_diff() {
    let start = DateTime::parse_rfc3339("2024-02-28T23:00:00Z").expect("valid");
    let next = start.checked_add(Duration::from_hours(2)).expect("add");
    assert_eq!(next.format_rfc3339(), "2024-02-29T01:00:00Z");
    let back = next.checked_sub(Duration::from_mins(120)).expect("sub");
    assert_eq!(back, start);
    assert_eq!(next.diff(start), Duration::from_secs(7200));
    assert!(DateTime::UNIX_EPOCH.checked_add(Duration::from_millis(i128::MAX)).is_err());

    let max_dt = DateTime::from_utc_ymd_hms_ms(9999, 12, 31, 23, 59, 59, 999).expect("max");
    assert!(max_dt.checked_add(Duration::from_millis(1)).is_err());
    assert!(Duration::from_millis(i128::MAX).checked_add(Duration::from_millis(1)).is_none());
    assert!(Duration::from_millis(i128::MIN).checked_sub(Duration::from_millis(1)).is_none());
}

#[test]
fn crypto_chacha20_poly1305_rfc8439_section_2_8_2_kat() {
    let key: [u8; 32] = decode_hex_arr("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce: [u8; 12] = decode_hex_arr("070000004041424344454647");
    let aad = hex_decode("50515253c0c1c2c3c4c5c6c7").expect("aad");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = hex_decode(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    ).expect("ct");
    let expected_tag: [u8; 16] = decode_hex_arr("1ae10b594f09e26a7e902ecbd0600691");

    let (ct, tag) = aead_seal(&key, &nonce, &aad, pt).expect("seal");
    assert_eq!(ct, expected_ct);
    assert_eq!(tag, expected_tag);
    assert_eq!(aead_open(&key, &nonce, &aad, &ct, &tag).expect("open"), pt);

    // Empty plaintext & counter overflow check.
    let (empty_ct, empty_tag) = aead_seal(&key, &nonce, b"hdr", b"").expect("seal empty");
    assert!(empty_ct.is_empty());
    assert_eq!(aead_open(&key, &nonce, b"hdr", &empty_ct, &empty_tag).expect("open empty"), b"");
    assert_eq!(chacha20_xor(&key, u32::MAX, &nonce, &[0u8; 65]), Err(CryptoError::CounterOverflow));
}

#[test]
fn crypto_chacha20_poly1305_rejects_1bit_tamper() {
    let key = [0x42u8; 32];
    let nonce = [0x24u8; 12];
    let aad = b"frame-header-v1";
    let pt = b"confidential payload bytes across poly1305 block boundary!!";
    let (ct, tag) = aead_seal(&key, &nonce, aad, pt).expect("seal");

    let mut bad_ct = ct.clone();
    bad_ct[17] ^= 0x01;
    assert_eq!(aead_open(&key, &nonce, aad, &bad_ct, &tag), Err(CryptoError::AuthTagMismatch));

    let mut bad_aad = aad.to_vec();
    bad_aad[0] ^= 0x80;
    assert_eq!(aead_open(&key, &nonce, &bad_aad, &ct, &tag), Err(CryptoError::AuthTagMismatch));

    let mut bad_tag = tag;
    bad_tag[15] ^= 0x01;
    assert_eq!(aead_open(&key, &nonce, aad, &ct, &bad_tag), Err(CryptoError::AuthTagMismatch));

    let mut bad_nonce = nonce;
    bad_nonce[3] ^= 0x02;
    assert_eq!(aead_open(&key, &bad_nonce, aad, &ct, &tag), Err(CryptoError::AuthTagMismatch));
}

#[test]
fn crypto_hmac_rfc4231_hkdf_rfc5869_and_ed25519_rfc8032() {
    // RFC 4231 test cases 1 & 2, plus >64-byte key path.
    let t1 = hmac_sha256(&[0x0b; 20], b"Hi There");
    assert_eq!(hex_encode(&t1), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    assert!(hmac_sha256_verify(&[0x0b; 20], b"Hi There", &t1));
    assert!(!hmac_sha256_verify(&[0x0b; 20], b"Hi There!", &t1));

    let t2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(hex_encode(&t2), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    let long_key = [0xaa; 131];
    assert_eq!(hmac_sha256(&long_key, b"msg"), hmac_sha256(&sha256(&long_key), b"msg"));

    // RFC 5869 test case 1 + length cap rejection.
    let salt = hex_decode("000102030405060708090a0b0c").expect("salt");
    let info = hex_decode("f0f1f2f3f4f5f6f7f8f9").expect("info");
    let okm = hkdf_sha256(&salt, &[0x0b; 22], &info, 42).expect("hkdf");
    assert_eq!(
        hex_encode(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
    assert!(matches!(hkdf_sha256(&[], b"ikm", b"", 255 * 32 + 1), Err(CryptoError::HkdfLengthExceeded { .. })));

    // RFC 8032 Ed25519 test vector 1 (delegated to vuro-open-idls).
    let seed: [u8; 32] = decode_hex_arr("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk: [u8; 32] = decode_hex_arr("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let expected_sig = decode_hex_arr::<64>(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert_eq!(ed25519_public_key(&seed), pk);
    let sig = ed25519_sign(&seed, b"");
    assert!(ct_eq(&sig, &expected_sig));
    assert!(ed25519_verify(&pk, b"", &sig));
    assert!(!ed25519_verify(&pk, b"x", &sig));
}

#[test]
fn crypto_hex_and_base64url_roundtrip_and_rejects() {
    for raw in [&b""[..], b"f", b"fo", b"foo", b"\xfb\xff\xfe\x00\x01\x7f"] {
        let h = hex_encode(raw);
        assert_eq!(hex_decode(&h).expect("hex"), raw);
        let b = base64url_encode(raw);
        assert!(!b.contains('+') && !b.contains('/') && !b.contains('='));
        assert_eq!(base64url_decode(&b).expect("b64url"), raw);
    }
    assert_eq!(hex_decode("abc"), Err(CryptoError::InvalidHexLength));
    assert!(matches!(hex_decode("zz"), Err(CryptoError::InvalidHexByte { .. })));
    assert_eq!(base64url_decode("a"), Err(CryptoError::InvalidBase64Length));
    assert_eq!(base64url_decode("AB"), Err(CryptoError::NonCanonicalBase64Padding));
    assert_eq!(base64url_decode("AAB"), Err(CryptoError::NonCanonicalBase64Padding));
    assert!(matches!(base64url_decode("ab+c"), Err(CryptoError::InvalidBase64Byte { .. })));
}

#[test]
fn schema_strict_object_regex_array_and_json_pointers() {
    let email_re = Regex::compile(r"^[a-z0-9._-]+@[a-z0-9.-]+\.[a-z]{2,}$").expect("valid");
    let schema = Schema::object()
        .field("email", Schema::string().min_len(5).max_len(64).pattern(email_re))
        .field("age", Schema::int().min_i64(0).max_i64(150))
        .field("score", Schema::float().min_f64(0.0).max_f64(100.0))
        .optional_field("active", Schema::boolean())
        .field("tags", Schema::array(Schema::string().min_len(1)).min_items(1).max_items(3))
        .field("role", Schema::Enum(vec![JsonValue::String("admin".into()), JsonValue::String("user".into())]));

    let ok = parse_json(r#"{"email":"dev@vuro.dev","age":30,"score":98.5,"tags":["core"],"role":"admin"}"#).unwrap();
    assert_eq!(schema.validate(&ok), Ok(()));

    let bad = parse_json(r#"{"email":"nope","age":200,"score":101,"tags":["ok",""],"rogue/k":1}"#).unwrap();
    let errs = schema.validate(&bad).expect_err("must fail");
    let by_path: BTreeMap<&str, &str> = errs.iter().map(|e| (e.path.as_str(), e.code)).collect();
    assert_eq!(by_path.get("/email"), Some(&"pattern"));
    assert_eq!(by_path.get("/age"), Some(&"max"));
    assert_eq!(by_path.get("/score"), Some(&"max"));
    assert_eq!(by_path.get("/tags/1"), Some(&"min_len"));
    assert_eq!(by_path.get("/role"), Some(&"required"));
    assert_eq!(by_path.get("/rogue~1k"), Some(&"additional_property"));

    let open = Schema::object().field("id", Schema::int()).additional_properties(true);
    assert!(open.validate(&parse_json(r#"{"id":1,"extra":"allowed"}"#).unwrap()).is_ok());
}

#[test]
fn cli_parser_flags_positionals_help_and_rejections() {
    let cli = CliParser::new("vuro-build", "Compile Vuro packages.")
        .required_str_flag("entry", Some('e'), "Entry module path")
        .str_flag("out", Some('o'), Some("dist"), "Output directory")
        .int_flag("jobs", Some('j'), Some(4), "Parallel jobs")
        .bool_flag("release", Some('r'), "Enable release optimizations");

    let m = cli
        .parse(["-e", "main.vuro", "--jobs=12", "--release", "--", "--not-a-flag"])
        .expect("valid args");
    assert_eq!(m.get_str("entry"), Some("main.vuro"));
    assert_eq!(m.get_str("out"), Some("dist"));
    assert!(!m.is_present("out"));
    assert!(m.is_present("entry"));
    assert_eq!(m.get_int("jobs"), Some(12));
    assert!(m.get_bool("release"));
    assert_eq!(m.positionals(), ["--not-a-flag"]);

    let m_neg = cli.parse(["--entry=app.vuro", "--release", "--no-release"]).expect("negated bool");
    assert!(!m_neg.get_bool("release"));

    assert_eq!(cli.parse(["--release"]), Err(CliError::MissingRequired("entry".into())));
    assert_eq!(cli.parse(["--entry=a", "--bogus"]), Err(CliError::UnknownFlag("--bogus".into())));
    assert_eq!(cli.parse(["--entry"]), Err(CliError::MissingValue("--entry".into())));
    assert!(matches!(cli.parse(["--entry=a", "--jobs=nan"]), Err(CliError::InvalidInt { .. })));
    assert!(matches!(cli.parse(["--entry=a", "--release=maybe"]), Err(CliError::InvalidBool { .. })));
    match cli.parse(["--help"]) {
        Err(CliError::HelpRequested(text)) => {
            assert!(text.contains("Usage: vuro-build"));
            assert!(text.contains("--entry"));
            assert!(text.contains("[required]"));
        }
        other => panic!("expected HelpRequested, got {other:?}"),
    }
}

#[test]
fn test_suite_runner_collects_pass_fail_and_valid_json() {
    let report = TestSuite::new("unit-demo")
        .case("passes", |t| {
            t.check(2 + 2 == 4, "math works");
            t.check_eq(&"vuro", &"vuro", "eq");
            t.check_ne(&1, &2, "ne");
            t.check_err(&parse_json("01"), "leading zero rejected");
            t.check_eq(&t.assertion_count(), &4, "count");
        })
        .case("fails-without-panicking", |t| {
            t.check_eq(&3, &4, "mismatch");
            t.fail("explicit \"quoted\" reason");
        })
        .run();

    assert!(!report.all_passed());
    assert_eq!((report.passed, report.failed, report.total), (1, 1, 2));
    assert_eq!(report.cases[1].failures.len(), 2);

    let json = parse_json(&report.to_json()).expect("valid JSON report");
    assert_eq!(json.get("suite").and_then(JsonValue::as_str), Some("unit-demo"));
    assert_eq!(json.pointer("/cases/1/passed").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(
        json.pointer("/cases/1/failures/1").and_then(JsonValue::as_str),
        Some("explicit \"quoted\" reason")
    );
}
