// SPDX-License-Identifier: Apache-2.0
//! Vuro v1.4 batteries-included zero-GC standard library (`vuro-v14-stdlib`).
//!
//! Provides Perceus FBIP RC-reuse collections ([`collections`]), a linear-time RE2-style
//! Thompson-NFA engine ([`regex_re2`]), strict RFC 8259 JSON parsing and canonical
//! serialization ([`json`]), pure-integer UTC calendar math and RFC 3339 codecs
//! ([`datetime`]), a zero-dependency cryptographic facade over `vuro-open-idls`
//! ([`crypto`]), and declarative schema validation, CLI parsing, and test reporting
//! ([`schema_cli_test`]).

#![forbid(unsafe_code)]

pub mod collections;
pub mod crypto;
pub mod datetime;
pub mod json;
pub mod regex_re2;
pub mod schema_cli_test;

pub use collections::{CollectionError, FbipMap, FbipStats, FbipString, FbipTelemetry, FbipVec};
pub use crypto::{
    aead_open, aead_seal, base64url_decode, base64url_encode, chacha20_block, chacha20_xor, ct_eq,
    ed25519_public_key, ed25519_sign, ed25519_verify, hex_decode, hex_encode, hkdf_sha256,
    hkdf_sha256_expand, hkdf_sha256_extract, hmac_sha256, hmac_sha256_verify, poly1305_mac, sha256,
    sha512, CryptoError,
};
pub use datetime::{
    civil_from_days, days_from_civil, days_in_month, is_leap_year, DateError, DateTime,
    DateTimeParts, Duration,
};
pub use json::{parse_json, parse_json_with_options, JsonError, JsonOptions, JsonValue, MAX_DEPTH};
pub use regex_re2::{MatchSpan, Regex, RegexError, MAX_REPEAT, MAX_STATES};
pub use schema_cli_test::{
    CliError, CliMatches, CliParser, FieldSpec, FlagKind, FlagSpec, FlagValue, Schema,
    TestCaseResult, TestCtx, TestReport, TestSuite, ValidationError,
};

use std::hint::black_box;
use std::time::Instant;

/// Structured receipt produced by [`run_selftest`] and `vuro-stdlib-check --selftest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelftestReceipt {
    pub fbip_in_place_reuses: u64,
    pub fbip_cow_clones: u64,
    pub fbip_string_reuses: u64,
    pub fbip_map_reuses: u64,
    pub redos_25_us: u64,
    pub redos_500_us: u64,
    pub chacha20_poly1305_kat_ok: bool,
    pub hmac_hkdf_kat_ok: bool,
    pub ed25519_ok: bool,
    pub json_strict_ok: bool,
    pub date_rfc3339_ok: bool,
    pub schema_ok: bool,
    pub cli_ok: bool,
    pub test_suite_ok: bool,
    pub suite_passed: usize,
    pub suite_failed: usize,
}

impl SelftestReceipt {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"status\":\"ok\",\"crate_name\":\"vuro-v14-stdlib\",\"fbip_in_place_reuses\":{},\"fbip_cow_clones\":{},\"fbip_string_reuses\":{},\"fbip_map_reuses\":{},\"redos_25_us\":{},\"redos_500_us\":{},\"chacha20_poly1305_kat_ok\":{},\"hmac_hkdf_kat_ok\":{},\"ed25519_ok\":{},\"json_strict_ok\":{},\"date_rfc3339_ok\":{},\"schema_ok\":{},\"cli_ok\":{},\"test_suite_ok\":{},\"suite_passed\":{},\"suite_failed\":{}}}",
            self.fbip_in_place_reuses,
            self.fbip_cow_clones,
            self.fbip_string_reuses,
            self.fbip_map_reuses,
            self.redos_25_us,
            self.redos_500_us,
            self.chacha20_poly1305_kat_ok,
            self.hmac_hkdf_kat_ok,
            self.ed25519_ok,
            self.json_strict_ok,
            self.date_rfc3339_ok,
            self.schema_ok,
            self.cli_ok,
            self.test_suite_ok,
            self.suite_passed,
            self.suite_failed,
        )
    }
}

/// Runs live end-to-end self-checks covering every stdlib module.
pub fn run_selftest() -> Result<SelftestReceipt, String> {
    let mut vec = FbipVec::with_capacity(16);
    let init_ptr = vec.data_ptr();
    for i in 0..8u64 {
        vec = vec.push(i);
    }
    if vec.data_ptr() != init_ptr {
        return Err("FbipVec reallocated while uniquely owned within capacity".into());
    }
    let shared_vec = vec.clone();
    let detached = vec.push(99).set(0, 42).map_err(|e| e.to_string())?;
    if shared_vec.as_slice() != [0, 1, 2, 3, 4, 5, 6, 7] || detached.as_slice()[8] != 99 {
        return Err("FbipVec CoW isolation failure".into());
    }
    let vs = detached.stats();

    let s = FbipString::with_capacity(32).push_str("  Vuro ").push_str("v1.4  ").trim_in_place().to_ascii_lowercase();
    let s_shared = s.clone();
    let s2 = s.push_str("!");
    if s_shared.as_str() != "vuro v1.4" || s2.as_str() != "vuro v1.4!" {
        return Err("FbipString CoW isolation failure".into());
    }
    let ss = s2.stats();

    let mut map = FbipMap::with_capacity(16);
    for i in 0..6u32 {
        (map, _) = map.insert(format!("k{i}"), i * 10);
    }
    let map_shared = map.clone();
    let (map2, _) = map.insert("k0".to_owned(), 777);
    if map_shared.get(&"k0".to_owned()) != Some(&0) || map2.get(&"k0".to_owned()) != Some(&777) {
        return Err("FbipMap CoW isolation failure".into());
    }
    let ms = map2.stats();

    let re25 = Regex::compile("(a?){25}a{25}").map_err(|e| e.to_string())?;
    let input25 = "a".repeat(25);
    let t25 = Instant::now();
    let hit25 = black_box(re25.is_full_match(black_box(&input25)));
    let redos_25_us = t25.elapsed().as_micros() as u64;
    if !hit25 {
        return Err("ReDoS regex (a?){25}a{25} failed to match a*25".into());
    }

    let re500 = Regex::compile("(a+)+b").map_err(|e| e.to_string())?;
    let input500 = format!("{}c", "a".repeat(500));
    let t500 = Instant::now();
    let hit500 = black_box(re500.is_match(black_box(&input500)));
    let redos_500_us = t500.elapsed().as_micros() as u64;
    if hit500 {
        return Err("ReDoS regex (a+)+b unexpectedly matched".into());
    }

    let key: [u8; 32] = hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        .map_err(|e| e.to_string())?.try_into().map_err(|_| "bad key len")?;
    let nonce: [u8; 12] = hex_decode("070000004041424344454647")
        .map_err(|e| e.to_string())?.try_into().map_err(|_| "bad nonce len")?;
    let aad = hex_decode("50515253c0c1c2c3c4c5c6c7").map_err(|e| e.to_string())?;
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let exp_ct = hex_decode("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116")
        .map_err(|e| e.to_string())?;
    let exp_tag = hex_decode("1ae10b594f09e26a7e902ecbd0600691").map_err(|e| e.to_string())?;
    let (ct, tag) = aead_seal(&key, &nonce, &aad, pt).map_err(|e| e.to_string())?;
    let opened = aead_open(&key, &nonce, &aad, &ct, &tag).map_err(|e| e.to_string())?;
    let chacha20_poly1305_kat_ok = ct == exp_ct && tag.as_slice() == exp_tag.as_slice() && opened == pt;

    let hmac_ok = hex_encode(&hmac_sha256(&[0x0b; 20], b"Hi There"))
        == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    let okm = hkdf_sha256(
        &hex_decode("000102030405060708090a0b0c").map_err(|e| e.to_string())?,
        &[0x0b; 22],
        &hex_decode("f0f1f2f3f4f5f6f7f8f9").map_err(|e| e.to_string())?,
        42,
    ).map_err(|e| e.to_string())?;
    let hmac_hkdf_kat_ok = hmac_ok
        && hex_encode(&okm) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";

    let seed: [u8; 32] = hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        .map_err(|e| e.to_string())?.try_into().map_err(|_| "bad seed len")?;
    let pk = ed25519_public_key(&seed);
    let sig = ed25519_sign(&seed, b"vuro-v14-stdlib");
    let ed25519_ok = ed25519_verify(&pk, b"vuro-v14-stdlib", &sig) && !ed25519_verify(&pk, b"tampered", &sig);

    let parsed = parse_json(r#"{"z":"\uD83D\uDE00","a":1}"#).map_err(|e| e.to_string())?;
    let json_strict_ok = parsed.to_canonical_string().map_err(|e| e.to_string())? == "{\"a\":1,\"z\":\"\u{1F600}\"}"
        && parse_json(r#"{"a":1,"a":2}"#).is_err()
        && parse_json("01").is_err()
        && parse_json(r#""\uD800""#).is_err();

    let dt = DateTime::parse_rfc3339("2024-03-01T00:30:00.25+02:00").map_err(|e| e.to_string())?;
    let date_rfc3339_ok = dt.format_rfc3339() == "2024-02-29T22:30:00.250Z"
        && !is_leap_year(1900)
        && is_leap_year(2000)
        && DateTime::parse_rfc3339("1900-02-29T00:00:00Z").is_err();

    let schema = Schema::object()
        .field("name", Schema::string().min_len(2).pattern(Regex::compile("^[a-z0-9-]+$").map_err(|e| e.to_string())?))
        .field("port", Schema::int().min_i64(1).max_i64(65535));
    let good_doc = parse_json(r#"{"name":"vuro-edge","port":8080}"#).map_err(|e| e.to_string())?;
    let bad_doc = parse_json(r#"{"name":"BAD!","port":8080,"extra":true}"#).map_err(|e| e.to_string())?;
    let schema_ok = schema.validate(&good_doc).is_ok() && schema.validate(&bad_doc).is_err();

    let cli = CliParser::new("demo", "selftest cli").bool_flag("verbose", Some('v'), "verbose").int_flag("jobs", Some('j'), Some(4), "workers");
    let matches = cli.parse(["-v", "--jobs=8", "input.vuro"]).map_err(|e| e.to_string())?;
    let cli_ok = matches.get_bool("verbose") && matches.get_int("jobs") == Some(8) && matches.positionals() == ["input.vuro"];

    let report = TestSuite::new("stdlib-smoke")
        .case("base64url", |t| {
            let enc = base64url_encode(b"vuro");
            t.check_eq(&enc, &"dnVybw".to_owned(), "encode");
            t.check_eq(&base64url_decode(&enc).ok(), &Some(b"vuro".to_vec()), "decode");
        })
        .case("datetime-epoch", |t| {
            t.check_eq(&DateTime::UNIX_EPOCH.format_rfc3339(), &"1970-01-01T00:00:00Z".to_owned(), "epoch");
        })
        .run();
    let test_suite_ok = report.all_passed() && parse_json(&report.to_json()).is_ok();

    if !(chacha20_poly1305_kat_ok && hmac_hkdf_kat_ok && ed25519_ok && json_strict_ok && date_rfc3339_ok && schema_ok && cli_ok && test_suite_ok) {
        return Err("one or more stdlib selftest assertions returned false".into());
    }

    Ok(SelftestReceipt {
        fbip_in_place_reuses: vs.in_place_reuses + ss.in_place_reuses + ms.in_place_reuses,
        fbip_cow_clones: vs.cow_clones + ss.cow_clones + ms.cow_clones,
        fbip_string_reuses: ss.in_place_reuses,
        fbip_map_reuses: ms.in_place_reuses,
        redos_25_us,
        redos_500_us,
        chacha20_poly1305_kat_ok,
        hmac_hkdf_kat_ok,
        ed25519_ok,
        json_strict_ok,
        date_rfc3339_ok,
        schema_ok,
        cli_ok,
        test_suite_ok,
        suite_passed: report.passed,
        suite_failed: report.failed,
    })
}
