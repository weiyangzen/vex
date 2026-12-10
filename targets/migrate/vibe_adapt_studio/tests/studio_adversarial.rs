// SPDX-License-Identifier: Apache-2.0
//! Adversarial integration tests for `vuro-vibe-adapt-studio` (`MIG-009`).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use vuro_open_idls::crypto::ed25519_public_key;
use vuro_os_sandbox::SandboxPolicy;
use vuro_pkg_vrb::{base64_decode, compute_sri_sha384, hex_decode_exact, hex_encode};
use vuro_v14_stdlib::json::{parse_json, JsonValue};
use vuro_vibe_adapt_studio::{
    build_playground_wasm, checksum_mix_ref, classify_tier_flags_ref, emit_tier1_bundle,
    expand_launch_uri, expand_launch_uri_with_policy, extract_embedded_wasm_base64,
    generate_github_pr_bundle, http_roundtrip, issue_savings_card, json_quote,
    run_sandbox_escape_probe, run_sandboxed_adapt, tier1_assets, validate_repo_rel_path,
    validate_repo_slug, validate_wasm_mvp_module, verify_savings_card, verify_savings_card_json,
    AdaptSummaryForPr, CostAssumptions, LaunchUriPolicy, SandboxRunnerConfig, ServerConfig,
    SpeedupSavingsCard, StudioServer, WorkerAdaptInput, MAX_SNIPPET_BYTES,
    PLAYGROUND_WASM_ABI_VERSION, REMOTE_LAUNCH_TARGET_ISA, STUDIO_SIGNING_SEED, TIER1_CSP,
    TIER1_MAX_BUNDLE_BYTES, WASM_TOOLCHAIN_TARGET,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn worker_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vuro-adapt-studio"))
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("vuro_mig009_test_{}_{}_{}", tag, std::process::id(), id));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn sample_sri() -> String {
    compute_sri_sha384(b"vuro-mig009-sample-vrb2-envelope")
}

fn spawn_test_server(uri_template: Option<&str>) -> vuro_vibe_adapt_studio::sandbox_runner::StudioServerHandle {
    StudioServer::bind(ServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        allow_remote_bind: false,
        host_launch_uri_template: uri_template.map(ToOwned::to_owned),
        worker_bin: worker_bin(),
        signing_seed: STUDIO_SIGNING_SEED,
        runner: SandboxRunnerConfig::default(),
    })
    .expect("bind loopback studio server")
    .spawn()
}

fn post_request(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut req = format!(
        "POST /api/adapt HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    req
}

#[test]
fn t01_tier1_bundle_emits_far_under_2mib() {
    let dir = fresh_temp_dir("tier1");
    let manifest = emit_tier1_bundle(&dir).expect("emit tier1 bundle");
    let mut disk_total = 0usize;
    for name in ["index.html", "playground.css", "playground.mjs", "playground_core.wasm", "manifest.json"] {
        let meta = fs::metadata(dir.join(name)).expect("expected emitted file");
        assert!(meta.len() > 0, "{name} must be non-empty");
        disk_total += meta.len() as usize;
    }
    assert_eq!(disk_total, manifest.total_bytes);
    assert!(disk_total < TIER1_MAX_BUNDLE_BYTES, "disk_total={disk_total}");
    assert!(disk_total < 64 * 1024, "expected compact bundle, got {disk_total}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t02_tier1_html_strict_csp_and_zero_external_urls() {
    let bundle = tier1_assets().expect("tier1 assets");
    let html = std::str::from_utf8(&bundle.find("index.html").unwrap().bytes).unwrap();
    assert!(html.contains(TIER1_CSP));
    assert!(html.contains("connect-src 'none'"));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.to_ascii_lowercase().contains("<style"));
    for forbidden in ["http://", "https://", "ws://", "wss://", "javascript:"] {
        assert!(!html.to_ascii_lowercase().contains(forbidden), "unexpected `{forbidden}`");
    }
}

#[test]
fn t03_tier1_mjs_has_zero_network_primitives() {
    let bundle = tier1_assets().expect("tier1 assets");
    let mjs = std::str::from_utf8(&bundle.find("playground.mjs").unwrap().bytes).unwrap();
    for forbidden in ["fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "EventSource", "http://", "https://"] {
        assert!(!mjs.contains(forbidden), "playground.mjs must not contain `{forbidden}`");
    }
}

#[test]
fn t04_wasm_mvp_header_exports_and_embedded_mirror_match() {
    let wasm = build_playground_wasm();
    assert_eq!(&wasm[..8], b"\0asm\x01\x00\x00\x00");
    let summary = validate_wasm_mvp_module(&wasm).expect("valid wasm mvp module");
    assert_eq!(summary.type_count, 2);
    assert_eq!(summary.func_count, 3);
    assert_eq!(summary.code_count, 3);
    assert_eq!(summary.exports, vec!["abi_version", "classify_tier_flags", "checksum_mix"]);
    assert_eq!(PLAYGROUND_WASM_ABI_VERSION, 0x0001_0004);
    assert_eq!(classify_tier_flags_ref(0, 0), 0);
    assert_eq!(classify_tier_flags_ref(1, 0), 1);
    assert_eq!(classify_tier_flags_ref(0, 1), 2);
    assert_eq!(classify_tier_flags_ref(1, 1), 2);
    assert_eq!(checksum_mix_ref(0x811c_9dc5_u32 as i32, 0x42), ((0x811c_9dc5_u32 ^ 0x42).wrapping_mul(0x0100_0193)) as i32);

    let bundle = tier1_assets().unwrap();
    let mjs = std::str::from_utf8(&bundle.find("playground.mjs").unwrap().bytes).unwrap();
    let b64 = extract_embedded_wasm_base64(mjs).unwrap();
    assert_eq!(base64_decode(b64).unwrap(), wasm);
}

#[test]
fn t05_wasm_validator_rejects_tampered_binaries() {
    let wasm = build_playground_wasm();
    let mut bad_magic = wasm.clone();
    bad_magic[0] = 0x7f;
    assert!(validate_wasm_mvp_module(&bad_magic).is_err());

    let mut bad_version = wasm.clone();
    bad_version[4] = 2;
    assert!(validate_wasm_mvp_module(&bad_version).is_err());

    let mut trailing = wasm.clone();
    trailing.push(0x01);
    assert!(validate_wasm_mvp_module(&trailing).is_err());

    let truncated = &wasm[..wasm.len() - 3];
    assert!(validate_wasm_mvp_module(truncated).is_err());

    let mut bad_end = wasm.clone();
    *bad_end.last_mut().unwrap() = 0x00;
    assert!(validate_wasm_mvp_module(&bad_end).is_err());
}

#[test]
fn t06_tier1_manifest_records_honest_offline_wasm_target() {
    let bundle = tier1_assets().unwrap();
    let doc = parse_json(&bundle.manifest_json).expect("valid manifest json");
    assert_eq!(
        doc.get("wasm_toolchain_target").and_then(JsonValue::as_str),
        Some(WASM_TOOLCHAIN_TARGET)
    );
    assert_eq!(doc.get("zero_code_upload").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(doc.get("max_bytes").and_then(JsonValue::as_i64), Some(TIER1_MAX_BUNDLE_BYTES as i64));
}

#[test]
fn t07_sandboxed_worker_adapts_mixed_ts_with_verified_vrb2() {
    let input = WorkerAdaptInput {
        module_name: "mixed-demo".into(),
        filename: "src/app.ts".into(),
        source: "export function sum(a: number, b: number): number { return a + b; }\nexport function paint(el: HTMLElement): void { el.focus(); }\nexport function risky(s: string): unknown { return eval(s); }\n".into(),
    };
    let res = run_sandboxed_adapt(&worker_bin(), &input, &SandboxRunnerConfig::default())
        .expect("sandboxed adapt should succeed");
    assert!(res.output.vrb2_verified);
    assert_eq!(res.output.vrb2_sri_sha384.len(), 71);
    assert!(res.output.vrb2_sri_sha384.starts_with("sha384-"));
    assert!(res.output.tier_a_count >= 1);
    assert!(res.output.tier_c_count >= 1);
    assert!(res.output.vrb2_bytes_len >= 112);
    assert!(SandboxPolicy::strict_compute().env_allowlist.is_empty());
    if cfg!(target_os = "macos") {
        assert_eq!(res.backend, "macos-seatbelt");
        assert!(res.profile_sha256.as_ref().is_some_and(|h| h.len() == 64));
    }
}

#[test]
fn t08_sandbox_denies_loopback_network_in_kernel() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind decoy");
    let port = listener.local_addr().unwrap().port();
    let probe = run_sandbox_escape_probe(&worker_bin(), "net", &port.to_string(), &SandboxRunnerConfig::default())
        .expect("run net escape probe");
    if cfg!(target_os = "macos") {
        assert!(probe.blocked, "macOS Seatbelt must deny network connect: {probe:?}");
    }
}

#[test]
fn t09_sandbox_denies_filesystem_write_in_kernel() {
    let dir = fresh_temp_dir("writeprobe");
    let target = dir.join("should_not_exist.txt");
    let probe = run_sandbox_escape_probe(
        &worker_bin(),
        "write",
        &target.to_string_lossy(),
        &SandboxRunnerConfig::default(),
    )
    .expect("run write escape probe");
    if cfg!(target_os = "macos") {
        assert!(probe.blocked, "macOS Seatbelt must deny fs write: {probe:?}");
        assert!(!target.exists(), "sandboxed worker created disallowed file");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t10_sandbox_runner_rejects_oversize_snippet_before_spawn() {
    let input = WorkerAdaptInput {
        module_name: "too-big".into(),
        filename: "entry.ts".into(),
        source: "a".repeat(MAX_SNIPPET_BYTES + 1),
    };
    let err = run_sandboxed_adapt(&worker_bin(), &input, &SandboxRunnerConfig::default()).unwrap_err();
    assert!(err.contains("exceeds"));
}

#[test]
fn t11_server_rejects_non_loopback_bind_without_override() {
    for bad in ["0.0.0.0:0", "192.0.2.1:8080", "[::]:0"] {
        let res = StudioServer::bind(ServerConfig {
            bind_addr: bad.into(),
            allow_remote_bind: false,
            host_launch_uri_template: None,
            worker_bin: worker_bin(),
            signing_seed: STUDIO_SIGNING_SEED,
            runner: SandboxRunnerConfig::default(),
        });
        assert!(res.is_err(), "expected non-loopback `{bad}` to be rejected");
    }
}

#[test]
fn t12_http_serves_tier1_assets_with_security_headers() {
    let srv = spawn_test_server(None);
    for (route, expected_ct) in [
        ("/", "text/html; charset=utf-8"),
        ("/playground.css", "text/css; charset=utf-8"),
        ("/playground.mjs", "text/javascript; charset=utf-8"),
        ("/playground_core.wasm", "application/wasm"),
    ] {
        let req = format!("GET {route} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let resp = http_roundtrip(srv.local_addr(), req.as_bytes()).unwrap();
        assert_eq!(resp.status, 200, "route {route}");
        assert_eq!(resp.headers.get("content-type").map(String::as_str), Some(expected_ct));
        assert_eq!(resp.headers.get("content-security-policy").map(String::as_str), Some(TIER1_CSP));
        assert_eq!(resp.headers.get("x-content-type-options").map(String::as_str), Some("nosniff"));
        if route == "/playground_core.wasm" {
            assert_eq!(resp.body, build_playground_wasm());
        }
    }
}

#[test]
fn t13_http_post_adapt_json_returns_signed_card_pr_and_default_uri() {
    let srv = spawn_test_server(None);
    let ts = "export function fibStep(a: number, b: number): number { return a + b; }\n";
    let body = format!(
        "{{\"module_name\":\"billing-core\",\"filename\":\"calc.ts\",\"repo_slug\":\"acme-open/billing\",\"speedup_ratio\":5.0,\"monthly_invocations\":20000000,\"avg_duration_ms\":50,\"memory_gb\":1.0,\"price_per_gb_sec_usd\":0.00001,\"source\":{}}}",
        json_quote(ts)
    );
    let resp = http_roundtrip(srv.local_addr(), &post_request("application/json", body.as_bytes())).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.headers.get("x-content-type-options").map(String::as_str), Some("nosniff"));
    let doc = parse_json(std::str::from_utf8(&resp.body).unwrap()).unwrap();
    assert_eq!(doc.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(doc.pointer("/adapt/vrb2_verified").and_then(JsonValue::as_bool), Some(true));
    assert!(doc.get("host_launch_uri").and_then(JsonValue::as_str).unwrap().starts_with("web+vrb://open?"));
    let card = SpeedupSavingsCard::from_json_value(doc.get("savings_card").unwrap()).unwrap();
    let pk = ed25519_public_key(&STUDIO_SIGNING_SEED);
    verify_savings_card(&card, Some(&pk)).expect("card signature must verify");
    assert!((card.baseline_monthly_usd - 10.0).abs() < 1e-9);
    assert!((card.projected_monthly_usd - 2.0).abs() < 1e-9);
    assert!((card.estimated_monthly_savings_usd - 8.0).abs() < 1e-9);
    assert_eq!(card.estimate_only, true);
    let diff = doc.pointer("/github_pr/unified_diff").and_then(JsonValue::as_str).unwrap();
    assert!(diff.contains("+++ b/vuro.toml\n"));
    assert!(diff.contains("+++ b/.github/workflows/vuro-adapt-verify.yml\n"));
}

#[test]
fn t14_http_post_adapt_raw_ts_uses_honest_1x_baseline() {
    let srv = spawn_test_server(None);
    let ts = b"export function doubleIt(x: number): number { return x * 2; }\n";
    let resp = http_roundtrip(srv.local_addr(), &post_request("text/typescript", ts)).unwrap();
    assert_eq!(resp.status, 200);
    let doc = parse_json(std::str::from_utf8(&resp.body).unwrap()).unwrap();
    assert_eq!(doc.pointer("/savings_card/speedup_ratio").and_then(JsonValue::as_f64), Some(1.0));
    assert_eq!(doc.pointer("/savings_card/estimated_monthly_savings_usd").and_then(JsonValue::as_f64), Some(0.0));
    assert_eq!(doc.pointer("/savings_card/estimate_only").and_then(JsonValue::as_bool), Some(true));
}

#[test]
fn t15_http_post_adapt_returns_413_on_oversized_body() {
    let srv = spawn_test_server(None);
    let req = format!(
        "POST /api/adapt HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
        MAX_SNIPPET_BYTES + 1
    );
    let resp = http_roundtrip(srv.local_addr(), req.as_bytes()).unwrap();
    assert_eq!(resp.status, 413);
}

#[test]
fn t16_http_rejects_bad_utf8_chunked_traversal_404_and_405() {
    let srv = spawn_test_server(None);
    let addr = srv.local_addr();
    assert_eq!(http_roundtrip(addr, &post_request("text/plain", &[0xff, 0xfe, 0xfd])).unwrap().status, 400);
    let chunked = b"POST /api/adapt HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert_eq!(http_roundtrip(addr, chunked).unwrap().status, 501);
    assert_eq!(http_roundtrip(addr, b"GET /does-not-exist HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap().status, 404);
    assert_eq!(http_roundtrip(addr, b"DELETE / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap().status, 405);
    let trav = br#"{"filename":"../escape.ts","source":"export const x: number = 1;"}"#;
    assert_eq!(http_roundtrip(addr, &post_request("application/json", trav)).unwrap().status, 400);
}

#[test]
fn t17_http_honors_configurable_custom_launch_uri_template() {
    let srv = spawn_test_server(Some("app+custom://launch?target={https_url}&digest={sri_sha384}&arch={target_isa}"));
    let ts = b"export function id(x: number): number { return x; }\n";
    let resp = http_roundtrip(srv.local_addr(), &post_request("text/typescript", ts)).unwrap();
    assert_eq!(resp.status, 200);
    let doc = parse_json(std::str::from_utf8(&resp.body).unwrap()).unwrap();
    let uri = doc.get("host_launch_uri").and_then(JsonValue::as_str).unwrap();
    assert!(uri.starts_with("app+custom://launch?target=https%3A%2F%2F"));
    assert!(uri.contains("&arch=wasm32_mvp_simd"));
}

#[test]
fn t18_savings_card_math_is_transparent_including_slowdowns() {
    let uri = expand_launch_uri(None, "https://cdn.example.org/m.vrb", &sample_sri(), REMOTE_LAUNCH_TARGET_ISA).unwrap();
    let a = CostAssumptions {
        monthly_invocations: 1_000_000,
        avg_duration_ms: 200.0,
        memory_gb: 0.5,
        price_per_gb_sec_usd: 0.000_05,
        currency: "USD".into(),
        source_note: "unit_test".into(),
    };
    let faster = issue_savings_card("fast", &sample_sri(), (2, 0, 0), 4.0, "test", a.clone(), &uri, &STUDIO_SIGNING_SEED).unwrap();
    assert!((faster.baseline_gb_sec - 100_000.0).abs() < 1e-9);
    assert!((faster.baseline_monthly_usd - 5.0).abs() < 1e-9);
    assert!((faster.projected_monthly_usd - 1.25).abs() < 1e-9);
    assert!((faster.estimated_monthly_savings_usd - 3.75).abs() < 1e-9);
    assert!((faster.savings_pct - 75.0).abs() < 1e-9);

    let slower = issue_savings_card("slow", &sample_sri(), (0, 1, 1), 0.5, "test", a, &uri, &STUDIO_SIGNING_SEED).unwrap();
    assert!(slower.estimated_monthly_savings_usd < 0.0, "slowdowns must remain honestly negative");
    assert!((slower.estimated_monthly_savings_usd + 5.0).abs() < 1e-9);
    assert!(verify_savings_card(&slower, None).is_ok());
}

#[test]
fn t19_savings_card_ed25519_rejects_single_bit_tamper() {
    let uri = expand_launch_uri(None, "https://cdn.example.org/m.vrb", &sample_sri(), REMOTE_LAUNCH_TARGET_ISA).unwrap();
    let card = issue_savings_card("mod", &sample_sri(), (3, 1, 0), 2.5, "test", CostAssumptions::default(), &uri, &STUDIO_SIGNING_SEED).unwrap();
    let pk = ed25519_public_key(&STUDIO_SIGNING_SEED);
    let raw = card.to_json().unwrap();
    assert!(verify_savings_card_json(&raw, Some(&pk)).is_ok());

    let mut sig_bytes: [u8; 64] = hex_decode_exact(&card.signature_hex).unwrap();
    sig_bytes[17] ^= 0x01;
    let mut bad_sig = card.clone();
    bad_sig.signature_hex = hex_encode(&sig_bytes);
    assert!(verify_savings_card(&bad_sig, Some(&pk)).is_err());

    let mut wrong_pk = pk;
    wrong_pk[0] ^= 0x80;
    assert!(verify_savings_card(&card, Some(&wrong_pk)).is_err());

    let mut bad_mod = card.clone();
    bad_mod.module_name = "m0d".into();
    assert!(verify_savings_card(&bad_mod, Some(&pk)).is_err());

    let mut bad_ulp = card.clone();
    bad_ulp.estimated_monthly_savings_usd = f64::from_bits(card.estimated_monthly_savings_usd.to_bits() ^ 1);
    assert!(verify_savings_card(&bad_ulp, Some(&pk)).is_err());

    let mut not_est = card.clone();
    not_est.estimate_only = false;
    assert!(verify_savings_card(&not_est, Some(&pk)).is_err());
}

#[test]
fn t20_savings_card_rejects_invalid_numeric_assumptions() {
    let uri = expand_launch_uri(None, "https://cdn.example.org/m.vrb", &sample_sri(), REMOTE_LAUNCH_TARGET_ISA).unwrap();
    let base = CostAssumptions::default();
    let mut zero_inv = base.clone();
    zero_inv.monthly_invocations = 0;
    assert!(issue_savings_card("m", &sample_sri(), (1, 0, 0), 2.0, "t", zero_inv, &uri, &STUDIO_SIGNING_SEED).is_err());
    let mut nan_dur = base.clone();
    nan_dur.avg_duration_ms = f64::NAN;
    assert!(issue_savings_card("m", &sample_sri(), (1, 0, 0), 2.0, "t", nan_dur, &uri, &STUDIO_SIGNING_SEED).is_err());
    assert!(issue_savings_card("m", &sample_sri(), (1, 0, 0), 0.0, "t", base.clone(), &uri, &STUDIO_SIGNING_SEED).is_err());
    assert!(issue_savings_card("m", &sample_sri(), (1, 0, 0), f64::INFINITY, "t", base, &uri, &STUDIO_SIGNING_SEED).is_err());
}

#[test]
fn t21_github_pr_bundle_is_deterministic_with_five_diff_files() {
    let sri = sample_sri();
    let uri = expand_launch_uri(None, "https://cdn.example.org/app.vrb", &sri, REMOTE_LAUNCH_TARGET_ISA).unwrap();
    let card = issue_savings_card("demo-svc", &sri, (4, 2, 1), 3.2, "caller_supplied_speedup_ratio", CostAssumptions::default(), &uri, &STUDIO_SIGNING_SEED).unwrap();
    let adapt = AdaptSummaryForPr {
        module_name: "demo-svc".into(),
        tier_a_count: 4,
        tier_b_count: 2,
        tier_c_count: 1,
        pure_ratio_pct: 57.1,
        vrb2_sri_sha384: sri.clone(),
        merkle_root_hex: "11".repeat(32),
        signer_pubkey_hex: "22".repeat(32),
        vuro_toml: "[package]\nname = \"demo-svc\"\n".into(),
        tier_a_vuro: "// tier A\n".into(),
        tier_b_vuro: "// tier B\n".into(),
        bridge_glue_mjs: "// bridge\n".into(),
    };
    let pr1 = generate_github_pr_bundle("open-org/demo-repo", &adapt, &card).unwrap();
    let pr2 = generate_github_pr_bundle("open-org/demo-repo", &adapt, &card).unwrap();
    assert_eq!(pr1, pr2);
    assert_eq!(pr1.branch_name.len(), "vuro/adapt-".len() + 12);
    assert!(pr1.body_markdown.contains(&sri));
    assert!(pr1.body_markdown.contains("36 cases across 6 domains"));
    assert!(pr1.body_markdown.contains("web+vrb://"));
    assert_eq!(
        pr1.files_added,
        vec!["vuro.toml", "vuro/tier_a.vuro", "vuro/tier_b.vuro", "vuro/bridge_glue.mjs", ".github/workflows/vuro-adapt-verify.yml"]
    );
    assert!(pr1.unified_diff.contains("@@ -0,0 +1,2 @@\n+[package]\n+name = \"demo-svc\"\n"));
}

#[test]
fn t22_github_pr_rejects_slug_and_path_traversal_injection() {
    for bad in [
        "../evil",
        "org/repo;rm -rf /",
        "org/repo\r\nX-Inject: 1",
        "single-segment",
        "a/b/c",
        "org/..",
        "org/.hidden",
        "-org/repo",
        "org/repo ",
        "org/re..po",
    ] {
        assert!(validate_repo_slug(bad).is_err(), "slug `{bad}` must be rejected");
    }
    for bad_path in ["/etc/passwd", "../a.ts", "a/../b.ts", "a\\b.ts", "a b.ts", "a\x00b.ts", ""] {
        assert!(validate_repo_rel_path(bad_path).is_err(), "path `{bad_path}` must be rejected");
    }
}

#[test]
fn t23_launch_uri_default_and_custom_percent_encode_strictly() {
    let sri = compute_sri_sha384(b"contains+/=chars-probe-seed-42");
    let def = expand_launch_uri(
        None,
        "https://releases.example.org:8443/v1/app.vrb?v=1&k=a~b",
        &sri,
        REMOTE_LAUNCH_TARGET_ISA,
    )
    .unwrap();
    assert!(def.starts_with("web+vrb://open?src=https%3A%2F%2Freleases.example.org%3A8443%2Fv1%2Fapp.vrb%3Fv%3D1%26k%3Da~b&sri=sha384-"));
    assert!(def.ends_with("&isa=wasm32_mvp_simd"));

    let custom = expand_launch_uri(
        Some("x-host.v1+open://run/pkg?u={https_url}&i={target_isa}&h={sri_sha384}"),
        "https://[2606:4700::1111]/pkg.vrb",
        &sri,
        REMOTE_LAUNCH_TARGET_ISA,
    )
    .unwrap();
    assert!(custom.starts_with("x-host.v1+open://run/pkg?u=https%3A%2F%2F%5B2606%3A4700%3A%3A1111%5D%2Fpkg.vrb"));

    assert!(expand_launch_uri_with_policy(
        "custom://open?src={https_url}&sri={sri_sha384}&isa={target_isa}",
        LaunchUriPolicy::OpenSeamNeutral,
        "https://releases.example.org/a.vrb",
        &sri,
        REMOTE_LAUNCH_TARGET_ISA,
    )
    .is_err());
}

#[test]
fn t24_launch_uri_rejects_ssrf_schemes_sri_isa_and_injection() {
    let sri = sample_sri();
    let ok_url = "https://artifacts.example.org/app.vrb";
    let bad_urls = [
        "http://artifacts.example.org/app.vrb",
        "HTTPS://artifacts.example.org/app.vrb",
        "javascript:alert(1)",
        "data:text/plain;base64,QQ==",
        "file:///etc/passwd",
        "blob:https://artifacts.example.org/1",
        "https://localhost/a.vrb",
        "https://sub.localhost/a.vrb",
        "https://printer.local/a.vrb",
        "https://metadata.google.internal/a.vrb",
        "https://intranet/a.vrb",
        "https://127.0.0.1/a.vrb",
        "https://10.1.2.3/a.vrb",
        "https://172.16.0.9/a.vrb",
        "https://192.168.1.1/a.vrb",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/a.vrb",
        "https://2130706433/a.vrb",
        "https://0x7f000001/a.vrb",
        "https://0177.0.0.1/a.vrb",
        "https://127.1/a.vrb",
        "https://[::1]/a.vrb",
        "https://[fd00::1]/a.vrb",
        "https://[fe80::1]/a.vrb",
        "https://[2001:db8::1]/a.vrb",
        "https://[::ffff:8.8.8.8]/a.vrb",
        "https://user:pass@artifacts.example.org/a.vrb",
        "https://artifacts.example.org/a.vrb#frag",
        "https://artifacts.example.org/a\\b.vrb",
        "https://artifacts.example.org/a.vrb\r\nEvil: 1",
        "https://artifacts.example.org/a%0d%0a.vrb",
        "https://artifacts.example.org/a%00.vrb",
    ];
    for u in bad_urls {
        assert!(expand_launch_uri(None, u, &sri, REMOTE_LAUNCH_TARGET_ISA).is_err(), "url `{u}` must fail");
    }
    for bad_sri in ["", "sha256-abc", "sha384-short", &format!("{sri}=")] {
        assert!(expand_launch_uri(None, ok_url, bad_sri, REMOTE_LAUNCH_TARGET_ISA).is_err(), "sri `{bad_sri}` must fail");
    }
    for bad_isa in ["vurohir_bc", "native_aot_arm64", "native_aot_x86_64", ""] {
        assert!(expand_launch_uri(None, ok_url, &sri, bad_isa).is_err(), "isa `{bad_isa}` must fail");
    }
    for bad_tpl in [
        "javascript://open?src={https_url}&sri={sri_sha384}&isa={target_isa}",
        "https://open?src={https_url}&sri={sri_sha384}&isa={target_isa}",
        "file://open?src={https_url}&sri={sri_sha384}&isa={target_isa}",
        "app+x://user@open?src={https_url}&sri={sri_sha384}&isa={target_isa}",
        "app+x://open?src={https_url}&src={sri_sha384}&isa={target_isa}",
        "app+x://open?src={https_url}&sri={sri_sha384}&isa={target_isa}&x={extra}",
        "app+x://open?src={https_url}&sri={sri_sha384}",
        "app+x://open?src={https_url}&sri={sri_sha384}&isa={target_isa}%0a",
    ] {
        assert!(expand_launch_uri(Some(bad_tpl), ok_url, &sri, REMOTE_LAUNCH_TARGET_ISA).is_err(), "tpl `{bad_tpl}` must fail");
    }
}
