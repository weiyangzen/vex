// SPDX-License-Identifier: Apache-2.0
//! 2-Tier Online Adaptation Studio & Sandboxed Speedup Proof Service (`MIG-009`).
//!
//! - Tier 1 ([`wasm_bundle`]): pure in-browser stateless playground assets (`< 2 MiB`,
//!   locked `Content-Security-Policy` with `connect-src 'none'`, zero code upload or
//!   network primitives). Emits validated WebAssembly MVP 1.0 bytes offline (tagged via
//!   [`WASM_TOOLCHAIN_TARGET`]) because `wasm32-unknown-unknown` is absent on this host.
//! - Tier 2 ([`sandbox_runner`]): re-execs `vuro-adapt-studio` under `vuro-os-sandbox`
//!   (`PLT-017`, Apple Seatbelt `deny network*` / `deny file-write*` on macOS, stripped
//!   env, `RLIMIT_CPU`/`RLIMIT_NOFILE`, parent `SIGKILL` watchdog), runs
//!   `vuro-hybrid-partitioner` (`MIG-007`) + `VRB2` Ed25519 verify (`PLT-022`), and
//!   serves Tier 1 assets + `POST /api/adapt` on loopback `127.0.0.1:0`.
//! - Proof cards, PR export, and launch URIs ([`card_and_pr`]): transparent estimate cards
//!   (`estimate_only: true`) signed with domain-separated RFC 8032 Ed25519 via
//!   `vuro-open-idls`, deterministic unified-diff GitHub PR bundles, and neutral
//!   `host_launch_uri_template` expansion defaulting to `web+vrb://...`.

#![forbid(unsafe_code)]

pub mod card_and_pr;
pub mod sandbox_runner;
pub mod wasm_bundle;

pub use card_and_pr::{
    expand_launch_uri, expand_launch_uri_with_policy, generate_github_pr_bundle,
    issue_savings_card, validate_repo_rel_path, validate_repo_slug, verify_savings_card,
    verify_savings_card_json, AdaptSummaryForPr, CostAssumptions, GithubPrBundle,
    LaunchUriPolicy, SpeedupSavingsCard, CARD_SCHEMA, CARD_SIGNING_DOMAIN,
    DEFAULT_HOST_LAUNCH_URI_TEMPLATE, REMOTE_LAUNCH_TARGET_ISA,
};
pub use sandbox_runner::{
    http_roundtrip, run_sandbox_escape_probe, run_sandboxed_adapt, run_worker_from_stdin,
    HttpResponse, SandboxEscapeProbe, SandboxRunnerConfig, SandboxedAdaptResult, ServerConfig,
    StudioServer, WorkerAdaptInput, WorkerAdaptOutput, MAX_HEADER_BYTES, MAX_SNIPPET_BYTES,
};
pub use wasm_bundle::{
    build_playground_wasm, checksum_mix_ref, classify_tier_flags_ref, emit_tier1_bundle,
    extract_embedded_wasm_base64, tier1_assets, validate_wasm_mvp_module, Tier1Asset,
    Tier1Bundle, Tier1Manifest, WasmModuleSummary, PLAYGROUND_WASM_ABI_VERSION, TIER1_CSP,
    TIER1_MAX_BUNDLE_BYTES, WASM_TOOLCHAIN_TARGET,
};

use vuro_showcase_36_oracle::{ALL_DOMAINS, METHODOLOGY_NOTE, ORACLE_TAG, SHOWCASE_CASES};
use vuro_v14_stdlib::json::{write_json_string, JsonValue};

pub const STUDIO_TAG: &str = "vuro-vibe-adapt-studio/0.1.0";

/// Deterministic reproducibility signing seed used when callers omit a deployment seed.
pub const STUDIO_SIGNING_SEED: [u8; 32] = [
    0x76, 0x75, 0x72, 0x6f, 0x2d, 0x6d, 0x69, 0x67, 0x2d, 0x30, 0x30, 0x39, 0x2d, 0x73, 0x74, 0x75,
    0x64, 0x69, 0x6f, 0x2d, 0x63, 0x61, 0x72, 0x64, 0x2d, 0x76, 0x31, 0x00, 0x01, 0x04, 0x09, 0x2a,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShowcaseCatalogRef {
    pub oracle_tag: &'static str,
    pub case_count: usize,
    pub domain_count: usize,
    pub default_preset_id: &'static str,
    pub methodology_note: &'static str,
}

pub fn showcase_catalog_ref() -> ShowcaseCatalogRef {
    ShowcaseCatalogRef {
        oracle_tag: ORACLE_TAG,
        case_count: SHOWCASE_CASES.len(),
        domain_count: ALL_DOMAINS.len(),
        default_preset_id: SHOWCASE_CASES[0].id,
        methodology_note: METHODOLOGY_NOTE,
    }
}

pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    write_json_string(&mut out, s);
    out
}

pub fn json_string_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 { out.push(','); }
        write_json_string(&mut out, item);
    }
    out.push(']');
    out
}

pub fn format_json_f64(v: f64, field: &str) -> Result<String, String> {
    if !v.is_finite() { return Err(format!("field `{field}` must be finite")); }
    Ok(if v == 0.0 { "0".into() } else { v.to_string() })
}

pub(crate) fn json_req_str(obj: &JsonValue, k: &str) -> Result<String, String> {
    obj.get(k).and_then(JsonValue::as_str).map(ToOwned::to_owned).ok_or_else(|| format!("missing string `{k}`"))
}
pub(crate) fn json_req_f64(obj: &JsonValue, k: &str) -> Result<f64, String> {
    obj.get(k).and_then(JsonValue::as_f64).ok_or_else(|| format!("missing number `{k}`"))
}
pub(crate) fn json_req_u64(obj: &JsonValue, k: &str) -> Result<u64, String> {
    let n = obj.get(k).and_then(JsonValue::as_i64).ok_or_else(|| format!("missing integer `{k}`"))?;
    u64::try_from(n).map_err(|_| format!("negative integer `{k}`"))
}
pub(crate) fn json_req_usize(obj: &JsonValue, k: &str) -> Result<usize, String> {
    usize::try_from(json_req_u64(obj, k)?).map_err(|_| format!("out-of-range integer `{k}`"))
}
pub(crate) fn json_req_bool(obj: &JsonValue, k: &str) -> Result<bool, String> {
    obj.get(k).and_then(JsonValue::as_bool).ok_or_else(|| format!("missing bool `{k}`"))
}
