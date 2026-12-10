// SPDX-License-Identifier: Apache-2.0
//! Single-source 3-tier hybrid JS/TS partitioner (`vuro adapt`), deterministic
//! multi-target `.vuro` / ESM / 192B `VURORING` / ISO C11 N-API / `VRB2` emitter,
//! and offline zero-`postinstall` npm dependency evaporator (`vuro absorb`).
//!
//! Honest scope note: `VRB2` emission produces real SHA-384 integrity digests,
//! canonical `VEAT` effect attestations, and RFC 8032 Ed25519 signatures via
//! `vuro-pkg-vrb` (`TargetIsa::Wasm32MvpSimd`) packing emitted `.vuro` modules.
//! Downstream Wasm/AOT opcode compilation and live host-sandbox execution of
//! quarantined sloppy-mode `with` snippets occur outside this crate.

#![forbid(unsafe_code)]

pub mod absorb;
pub mod glue_emit;
pub mod partition;
pub mod webabi_index;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub use absorb::{
    absorb_dir, lookup_stdlib_replacement, write_absorb_outputs, AbsorbConfig, AbsorbOutput,
    AbsorbReport, PackageOutcome, PackageRecord, StdlibReplacement, STDLIB_REPLACEMENTS,
};
pub use glue_emit::{emit_artifacts, write_emitted_artifacts, EmittedArtifacts};
pub use partition::{
    adapt_dir, partition_dir, partition_modules, DynamicReason, ModuleImportEdge, ModuleInput,
    ParamSpec, PartitionConfig, PartitionPlan, PartitionedSymbol, ResolvedOpcodeRef, SymbolKind,
    TierCBoundaryPolicy,
};
pub use vuro_ts_frontend_v2::narrow::CompatTier;
pub use webabi_index::WebAbiIndex;

use vuro_pkg_vrb::{decode_and_verify_vrb2, ed25519_public_key, validate_package_name, TargetIsa};
use vuro_v14_core::types::escape_json;
use vuro_v14_stdlib::json::parse_json;
use vuro_vuroui_protocol::{CACHE_LINE_BYTES, HEADER_LEN};

pub const ENGINE_TAG: &str = "vuro-hybrid-partitioner/0.1.0";
pub const VURORING_HEADER_BYTES: usize = HEADER_LEN;
pub const VURORING_CACHE_LINE_BYTES: usize = CACHE_LINE_BYTES;
pub const VURORING_FRAME_DESC_BYTES: usize = 64;
pub const VURORING_MAGIC_U64: u64 = 0x5655_524F_5249_4E47; // "VURORING"
pub const VLS2_MAGIC_U32: u32 = 0x564C_5332; // "VLS2"

/// Deterministic reproducibility signing seed used only when a caller does not
/// supply a deployment Ed25519 secret seed.
pub const DEFAULT_SIGNING_SEED: [u8; 32] = [
    0x76, 0x75, 0x72, 0x6f, 0x2d, 0x6d, 0x69, 0x67,
    0x2d, 0x30, 0x30, 0x37, 0x2d, 0x61, 0x64, 0x61,
    0x70, 0x74, 0x2d, 0x76, 0x31, 0x2e, 0x34, 0x2d,
    0x73, 0x65, 0x65, 0x64, 0x00, 0x01, 0x04, 0x07,
];

const _ASSERT_RING_GEOMETRY: () = {
    assert!(VURORING_HEADER_BYTES == 192);
    assert!(VURORING_CACHE_LINE_BYTES == 64);
    assert!(VURORING_HEADER_BYTES == VURORING_CACHE_LINE_BYTES * 3);
};

pub(crate) fn sanitize_pkg_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '-' || lower == '_' {
            out.push(lower);
        } else if (lower == '/' || lower == '.' || lower == ' ') && !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '_');
    let mut candidate = if trimmed.is_empty() || !trimmed.as_bytes()[0].is_ascii_lowercase() {
        format!("pkg-{trimmed}")
    } else {
        trimmed.to_string()
    };
    if candidate.len() > 64 {
        candidate.truncate(64);
    }
    if validate_package_name(&candidate, 0).is_ok() {
        candidate
    } else {
        "pkg-adapted".to_string()
    }
}

pub(crate) fn to_vuro_ident(raw: &str) -> String {
    let mut s = vuro_web_abi_v1::emit::to_snake(raw);
    if s.is_empty() {
        s.push_str("sym");
    }
    match s.as_str() {
        "async" | "await" | "break" | "const" | "continue" | "default" | "effect" | "else"
        | "enum" | "extern" | "false" | "fn" | "for" | "if" | "impl" | "import" | "in" | "let"
        | "loop" | "match" | "module" | "move" | "mut" | "pub" | "pure" | "ref" | "return"
        | "self" | "static" | "struct" | "super" | "trait" | "true" | "type" | "use" | "where"
        | "while" => format!("{s}_fn"),
        _ => s,
    }
}

pub(crate) fn collect_source_files_sorted(root: &Path, skip_dirs: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    walk_dir(root, root, skip_dirs, &mut out)?;
    Ok(out)
}

fn walk_dir(root: &Path, cur: &Path, skip_dirs: &[&str], out: &mut BTreeMap<String, String>) -> Result<(), String> {
    let entries = fs::read_dir(cur).map_err(|e| format!("read_dir {}: {e}", cur.display()))?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry in {}: {e}", cur.display()))?;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to traverse symlink {}", path.display()));
        }
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if meta.is_dir() {
            if skip_dirs.contains(&name) || name.starts_with('.') {
                continue;
            }
            walk_dir(root, &path, skip_dirs, out)?;
        } else if meta.is_file() && is_js_ts_file(name) {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix {}: {e}", path.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            out.insert(rel, text);
        }
    }
    Ok(())
}

pub(crate) fn is_js_ts_file(name: &str) -> bool {
    matches!(
        Path::new(name).extension().and_then(|s| s.to_str()),
        Some("ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs")
    )
}

pub(crate) fn is_dts_file(path: &str) -> bool {
    path.ends_with(".d.ts") || path.ends_with(".d.mts") || path.ends_with(".d.cts")
}

pub(crate) fn json_str_list<'a, I: IntoIterator<Item = &'a str>>(items: I) -> String {
    let parts: Vec<String> = items.into_iter().map(|s| format!("\"{}\"", escape_json(s))).collect();
    format!("[{}]", parts.join(","))
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let id = CTR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).map_err(|e| format!("create temp dir {}: {e}", dir.display()))?;
        Ok(Self(dir))
    }
    fn path(&self) -> &Path { &self.0 }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

/// Receipt emitted by [`run_selftest`] and `vuro-adapt --selftest`.
#[derive(Debug, Clone)]
pub struct SelftestReceipt {
    pub webabi_domains: usize,
    pub webabi_opcodes: usize,
    pub adapt_tier_a: usize,
    pub adapt_tier_b: usize,
    pub adapt_tier_c: usize,
    pub adapt_opcodes_used: usize,
    pub adapt_vrb2_verified: bool,
    pub adapt_vrb2_sri: String,
    pub absorb_clean_eliminated: bool,
    pub absorb_evaporated: usize,
    pub absorb_stdlib_replaced: usize,
    pub absorb_postinstall_blocked: usize,
    pub absorb_cycles_detected: usize,
    pub absorb_vrb2_verified: bool,
}

impl SelftestReceipt {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"status\":\"ok\",\"engine\":\"{}\",\"webabi_domains\":{},\"webabi_opcodes\":{},\"adapt_tier_a\":{},\"adapt_tier_b\":{},\"adapt_tier_c\":{},\"adapt_opcodes_used\":{},\"adapt_vrb2_verified\":{},\"adapt_vrb2_sri\":\"{}\",\"absorb_clean_eliminated\":{},\"absorb_evaporated\":{},\"absorb_stdlib_replaced\":{},\"absorb_postinstall_blocked\":{},\"absorb_cycles_detected\":{},\"absorb_vrb2_verified\":{},\"ring_header_bytes\":{}}}",
            escape_json(ENGINE_TAG),
            self.webabi_domains, self.webabi_opcodes,
            self.adapt_tier_a, self.adapt_tier_b, self.adapt_tier_c, self.adapt_opcodes_used,
            self.adapt_vrb2_verified, escape_json(&self.adapt_vrb2_sri),
            self.absorb_clean_eliminated, self.absorb_evaporated, self.absorb_stdlib_replaced,
            self.absorb_postinstall_blocked, self.absorb_cycles_detected, self.absorb_vrb2_verified,
            VURORING_HEADER_BYTES,
        )
    }
}

/// Runs an end-to-end offline self-test exercising `vuro adapt`, `vuro absorb`,
/// hostile `postinstall` rejection, and `VRB2` Ed25519 + SRI SHA-384 verification.
pub fn run_selftest() -> Result<SelftestReceipt, String> {
    let tmp = TempDirGuard::new("vuro_adapt_selftest")?;
    let app = tmp.path().join("app");
    fs::create_dir_all(app.join("src")).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(app.join("src/env.d.ts"), "declare interface Vec2 { x: number; y: number; }\n")
        .map_err(|e| format!("write dts: {e}"))?;
    fs::write(
        app.join("src/math.ts"),
        "export function dot(a: Vec2, b: Vec2): number { return a.x * b.x + a.y * b.y; }\n\
         export function scaleBuf(xs: Float64Array, k: number): Float64Array {\n\
           const out = new Float64Array(xs.length);\n\
           for (let i = 0; i < xs.length; i++) { out[i] = xs[i] * k; }\n\
           return out;\n\
         }\n",
    ).map_err(|e| format!("write math: {e}"))?;
    fs::write(
        app.join("src/web.ts"),
        "export async function fetchDigest(url: string, data: Uint8Array): Promise<ArrayBuffer> {\n\
           const resp = await fetch(url);\n\
           const el = document.createElement(\"canvas\");\n\
           const ctx = el.getContext(\"2d\");\n\
           ctx.fillRect(0, 0, 16, 16);\n\
           return crypto.subtle.digest(\"SHA-256\", data);\n\
         }\n\
         export async function loadReport(url: string, data: Uint8Array): Promise<ArrayBuffer> {\n\
           return fetchDigest(url, data);\n\
         }\n",
    ).map_err(|e| format!("write web: {e}"))?;
    fs::write(
        app.join("src/dyn.ts"),
        "export function evalFormula(code: string): number { return eval(code); }\n\
         export function wrapProxy(target: object, handler: object): object { return new Proxy(target, handler); }\n",
    ).map_err(|e| format!("write dyn: {e}"))?;

    let adapt_out = tmp.path().join("adapt_out");
    let cfg = PartitionConfig { module_name: "selftest-app".into(), ..PartitionConfig::default() };
    let (plan, emitted) = adapt_dir(&app, &adapt_out, &cfg)?;
    let pubkey = ed25519_public_key(&cfg.signing_seed);
    let verified = decode_and_verify_vrb2(&emitted.adapted_vrb, Some(&pubkey))
        .map_err(|e| format!("adapt VRB2 verify failed: {e}"))?;
    if verified.header.target_isa != TargetIsa::Wasm32MvpSimd || verified.trailer.is_none() {
        return Err("adapt VRB2 header ISA or signature trailer mismatch".into());
    }
    parse_json(&emitted.adapt_report_json).map_err(|e| format!("adapt report JSON invalid: {e}"))?;
    if plan.tier_a_count < 2 || plan.tier_b_count < 2 || plan.tier_c_count < 2 || !plan.secure_context_required {
        return Err(format!(
            "unexpected selftest tiers: A={} B={} C={} sc={}",
            plan.tier_a_count, plan.tier_b_count, plan.tier_c_count, plan.secure_context_required
        ));
    }

    let clean_pkg = tmp.path().join("clean_pkg");
    fs::create_dir_all(clean_pkg.join("src")).map_err(|e| format!("mkdir: {e}"))?;
    fs::create_dir_all(clean_pkg.join("node_modules/@acme/clamp")).map_err(|e| format!("mkdir: {e}"))?;
    fs::create_dir_all(clean_pkg.join("node_modules/zod")).map_err(|e| format!("mkdir: {e}"))?;
    fs::create_dir_all(clean_pkg.join("node_modules/dayjs")).map_err(|e| format!("mkdir: {e}"))?;
    fs::create_dir_all(clean_pkg.join("node_modules/cyc-a")).map_err(|e| format!("mkdir: {e}"))?;
    fs::create_dir_all(clean_pkg.join("node_modules/cyc-b")).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(
        clean_pkg.join("package.json"),
        "{\"name\":\"clean-demo\",\"version\":\"1.0.0\",\"dependencies\":{\"@acme/clamp\":\"1.0.0\",\"zod\":\"3.23.0\",\"dayjs\":\"1.11.0\",\"cyc-a\":\"1.0.0\"}}\n",
    ).map_err(|e| format!("write pkg: {e}"))?;
    fs::write(clean_pkg.join("src/index.ts"), "export function add(a: number, b: number): number { return a + b; }\n")
        .map_err(|e| format!("write idx: {e}"))?;
    fs::write(clean_pkg.join("node_modules/@acme/clamp/package.json"), "{\"name\":\"@acme/clamp\",\"version\":\"1.0.0\",\"main\":\"index.js\"}\n")
        .map_err(|e| format!("write clamp pkg: {e}"))?;
    fs::write(clean_pkg.join("node_modules/@acme/clamp/index.js"), "export function clamp(v, lo, hi) { return v < lo ? lo : v > hi ? hi : v; }\n")
        .map_err(|e| format!("write clamp: {e}"))?;
    fs::write(clean_pkg.join("node_modules/zod/package.json"), "{\"name\":\"zod\",\"version\":\"3.23.0\"}\n")
        .map_err(|e| format!("write zod: {e}"))?;
    fs::write(clean_pkg.join("node_modules/dayjs/package.json"), "{\"name\":\"dayjs\",\"version\":\"1.11.0\"}\n")
        .map_err(|e| format!("write dayjs: {e}"))?;
    fs::write(clean_pkg.join("node_modules/cyc-a/package.json"), "{\"name\":\"cyc-a\",\"version\":\"1.0.0\",\"dependencies\":{\"cyc-b\":\"1.0.0\"}}\n")
        .map_err(|e| format!("write cyc-a pkg: {e}"))?;
    fs::write(clean_pkg.join("node_modules/cyc-a/index.js"), "export function incA(n) { return n + 1; }\n")
        .map_err(|e| format!("write cyc-a: {e}"))?;
    fs::write(clean_pkg.join("node_modules/cyc-b/package.json"), "{\"name\":\"cyc-b\",\"version\":\"1.0.0\",\"dependencies\":{\"cyc-a\":\"1.0.0\"}}\n")
        .map_err(|e| format!("write cyc-b pkg: {e}"))?;
    fs::write(clean_pkg.join("node_modules/cyc-b/index.js"), "export function incB(n) { return n + 2; }\n")
        .map_err(|e| format!("write cyc-b: {e}"))?;

    let absorb_clean = absorb_dir(&clean_pkg, &AbsorbConfig::default())?;
    write_absorb_outputs(&tmp.path().join("absorb_clean_out"), &absorb_clean)?;
    decode_and_verify_vrb2(&absorb_clean.vrb_bytes, Some(&pubkey))
        .map_err(|e| format!("absorb VRB2 verify failed: {e}"))?;
    parse_json(&absorb_clean.report_json).map_err(|e| format!("absorb report JSON invalid: {e}"))?;

    let hostile_pkg = tmp.path().join("hostile_pkg");
    fs::create_dir_all(hostile_pkg.join("node_modules/evil-hook")).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(hostile_pkg.join("package.json"), "{\"name\":\"hostile-demo\",\"version\":\"1.0.0\",\"dependencies\":{\"evil-hook\":\"0.0.1\"}}\n")
        .map_err(|e| format!("write hostile pkg: {e}"))?;
    fs::write(hostile_pkg.join("index.js"), "export function ok(x) { return x; }\n")
        .map_err(|e| format!("write hostile idx: {e}"))?;
    fs::write(
        hostile_pkg.join("node_modules/evil-hook/package.json"),
        "{\"name\":\"evil-hook\",\"version\":\"0.0.1\",\"scripts\":{\"postinstall\":\"echo pwned\"}}\n",
    ).map_err(|e| format!("write evil pkg: {e}"))?;
    fs::write(hostile_pkg.join("node_modules/evil-hook/index.js"), "export function x() { return 1; }\n")
        .map_err(|e| format!("write evil idx: {e}"))?;
    let absorb_hostile = absorb_dir(&hostile_pkg, &AbsorbConfig::default())?;
    if !absorb_clean.report.node_modules_eliminated || absorb_hostile.report.postinstall_blocked_packages.len() != 1 {
        return Err("absorb selftest invariant failed".into());
    }

    Ok(SelftestReceipt {
        webabi_domains: plan.webabi_domain_count,
        webabi_opcodes: plan.webabi_opcode_catalog_size,
        adapt_tier_a: plan.tier_a_count,
        adapt_tier_b: plan.tier_b_count,
        adapt_tier_c: plan.tier_c_count,
        adapt_opcodes_used: plan.webabi_opcodes_used.len(),
        adapt_vrb2_verified: true,
        adapt_vrb2_sri: emitted.vrb2_sri_sha384,
        absorb_clean_eliminated: absorb_clean.report.node_modules_eliminated,
        absorb_evaporated: absorb_clean.report.evaporated_packages.len(),
        absorb_stdlib_replaced: absorb_clean.report.stdlib_replaced_packages.len(),
        absorb_postinstall_blocked: absorb_hostile.report.postinstall_blocked_packages.len(),
        absorb_cycles_detected: absorb_clean.report.cycles_detected.len(),
        absorb_vrb2_verified: true,
    })
}
