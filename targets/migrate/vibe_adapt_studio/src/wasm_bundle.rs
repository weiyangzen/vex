// SPDX-License-Identifier: Apache-2.0
//! Tier 1 stateless in-browser adaptation playground bundle (`< 2 MiB`, zero upload,
//! locked CSP `connect-src 'none'`, validated minimal WebAssembly MVP 1.0 module).

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use vuro_open_idls::crypto::sha256;
use vuro_pkg_vrb::{base64_decode, compute_sri_sha384, hex_encode};

use crate::{json_quote, json_string_array, STUDIO_TAG};

pub const TIER1_MAX_BUNDLE_BYTES: usize = 2 * 1024 * 1024;
pub const TIER1_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'";
pub const WASM_TOOLCHAIN_TARGET: &str = "emitted_mvp_wasm_bytes_offline_no_rust_wasm32_target";
pub const PLAYGROUND_WASM_ABI_VERSION: i32 = 0x0001_0004;

const FNV1A_PRIME_I32: i32 = 0x0100_0193_u32 as i32;
const WASM_PREAMBLE: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
const INDEX_HTML: &str = include_str!("../studio/index.html");
const PLAYGROUND_CSS: &str = include_str!("../studio/playground.css");
const PLAYGROUND_MJS: &str = include_str!("../studio/playground.mjs");
const FORBIDDEN_URLS: &[&str] = &["http://", "https://", "ws://", "wss://", "//cdn."];
const FORBIDDEN_JS_NET: &[&str] = &["fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "EventSource", "importScripts"];

/// Reference Rust semantics matching Wasm export `classify_tier_flags(has_webapi, has_dynamic)`.
pub const fn classify_tier_flags_ref(has_webapi: i32, has_dynamic: i32) -> i32 {
    if has_dynamic != 0 { 2 } else if has_webapi != 0 { 1 } else { 0 }
}

/// Reference Rust semantics matching Wasm export `checksum_mix(a, b)`.
pub const fn checksum_mix_ref(a: i32, b: i32) -> i32 {
    (a ^ b).wrapping_mul(FNV1A_PRIME_I32)
}

fn push_uleb128(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 { b |= 0x80; }
        out.push(b);
        if v == 0 { break; }
    }
}

fn push_sleb128_i32(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done { break; }
    }
}

fn push_section(m: &mut Vec<u8>, id: u8, body: &[u8]) {
    m.push(id);
    push_uleb128(m, body.len() as u32);
    m.extend_from_slice(body);
}

fn push_func_body(sec: &mut Vec<u8>, instrs: &[u8]) {
    push_uleb128(sec, (instrs.len() + 2) as u32);
    sec.push(0x00); // zero local declarations
    sec.extend_from_slice(instrs);
    sec.push(0x0b); // end
}

/// Builds the deterministic WebAssembly MVP 1.0 binary `playground_core.wasm`.
pub fn build_playground_wasm() -> Vec<u8> {
    let mut m = Vec::with_capacity(128);
    m.extend_from_slice(&WASM_PREAMBLE);
    // Type section (id 1): type 0 = () -> i32, type 1 = (i32, i32) -> i32.
    push_section(&mut m, 0x01, &[2, 0x60, 0, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7f]);
    // Function section (id 3): func 0 -> type 0, func 1 -> type 1, func 2 -> type 1.
    push_section(&mut m, 0x03, &[3, 0, 1, 1]);
    // Export section (id 7).
    let mut exp = vec![3];
    for (idx, name) in [(0u32, "abi_version"), (1u32, "classify_tier_flags"), (2u32, "checksum_mix")] {
        push_uleb128(&mut exp, name.len() as u32);
        exp.extend_from_slice(name.as_bytes());
        exp.push(0x00);
        push_uleb128(&mut exp, idx);
    }
    push_section(&mut m, 0x07, &exp);
    // Code section (id 10).
    let mut code = vec![3];
    let mut f0 = vec![0x41];
    push_sleb128_i32(&mut f0, PLAYGROUND_WASM_ABI_VERSION);
    push_func_body(&mut code, &f0);
    // classify_tier_flags: select(2, select(1, 0, has_webapi), has_dynamic)
    push_func_body(&mut code, &[0x41, 2, 0x41, 1, 0x41, 0, 0x20, 0, 0x1b, 0x20, 1, 0x1b]);
    let mut f2 = vec![0x20, 0, 0x20, 1, 0x73, 0x41];
    push_sleb128_i32(&mut f2, FNV1A_PRIME_I32);
    f2.push(0x6c);
    push_func_body(&mut code, &f2);
    push_section(&mut m, 0x0a, &code);
    m
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmModuleSummary {
    pub byte_len: usize,
    pub type_count: u32,
    pub func_count: u32,
    pub code_count: u32,
    pub exports: Vec<String>,
    pub sha256_hex: String,
    pub sri_sha384: String,
}

fn read_uleb128(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let (mut acc, mut shift) = (0u32, 0u32);
    for _ in 0..5 {
        let b = *bytes.get(*pos).ok_or("truncated LEB128 integer")?;
        *pos += 1;
        if shift == 28 && (b & 0xf0) != 0 { return Err("LEB128 u32 overflow".into()); }
        acc |= u32::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 { return Ok(acc); }
        shift += 7;
    }
    Err("overlong LEB128 u32 encoding".into())
}

/// Validates a WebAssembly MVP 1.0 binary envelope, section order, bounds, and exports.
pub fn validate_wasm_mvp_module(bytes: &[u8]) -> Result<WasmModuleSummary, String> {
    if bytes.get(..8) != Some(&WASM_PREAMBLE) {
        return Err("invalid WebAssembly MVP 1.0 preamble magic/version".into());
    }
    let (mut pos, mut last_id, mut tc, mut fc, mut cc) = (8usize, 0u8, 0u32, 0u32, 0u32);
    let mut exports = Vec::new();
    while pos < bytes.len() {
        let id = bytes[pos];
        pos += 1;
        if id != 0 {
            if id <= last_id || id > 11 { return Err(format!("invalid/out-of-order section id {id}")); }
            last_id = id;
        }
        let len = read_uleb128(bytes, &mut pos)? as usize;
        let end = pos.checked_add(len).ok_or("section length overflow")?;
        let sec = bytes.get(pos..end).ok_or("truncated section payload")?;
        let mut sp = 0usize;
        match id {
            0x01 => tc = read_uleb128(sec, &mut sp)?,
            0x03 => {
                fc = read_uleb128(sec, &mut sp)?;
                for _ in 0..fc {
                    let ty = read_uleb128(sec, &mut sp)?;
                    if ty >= tc { return Err(format!("func type index {ty} out of range")); }
                }
                if sp != sec.len() { return Err("trailing bytes in function section".into()); }
            }
            0x07 => {
                for _ in 0..read_uleb128(sec, &mut sp)? {
                    let nlen = read_uleb128(sec, &mut sp)? as usize;
                    let nend = sp.checked_add(nlen).ok_or("export name overflow")?;
                    let name = std::str::from_utf8(sec.get(sp..nend).ok_or("truncated export name")?)
                        .map_err(|_| "non-UTF-8 export name")?;
                    sp = nend;
                    let kind = *sec.get(sp).ok_or("truncated export kind")?;
                    sp += 1;
                    let idx = read_uleb128(sec, &mut sp)?;
                    if kind == 0x00 && idx >= fc { return Err(format!("export `{name}` index out of range")); }
                    exports.push(name.to_string());
                }
                if sp != sec.len() { return Err("trailing bytes in export section".into()); }
            }
            0x0a => {
                cc = read_uleb128(sec, &mut sp)?;
                for _ in 0..cc {
                    let blen = read_uleb128(sec, &mut sp)? as usize;
                    let bend = sp.checked_add(blen).ok_or("code body overflow")?;
                    let body = sec.get(sp..bend).ok_or("truncated code body")?;
                    if body.last().copied() != Some(0x0b) { return Err("code body missing 0x0b end".into()); }
                    sp = bend;
                }
                if sp != sec.len() { return Err("trailing bytes in code section".into()); }
            }
            _ => {}
        }
        pos = end;
    }
    if fc != cc { return Err(format!("function/code count mismatch: {fc} != {cc}")); }
    for req in ["abi_version", "classify_tier_flags", "checksum_mix"] {
        if !exports.iter().any(|e| e == req) { return Err(format!("missing Wasm export `{req}`")); }
    }
    Ok(WasmModuleSummary {
        byte_len: bytes.len(), type_count: tc, func_count: fc, code_count: cc,
        exports, sha256_hex: hex_encode(&sha256(bytes)), sri_sha384: compute_sri_sha384(bytes),
    })
}

pub fn extract_embedded_wasm_base64(mjs_source: &str) -> Result<&str, String> {
    const MARKER: &str = "export const EMBEDDED_WASM_BASE64 = \"";
    let start = mjs_source.find(MARKER).ok_or("playground.mjs missing EMBEDDED_WASM_BASE64")? + MARKER.len();
    let end = mjs_source[start..].find('"').ok_or("unterminated EMBEDDED_WASM_BASE64")?;
    Ok(&mjs_source[start..start + end])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier1Asset {
    pub filename: String,
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
    pub sri_sha384: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier1Manifest {
    pub studio_tag: String,
    pub wasm_toolchain_target: String,
    pub csp: String,
    pub zero_code_upload: bool,
    pub total_bytes: usize,
    pub max_bytes: usize,
    pub wasm_summary: WasmModuleSummary,
    pub file_sizes: Vec<(String, usize, String)>,
}

impl Tier1Manifest {
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"schema\":\"vuro.studio.tier1_manifest.v1\",\"studio_tag\":{},\"wasm_toolchain_target\":{},\"csp\":{},\"zero_code_upload\":{},\"total_bytes\":{},\"max_bytes\":{},\"wasm\":{{\"byte_len\":{},\"type_count\":{},\"func_count\":{},\"code_count\":{},\"abi_version\":{},\"exports\":{},\"sha256\":{},\"sri_sha384\":{}}},\"files\":[",
            json_quote(&self.studio_tag), json_quote(&self.wasm_toolchain_target), json_quote(&self.csp),
            self.zero_code_upload, self.total_bytes, self.max_bytes,
            self.wasm_summary.byte_len, self.wasm_summary.type_count, self.wasm_summary.func_count,
            self.wasm_summary.code_count, PLAYGROUND_WASM_ABI_VERSION,
            json_string_array(&self.wasm_summary.exports),
            json_quote(&self.wasm_summary.sha256_hex), json_quote(&self.wasm_summary.sri_sha384),
        );
        for (i, (name, len, sri)) in self.file_sizes.iter().enumerate() {
            if i > 0 { out.push(','); }
            let _ = write!(out, "{{\"file\":{},\"bytes\":{},\"sri_sha384\":{}}}", json_quote(name), len, json_quote(sri));
        }
        out.push_str("]}");
        out
    }
}

#[derive(Debug, Clone)]
pub struct Tier1Bundle {
    pub assets: Vec<Tier1Asset>,
    pub manifest: Tier1Manifest,
    pub manifest_json: String,
}

impl Tier1Bundle {
    pub fn find(&self, filename: &str) -> Option<&Tier1Asset> {
        self.assets.iter().find(|a| a.filename == filename)
    }
}

fn verify_static_hygiene(html: &str, css: &str, mjs: &str, wasm: &[u8]) -> Result<(), String> {
    if !html.contains(&format!("content=\"{TIER1_CSP}\"")) {
        return Err("index.html missing exact locked Content-Security-Policy meta tag".into());
    }
    let hlow = html.to_ascii_lowercase();
    if hlow.contains("<style") || hlow.contains("javascript:") {
        return Err("index.html must not contain inline <style> or javascript: URIs".into());
    }
    for (lbl, txt) in [("index.html", html), ("playground.css", css), ("playground.mjs", mjs)] {
        let low = txt.to_ascii_lowercase();
        if let Some(bad) = FORBIDDEN_URLS.iter().find(|u| low.contains(**u)) {
            return Err(format!("Tier 1 asset `{lbl}` contains external URL `{bad}`"));
        }
    }
    if let Some(tok) = FORBIDDEN_JS_NET.iter().find(|t| mjs.contains(**t)) {
        return Err(format!("playground.mjs contains forbidden network primitive `{tok}`"));
    }
    let decoded = base64_decode(extract_embedded_wasm_base64(mjs)?).map_err(|e| format!("bad embedded wasm b64: {e}"))?;
    if decoded != wasm { return Err("EMBEDDED_WASM_BASE64 diverges from build_playground_wasm()".into()); }
    Ok(())
}

fn make_asset(filename: &str, content_type: &'static str, bytes: Vec<u8>) -> Tier1Asset {
    Tier1Asset {
        sha256_hex: hex_encode(&sha256(&bytes)),
        sri_sha384: compute_sri_sha384(&bytes),
        filename: filename.into(),
        content_type,
        bytes,
    }
}

/// Builds and self-verifies all Tier 1 stateless playground assets in memory.
pub fn tier1_assets() -> Result<Tier1Bundle, String> {
    let wasm = build_playground_wasm();
    let wasm_summary = validate_wasm_mvp_module(&wasm)?;
    verify_static_hygiene(INDEX_HTML, PLAYGROUND_CSS, PLAYGROUND_MJS, &wasm)?;
    let assets = vec![
        make_asset("index.html", "text/html; charset=utf-8", INDEX_HTML.as_bytes().to_vec()),
        make_asset("playground.css", "text/css; charset=utf-8", PLAYGROUND_CSS.as_bytes().to_vec()),
        make_asset("playground.mjs", "text/javascript; charset=utf-8", PLAYGROUND_MJS.as_bytes().to_vec()),
        make_asset("playground_core.wasm", "application/wasm", wasm),
    ];
    let file_sizes = assets.iter().map(|a| (a.filename.clone(), a.bytes.len(), a.sri_sha384.clone())).collect();
    let static_total: usize = assets.iter().map(|a| a.bytes.len()).sum();
    let mut manifest = Tier1Manifest {
        studio_tag: STUDIO_TAG.into(), wasm_toolchain_target: WASM_TOOLCHAIN_TARGET.into(),
        csp: TIER1_CSP.into(), zero_code_upload: true, total_bytes: static_total,
        max_bytes: TIER1_MAX_BUNDLE_BYTES, wasm_summary, file_sizes,
    };
    let mut manifest_json = manifest.to_json();
    for _ in 0..2 {
        manifest.total_bytes = static_total + manifest_json.len();
        manifest_json = manifest.to_json();
    }
    if manifest.total_bytes >= TIER1_MAX_BUNDLE_BYTES {
        return Err(format!("Tier 1 bundle exceeds 2 MiB: {}", manifest.total_bytes));
    }
    Ok(Tier1Bundle { assets, manifest, manifest_json })
}

fn write_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if path.symlink_metadata().map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(format!("refusing to overwrite symlink {}", path.display()));
    }
    fs::write(path, bytes).map_err(|e| format!("write {} failed: {e}", path.display()))
}

/// Writes the verified Tier 1 static playground bundle and `manifest.json` to `out_dir`.
pub fn emit_tier1_bundle(out_dir: &Path) -> Result<Tier1Manifest, String> {
    if out_dir.as_os_str().is_empty() { return Err("output dir must not be empty".into()); }
    let bundle = tier1_assets()?;
    fs::create_dir_all(out_dir).map_err(|e| format!("create_dir_all failed: {e}"))?;
    for a in &bundle.assets { write_no_symlink(&out_dir.join(&a.filename), &a.bytes)?; }
    write_no_symlink(&out_dir.join("manifest.json"), bundle.manifest_json.as_bytes())?;
    Ok(bundle.manifest)
}
