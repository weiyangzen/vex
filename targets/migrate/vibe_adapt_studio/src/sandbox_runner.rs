// SPDX-License-Identifier: Apache-2.0
//! Tier 2 `PLT-017` OS-sandboxed adaptation worker supervisor and loopback HTTP/1.1 service.
//! On macOS, child workers execute under live Apple Seatbelt `(deny default)` (`deny network*`,
//! `deny file-write*`, scrubbed env, `RLIMIT_CPU`/`RLIMIT_NOFILE`, parent `SIGKILL` watchdog).
//! Linux seccomp-bpf/Landlock and Windows AppContainer live inside `vuro-os-sandbox` (`PLT-017`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use vuro_hybrid_partitioner::{
    emit_artifacts, partition_modules, ModuleInput, PartitionConfig, TierCBoundaryPolicy,
    DEFAULT_SIGNING_SEED,
};
use vuro_open_idls::crypto::ed25519_public_key;
#[cfg(target_os = "macos")]
use vuro_open_idls::crypto::sha256;
#[cfg(target_os = "macos")]
use vuro_os_sandbox::compile_sbpl_profile;
use vuro_os_sandbox::{active_host_backend, run_sandboxed, SandboxCommand, SandboxExitReason, SandboxPolicy};
#[cfg(target_os = "macos")]
use vuro_pkg_vrb::hex_encode;
use vuro_pkg_vrb::{decode_and_verify_vrb2, validate_package_name, PackageManifest, PackageMeta, SemVer, TargetIsa};
use vuro_v14_stdlib::json::{parse_json, JsonValue};

use crate::card_and_pr::{
    expand_launch_uri, generate_github_pr_bundle, issue_savings_card, validate_repo_rel_path,
    validate_repo_slug, AdaptSummaryForPr, CostAssumptions, REMOTE_LAUNCH_TARGET_ISA,
};
use crate::wasm_bundle::{tier1_assets, Tier1Bundle, TIER1_CSP};
use crate::{
    format_json_f64, json_quote, json_req_bool, json_req_f64, json_req_str, json_req_u64,
    json_req_usize, json_string_array, STUDIO_TAG,
};

pub const MAX_SNIPPET_BYTES: usize = 256 * 1024;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_WORKER_STDIN_BYTES: usize = MAX_SNIPPET_BYTES * 2 + 4096;
const DUMMY_VALID_SRI: &str = "sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[derive(Debug, Clone)]
pub struct SandboxRunnerConfig { pub wall_timeout_ms: u64, pub max_cpu_seconds: u64 }
impl Default for SandboxRunnerConfig {
    fn default() -> Self { Self { wall_timeout_ms: 10_000, max_cpu_seconds: 5 } }
}

#[derive(Debug, Clone)]
pub struct WorkerAdaptInput { pub module_name: String, pub filename: String, pub source: String }
impl WorkerAdaptInput {
    pub fn validate(&self) -> Result<(), String> {
        let m = &self.module_name;
        if m.is_empty() || m.len() > 64 || m.contains("..") || !m.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            return Err(format!("invalid module_name `{m}`"));
        }
        validate_repo_rel_path(&self.filename)?;
        if ![".ts", ".tsx", ".js", ".mjs"].iter().any(|ext| self.filename.ends_with(ext)) {
            return Err(format!("filename `{}` must end in .ts/.tsx/.js/.mjs", self.filename));
        }
        if self.source.trim().is_empty() { return Err("source snippet must not be empty".into()); }
        if self.source.len() > MAX_SNIPPET_BYTES { return Err(format!("source exceeds {MAX_SNIPPET_BYTES} byte cap")); }
        if self.source.bytes().any(|b| b == 0) { return Err("source must not contain NUL bytes".into()); }
        Ok(())
    }
    pub fn to_json(&self) -> String {
        format!("{{\"filename\":{},\"module_name\":{},\"source\":{}}}", json_quote(&self.filename), json_quote(&self.module_name), json_quote(&self.source))
    }
}

#[derive(Debug, Clone)]
pub struct WorkerAdaptOutput {
    pub module_name: String, pub filename: String,
    pub tier_a_count: usize, pub tier_b_count: usize, pub tier_c_count: usize,
    pub pure_ratio_pct: f64, pub webabi_opcodes_used: usize, pub required_effects: Vec<String>,
    pub secure_context_required: bool, pub vrb2_bytes_len: usize, pub vrb2_sri_sha384: String,
    pub merkle_root_hex: String, pub signer_pubkey_hex: String, pub vrb2_verified: bool,
    pub adapt_elapsed_us: u64, pub vuro_toml: String, pub tier_a_vuro: String,
    pub tier_b_vuro: String, pub tier_c_fallback_mjs: String, pub bridge_glue_mjs: String,
}

impl WorkerAdaptOutput {
    pub fn to_json(&self) -> Result<String, String> {
        Ok(format!(
            "{{\"adapt_elapsed_us\":{},\"bridge_glue_mjs\":{},\"filename\":{},\"merkle_root_hex\":{},\"module_name\":{},\"pure_ratio_pct\":{},\"required_effects\":{},\"secure_context_required\":{},\"signer_pubkey_hex\":{},\"tier_a_count\":{},\"tier_a_vuro\":{},\"tier_b_count\":{},\"tier_b_vuro\":{},\"tier_c_count\":{},\"tier_c_fallback_mjs\":{},\"vrb2_bytes_len\":{},\"vrb2_sri_sha384\":{},\"vrb2_verified\":{},\"vuro_toml\":{},\"webabi_opcodes_used\":{}}}",
            self.adapt_elapsed_us, json_quote(&self.bridge_glue_mjs), json_quote(&self.filename),
            json_quote(&self.merkle_root_hex), json_quote(&self.module_name),
            format_json_f64(self.pure_ratio_pct, "pure_ratio_pct")?,
            json_string_array(&self.required_effects), self.secure_context_required,
            json_quote(&self.signer_pubkey_hex), self.tier_a_count, json_quote(&self.tier_a_vuro),
            self.tier_b_count, json_quote(&self.tier_b_vuro), self.tier_c_count,
            json_quote(&self.tier_c_fallback_mjs), self.vrb2_bytes_len, json_quote(&self.vrb2_sri_sha384),
            self.vrb2_verified, json_quote(&self.vuro_toml), self.webabi_opcodes_used,
        ))
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let v = parse_json(raw).map_err(|e| format!("invalid worker JSON: {e}"))?;
        let effects = v.get("required_effects").and_then(JsonValue::as_array).ok_or("missing `required_effects`")?;
        let required_effects = effects.iter().map(|i| i.as_str().map(ToOwned::to_owned).ok_or("effect must be string")).collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            module_name: json_req_str(&v, "module_name")?, filename: json_req_str(&v, "filename")?,
            tier_a_count: json_req_usize(&v, "tier_a_count")?, tier_b_count: json_req_usize(&v, "tier_b_count")?,
            tier_c_count: json_req_usize(&v, "tier_c_count")?, pure_ratio_pct: json_req_f64(&v, "pure_ratio_pct")?,
            webabi_opcodes_used: json_req_usize(&v, "webabi_opcodes_used")?, required_effects,
            secure_context_required: json_req_bool(&v, "secure_context_required")?,
            vrb2_bytes_len: json_req_usize(&v, "vrb2_bytes_len")?,
            vrb2_sri_sha384: json_req_str(&v, "vrb2_sri_sha384")?,
            merkle_root_hex: json_req_str(&v, "merkle_root_hex")?,
            signer_pubkey_hex: json_req_str(&v, "signer_pubkey_hex")?,
            vrb2_verified: json_req_bool(&v, "vrb2_verified")?,
            adapt_elapsed_us: json_req_u64(&v, "adapt_elapsed_us")?,
            vuro_toml: json_req_str(&v, "vuro_toml")?, tier_a_vuro: json_req_str(&v, "tier_a_vuro")?,
            tier_b_vuro: json_req_str(&v, "tier_b_vuro")?,
            tier_c_fallback_mjs: json_req_str(&v, "tier_c_fallback_mjs")?,
            bridge_glue_mjs: json_req_str(&v, "bridge_glue_mjs")?,
        })
    }

    pub fn to_pr_summary(&self) -> AdaptSummaryForPr {
        AdaptSummaryForPr {
            module_name: self.module_name.clone(), tier_a_count: self.tier_a_count,
            tier_b_count: self.tier_b_count, tier_c_count: self.tier_c_count,
            pure_ratio_pct: self.pure_ratio_pct, vrb2_sri_sha384: self.vrb2_sri_sha384.clone(),
            merkle_root_hex: self.merkle_root_hex.clone(), signer_pubkey_hex: self.signer_pubkey_hex.clone(),
            vuro_toml: self.vuro_toml.clone(), tier_a_vuro: self.tier_a_vuro.clone(),
            tier_b_vuro: self.tier_b_vuro.clone(), bridge_glue_mjs: self.bridge_glue_mjs.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxedAdaptResult {
    pub backend: String, pub applied_layers: Vec<String>, pub profile_sha256: Option<String>,
    pub wall_elapsed_ms: u64, pub output: WorkerAdaptOutput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxEscapeProbe { pub backend: String, pub probe: String, pub blocked: bool, pub detail: String }

fn canonical_pkg_name(raw: &str) -> String {
    let s: String = raw.chars().map(|c| {
        let l = c.to_ascii_lowercase();
        if l.is_ascii_lowercase() || l.is_ascii_digit() || l == '-' || l == '_' { l } else { '-' }
    }).collect();
    let t = s.trim_matches(|c| c == '-' || c == '_');
    let mut cand = if t.as_bytes().first().is_some_and(u8::is_ascii_lowercase) { t.to_string() } else { format!("pkg-{t}") };
    cand.truncate(64);
    if validate_package_name(&cand, 0).is_ok() { cand } else { "pkg-adapted".into() }
}

fn build_strict_policy(cfg: &SandboxRunnerConfig) -> Result<SandboxPolicy, String> {
    if !(250..=30_000).contains(&cfg.wall_timeout_ms) { return Err("wall_timeout_ms out of 250..=30_000".into()); }
    if !(1..=30).contains(&cfg.max_cpu_seconds) { return Err("max_cpu_seconds out of 1..=30".into()); }
    let mut policy = SandboxPolicy::strict_compute();
    policy.wall_timeout_ms = cfg.wall_timeout_ms;
    policy.max_cpu_seconds = cfg.max_cpu_seconds;
    policy.validate().map_err(|e| format!("invalid sandbox policy: {e}"))?;
    Ok(policy)
}

/// Child-process entrypoint (`--sandbox-adapt-worker`) reading JSON stdin and verifying `VRB2`.
pub fn run_worker_from_stdin() -> Result<String, String> {
    let mut raw = Vec::new();
    io::stdin().take((MAX_WORKER_STDIN_BYTES + 1) as u64).read_to_end(&mut raw).map_err(|e| format!("stdin read: {e}"))?;
    if raw.len() > MAX_WORKER_STDIN_BYTES { return Err("worker stdin exceeded cap".into()); }
    let text = String::from_utf8(raw).map_err(|_| "worker stdin must be UTF-8")?;
    let v = parse_json(&text).map_err(|e| format!("worker stdin JSON: {e}"))?;
    let input = WorkerAdaptInput {
        module_name: json_req_str(&v, "module_name")?,
        filename: json_req_str(&v, "filename")?,
        source: json_req_str(&v, "source")?,
    };
    input.validate()?;
    let t0 = Instant::now();
    let cfg = PartitionConfig {
        module_name: input.module_name.clone(),
        call_tier_c_policy: TierCBoundaryPolicy::BridgeMarshaled,
        signing_seed: DEFAULT_SIGNING_SEED,
    };
    let plan = partition_modules(&[ModuleInput { rel_path: input.filename.clone(), source: input.source }], &cfg)?;
    let emitted = emit_artifacts(&plan, &cfg)?;
    let verified = decode_and_verify_vrb2(&emitted.adapted_vrb, Some(&ed25519_public_key(&cfg.signing_seed)))
        .map_err(|e| format!("VRB2 verify failed: {e}"))?;
    if verified.header.target_isa != TargetIsa::Wasm32MvpSimd {
        return Err("unexpected VRB2 target_isa".into());
    }
    let manifest = PackageManifest {
        package: PackageMeta {
            name: canonical_pkg_name(&input.module_name),
            version: SemVer { major: 0, minor: 1, patch: 0, pre: None },
            edition: "v1.4".into(), license: "Apache-2.0".into(), entry: "vuro/tier_a.vuro".into(),
            effects: plan.union_pkg_effects, description: Some("Adapted bundle emitted by vuro-adapt-studio".into()),
        },
        dependencies: BTreeMap::new(),
    };
    WorkerAdaptOutput {
        module_name: input.module_name, filename: input.filename,
        tier_a_count: plan.tier_a_count, tier_b_count: plan.tier_b_count, tier_c_count: plan.tier_c_count,
        pure_ratio_pct: plan.pure_ratio_pct, webabi_opcodes_used: plan.webabi_opcodes_used.len(),
        required_effects: plan.required_effects, secure_context_required: plan.secure_context_required,
        vrb2_bytes_len: emitted.adapted_vrb.len(), vrb2_sri_sha384: emitted.vrb2_sri_sha384,
        merkle_root_hex: emitted.merkle_root_hex, signer_pubkey_hex: emitted.signer_pubkey_hex,
        vrb2_verified: true, adapt_elapsed_us: t0.elapsed().as_micros() as u64,
        vuro_toml: manifest.to_canonical_toml(), tier_a_vuro: emitted.tier_a_vuro,
        tier_b_vuro: emitted.tier_b_vuro, tier_c_fallback_mjs: emitted.tier_c_fallback_mjs,
        bridge_glue_mjs: emitted.bridge_glue_mjs,
    }.to_json()
}

pub fn run_sandboxed_adapt(worker_bin: &Path, input: &WorkerAdaptInput, cfg: &SandboxRunnerConfig) -> Result<SandboxedAdaptResult, String> {
    input.validate()?;
    let canon = fs::canonicalize(worker_bin).map_err(|e| format!("canonicalize worker: {e}"))?;
    let policy = build_strict_policy(cfg)?;
    #[cfg(target_os = "macos")]
    let profile_sha256 = Some(hex_encode(&sha256(compile_sbpl_profile(&policy, &canon).map_err(|e| e.to_string())?.as_bytes())));
    #[cfg(not(target_os = "macos"))]
    let profile_sha256 = None;
    let cmd = SandboxCommand::new(&canon).arg("--sandbox-adapt-worker").stdin(input.to_json().into_bytes());
    let rep = run_sandboxed(&policy, &cmd).map_err(|e| format!("sandbox exec: {e}"))?;
    if rep.timed_out || rep.exit_reason != SandboxExitReason::Exited(0) {
        return Err(format!("worker failed ({:?}): {}", rep.exit_reason, String::from_utf8_lossy(&rep.stderr).trim()));
    }
    let output = WorkerAdaptOutput::from_json(std::str::from_utf8(&rep.stdout).map_err(|_| "non-UTF-8 stdout")?.trim())?;
    if !output.vrb2_verified { return Err("unverified VRB2 payload".into()); }
    Ok(SandboxedAdaptResult { backend: rep.backend.as_str().into(), applied_layers: rep.applied_layers, profile_sha256, wall_elapsed_ms: rep.elapsed_ms, output })
}

pub fn run_sandbox_escape_probe(worker_bin: &Path, mode: &str, target: &str, cfg: &SandboxRunnerConfig) -> Result<SandboxEscapeProbe, String> {
    if mode != "net" && mode != "write" { return Err(format!("unsupported probe `{mode}`")); }
    let canon = fs::canonicalize(worker_bin).map_err(|e| format!("canonicalize worker: {e}"))?;
    let policy = build_strict_policy(cfg)?;
    let cmd = SandboxCommand::new(&canon).arg("--sandbox-probe-escape").arg(mode).arg(target);
    let rep = run_sandboxed(&policy, &cmd).map_err(|e| format!("probe spawn: {e}"))?;
    let stdout = String::from_utf8_lossy(&rep.stdout);
    let (blocked, detail) = if rep.exit_reason == SandboxExitReason::Exited(0) {
        let p = parse_json(stdout.trim()).map_err(|e| format!("bad probe JSON: {e}"))?;
        (p.get("blocked").and_then(JsonValue::as_bool).unwrap_or(false), p.get("detail").and_then(JsonValue::as_str).unwrap_or("denied").into())
    } else {
        (matches!(rep.exit_reason, SandboxExitReason::Signaled(_)), format!("{:?}", rep.exit_reason))
    };
    Ok(SandboxEscapeProbe { backend: rep.backend.as_str().into(), probe: mode.into(), blocked, detail })
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: String, pub allow_remote_bind: bool, pub host_launch_uri_template: Option<String>,
    pub worker_bin: PathBuf, pub signing_seed: [u8; 32], pub runner: SandboxRunnerConfig,
}

struct ServerState {
    bundle: Tier1Bundle, host_launch_uri_template: Option<String>,
    worker_bin: PathBuf, signing_seed: [u8; 32], runner: SandboxRunnerConfig,
}

pub struct StudioServer { listener: TcpListener, local_addr: SocketAddr, state: Arc<ServerState> }
pub struct StudioServerHandle { local_addr: SocketAddr, stop: Arc<AtomicBool>, join: Option<JoinHandle<()>> }

impl StudioServerHandle {
    pub fn local_addr(&self) -> SocketAddr { self.local_addr }
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(100));
        if let Some(h) = self.join.take() { let _ = h.join(); }
    }
}
impl Drop for StudioServerHandle { fn drop(&mut self) { self.shutdown(); } }

impl StudioServer {
    pub fn bind(cfg: ServerConfig) -> Result<Self, String> {
        let addr: SocketAddr = cfg.bind_addr.parse().map_err(|e| format!("invalid bind addr: {e}"))?;
        if !addr.ip().is_loopback() && !cfg.allow_remote_bind {
            return Err(format!("refusing non-loopback bind `{addr}` without --allow-remote-bind"));
        }
        expand_launch_uri(cfg.host_launch_uri_template.as_deref(), "https://artifacts.example.org/vuro/check.vrb", DUMMY_VALID_SRI, REMOTE_LAUNCH_TARGET_ISA)?;
        let bundle = tier1_assets()?;
        let worker_bin = fs::canonicalize(&cfg.worker_bin).map_err(|e| format!("invalid worker binary: {e}"))?;
        let listener = TcpListener::bind(addr).map_err(|e| format!("bind `{addr}` failed: {e}"))?;
        let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        Ok(Self { listener, local_addr, state: Arc::new(ServerState { bundle, host_launch_uri_template: cfg.host_launch_uri_template, worker_bin, signing_seed: cfg.signing_seed, runner: cfg.runner }) })
    }
    pub fn local_addr(&self) -> SocketAddr { self.local_addr }
    pub fn spawn(self) -> StudioServerHandle {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let local_addr = self.local_addr;
        StudioServerHandle { local_addr, stop, join: Some(thread::spawn(move || accept_loop(self.listener, self.state, flag))) }
    }
    pub fn serve_forever(self) { accept_loop(self.listener, self.state, Arc::new(AtomicBool::new(false))); }
}

fn accept_loop(listener: TcpListener, state: Arc<ServerState>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) if !stop.load(Ordering::SeqCst) => handle_conn(stream, &state),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn send_resp(s: &mut TcpStream, code: u16, reason: &str, ct: &str, extra: &[(&str, &str)], body: &[u8]) {
    let mut head = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n", body.len());
    for (k, v) in extra { let _ = write!(head, "{k}: {v}\r\n"); }
    head.push_str("\r\n");
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body);
    let _ = s.flush();
}

fn send_err(s: &mut TcpStream, code: u16, reason: &str, msg: &str) {
    let body = format!("{{\"ok\":false,\"error\":{}}}", json_quote(msg));
    send_resp(s, code, reason, "application/json; charset=utf-8", &[("Cache-Control", "no-store")], body.as_bytes());
}

fn handle_conn(mut stream: TcpStream, state: &ServerState) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let (mut buf, mut chunk) = (Vec::with_capacity(2048), [0u8; 2048]);
    let head_end = loop {
        if let Some(p) = find_header_end(&buf) { break p; }
        if buf.len() >= MAX_HEADER_BYTES { return send_err(&mut stream, 431, "Request Header Fields Too Large", "headers > 16 KiB"); }
        match stream.read(&mut chunk) { Ok(0) | Err(_) => return, Ok(n) => buf.extend_from_slice(&chunk[..n]) }
    };
    if head_end > MAX_HEADER_BYTES { return send_err(&mut stream, 431, "Request Header Fields Too Large", "headers > 16 KiB"); }
    let Ok(head) = std::str::from_utf8(&buf[..head_end - 4]) else { return send_err(&mut stream, 400, "Bad Request", "non-UTF-8 headers"); };
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(target), Some(ver), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return send_err(&mut stream, 400, "Bad Request", "malformed request line");
    };
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" { return send_err(&mut stream, 505, "HTTP Version Not Supported", "bad HTTP version"); }
    let (mut content_len, mut content_type) = (None::<usize>, String::new());
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { return send_err(&mut stream, 400, "Bad Request", "malformed header"); };
        let (kl, vt) = (k.trim().to_ascii_lowercase(), v.trim());
        if kl == "transfer-encoding" && !vt.eq_ignore_ascii_case("identity") {
            return send_err(&mut stream, 501, "Not Implemented", "chunked encoding rejected; use Content-Length");
        }
        if kl == "content-length" {
            let Ok(n) = vt.parse::<usize>() else { return send_err(&mut stream, 400, "Bad Request", "invalid Content-Length"); };
            if !vt.bytes().all(|b| b.is_ascii_digit()) || content_len.is_some_and(|p| p != n) {
                return send_err(&mut stream, 400, "Bad Request", "invalid/conflicting Content-Length");
            }
            content_len = Some(n);
        } else if kl == "content-type" {
            content_type = vt.to_ascii_lowercase();
        }
    }
    let path = target.split('?').next().unwrap_or(target);
    let sec_hdrs = [
        ("Content-Security-Policy", TIER1_CSP), ("Referrer-Policy", "no-referrer"),
        ("Cross-Origin-Opener-Policy", "same-origin"), ("Cache-Control", "no-store"),
    ];
    let static_name = match path {
        "/" | "/index.html" => Some("index.html"),
        "/playground.css" => Some("playground.css"),
        "/playground.mjs" => Some("playground.mjs"),
        "/playground_core.wasm" => Some("playground_core.wasm"),
        _ => None,
    };
    match (method, path, static_name) {
        ("GET", _, Some(file)) => if let Some(a) = state.bundle.find(file) { send_resp(&mut stream, 200, "OK", a.content_type, &sec_hdrs, &a.bytes); },
        ("GET", "/manifest.json", _) => send_resp(&mut stream, 200, "OK", "application/json; charset=utf-8", &sec_hdrs, state.bundle.manifest_json.as_bytes()),
        ("GET", "/healthz", _) => send_resp(&mut stream, 200, "OK", "application/json; charset=utf-8", &[("Cache-Control", "no-store")], format!("{{\"ok\":true,\"studio_tag\":{},\"backend\":{}}}", json_quote(STUDIO_TAG), json_quote(active_host_backend().as_str())).as_bytes()),
        ("POST", "/api/adapt", _) => {
            let (len, already) = (content_len.unwrap_or(0), &buf[head_end..]);
            if len > MAX_SNIPPET_BYTES || already.len() > MAX_SNIPPET_BYTES {
                return send_err(&mut stream, 413, "Payload Too Large", "request body exceeds 256 KiB limit");
            }
            let mut body = Vec::with_capacity(len);
            body.extend_from_slice(&already[..already.len().min(len)]);
            if body.len() < len {
                let mut rest = vec![0u8; len - body.len()];
                if stream.read_exact(&mut rest).is_err() { return send_err(&mut stream, 400, "Bad Request", "truncated body"); }
                body.extend_from_slice(&rest);
            }
            handle_adapt_post(&mut stream, state, &content_type, &body);
        }
        (_, "/manifest.json" | "/healthz" | "/api/adapt", _) | (_, _, Some(_)) => send_err(&mut stream, 405, "Method Not Allowed", "method not permitted"),
        _ => send_err(&mut stream, 404, "Not Found", "unknown route"),
    }
}

struct ApiReq { input: WorkerAdaptInput, https_url: Option<String>, repo_slug: String, speedup_ratio: f64, basis: String, assumptions: CostAssumptions }

fn parse_api_req(ct: &str, text: &str) -> Result<ApiReq, String> {
    if !ct.starts_with("application/json") {
        return Ok(ApiReq {
            input: WorkerAdaptInput { module_name: "studio-snippet".into(), filename: "entry.ts".into(), source: text.into() },
            https_url: None, repo_slug: "example-org/adapted-app".into(), speedup_ratio: 1.0,
            basis: "baseline_unmeasured_1x_supply_showcase_ratio".into(), assumptions: CostAssumptions::default(),
        });
    }
    let v = parse_json(text).map_err(|e| format!("invalid JSON body: {e}"))?;
    let opt_s = |k| v.get(k).map(|x| x.as_str().map(ToOwned::to_owned).ok_or_else(|| format!("`{k}` must be string"))).transpose();
    let opt_f = |k| v.get(k).map(|x| x.as_f64().ok_or_else(|| format!("`{k}` must be numeric"))).transpose();
    let repo_slug = opt_s("repo_slug")?.unwrap_or_else(|| "example-org/adapted-app".into());
    validate_repo_slug(&repo_slug)?;
    let (mut assumptions, mut custom) = (CostAssumptions::default(), false);
    if v.get("monthly_invocations").is_some() { assumptions.monthly_invocations = json_req_u64(&v, "monthly_invocations")?; custom = true; }
    if let Some(x) = opt_f("avg_duration_ms")? { assumptions.avg_duration_ms = x; custom = true; }
    if let Some(x) = opt_f("memory_gb")? { assumptions.memory_gb = x; custom = true; }
    if let Some(x) = opt_f("price_per_gb_sec_usd")? { assumptions.price_per_gb_sec_usd = x; custom = true; }
    if custom { assumptions.source_note = "caller_supplied_cost_assumptions".into(); }
    assumptions.validate()?;
    let (speedup_ratio, basis) = match opt_f("speedup_ratio")? {
        Some(r) => (r, "caller_supplied_speedup_ratio".into()),
        None => (1.0, "baseline_unmeasured_1x_supply_showcase_ratio".into()),
    };
    Ok(ApiReq {
        input: WorkerAdaptInput {
            module_name: opt_s("module_name")?.unwrap_or_else(|| "studio-snippet".into()),
            filename: opt_s("filename")?.unwrap_or_else(|| "entry.ts".into()),
            source: json_req_str(&v, "source")?,
        },
        https_url: opt_s("https_url")?, repo_slug, speedup_ratio, basis, assumptions,
    })
}

fn handle_adapt_post(s: &mut TcpStream, st: &ServerState, ct: &str, body: &[u8]) {
    let Ok(text) = std::str::from_utf8(body) else { return send_err(s, 400, "Bad Request", "body must be valid UTF-8"); };
    let req = match parse_api_req(ct, text) { Ok(r) => r, Err(e) => return send_err(s, 400, "Bad Request", &e) };
    if let Err(e) = req.input.validate() { return send_err(s, 400, "Bad Request", &e); }
    let res = match run_sandboxed_adapt(&st.worker_bin, &req.input, &st.runner) { Ok(r) => r, Err(e) => return send_err(s, 422, "Unprocessable Entity", &e) };
    let out = &res.output;
    let url = req.https_url.unwrap_or_else(|| format!("https://artifacts.example.org/vuro/{}.vrb", &out.merkle_root_hex[..out.merkle_root_hex.len().min(12)]));
    let uri = match expand_launch_uri(st.host_launch_uri_template.as_deref(), &url, &out.vrb2_sri_sha384, REMOTE_LAUNCH_TARGET_ISA) {
        Ok(u) => u, Err(e) => return send_err(s, 400, "Bad Request", &e),
    };
    let card = match issue_savings_card(&out.module_name, &out.vrb2_sri_sha384, (out.tier_a_count, out.tier_b_count, out.tier_c_count), req.speedup_ratio, &req.basis, req.assumptions, &uri, &st.signing_seed) {
        Ok(c) => c, Err(e) => return send_err(s, 400, "Bad Request", &e),
    };
    let pr = match generate_github_pr_bundle(&req.repo_slug, &out.to_pr_summary(), &card) {
        Ok(p) => p, Err(e) => return send_err(s, 500, "Internal Server Error", &e),
    };
    let (Ok(card_json), Ok(pure_s)) = (card.to_json(), format_json_f64(out.pure_ratio_pct, "pure_ratio_pct")) else {
        return send_err(s, 500, "Internal Server Error", "serialization error");
    };
    let prof = res.profile_sha256.as_deref().map_or_else(|| "null".into(), json_quote);
    let payload = format!(
        "{{\"ok\":true,\"studio_tag\":{},\"sandbox\":{{\"backend\":{},\"applied_layers\":{},\"profile_sha256\":{},\"wall_elapsed_ms\":{},\"env_stripped\":true,\"network_denied\":true,\"fs_write_denied\":true}},\"adapt\":{{\"module_name\":{},\"filename\":{},\"tier_a_count\":{},\"tier_b_count\":{},\"tier_c_count\":{},\"pure_ratio_pct\":{},\"webabi_opcodes_used\":{},\"required_effects\":{},\"secure_context_required\":{},\"vrb2_bytes_len\":{},\"vrb2_sri_sha384\":{},\"merkle_root_hex\":{},\"signer_pubkey_hex\":{},\"vrb2_verified\":{},\"adapt_elapsed_us\":{}}},\"host_launch_uri\":{},\"savings_card\":{},\"github_pr\":{}}}",
        json_quote(STUDIO_TAG), json_quote(&res.backend), json_string_array(&res.applied_layers), prof,
        res.wall_elapsed_ms, json_quote(&out.module_name), json_quote(&out.filename),
        out.tier_a_count, out.tier_b_count, out.tier_c_count, pure_s, out.webabi_opcodes_used,
        json_string_array(&out.required_effects), out.secure_context_required, out.vrb2_bytes_len,
        json_quote(&out.vrb2_sri_sha384), json_quote(&out.merkle_root_hex), json_quote(&out.signer_pubkey_hex),
        out.vrb2_verified, out.adapt_elapsed_us, json_quote(&uri), card_json, pr.to_json(),
    );
    send_resp(s, 200, "OK", "application/json; charset=utf-8", &[("Cache-Control", "no-store")], payload.as_bytes());
}

#[derive(Debug, Clone)]
pub struct HttpResponse { pub status: u16, pub headers: BTreeMap<String, String>, pub body: Vec<u8> }

pub fn http_roundtrip(addr: SocketAddr, raw_request: &[u8]) -> Result<HttpResponse, String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| format!("connect: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = s.write_all(raw_request);
    let _ = s.flush();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).map_err(|e| format!("read: {e}"))?;
    let end = find_header_end(&resp).ok_or("response missing CRLFCRLF")?;
    let head = std::str::from_utf8(&resp[..end - 4]).map_err(|_| "non-UTF-8 response headers")?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().and_then(|l| l.split_whitespace().nth(1)).ok_or("missing status")?.parse().map_err(|_| "bad status")?;
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') { headers.insert(k.trim().to_ascii_lowercase(), v.trim().into()); }
    }
    Ok(HttpResponse { status, headers, body: resp[end..].to_vec() })
}
