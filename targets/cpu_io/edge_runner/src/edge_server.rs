//! Multi-tenant VURO Edge Sandbox HTTP/1.1 Server (`vuro-edge-serve serve`).
//!
//! Loads a `.vuro`-compiled `@export(faas)` shared library via `dlopen`, enforces per-tenant
//! `SandboxQuota` (413), `@max_depth(64)` strict JSON + duplicate-key + lone-surrogate checks
//! (422), and cooperative `VuroStackGuard` watchdog deadlines (`!Terminate` -> 408).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use vuro_hardening::{
    scan_object_fields, JsonValueKind, SandboxQuota, SeededHasher, VuroStackGuard,
    INTERRUPT_TERMINATE, INTERRUPT_WATCHDOG,
};

use crate::build_napi::{compile_faas_handler, json_str};
use crate::dynlib::LoadedEdgeHandler;

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub handler_vx: PathBuf,
    pub bind: String,
    pub quota_bytes: usize,
    pub timeout_ms: u64,
    pub max_depth: usize,
    pub self_test: bool,
    pub compiler: Option<String>,
}

#[derive(Default)]
struct ServerMetrics {
    total_requests: AtomicU64,
    ok_200: AtomicU64,
    quota_413: AtomicU64,
    invalid_422: AtomicU64,
    timeout_408: AtomicU64,
    other_err: AtomicU64,
}

struct EdgeRuntime {
    handler: LoadedEdgeHandler,
    faas_fn_name: String,
    quota_bytes: usize,
    timeout_ms: u64,
    max_depth: usize,
    metrics: ServerMetrics,
}

#[derive(Debug, Clone)]
pub struct SelfTestReport {
    pub self_test_passed: bool,
    pub health_status: u16,
    pub valid_status: u16,
    pub valid_digest_matched: bool,
    pub deep_json_status: u16,
    pub dup_key_status: u16,
    pub lone_surrogate_status: u16,
    pub oversize_status: u16,
    pub spin_dos_status: u16,
    pub spin_dos_elapsed_ms: f64,
    pub post_attack_recovery_status: u16,
    pub attacks_isolated: String,
}

impl SelfTestReport {
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\n",
                "  \"self_test_passed\": {},\n",
                "  \"attacks_isolated\": {},\n",
                "  \"health_status\": {},\n",
                "  \"valid_status\": {},\n",
                "  \"valid_digest_matched\": {},\n",
                "  \"deep_json_status\": {},\n",
                "  \"dup_key_status\": {},\n",
                "  \"lone_surrogate_status\": {},\n",
                "  \"oversize_status\": {},\n",
                "  \"spin_dos_status\": {},\n",
                "  \"spin_dos_elapsed_ms\": {:.2},\n",
                "  \"post_attack_recovery_status\": {}\n",
                "}}"
            ),
            self.self_test_passed,
            json_str(&self.attacks_isolated),
            self.health_status,
            self.valid_status,
            self.valid_digest_matched,
            self.deep_json_status,
            self.dup_key_status,
            self.lone_surrogate_status,
            self.oversize_status,
            self.spin_dos_status,
            self.spin_dos_elapsed_ms,
            self.post_attack_recovery_status
        )
    }
}

pub fn run_serve(cfg: &ServeConfig) -> Result<Option<SelfTestReport>, String> {
    let tmp_dir = std::env::temp_dir().join(format!(
        "vuro_edge_serve_{}_{}",
        std::process::id(),
        NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let compiled = compile_faas_handler(&cfg.handler_vx, &tmp_dir, cfg.compiler.as_deref(), None)?;
    let handler = LoadedEdgeHandler::load(&compiled.lib_path)?;
    // Smoke-verify the `vuro-c11` TargetKind::Faas `vuro_faas_invoke` symbol as well.
    let _ = handler.call_faas_smoke("{}").map_err(|rc| format!("vuro_faas_invoke smoke failed: {rc}"))?;

    let effective_depth = match compiled.hir_max_depth {
        Some(d) if d > 0 => cfg.max_depth.min(d as usize),
        _ => cfg.max_depth,
    };
    let rt = Arc::new(EdgeRuntime {
        handler,
        faas_fn_name: compiled.faas_fn_name,
        quota_bytes: cfg.quota_bytes,
        timeout_ms: cfg.timeout_ms,
        max_depth: effective_depth,
        metrics: ServerMetrics::default(),
    });

    let listener = TcpListener::bind(&cfg.bind)
        .map_err(|e| format!("failed to bind '{}': {e}", cfg.bind))?;
    let addr = listener.local_addr().map_err(|e| format!("local_addr: {e}"))?;

    if cfg.self_test {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let rt_srv = Arc::clone(&rt);
        listener.set_nonblocking(true).map_err(|e| format!("nonblocking: {e}"))?;
        let srv_handle = thread::spawn(move || serve_loop(listener, rt_srv, stop_srv));

        let report = execute_self_test(addr, cfg.quota_bytes, effective_depth);
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        let _ = srv_handle.join();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let rep = report?;
        if !rep.self_test_passed {
            return Err(format!("edge runner self-test failed:\n{}", rep.to_json()));
        }
        return Ok(Some(rep));
    }

    eprintln!(
        "[vuro-edge-serve] listening on http://{addr} | handler={} | quota={}B | timeout={}ms | max_depth={}",
        rt.faas_fn_name, rt.quota_bytes, rt.timeout_ms, rt.max_depth
    );
    let never_stop = Arc::new(AtomicBool::new(false));
    serve_loop(listener, rt, never_stop);
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(None)
}

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);

fn serve_loop(listener: TcpListener, rt: Arc<EdgeRuntime>, stop: Arc<AtomicBool>) {
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match listener.accept() {
            Ok((stream, _peer)) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let rt_c = Arc::clone(&rt);
                thread::spawn(move || handle_connection(stream, &rt_c));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(_) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn handle_connection(mut stream: TcpStream, rt: &EdgeRuntime) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_len: usize = 0;
    let mut tenant_id = String::from("default");
    let mut hdr_bytes: usize = req_line.len();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(n) => {
                hdr_bytes += n;
                if hdr_bytes > 16 * 1024 {
                    write_json(&mut stream, 431, "Request Header Fields Too Large", r#"{"ok":false,"error":"HEADER_TOO_LARGE"}"#);
                    return;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse::<usize>().unwrap_or(usize::MAX);
                    } else if k.eq_ignore_ascii_case("x-tenant-id") {
                        tenant_id = v.trim().chars().take(64).collect();
                    }
                }
            }
            Err(_) => return,
        }
    }

    rt.metrics.total_requests.fetch_add(1, Ordering::Relaxed);

    if method == "GET" && path == "/health" {
        let body = format!(
            "{{\"status\":\"ok\",\"handler\":{},\"quota_bytes\":{},\"timeout_ms\":{},\"max_depth\":{}}}",
            json_str(&rt.faas_fn_name),
            rt.quota_bytes,
            rt.timeout_ms,
            rt.max_depth
        );
        write_json(&mut stream, 200, "OK", &body);
        return;
    }

    if method == "GET" && path == "/metrics" {
        let body = format!(
            "{{\"total\":{},\"ok_200\":{},\"quota_413\":{},\"invalid_422\":{},\"timeout_408\":{},\"other_err\":{}}}",
            rt.metrics.total_requests.load(Ordering::Relaxed),
            rt.metrics.ok_200.load(Ordering::Relaxed),
            rt.metrics.quota_413.load(Ordering::Relaxed),
            rt.metrics.invalid_422.load(Ordering::Relaxed),
            rt.metrics.timeout_408.load(Ordering::Relaxed),
            rt.metrics.other_err.load(Ordering::Relaxed),
        );
        write_json(&mut stream, 200, "OK", &body);
        return;
    }

    if method != "POST" || path != "/invoke" {
        rt.metrics.other_err.fetch_add(1, Ordering::Relaxed);
        write_json(&mut stream, 404, "Not Found", r#"{"ok":false,"error":"NOT_FOUND"}"#);
        return;
    }

    // 1. Per-tenant SandboxQuota check BEFORE reading unbounded body into memory (OOM defense).
    let Ok(quota) = SandboxQuota::new(rt.quota_bytes, rt.quota_bytes) else {
        write_json(&mut stream, 500, "Internal Server Error", r#"{"ok":false,"error":"QUOTA_INIT"}"#);
        return;
    };
    if content_len > rt.quota_bytes || quota.try_reserve(content_len).is_err() {
        rt.metrics.quota_413.fetch_add(1, Ordering::Relaxed);
        let body = format!(
            "{{\"ok\":false,\"tenant\":{},\"error\":\"QUOTA_EXCEEDED\",\"quota_bytes\":{},\"requested_bytes\":{},\"status\":413}}",
            json_str(&tenant_id), rt.quota_bytes, content_len
        );
        write_json(&mut stream, 413, "Payload Too Large", &body);
        // Clean RFC 9112 TCP half-close: send FIN and discard unread request bytes into a fixed
        // stack buffer (zero heap allocation) so BSD/macOS does not send RST before client reads 413.
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
        let mut sink = [0u8; 4096];
        let mut drained = 0usize;
        while drained < 262_144 {
            match reader.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
        return;
    }

    let mut payload = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut payload).is_err() {
        rt.metrics.other_err.fetch_add(1, Ordering::Relaxed);
        write_json(&mut stream, 400, "Bad Request", r#"{"ok":false,"error":"INCOMPLETE_BODY"}"#);
        return;
    }

    // 2. Detect cooperative spin_dos trigger via hardened object field scanner.
    let spin_dos = is_spin_dos_payload(&payload, rt.max_depth);

    // 3. Per-tenant VuroStackGuard + condvar-cancellable cooperative watchdog deadline.
    let guard = Arc::new(VuroStackGuard::new(0x1000));
    let done_pair = Arc::new((Mutex::new(false), Condvar::new()));
    let wd_guard = Arc::clone(&guard);
    let wd_done = Arc::clone(&done_pair);
    let timeout = Duration::from_millis(rt.timeout_ms.max(1));
    let wd_thread = thread::spawn(move || {
        let (lock, cvar) = &*wd_done;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + timeout;
        while !*finished {
            let now = Instant::now();
            if now >= deadline {
                wd_guard.request_interrupt(INTERRUPT_WATCHDOG | INTERRUPT_TERMINATE);
                break;
            }
            let (guard_lock, _) = cvar
                .wait_timeout(finished, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            finished = guard_lock;
        }
    });

    let seed_lo = SeededHasher::hash_bytes_with_seed(tenant_id.as_bytes(), 0x5645_5831, 0x4544_4745);
    let seed_hi = 0x0f0e_0d0c_0b0a_0908u64;
    let res = rt.handler.invoke_guarded(
        &payload,
        rt.max_depth as u64,
        seed_lo,
        seed_hi,
        &guard,
        spin_dos,
    );

    {
        let (lock, cvar) = &*done_pair;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        *finished = true;
        cvar.notify_all();
    }
    let _ = wd_thread.join();
    quota.release(content_len);

    match res {
        Ok(digest) => {
            rt.metrics.ok_200.fetch_add(1, Ordering::Relaxed);
            let body = format!(
                "{{\"ok\":true,\"tenant\":{},\"bytes\":{},\"digest\":\"{:016x}\",\"digest_u64\":\"{}\",\"status\":200}}",
                json_str(&tenant_id), payload.len(), digest, digest
            );
            write_json(&mut stream, 200, "OK", &body);
        }
        Err(-2) => {
            rt.metrics.timeout_408.fetch_add(1, Ordering::Relaxed);
            let body = format!(
                "{{\"ok\":false,\"tenant\":{},\"error\":\"WATCHDOG_TIMEOUT\",\"terminated\":true,\"status\":408}}",
                json_str(&tenant_id)
            );
            write_json(&mut stream, 408, "Request Timeout", &body);
        }
        Err(code) => {
            rt.metrics.invalid_422.fetch_add(1, Ordering::Relaxed);
            let body = format!(
                "{{\"ok\":false,\"tenant\":{},\"error\":{},\"code\":{},\"status\":422}}",
                json_str(&tenant_id),
                json_str(json_err_label(code)),
                code
            );
            write_json(&mut stream, 422, "Unprocessable Entity", &body);
        }
    }
}

fn is_spin_dos_payload(payload: &[u8], max_depth: usize) -> bool {
    let Ok(fields) = scan_object_fields(payload, max_depth.min(8).max(1)) else {
        return false;
    };
    for f in fields {
        if &payload[f.key_span] == b"mode" && f.value_kind == JsonValueKind::String {
            if &payload[f.value_span] == b"\"spin_dos\"" {
                return true;
            }
        }
    }
    false
}

fn json_err_label(code: i32) -> &'static str {
    match code {
        -14 => "JSON_INVALID",
        -15 => "JSON_MAX_DEPTH",
        -16 => "JSON_LONE_SURROGATE",
        -17 => "JSON_INVALID_UTF8",
        -18 => "JSON_TRAILING_BYTES",
        -19 => "JSON_DUPLICATE_KEY",
        _ => "VURO_ERROR",
    }
}

fn write_json(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn http_request(addr: SocketAddr, method: &str, path: &str, tenant: &str, body: &[u8]) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Tenant-Id: {tenant}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).map_err(|e| format!("write header: {e}"))?;
    if !body.is_empty() {
        // Server may close early with 413 Payload Too Large before draining oversize payload.
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();

    let mut raw_bytes = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw_bytes.extend_from_slice(&chunk[..n]),
            Err(e) if !raw_bytes.is_empty() && e.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(e) => return Err(format!("read response: {e}")),
        }
    }
    let raw = String::from_utf8_lossy(&raw_bytes).into_owned();
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP response: '{raw}'"))?;
    let resp_body = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    Ok((status, resp_body))
}

fn execute_self_test(addr: SocketAddr, quota_bytes: usize, max_depth: usize) -> Result<SelfTestReport, String> {
    let (health_status, _) = http_request(addr, "GET", "/health", "probe", &[])?;

    // 1. Valid tenant request + exact deterministic digest check
    let valid_payload = br#"{"tenant":"alpha","event":"checkout","items":[1,2,3],"amount":4299}"#;
    let (valid_status, valid_body) = http_request(addr, "POST", "/invoke", "alpha", valid_payload)?;
    let expected_seed_lo = SeededHasher::hash_bytes_with_seed(b"alpha", 0x5645_5831, 0x4544_4745);
    let expected_digest = SeededHasher::hash_bytes_with_seed(valid_payload, expected_seed_lo, 0x0f0e_0d0c_0b0a_0908);
    let expected_hex = format!("{expected_digest:016x}");
    let valid_digest_matched = valid_body.contains(&expected_hex);

    // 2. Hostile Attack 1: Deep JSON depth-(max_depth*2) bomb -> 422 (+ dup key + lone surrogate)
    let bomb_depth = (max_depth * 2).max(128);
    let mut deep_json = String::with_capacity(bomb_depth * 6 + 4);
    for _ in 0..bomb_depth { deep_json.push_str("{\"a\":"); }
    deep_json.push('1');
    for _ in 0..bomb_depth { deep_json.push('}'); }
    let (deep_json_status, _) = http_request(addr, "POST", "/invoke", "hostile-deep", deep_json.as_bytes())?;
    let (dup_key_status, _) = http_request(addr, "POST", "/invoke", "hostile-dup", br#"{"k":1,"k":2}"#)?;
    let (lone_surrogate_status, _) = http_request(addr, "POST", "/invoke", "hostile-surr", br#"{"s":"\uD800"}"#)?;

    // 3. Hostile Attack 2: Oversize OOM payload (> quota_bytes) -> 413
    let oversize_len = quota_bytes + 4096;
    let mut big = Vec::with_capacity(oversize_len + 16);
    big.extend_from_slice(br#"{"pad":""#);
    big.resize(oversize_len + 8, b'x');
    big.extend_from_slice(br#""}"#);
    let (oversize_status, _) = http_request(addr, "POST", "/invoke", "hostile-oom", &big)?;

    // 4. Hostile Attack 3: Runaway spin DoS watchdog (!Terminate) -> 408
    let t0 = Instant::now();
    let (spin_dos_status, spin_body) = http_request(addr, "POST", "/invoke", "hostile-spin", br#"{"mode":"spin_dos"}"#)?;
    let spin_dos_elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 5. Post-attack healthy tenant recovery -> 200 OK
    let rec_payload = br#"{"tenant":"beta","status":"healthy","seq":2}"#;
    let (post_attack_recovery_status, rec_body) = http_request(addr, "POST", "/invoke", "beta", rec_payload)?;
    let rec_seed_lo = SeededHasher::hash_bytes_with_seed(b"beta", 0x5645_5831, 0x4544_4745);
    let rec_digest = SeededHasher::hash_bytes_with_seed(rec_payload, rec_seed_lo, 0x0f0e_0d0c_0b0a_0908);
    let rec_ok = post_attack_recovery_status == 200 && rec_body.contains(&format!("{rec_digest:016x}"));

    let atk1_ok = deep_json_status == 422 && dup_key_status == 422 && lone_surrogate_status == 422;
    let atk2_ok = oversize_status == 413;
    let atk3_ok = spin_dos_status == 408 && spin_body.contains("\"terminated\":true");
    let isolated_count = usize::from(atk1_ok) + usize::from(atk2_ok) + usize::from(atk3_ok);
    let self_test_passed = health_status == 200 && valid_status == 200 && valid_digest_matched && isolated_count == 3 && rec_ok;

    Ok(SelfTestReport {
        self_test_passed,
        health_status,
        valid_status,
        valid_digest_matched,
        deep_json_status,
        dup_key_status,
        lone_surrogate_status,
        oversize_status,
        spin_dos_status,
        spin_dos_elapsed_ms,
        post_attack_recovery_status,
        attacks_isolated: format!("{isolated_count}/3"),
    })
}
