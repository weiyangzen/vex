// SPDX-License-Identifier: Apache-2.0
//! CLI entrypoint for `vuro-adapt-studio` (`MIG-009`).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vuro_open_idls::crypto::ed25519_public_key;
use vuro_v14_stdlib::json::{parse_json, JsonValue};
use vuro_vibe_adapt_studio::{
    build_playground_wasm, emit_tier1_bundle, expand_launch_uri, http_roundtrip, json_quote,
    run_sandbox_escape_probe, run_worker_from_stdin, verify_savings_card, SandboxRunnerConfig,
    ServerConfig, SpeedupSavingsCard, StudioServer, MAX_SNIPPET_BYTES, REMOTE_LAUNCH_TARGET_ISA,
    STUDIO_SIGNING_SEED, STUDIO_TAG, TIER1_CSP, TIER1_MAX_BUNDLE_BYTES, WASM_TOOLCHAIN_TARGET,
};

const USAGE: &str = "Usage: vuro-adapt-studio --sandbox-adapt-worker | --emit-tier1 <dir> | --serve [--bind 127.0.0.1:0] [--allow-remote-bind] [--uri-template <tpl>] | --selftest";

fn run_probe_child(mode: &str, target: &str) -> ExitCode {
    let (blocked, detail) = match mode {
        "net" => match target.parse::<u16>() {
            Ok(port) => match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_millis(500)) {
                Ok(_) => (false, "unexpected loopback connect".into()),
                Err(e) => (true, format!("{:?}: {e}", e.kind())),
            },
            Err(_) => return ExitCode::from(2),
        },
        "write" => match fs::write(target, b"vuro-sandbox-escape-probe") {
            Ok(_) => { let _ = fs::remove_file(target); (false, "unexpected file write".into()) }
            Err(e) => (true, format!("{:?}: {e}", e.kind())),
        },
        _ => return ExitCode::from(2),
    };
    println!("{{\"probe\":{},\"blocked\":{},\"detail\":{}}}", json_quote(mode), blocked, json_quote(&detail));
    if blocked { ExitCode::SUCCESS } else { ExitCode::from(9) }
}

fn run_serve(args: &[String]) -> Result<(), String> {
    let (mut bind_addr, mut allow_remote_bind, mut tpl, mut i) = ("127.0.0.1:0".into(), false, None, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => { i += 1; bind_addr = args.get(i).ok_or("--bind requires addr")?.clone(); }
            "--allow-remote-bind" => allow_remote_bind = true,
            "--uri-template" => { i += 1; tpl = Some(args.get(i).ok_or("--uri-template requires value")?.clone()); }
            other => return Err(format!("unknown flag `{other}`")),
        }
        i += 1;
    }
    let srv = StudioServer::bind(ServerConfig {
        bind_addr, allow_remote_bind, host_launch_uri_template: tpl,
        worker_bin: env::current_exe().map_err(|e| e.to_string())?,
        signing_seed: STUDIO_SIGNING_SEED, runner: SandboxRunnerConfig::default(),
    })?;
    println!("{{\"ok\":true,\"studio_tag\":{},\"listening\":{}}}", json_quote(STUDIO_TAG), json_quote(&srv.local_addr().to_string()));
    srv.serve_forever();
    Ok(())
}

fn run_selftest() -> Result<String, String> {
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let mut handle = StudioServer::bind(ServerConfig {
        bind_addr: "127.0.0.1:0".into(), allow_remote_bind: false, host_launch_uri_template: None,
        worker_bin: exe.clone(), signing_seed: STUDIO_SIGNING_SEED, runner: SandboxRunnerConfig::default(),
    })?.spawn();
    let addr = handle.local_addr();

    let root = http_roundtrip(addr, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
    if root.status != 200 || root.headers.get("content-security-policy").map(String::as_str) != Some(TIER1_CSP) {
        return Err("GET / failed CSP/status check".into());
    }
    let wasm = build_playground_wasm();
    if http_roundtrip(addr, b"GET /playground_core.wasm HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?.body != wasm {
        return Err("GET /playground_core.wasm byte mismatch".into());
    }
    let ts = "export function addScaled(a: number, b: number): number { return a + b * 3; }\nexport function runDyn(code: string): unknown { return eval(code); }\n";
    let body = format!("{{\"module_name\":\"selftest-demo\",\"filename\":\"entry.ts\",\"repo_slug\":\"vuro-demo/sample-app\",\"speedup_ratio\":4.0,\"monthly_invocations\":10000000,\"avg_duration_ms\":100,\"memory_gb\":0.5,\"price_per_gb_sec_usd\":0.00002,\"source\":{}}}", json_quote(ts));
    let req = format!("POST /api/adapt HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let post = http_roundtrip(addr, req.as_bytes())?;
    if post.status != 200 { return Err(format!("POST /api/adapt HTTP {}", post.status)); }
    let doc = parse_json(std::str::from_utf8(&post.body).map_err(|_| "bad UTF-8")?).map_err(|e| e.to_string())?;
    let sri = doc.pointer("/adapt/vrb2_sri_sha384").and_then(JsonValue::as_str).ok_or("missing sri")?.to_string();
    let backend = doc.pointer("/sandbox/backend").and_then(JsonValue::as_str).unwrap_or("unknown");
    if !doc.get("host_launch_uri").and_then(JsonValue::as_str).is_some_and(|u| u.starts_with("web+vrb://")) {
        return Err("default URI missing web+vrb://".into());
    }
    let mut card = SpeedupSavingsCard::from_json_value(doc.get("savings_card").ok_or("missing card")?)?;
    let pk = ed25519_public_key(&STUDIO_SIGNING_SEED);
    verify_savings_card(&card, Some(&pk))?;
    card.estimated_monthly_savings_usd = f64::from_bits(card.estimated_monthly_savings_usd.to_bits() ^ 1);
    if verify_savings_card(&card, Some(&pk)).is_ok() { return Err("1-bit card tamper not rejected".into()); }

    let diff = doc.pointer("/github_pr/unified_diff").and_then(JsonValue::as_str).ok_or("missing diff")?;
    let branch = doc.pointer("/github_pr/branch_name").and_then(JsonValue::as_str).ok_or("missing branch")?;
    let pr_ok = branch.starts_with("vuro/adapt-") && ["vuro.toml", "vuro/tier_a.vuro", "vuro/tier_b.vuro", "vuro/bridge_glue.mjs", ".github/workflows/vuro-adapt-verify.yml"].iter().all(|f| diff.contains(&format!("+++ b/{f}\n")));
    if !pr_ok { return Err("PR diff missing required files".into()); }
    if !expand_launch_uri(Some("app+custom://launch?src={https_url}&sri={sri_sha384}&isa={target_isa}"), "https://artifacts.example.org/vuro/app.vrb", &sri, REMOTE_LAUNCH_TARGET_ISA)?.starts_with("app+custom://") {
        return Err("custom launch URI expansion failed".into());
    }
    let negs: &[(Option<&str>, &str, &str, &str)] = &[
        (None, "http://artifacts.example.org/a.vrb", &sri, REMOTE_LAUNCH_TARGET_ISA),
        (None, "javascript:alert(1)", &sri, REMOTE_LAUNCH_TARGET_ISA),
        (None, "data:application/octet-stream,AA", &sri, REMOTE_LAUNCH_TARGET_ISA),
        (None, "file:///etc/passwd", &sri, REMOTE_LAUNCH_TARGET_ISA),
        (None, "https://127.0.0.1/a.vrb", &sri, REMOTE_LAUNCH_TARGET_ISA),
        (None, "https://169.254.169.254/latest", &sri, REMOTE_LAUNCH_TARGET_ISA),
        (None, "https://user:pw@artifacts.example.org/a.vrb", &sri, REMOTE_LAUNCH_TARGET_ISA),
        (None, "https://artifacts.example.org/a.vrb", "sha384-short", REMOTE_LAUNCH_TARGET_ISA),
        (None, "https://artifacts.example.org/a.vrb", &sri, "vurohir_bc"),
        (None, "https://artifacts.example.org/a.vrb%0d%0aX:1", &sri, REMOTE_LAUNCH_TARGET_ISA),
        (Some("javascript://open?src={https_url}&sri={sri_sha384}&isa={target_isa}"), "https://artifacts.example.org/a.vrb", &sri, REMOTE_LAUNCH_TARGET_ISA),
    ];
    if negs.iter().any(|(t, u, d, i)| expand_launch_uri(*t, u, d, i).is_ok()) { return Err("negative launch URI unexpectedly passed".into()); }

    let over = format!("POST /api/adapt HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n", MAX_SNIPPET_BYTES + 1);
    if http_roundtrip(addr, over.as_bytes())?.status != 413 { return Err("expected HTTP 413".into()); }
    handle.shutdown();

    let decoy = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let net_p = run_sandbox_escape_probe(&exe, "net", &decoy.local_addr().map_err(|e| e.to_string())?.port().to_string(), &SandboxRunnerConfig::default())?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let probe_path = env::temp_dir().join(format!("vuro_mig009_probe_{}_{}.tmp", std::process::id(), stamp));
    let write_p = run_sandbox_escape_probe(&exe, "write", &probe_path.to_string_lossy(), &SandboxRunnerConfig::default())?;
    let _ = fs::remove_file(&probe_path);
    if cfg!(target_os = "macos") && !(net_p.blocked && write_p.blocked) {
        return Err(format!("sandbox probe not blocked: net={net_p:?} write={write_p:?}"));
    }
    let note = if cfg!(target_os = "macos") {
        "macos-seatbelt enforced live; linux-seccomp-landlock and windows-appcontainer are offline descriptors in vuro-os-sandbox (PLT-017)"
    } else { "host sandbox backend executed via vuro-os-sandbox (PLT-017)" };
    Ok(format!(
        "{{\"ok\":true,\"studio_tag\":{},\"wasm_toolchain_target\":{},\"wasm_bytes\":{},\"tier1_max_bytes\":{},\"sandbox_backend\":{},\"sandbox_net_denied\":{},\"sandbox_write_denied\":{},\"http_get_root_ok\":true,\"http_get_wasm_ok\":true,\"http_post_adapt_ok\":true,\"http_413_rejected\":true,\"vrb2_sri_sha384\":{},\"card_sig_verified\":true,\"card_tamper_rejected\":true,\"pr_diff_valid\":true,\"default_uri_prefix\":\"web+vrb://\",\"custom_uri_prefix\":\"app+custom://\",\"negative_uri_rejects\":{},\"cross_os_note\":{}}}",
        json_quote(STUDIO_TAG), json_quote(WASM_TOOLCHAIN_TARGET), wasm.len(), TIER1_MAX_BUNDLE_BYTES,
        json_quote(backend), net_p.blocked, write_p.blocked, json_quote(&sri), negs.len(), json_quote(note),
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("--sandbox-adapt-worker") => run_worker_from_stdin().map(|j| println!("{j}")),
        Some("--sandbox-probe-escape") if args.len() == 3 => return run_probe_child(&args[1], &args[2]),
        Some("--emit-tier1") if args.len() == 2 => emit_tier1_bundle(&PathBuf::from(&args[1])).map(|m| println!("{}", m.to_json())),
        Some("--serve") => run_serve(&args[1..]),
        Some("--selftest") => run_selftest().map(|j| println!("{j}")),
        Some("--help" | "-h") => { println!("{USAGE}"); return ExitCode::SUCCESS; }
        _ => { eprintln!("{USAGE}"); return ExitCode::from(2); }
    };
    match res { Ok(()) => ExitCode::SUCCESS, Err(e) => { eprintln!("error: {e}"); ExitCode::FAILURE } }
}
