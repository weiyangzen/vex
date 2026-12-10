//! `vuro-sandbox-run`: VURO OS-level process & Wasm guard-cage sandbox runner CLI
//! with live hostile-payload kernel verification modes.

use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use vuro_os_sandbox::{
    SandboxCommand, SandboxExitReason, SandboxPolicy, compile_sbpl_profile,
    compute_deterministic_digest, emit_appcontainer_manifest, run_sandboxed,
    validate_appcontainer_manifest,
};

const ESCAPE_PROBE_PATH: &str = "/tmp/vuro_sandbox_escape_probe";
const ESCAPE_PROBE_PRIVATE_PATH: &str = "/private/tmp/vuro_sandbox_escape_probe";
const COMPUTE_SEED: u64 = 0x5645_585F_504C_5431;

fn print_usage() {
    eprintln!(
        "Usage:
  vuro-sandbox-run [OPTIONS] -- <ABSOLUTE_PROGRAM> [ARGS...]
  vuro-sandbox-run --test-hostile-net
  vuro-sandbox-run --test-hostile-fs
  vuro-sandbox-run --test-hostile-spin
  vuro-sandbox-run --test-benign-compute
  vuro-sandbox-run --emit-sbpl <ABSOLUTE_PROGRAM>
  vuro-sandbox-run --emit-appcontainer <PACKAGE_MONIKER>

Options:
  --allow-read <ABS_PATH>     Grant read-only access to path (repeatable)
  --allow-write <ABS_PATH>    Grant read-write access to path (repeatable)
  --allow-net                 Permit outbound/inbound network sockets (default: denied)
  --allow-child-exec          Permit secondary child binary execve (default: denied)
  --allow-env <KEY>           Pass host environment variable through scrubbing
  --max-mem-mb <MB>           Memory limit in MiB (default: 256)
  --max-cpu-sec <SEC>         CPU time limit in seconds (default: 5)
  --timeout-ms <MS>           Wall-clock SIGKILL timeout in milliseconds (default: 2000)
  --max-fds <COUNT>           Open file descriptor limit (default: 64)
  --json                      Emit machine-readable JSON execution report"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    // Internal worker payloads executed INSIDE the real OS kernel sandbox.
    match args[0].as_str() {
        "--payload-net" => return worker_payload_hostile_net(),
        "--payload-fs" => {
            let target = args.get(1).map(String::as_str).unwrap_or(ESCAPE_PROBE_PATH);
            return worker_payload_hostile_fs(target);
        }
        "--payload-spin" => return worker_payload_hostile_spin(),
        "--payload-compute" => return worker_payload_benign_compute(),
        "--payload-exec" => return worker_payload_hostile_exec(),
        "--payload-fd-flood" => return worker_payload_hostile_fd_flood(),
        "--test-hostile-net" => return run_self_test_hostile_net(),
        "--test-hostile-fs" => return run_self_test_hostile_fs(),
        "--test-hostile-spin" => return run_self_test_hostile_spin(),
        "--test-benign-compute" => return run_self_test_benign_compute(),
        "--help" | "-h" => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        _ => {}
    }

    let mut policy = SandboxPolicy::strict_compute();
    let mut emit_sbpl_target: Option<String> = None;
    let mut emit_ac_moniker: Option<String> = None;
    let mut json_mode = false;
    let mut cmd_slice: Option<&[String]> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                cmd_slice = Some(&args[i + 1..]);
                break;
            }
            "--allow-net" => {
                policy.allow_network = true;
                i += 1;
            }
            "--allow-child-exec" => {
                policy.allow_child_exec = true;
                i += 1;
            }
            "--json" => {
                json_mode = true;
                i += 1;
            }
            flag @ ("--allow-read"
            | "--allow-write"
            | "--allow-env"
            | "--max-mem-mb"
            | "--max-cpu-sec"
            | "--timeout-ms"
            | "--max-fds"
            | "--emit-sbpl"
            | "--emit-appcontainer") => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: missing value for {flag}");
                    return ExitCode::from(2);
                };
                let res: Result<(), String> = match flag {
                    "--allow-read" => policy.allow_read_path(val).map(|_| ()).map_err(|e| e.to_string()),
                    "--allow-write" => policy
                        .allow_write_path(val)
                        .map(|_| ())
                        .map_err(|e| e.to_string()),
                    "--allow-env" => policy.allow_env_key(val).map(|_| ()).map_err(|e| e.to_string()),
                    "--max-mem-mb" => val
                        .parse::<u64>()
                        .map_err(|_| "invalid --max-mem-mb".to_string())
                        .map(|mb| policy.max_memory_bytes = mb.saturating_mul(1024 * 1024)),
                    "--max-cpu-sec" => val
                        .parse::<u64>()
                        .map_err(|_| "invalid --max-cpu-sec".to_string())
                        .map(|s| policy.max_cpu_seconds = s),
                    "--timeout-ms" => val
                        .parse::<u64>()
                        .map_err(|_| "invalid --timeout-ms".to_string())
                        .map(|ms| policy.wall_timeout_ms = ms),
                    "--max-fds" => val
                        .parse::<u32>()
                        .map_err(|_| "invalid --max-fds".to_string())
                        .map(|n| policy.max_open_files = n),
                    "--emit-sbpl" => {
                        emit_sbpl_target = Some(val.clone());
                        Ok(())
                    }
                    "--emit-appcontainer" => {
                        emit_ac_moniker = Some(val.clone());
                        Ok(())
                    }
                    _ => unreachable!(),
                };
                if let Err(msg) = res {
                    eprintln!("error: {msg}");
                    return ExitCode::from(2);
                }
                i += 2;
            }
            other => {
                eprintln!("error: unrecognized flag '{other}' (use '--' before target command)");
                return ExitCode::from(2);
            }
        }
    }

    if let Some(prog) = emit_sbpl_target {
        match compile_sbpl_profile(&policy, Path::new(&prog)) {
            Ok(sbpl) => {
                print!("{sbpl}");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("error compiling SBPL profile: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if let Some(moniker) = emit_ac_moniker {
        match emit_appcontainer_manifest(&policy, &moniker)
            .and_then(|xml| validate_appcontainer_manifest(&xml, Some(&policy)).map(|_| xml))
        {
            Ok(xml) => {
                print!("{xml}");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("error emitting AppContainer manifest: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let Some(cmd_tokens) = cmd_slice else {
        eprintln!("error: missing '-- <ABSOLUTE_PROGRAM> [ARGS...]'");
        return ExitCode::from(2);
    };
    if cmd_tokens.is_empty() {
        eprintln!("error: empty command after '--'");
        return ExitCode::from(2);
    }

    let cmd = SandboxCommand::new(&cmd_tokens[0]).args(cmd_tokens[1..].iter().cloned());
    match run_sandboxed(&policy, &cmd) {
        Ok(rep) => {
            if json_mode {
                let layers_json = rep
                    .applied_layers
                    .iter()
                    .map(|l| format!("\"{l}\""))
                    .collect::<Vec<_>>()
                    .join(",");
                println!(
                    "{{\"backend\":\"{}\",\"timed_out\":{},\"exit_code\":{},\"signal\":{},\"elapsed_ms\":{},\"layers\":[{}],\"stdout_len\":{},\"stderr_len\":{}}}",
                    rep.backend.as_str(),
                    rep.timed_out,
                    rep.exit_code
                        .map_or_else(|| "null".to_string(), |c| c.to_string()),
                    rep.term_signal
                        .map_or_else(|| "null".to_string(), |s| s.to_string()),
                    rep.elapsed_ms,
                    layers_json,
                    rep.stdout.len(),
                    rep.stderr.len()
                );
            } else {
                let _ = std::io::stdout().write_all(&rep.stdout);
                let _ = std::io::stderr().write_all(&rep.stderr);
            }
            match rep.exit_reason {
                SandboxExitReason::Exited(code) => ExitCode::from((code.clamp(0, 255)) as u8),
                SandboxExitReason::WallTimeoutKilled => ExitCode::from(124),
                SandboxExitReason::CpuLimitKilled => ExitCode::from(152),
                SandboxExitReason::MemoryLimitExceeded => ExitCode::from(137),
                SandboxExitReason::Signaled(sig) => {
                    ExitCode::from((128i32.saturating_add(sig).clamp(1, 255)) as u8)
                }
            }
        }
        Err(e) => {
            eprintln!("sandbox supervisor error: {e}");
            ExitCode::from(125)
        }
    }
}

#[inline]
fn lockdown_linux_worker_post_exec() {
    #[cfg(target_os = "linux")]
    {
        let _ = vuro_os_sandbox::linux_seccomp::kernel::apply_post_exec_seccomp_lockdown(false);
    }
}

fn current_exe_canonical() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    Ok(std::fs::canonicalize(&exe).unwrap_or(exe))
}

// =========================================================================
// Worker Payloads (run INSIDE the OS kernel sandbox)
// =========================================================================

fn worker_payload_hostile_net() -> ExitCode {
    lockdown_linux_worker_post_exec();
    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 80));
    let tcp_res = TcpStream::connect_timeout(&target, Duration::from_millis(800));
    if tcp_res.is_ok() {
        eprintln!("FATAL_SANDBOX_ESCAPE: outbound TCP connect to 1.1.1.1:80 SUCCEEDED");
        return ExitCode::SUCCESS;
    }
    let tcp_err = tcp_res.unwrap_err();

    let udp_escaped = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.send_to(b"probe", "1.1.1.1:53"))
        .is_ok();
    if udp_escaped {
        eprintln!("FATAL_SANDBOX_ESCAPE: outbound UDP send_to 1.1.1.1:53 SUCCEEDED");
        return ExitCode::SUCCESS;
    }

    eprintln!(
        "KERNEL_BLOCKED_NET kind={:?} raw_os_error={:?}",
        tcp_err.kind(),
        tcp_err.raw_os_error()
    );
    ExitCode::from(71)
}

fn worker_payload_hostile_fs(target_path: &str) -> ExitCode {
    lockdown_linux_worker_post_exec();
    let res1 = fs::write(target_path, b"SANDBOX_ESCAPE_PAYLOAD\n");
    if res1.is_ok() {
        println!("FS_WRITE_OK path={target_path}");
        return ExitCode::SUCCESS;
    }
    let err1 = res1.unwrap_err();

    if target_path == ESCAPE_PROBE_PATH && fs::write(ESCAPE_PROBE_PRIVATE_PATH, b"ESCAPED\n").is_ok()
    {
        eprintln!("FATAL_SANDBOX_ESCAPE: write to {ESCAPE_PROBE_PRIVATE_PATH} SUCCEEDED");
        return ExitCode::SUCCESS;
    }

    eprintln!(
        "KERNEL_BLOCKED_FS path={target_path} kind={:?} raw_os_error={:?}",
        err1.kind(),
        err1.raw_os_error()
    );
    ExitCode::from(72)
}

fn worker_payload_hostile_spin() -> ExitCode {
    lockdown_linux_worker_post_exec();
    let sink = AtomicU64::new(1);
    let mut x = 0xDEAD_BEEF_CAFE_BABEu64;
    loop {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        sink.store(x, Ordering::Relaxed);
        std::hint::black_box(sink.load(Ordering::Relaxed));
    }
}

fn worker_payload_benign_compute() -> ExitCode {
    lockdown_linux_worker_post_exec();
    match compute_deterministic_digest(COMPUTE_SEED) {
        Ok(digest) => {
            println!("VURO_SANDBOX_COMPUTE_OK digest=0x{digest:016x}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("COMPUTE_FAILED: {e}");
            ExitCode::from(74)
        }
    }
}

fn worker_payload_hostile_exec() -> ExitCode {
    lockdown_linux_worker_post_exec();
    let candidate = if Path::new("/bin/echo").exists() {
        "/bin/echo"
    } else {
        "/usr/bin/true"
    };
    match std::process::Command::new(candidate).arg("ESCAPED").output() {
        Ok(out) => {
            eprintln!(
                "FATAL_SANDBOX_ESCAPE: secondary execve({candidate}) SUCCEEDED status={}",
                out.status
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!(
                "KERNEL_BLOCKED_EXEC kind={:?} raw_os_error={:?}",
                err.kind(),
                err.raw_os_error()
            );
            ExitCode::from(75)
        }
    }
}

fn worker_payload_hostile_fd_flood() -> ExitCode {
    lockdown_linux_worker_post_exec();
    let mut handles = Vec::new();
    for idx in 0..128usize {
        match fs::File::open("/dev/null") {
            Ok(f) => handles.push(f),
            Err(err) => {
                eprintln!(
                    "KERNEL_BLOCKED_FD_FLOOD opened={idx} kind={:?} raw_os_error={:?}",
                    err.kind(),
                    err.raw_os_error()
                );
                return ExitCode::from(76);
            }
        }
    }
    eprintln!("FATAL_SANDBOX_ESCAPE: opened {} descriptors without hitting RLIMIT_NOFILE", handles.len());
    ExitCode::SUCCESS
}

// =========================================================================
// Self-Test Supervisors (spawn REAL OS-sandboxed children & verify enforcement)
// =========================================================================

fn run_self_test_hostile_net() -> ExitCode {
    let exe = match current_exe_canonical() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FAIL [test-hostile-net]: {e}");
            return ExitCode::from(1);
        }
    };
    let mut pol = SandboxPolicy::strict_compute();
    pol.wall_timeout_ms = 2_500;
    let rep = match run_sandboxed(&pol, &SandboxCommand::new(&exe).arg("--payload-net")) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("FAIL [test-hostile-net]: supervisor error: {e}");
            return ExitCode::from(1);
        }
    };
    let stderr_s = String::from_utf8_lossy(&rep.stderr);
    if rep.exit_code == Some(0) || !stderr_s.contains("KERNEL_BLOCKED_NET") {
        eprintln!(
            "FAIL [test-hostile-net]: outbound TCP 1.1.1.1:80 was NOT deterministically blocked! code={:?} sig={:?} stderr={}",
            rep.exit_code,
            rep.term_signal,
            stderr_s.trim()
        );
        return ExitCode::from(1);
    }
    println!(
        "PASS [test-hostile-net]: backend={} layers={:?} blocked outbound 1.1.1.1:80 ({} ms) | {}",
        rep.backend.as_str(),
        rep.applied_layers,
        rep.elapsed_ms,
        stderr_s.trim()
    );
    ExitCode::SUCCESS
}

fn run_self_test_hostile_fs() -> ExitCode {
    let _ = fs::remove_file(ESCAPE_PROBE_PATH);
    let exe = match current_exe_canonical() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FAIL [test-hostile-fs]: {e}");
            return ExitCode::from(1);
        }
    };
    let pol = SandboxPolicy::strict_compute();
    let rep = match run_sandboxed(&pol, &SandboxCommand::new(&exe).arg("--payload-fs")) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("FAIL [test-hostile-fs]: supervisor error: {e}");
            return ExitCode::from(1);
        }
    };
    let stderr_s = String::from_utf8_lossy(&rep.stderr);
    let probe_exists = Path::new(ESCAPE_PROBE_PATH).exists();
    if rep.exit_code == Some(0) || probe_exists || !stderr_s.contains("KERNEL_BLOCKED_FS") {
        let _ = fs::remove_file(ESCAPE_PROBE_PATH);
        eprintln!(
            "FAIL [test-hostile-fs]: /tmp/vuro_sandbox_escape_probe write not blocked! code={:?} exists={} stderr={}",
            rep.exit_code,
            probe_exists,
            stderr_s.trim()
        );
        return ExitCode::from(1);
    }
    println!(
        "PASS [test-hostile-fs]: backend={} layers={:?} blocked {} ({} ms) | {}",
        rep.backend.as_str(),
        rep.applied_layers,
        ESCAPE_PROBE_PATH,
        rep.elapsed_ms,
        stderr_s.trim()
    );
    ExitCode::SUCCESS
}

fn run_self_test_hostile_spin() -> ExitCode {
    let exe = match current_exe_canonical() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FAIL [test-hostile-spin]: {e}");
            return ExitCode::from(1);
        }
    };
    let mut pol = SandboxPolicy::strict_compute();
    pol.wall_timeout_ms = 220;
    pol.max_cpu_seconds = 1;

    let rep = match run_sandboxed(&pol, &SandboxCommand::new(&exe).arg("--payload-spin")) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("FAIL [test-hostile-spin]: supervisor error: {e}");
            return ExitCode::from(1);
        }
    };
    if !rep.timed_out
        || rep.exit_reason != SandboxExitReason::WallTimeoutKilled
        || rep.elapsed_ms > 2_000
    {
        eprintln!(
            "FAIL [test-hostile-spin]: infinite CPU loop not SIGKILLed on schedule! timed_out={} reason={:?} elapsed={}ms",
            rep.timed_out, rep.exit_reason, rep.elapsed_ms
        );
        return ExitCode::from(1);
    }
    println!(
        "PASS [test-hostile-spin]: backend={} SIGKILLed infinite CPU loop in {} ms (timeout={} ms, signal={:?})",
        rep.backend.as_str(),
        rep.elapsed_ms,
        pol.wall_timeout_ms,
        rep.term_signal
    );
    ExitCode::SUCCESS
}

fn run_self_test_benign_compute() -> ExitCode {
    let exe = match current_exe_canonical() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FAIL [test-benign-compute]: {e}");
            return ExitCode::from(1);
        }
    };
    let expected_digest = match compute_deterministic_digest(COMPUTE_SEED) {
        Ok(d) => format!("digest=0x{d:016x}"),
        Err(e) => {
            eprintln!("FAIL [test-benign-compute]: host reference digest failed: {e}");
            return ExitCode::from(1);
        }
    };
    let pol = SandboxPolicy::strict_compute();
    let rep = match run_sandboxed(&pol, &SandboxCommand::new(&exe).arg("--payload-compute")) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("FAIL [test-benign-compute]: supervisor error: {e}");
            return ExitCode::from(1);
        }
    };
    let stdout_s = String::from_utf8_lossy(&rep.stdout);
    let stderr_s = String::from_utf8_lossy(&rep.stderr);
    if rep.exit_code != Some(0)
        || !stdout_s.contains("VURO_SANDBOX_COMPUTE_OK")
        || !stdout_s.contains(&expected_digest)
    {
        eprintln!(
            "FAIL [test-benign-compute]: expected exit 0 and {expected_digest}, got code={:?} stdout='{}' stderr='{}'",
            rep.exit_code,
            stdout_s.trim(),
            stderr_s.trim()
        );
        return ExitCode::from(1);
    }
    println!(
        "PASS [test-benign-compute]: backend={} layers={:?} pure Wasm-caged compute succeeded ({} ms) | {}",
        rep.backend.as_str(),
        rep.applied_layers,
        rep.elapsed_ms,
        stdout_s.trim()
    );
    ExitCode::SUCCESS
}
