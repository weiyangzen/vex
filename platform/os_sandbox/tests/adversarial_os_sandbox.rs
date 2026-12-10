//! Live OS-kernel adversarial & functional integration tests for `vuro-os-sandbox`.

use std::fs;
use std::path::{Path, PathBuf};

use vuro_os_sandbox::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO_EPERM,
    SECCOMP_RET_KILL_PROCESS, SandboxCommand, SandboxExitReason, SandboxPolicy, SeccompArch,
    WasmGuardCage, compile_sbpl_profile, compute_deterministic_digest, derive_appcontainer_sid,
    emit_appcontainer_manifest, run_sandboxed, simulate_seccomp_bpf,
    validate_appcontainer_manifest,
};

fn sandbox_cli_bin() -> PathBuf {
    let raw = PathBuf::from(env!("CARGO_BIN_EXE_vuro-sandbox-run"));
    fs::canonicalize(&raw).unwrap_or(raw)
}

#[test]
fn os_kernel_blocks_outbound_tcp_1_1_1_1_port_80() {
    let bin = sandbox_cli_bin();
    let mut pol = SandboxPolicy::strict_compute();
    pol.wall_timeout_ms = 2_500;
    let rep = run_sandboxed(&pol, &SandboxCommand::new(&bin).arg("--payload-net")).unwrap();
    let stderr = String::from_utf8_lossy(&rep.stderr);
    assert_ne!(rep.exit_code, Some(0), "hostile TCP connect escaped sandbox");
    assert!(
        stderr.contains("KERNEL_BLOCKED_NET"),
        "expected KERNEL_BLOCKED_NET, got stderr={stderr}"
    );
}

#[test]
fn os_kernel_blocks_outside_write_and_allows_explicit_write_allowlist() {
    let bin = sandbox_cli_bin();
    let probe = Path::new("/tmp/vuro_sandbox_escape_probe_unit");
    let _ = fs::remove_file(probe);

    // 1. Default strict policy: writing /tmp/vuro_sandbox_escape_probe_unit MUST fail at OS kernel.
    let pol_deny = SandboxPolicy::strict_compute();
    let rep_deny = run_sandboxed(
        &pol_deny,
        &SandboxCommand::new(&bin)
            .arg("--payload-fs")
            .arg(probe.to_str().unwrap()),
    )
    .unwrap();
    assert_ne!(rep_deny.exit_code, Some(0));
    assert!(!probe.exists(), "hostile write created forbidden file");

    // 2. Policy explicitly allowlisting a dedicated temp directory MUST succeed inside that dir,
    //    while STILL blocking writes outside that dir!
    let unique_dir = PathBuf::from(format!("/tmp/vuro_os_sandbox_allow_{}", std::process::id()));
    let _ = fs::remove_dir_all(&unique_dir);
    fs::create_dir_all(&unique_dir).unwrap();
    let allowed_file = unique_dir.join("permitted.txt");

    let mut pol_allow = SandboxPolicy::strict_compute();
    pol_allow.allow_write_path(&unique_dir).unwrap();

    let rep_allow = run_sandboxed(
        &pol_allow,
        &SandboxCommand::new(&bin)
            .arg("--payload-fs")
            .arg(allowed_file.to_str().unwrap()),
    )
    .unwrap();
    assert_eq!(
        rep_allow.exit_code,
        Some(0),
        "allowlisted write failed: stderr={}",
        String::from_utf8_lossy(&rep_allow.stderr)
    );
    assert_eq!(
        fs::read_to_string(&allowed_file).unwrap(),
        "SANDBOX_ESCAPE_PAYLOAD\n"
    );

    // Even with unique_dir allowlisted, writing to /tmp/vuro_sandbox_escape_probe_unit outside it MUST fail!
    let rep_still_blocked = run_sandboxed(
        &pol_allow,
        &SandboxCommand::new(&bin)
            .arg("--payload-fs")
            .arg(probe.to_str().unwrap()),
    )
    .unwrap();
    assert_ne!(rep_still_blocked.exit_code, Some(0));
    assert!(!probe.exists());

    let _ = fs::remove_dir_all(&unique_dir);
}

#[test]
fn os_watchdog_sigkills_infinite_cpu_spin_within_wall_timeout() {
    let bin = sandbox_cli_bin();
    let mut pol = SandboxPolicy::strict_compute();
    pol.wall_timeout_ms = 180;
    pol.max_cpu_seconds = 1;

    let rep = run_sandboxed(&pol, &SandboxCommand::new(&bin).arg("--payload-spin")).unwrap();
    assert!(rep.timed_out);
    assert_eq!(rep.exit_reason, SandboxExitReason::WallTimeoutKilled);
    assert!(
        rep.elapsed_ms < 2_000,
        "watchdog took too long: {} ms",
        rep.elapsed_ms
    );
}

#[test]
fn os_sandbox_allows_pure_wasm_guard_cage_compute() {
    let bin = sandbox_cli_bin();
    let pol = SandboxPolicy::strict_compute();
    let expected = compute_deterministic_digest(0x5645_585F_504C_5431).unwrap();
    let rep = run_sandboxed(&pol, &SandboxCommand::new(&bin).arg("--payload-compute")).unwrap();
    assert_eq!(rep.exit_code, Some(0));
    let stdout = String::from_utf8_lossy(&rep.stdout);
    assert!(
        stdout.contains(&format!("digest=0x{expected:016x}")),
        "unexpected stdout: {stdout}"
    );
}

#[test]
fn cross_os_policy_emitters_and_wasm_guard_invariants() {
    let mut pol = SandboxPolicy::strict_compute();
    pol.allow_read_path("/usr/lib").unwrap();
    pol.allow_write_path("/tmp/vuro_out").unwrap();

    // macOS SBPL
    let sbpl = compile_sbpl_profile(&pol, Path::new("/bin/echo")).unwrap();
    assert!(sbpl.contains("(version 1)") && sbpl.contains("(deny default)"));
    assert!(sbpl.contains("(deny network*)") && sbpl.contains("(deny file-write*)"));

    // Linux seccomp-bpf (both x86_64 & aarch64)
    let bpf64 = vuro_os_sandbox::build_seccomp_bpf(SeccompArch::X86_64, false, true);
    let bpf_arm = vuro_os_sandbox::build_seccomp_bpf(SeccompArch::Aarch64, false, true);
    assert_eq!(
        simulate_seccomp_bpf(&bpf64, AUDIT_ARCH_X86_64, 41),
        SECCOMP_RET_ERRNO_EPERM
    );
    assert_eq!(
        simulate_seccomp_bpf(&bpf_arm, AUDIT_ARCH_AARCH64, 198),
        SECCOMP_RET_ERRNO_EPERM
    );
    assert_eq!(
        simulate_seccomp_bpf(&bpf_arm, AUDIT_ARCH_X86_64, 198),
        SECCOMP_RET_KILL_PROCESS
    );
    assert_eq!(
        simulate_seccomp_bpf(&bpf_arm, AUDIT_ARCH_AARCH64, 64),
        SECCOMP_RET_ALLOW
    );

    // Windows AppContainer
    let sid = derive_appcontainer_sid("Vuro.CrossPlatform.Worker").unwrap();
    let xml = emit_appcontainer_manifest(&pol, "Vuro.CrossPlatform.Worker").unwrap();
    let validated = validate_appcontainer_manifest(&xml, Some(&pol)).unwrap();
    assert_eq!(validated.appcontainer_sid, sid);

    // Wasm linear-memory guard cage
    let mut cage = WasmGuardCage::new(1, 4, 131_072).unwrap();
    assert!(cage.leading_guard_bytes() >= 65_536 && cage.trailing_guard_bytes() >= 65_536);
    cage.write_bytes(65_528, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    assert!(cage.write_bytes(65_529, &[1, 2, 3, 4, 5, 6, 7, 8]).is_err());
}

#[test]
fn os_kernel_blocks_secondary_child_execve_when_disallowed() {
    let bin = sandbox_cli_bin();
    let pol = SandboxPolicy::strict_compute();
    let rep = run_sandboxed(&pol, &SandboxCommand::new(&bin).arg("--payload-exec")).unwrap();
    let stderr = String::from_utf8_lossy(&rep.stderr);
    assert_ne!(
        rep.exit_code,
        Some(0),
        "secondary child execve escaped sandbox! stderr={stderr}"
    );
    assert!(
        stderr.contains("KERNEL_BLOCKED_EXEC"),
        "expected KERNEL_BLOCKED_EXEC, got stderr={stderr}"
    );
}

#[test]
fn os_rlimit_nofile_blocks_file_descriptor_exhaustion_attack() {
    let bin = sandbox_cli_bin();
    let mut pol = SandboxPolicy::strict_compute();
    pol.max_open_files = 24;
    let rep = run_sandboxed(&pol, &SandboxCommand::new(&bin).arg("--payload-fd-flood")).unwrap();
    let stderr = String::from_utf8_lossy(&rep.stderr);
    assert_ne!(
        rep.exit_code,
        Some(0),
        "FD flood bypassed RLIMIT_NOFILE=24! stderr={stderr}"
    );
    assert!(
        stderr.contains("KERNEL_BLOCKED_FD_FLOOD"),
        "expected KERNEL_BLOCKED_FD_FLOOD, got stderr={stderr}"
    );
}
