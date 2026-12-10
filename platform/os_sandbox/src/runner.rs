//! Cross-OS sandboxed process supervisor:
//! - macOS: `/usr/bin/sandbox-exec -p <SBPL>` + `setrlimit(RLIMIT_NOFILE, RLIMIT_CPU)` + process-group `SIGKILL` watchdog
//! - Linux: `PreparedLinuxSandbox` (`RLIMIT_AS/NOFILE/CPU` + `userns` + `PR_SET_NO_NEW_PRIVS` + Landlock LSM + `seccomp-bpf`) + `SIGKILL` watchdog
//! - Bounded stdio draining (prevents pipe deadlock and output-flood supervisor OOM).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use vuro_hardening::WASM_PAGE_SIZE;
use vuro_pal::clock::now_ns;

use crate::SandboxError;
use crate::policy::{SandboxPolicy, validate_clean_abs_path};
use crate::wasm_guard::WasmGuardCage;

/// Maximum stdout/stderr bytes retained per stream (4 MiB; excess bytes drained and discarded).
const MAX_STDIO_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

/// Active OS kernel isolation backend selected for execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxBackendKind {
    MacosSeatbelt = 0,
    LinuxSeccompLandlock = 1,
    WindowsAppContainer = 2,
    PosixRlimitFallback = 3,
}

impl SandboxBackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            SandboxBackendKind::MacosSeatbelt => "macos-seatbelt",
            SandboxBackendKind::LinuxSeccompLandlock => "linux-seccomp-landlock",
            SandboxBackendKind::WindowsAppContainer => "windows-appcontainer",
            SandboxBackendKind::PosixRlimitFallback => "posix-rlimit-fallback",
        }
    }
}

/// Returns the native OS kernel sandbox backend for the current host.
pub const fn active_host_backend() -> SandboxBackendKind {
    #[cfg(target_os = "macos")]
    {
        SandboxBackendKind::MacosSeatbelt
    }
    #[cfg(target_os = "linux")]
    {
        SandboxBackendKind::LinuxSeccompLandlock
    }
    #[cfg(target_os = "windows")]
    {
        SandboxBackendKind::WindowsAppContainer
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        SandboxBackendKind::PosixRlimitFallback
    }
}

/// Target executable, arguments, and optional standard input payload to run inside the OS sandbox.
#[derive(Debug, Clone)]
pub struct SandboxCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub stdin_bytes: Vec<u8>,
}

impl SandboxCommand {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            stdin_bytes: Vec::new(),
        }
    }

    pub fn arg(mut self, a: impl Into<String>) -> Self {
        self.args.push(a.into());
        self
    }

    pub fn args<I, S>(mut self, iter: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for item in iter {
            self.args.push(item.into());
        }
        self
    }

    pub fn stdin(mut self, bytes: Vec<u8>) -> Self {
        self.stdin_bytes = bytes;
        self
    }
}

/// Classification of how the sandboxed child terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxExitReason {
    Exited(i32),
    Signaled(i32),
    WallTimeoutKilled,
    CpuLimitKilled,
    MemoryLimitExceeded,
}

impl SandboxExitReason {
    pub const fn c_kind(self) -> u32 {
        match self {
            SandboxExitReason::Exited(_) => 0,
            SandboxExitReason::Signaled(_) => 1,
            SandboxExitReason::WallTimeoutKilled => 2,
            SandboxExitReason::CpuLimitKilled => 3,
            SandboxExitReason::MemoryLimitExceeded => 4,
        }
    }
}

/// Complete telemetry report produced after supervising an OS-sandboxed worker process.
#[derive(Debug, Clone)]
pub struct SandboxRunReport {
    pub backend: SandboxBackendKind,
    pub exit_reason: SandboxExitReason,
    pub exit_code: Option<i32>,
    pub term_signal: Option<i32>,
    pub timed_out: bool,
    pub elapsed_ms: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub applied_layers: Vec<String>,
}

/// Executes `cmd` inside a real OS-sandboxed child process governed by `policy`.
pub fn run_sandboxed(
    policy: &SandboxPolicy,
    cmd: &SandboxCommand,
) -> Result<SandboxRunReport, SandboxError> {
    policy.validate()?;
    let clean_prog = validate_clean_abs_path(&cmd.program)?;
    if !clean_prog.exists() {
        return Err(SandboxError::InvalidPath(format!(
            "executable does not exist: {}",
            clean_prog.display()
        )));
    }

    let env_pairs = policy.scrubbed_environment()?;
    os_exec::spawn_and_supervise(policy, &clean_prog, cmd, &env_pairs)
}

/// Deterministic compute workload executed inside a `PROT_NONE`-guarded [`WasmGuardCage`].
/// Used by `--test-benign-compute` and unit tests to prove pure sandboxed compute succeeds
/// deterministically while network and filesystem escapes are blocked by the OS kernel.
pub fn compute_deterministic_digest(seed: u64) -> Result<u64, SandboxError> {
    let mut cage = WasmGuardCage::new(2, 8, (8 * WASM_PAGE_SIZE) as u64)?;
    cage.grow(2)?; // 4 pages = 256 KiB linear memory

    let mut row = [0u8; 256];
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    for slot in &mut row {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let mixed = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        *slot = (mixed & 0xFF) as u8;
    }
    for page_idx in 0..4usize {
        cage.write_bytes(page_idx * WASM_PAGE_SIZE, &row)?;
    }

    let mut acc: u64 = 0xCBF2_9CE4_8422_2325;
    let mut read_back = [0u8; 256];
    for page_idx in 0..4usize {
        cage.read_bytes(page_idx * WASM_PAGE_SIZE, &mut read_back)?;
        for &b in &read_back {
            acc ^= b as u64;
            acc = acc.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    cage.reset_and_decommit(1)?;
    Ok(acc)
}

fn drain_bounded<R: Read + Send + 'static>(mut reader: R) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut captured = Vec::with_capacity(4096);
        let mut scratch = [0u8; 8192];
        loop {
            match reader.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    if captured.len() < MAX_STDIO_CAPTURE_BYTES {
                        let keep = n.min(MAX_STDIO_CAPTURE_BYTES - captured.len());
                        captured.extend_from_slice(&scratch[..keep]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        captured
    })
}

#[cfg(unix)]
mod os_exec {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::Path;

    use super::*;

    const SIGKILL: i32 = 9;
    const SIGXCPU: i32 = 24;

    extern "C" {
        fn setpgid(pid: i32, pgid: i32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
    }

    #[cfg(target_os = "macos")]
    mod macos_rlim {
        const RLIMIT_CPU: i32 = 0;
        const RLIMIT_NOFILE: i32 = 8;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Rlimit {
            rlim_cur: u64,
            rlim_max: u64,
        }

        extern "C" {
            fn getrlimit(resource: i32, rlim: *mut Rlimit) -> i32;
            fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
        }

        pub unsafe fn apply_macos_rlimits(max_cpu_sec: u64, max_open_files: u64) -> Result<(), i32> {
            for (res, val) in [(RLIMIT_CPU, max_cpu_sec), (RLIMIT_NOFILE, max_open_files)] {
                let mut cur = Rlimit {
                    rlim_cur: val,
                    rlim_max: val,
                };
                if getrlimit(res, &mut cur) == 0 {
                    let hard = val.min(cur.rlim_max);
                    let next = Rlimit {
                        rlim_cur: val.min(hard),
                        rlim_max: hard,
                    };
                    if setrlimit(res, &next) != 0 {
                        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(1));
                    }
                }
            }
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    mod linux_pipe {
        use std::ffi::c_void;
        pub const O_CLOEXEC: i32 = 0x0008_0000;
        extern "C" {
            pub fn pipe2(fds: *mut i32, flags: i32) -> i32;
            pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
            pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
            pub fn close(fd: i32) -> i32;
        }
    }

    pub fn spawn_and_supervise(
        policy: &SandboxPolicy,
        clean_prog: &Path,
        cmd: &SandboxCommand,
        env_pairs: &[(String, String)],
    ) -> Result<SandboxRunReport, SandboxError> {
        let backend = active_host_backend();
        #[allow(unused_mut)]
        let mut applied_layers: Vec<String> = Vec::new();

        #[cfg(target_os = "macos")]
        let mut process = {
            let sbpl = crate::macos_seatbelt::compile_sbpl_profile(policy, clean_prog)?;
            let seat_bin = Path::new(crate::macos_seatbelt::SEATBELT_EXEC_PATH);
            if !seat_bin.exists() {
                return Err(SandboxError::SpawnFailed(
                    "/usr/bin/sandbox-exec missing on macOS host".to_string(),
                ));
            }
            let mut c = Command::new(seat_bin);
            c.arg("-p").arg(&sbpl).arg(clean_prog).args(&cmd.args);
            let max_cpu = policy.max_cpu_seconds;
            let max_fds = policy.max_open_files as u64;
            unsafe {
                c.pre_exec(move || {
                    let _ = setpgid(0, 0);
                    macos_rlim::apply_macos_rlimits(max_cpu, max_fds)
                        .map_err(std::io::Error::from_raw_os_error)
                });
            }
            applied_layers.extend([
                "seatbelt-sbpl".to_string(),
                "rlimit-nofile".to_string(),
                "rlimit-cpu".to_string(),
                "env-scrub".to_string(),
                "wall-watchdog".to_string(),
            ]);
            c
        };

        #[cfg(target_os = "linux")]
        let (mut process, status_pipe_r, status_pipe_w) = {
            let prepared =
                crate::linux_seccomp::kernel::PreparedLinuxSandbox::prepare(policy, clean_prog)?;
            let mut fds = [-1i32; 2];
            if unsafe { linux_pipe::pipe2(fds.as_mut_ptr(), linux_pipe::O_CLOEXEC) } != 0 {
                return Err(SandboxError::SpawnFailed("pipe2(O_CLOEXEC) failed".to_string()));
            }
            let (pr, pw) = (fds[0], fds[1]);
            let mut c = Command::new(clean_prog);
            c.args(&cmd.args);
            unsafe {
                c.pre_exec(move || {
                    let _ = setpgid(0, 0);
                    match prepared.apply_in_child() {
                        Ok(mask) => {
                            let mut msg = [0u8; 5];
                            msg[0] = 1;
                            msg[1..5].copy_from_slice(&mask.0.to_le_bytes());
                            let _ = linux_pipe::write(pw, msg.as_ptr() as *const std::ffi::c_void, 5);
                            let _ = linux_pipe::close(pw);
                            Ok(())
                        }
                        Err(errno) => {
                            let mut msg = [0u8; 5];
                            msg[0] = 0;
                            msg[1..5].copy_from_slice(&(errno as u32).to_le_bytes());
                            let _ = linux_pipe::write(pw, msg.as_ptr() as *const std::ffi::c_void, 5);
                            let _ = linux_pipe::close(pw);
                            Err(std::io::Error::from_raw_os_error(errno))
                        }
                    }
                });
            }
            (c, pr, pw)
        };

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let mut process = {
            let mut c = Command::new(clean_prog);
            c.args(&cmd.args);
            unsafe {
                c.pre_exec(move || {
                    let _ = setpgid(0, 0);
                    Ok(())
                });
            }
            applied_layers.extend(["env-scrub".to_string(), "wall-watchdog".to_string()]);
            c
        };

        process
            .env_clear()
            .envs(env_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .stdin(if cmd.stdin_bytes.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(wd) = &policy.working_dir {
            process.current_dir(wd);
        }

        let start_ns = now_ns();
        let spawn_res = process.spawn();

        #[cfg(target_os = "linux")]
        {
            unsafe { linux_pipe::close(status_pipe_w) };
            let mut msg = [0u8; 5];
            let n = unsafe {
                linux_pipe::read(status_pipe_r, msg.as_mut_ptr() as *mut std::ffi::c_void, 5)
            };
            unsafe { linux_pipe::close(status_pipe_r) };
            if n == 5 {
                let raw = u32::from_le_bytes([msg[1], msg[2], msg[3], msg[4]]);
                if msg[0] == 1 {
                    applied_layers
                        .extend(crate::linux_seccomp::LinuxLayerMask(raw).layer_names());
                    applied_layers.push("env-scrub".to_string());
                    applied_layers.push("wall-watchdog".to_string());
                } else {
                    return Err(SandboxError::OsError {
                        context: "linux_pre_exec_sandbox",
                        errno: raw as i32,
                    });
                }
            }
        }

        let mut child = spawn_res.map_err(|e| SandboxError::SpawnFailed(e.to_string()))?;
        let child_pid = child.id() as i32;

        if let Some(mut stdin_pipe) = child.stdin.take() {
            let input = cmd.stdin_bytes.clone();
            thread::spawn(move || {
                let _ = stdin_pipe.write_all(&input);
            });
        }

        let out_handle = drain_bounded(child.stdout.take().expect("piped stdout"));
        let err_handle = drain_bounded(child.stderr.take().expect("piped stderr"));

        // Parent SIGKILL wall-clock watchdog targeting both process group (-pgid) and pid.
        let state = Arc::new((Mutex::new(false), Condvar::new(), AtomicBool::new(false)));
        let wd_state = Arc::clone(&state);
        let timeout = Duration::from_millis(policy.wall_timeout_ms);
        let watchdog = thread::spawn(move || {
            let (lock, cvar, timed_out_flag) = &*wd_state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (guard, _) = cvar
                .wait_timeout_while(guard, timeout, |done| !*done)
                .unwrap_or_else(|e| e.into_inner());
            if !*guard {
                timed_out_flag.store(true, Ordering::SeqCst);
                unsafe {
                    let _ = kill(-child_pid, SIGKILL);
                    let _ = kill(child_pid, SIGKILL);
                }
            }
        });

        let wait_status = child.wait();
        {
            let (lock, cvar, _) = &*state;
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            *done = true;
            cvar.notify_all();
        }
        let _ = watchdog.join();
        let stdout = out_handle.join().unwrap_or_default();
        let stderr = err_handle.join().unwrap_or_default();
        let elapsed_ms = now_ns().saturating_sub(start_ns) / 1_000_000;

        let status = wait_status.map_err(|e| SandboxError::SpawnFailed(e.to_string()))?;
        let timed_out = state.2.load(Ordering::SeqCst);
        let exit_code = status.code();
        let term_signal = status.signal();

        let exit_reason = if timed_out {
            SandboxExitReason::WallTimeoutKilled
        } else if term_signal == Some(SIGXCPU) {
            SandboxExitReason::CpuLimitKilled
        } else if let Some(sig) = term_signal {
            SandboxExitReason::Signaled(sig)
        } else {
            SandboxExitReason::Exited(exit_code.unwrap_or(-1))
        };

        Ok(SandboxRunReport {
            backend,
            exit_reason,
            exit_code,
            term_signal,
            timed_out,
            elapsed_ms,
            stdout,
            stderr,
            applied_layers,
        })
    }
}

#[cfg(not(unix))]
mod os_exec {
    use std::path::Path;

    use super::*;

    pub fn spawn_and_supervise(
        policy: &SandboxPolicy,
        clean_prog: &Path,
        cmd: &SandboxCommand,
        env_pairs: &[(String, String)],
    ) -> Result<SandboxRunReport, SandboxError> {
        let mut process = Command::new(clean_prog);
        process
            .args(&cmd.args)
            .env_clear()
            .envs(env_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(wd) = &policy.working_dir {
            process.current_dir(wd);
        }
        let start_ns = now_ns();
        let mut child = process
            .spawn()
            .map_err(|e| SandboxError::SpawnFailed(e.to_string()))?;
        let out_handle = drain_bounded(child.stdout.take().expect("piped stdout"));
        let err_handle = drain_bounded(child.stderr.take().expect("piped stderr"));
        let status = child
            .wait()
            .map_err(|e| SandboxError::SpawnFailed(e.to_string()))?;
        let elapsed_ms = now_ns().saturating_sub(start_ns) / 1_000_000;
        let code = status.code().unwrap_or(-1);
        Ok(SandboxRunReport {
            backend: active_host_backend(),
            exit_reason: SandboxExitReason::Exited(code),
            exit_code: Some(code),
            term_signal: None,
            timed_out: false,
            elapsed_ms,
            stdout: out_handle.join().unwrap_or_default(),
            stderr: err_handle.join().unwrap_or_default(),
            applied_layers: vec!["env-scrub".to_string()],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_digest_inside_wasm_guard_cage_is_repeatable() {
        let d1 = compute_deterministic_digest(0x5645_5831_3700_0001).unwrap();
        let d2 = compute_deterministic_digest(0x5645_5831_3700_0001).unwrap();
        let d3 = compute_deterministic_digest(0x5645_5831_3700_0002).unwrap();
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
    }

    #[cfg(unix)]
    #[test]
    fn sandbox_runner_executes_benign_binary_and_scrubs_secret_env() {
        std::env::set_var("VURO_HOST_SECRET_TOKEN_TEST", "TOP_SECRET_DO_NOT_LEAK");
        let pol = SandboxPolicy::strict_compute();
        let env_bin = if std::path::Path::new("/usr/bin/env").exists() {
            "/usr/bin/env"
        } else {
            "/bin/echo"
        };
        let rep = run_sandboxed(&pol, &SandboxCommand::new(env_bin)).unwrap();
        assert_eq!(rep.exit_code, Some(0));
        let out = String::from_utf8_lossy(&rep.stdout);
        assert!(
            !out.contains("TOP_SECRET_DO_NOT_LEAK"),
            "host secret env leaked into sandbox: {out}"
        );
    }
}
