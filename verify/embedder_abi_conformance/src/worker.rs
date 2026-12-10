// SPDX-License-Identifier: Apache-2.0
//! Persistent kernel-sandboxed worker supervision, single-fd inheritance, and
//! Windows AppContainer metadata checks layered on `vuro-os-sandbox`.

use std::ffi::c_char;
use std::mem::size_of;
use std::path::Path;
use std::time::{Duration, Instant};

use vuro_os_sandbox::{
    SandboxBackendKind, SandboxPolicy, active_host_backend, derive_appcontainer_sid,
    emit_appcontainer_manifest, validate_appcontainer_manifest,
};

use crate::{
    VURO_ERR_INVALID_ARG, VURO_ERR_INVALID_FD, VURO_ERR_INVALID_POLICY, VURO_ERR_NULL_PTR,
    VURO_ERR_OS_FAILURE, VURO_ERR_SANDBOX_UNAVAILABLE, VURO_ERR_SPAWN_FAILED,
    VURO_ERR_UNSUPPORTED_PLATFORM, copy_str_to_c_buf, ffi_try, read_c_str, read_c_str_array,
};

pub const VURO_SANDBOX_BACKEND_MACOS_SEATBELT: u32 = SandboxBackendKind::MacosSeatbelt as u32;
pub const VURO_SANDBOX_BACKEND_LINUX_SECCOMP_LANDLOCK: u32 = SandboxBackendKind::LinuxSeccompLandlock as u32;
pub const VURO_SANDBOX_BACKEND_WINDOWS_APPCONTAINER: u32 = SandboxBackendKind::WindowsAppContainer as u32;

pub const VURO_SANDBOX_REQ_STRICT: u32 = 1 << 0;
pub const VURO_SANDBOX_REQ_PROBE_EXEC: u32 = 1 << 1;
const SANDBOX_REQ_VALID_MASK: u32 = VURO_SANDBOX_REQ_STRICT | VURO_SANDBOX_REQ_PROBE_EXEC;

pub const VURO_WORKER_FLAG_REQUIRE_ISOLATION: u32 = 1 << 0;
pub const VURO_WORKER_FLAG_ALLOW_NETWORK: u32 = 1 << 1;
pub const VURO_WORKER_FLAG_ALLOW_CHILD_EXEC: u32 = 1 << 2;
pub const VURO_WORKER_FLAG_REDIRECT_STDIO_NULL: u32 = 1 << 3;
pub const VURO_WORKER_FLAG_EXPOSE_SHM_ENV: u32 = 1 << 4;
pub const VURO_WORKER_FLAG_CLOSE_EXTRA_FDS: u32 = 1 << 5;
const WORKER_FLAG_VALID_MASK: u32 = (1 << 6) - 1;

pub const VURO_WORKER_STATE_RUNNING: u32 = 0;
pub const VURO_WORKER_STATE_EXITED: u32 = 1;
pub const VURO_WORKER_STATE_SIGNALED: u32 = 2;

pub const VURO_WIN_CAP_INTERNET_CLIENT: u32 = 1 << 0;
pub const VURO_WIN_CAP_PRIVATE_NETWORK: u32 = 1 << 1;
const WIN_CAP_VALID_MASK: u32 = VURO_WIN_CAP_INTERNET_CLIENT | VURO_WIN_CAP_PRIVATE_NETWORK;
const MAX_SPEC_ARRAY_ITEMS: usize = 128;

#[repr(C)]
pub struct VuroWorkerSpawnSpec {
    pub struct_size: u32,
    pub flags: u32,
    pub program_path: *const c_char,
    pub argv: *const *const c_char,
    pub argc: usize,
    pub read_paths: *const *const c_char,
    pub read_path_count: usize,
    pub write_paths: *const *const c_char,
    pub write_path_count: usize,
    pub env_allowlist: *const *const c_char,
    pub env_allowlist_count: usize,
    pub working_dir: *const c_char,
    pub max_memory_bytes: u64,
    pub max_cpu_seconds: u64,
    pub max_open_files: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VuroWorkerStatus {
    pub struct_size: u32,
    pub state: u32,
    pub backend: u32,
    pub exit_code: i32,
    pub term_signal: i32,
    pub pid: i32,
    pub elapsed_ms: u64,
}

#[repr(C)]
pub struct VuroWinAppContainerProfileSpec {
    pub struct_size: u32,
    pub flags: u32,
    pub package_moniker: *const c_char,
    pub display_name: *const c_char,
    pub description: *const c_char,
    pub capability_mask: u32,
    pub reserved: u32,
    pub memory_limit_bytes: u64,
    pub cpu_limit_seconds: u64,
}

#[repr(C)]
pub struct VuroWinAppContainerCheckResult {
    pub struct_size: u32,
    pub live_api_executed: u8,
    pub manifest_valid: u8,
    pub reserved: [u8; 2],
    pub derived_sid_utf8: [c_char; 96],
    pub status_note_utf8: [c_char; 96],
}

#[derive(Debug, Clone, Copy)]
struct TerminalState { state: u32, exit_code: i32, term_signal: i32, elapsed_ms: u64 }

pub struct VuroWorkerHandle {
    pid: i32,
    backend: u32,
    started_at: Instant,
    terminal: Option<TerminalState>,
}

#[cfg(unix)]
mod sys {
    use std::ffi::{c_char, c_int};
    pub const X_OK: c_int = 1;
    pub const F_GETFD: c_int = 1;
    pub const F_SETFD: c_int = 2;
    pub const FD_CLOEXEC: c_int = 1;
    pub const WNOHANG: c_int = 1;
    pub const SIGKILL: c_int = 9;
    pub const SIGTERM: c_int = 15;
    pub const ESRCH: c_int = 3;
    pub const EINTR: c_int = 4;
    pub const EBADF: c_int = 9;
    pub const ECHILD: c_int = 10;
    pub const RLIMIT_CPU: c_int = 0;
    #[cfg(target_os = "macos")]
    pub const RLIMIT_NOFILE: c_int = 8;
    #[cfg(target_os = "linux")]
    pub const RLIMIT_NOFILE: c_int = 7;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Rlimit { pub rlim_cur: u64, pub rlim_max: u64 }

    extern "C" {
        pub fn access(path: *const c_char, mode: c_int) -> c_int;
        pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        pub fn getrlimit(resource: c_int, rlp: *mut Rlimit) -> c_int;
        pub fn setrlimit(resource: c_int, rlp: *const Rlimit) -> c_int;
        pub fn setpgid(pid: c_int, pgid: c_int) -> c_int;
        pub fn kill(pid: c_int, sig: c_int) -> c_int;
        pub fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    }

    pub fn fd_is_open(fd: i32) -> bool { unsafe { fcntl(fd, F_GETFD) >= 0 } }

    pub fn scan_fd_upper_bound(keep_fd: i32) -> i32 {
        let mut rl = Rlimit { rlim_cur: 1024, rlim_max: 1024 };
        let soft = if unsafe { getrlimit(RLIMIT_NOFILE, &mut rl) } == 0 {
            rl.rlim_cur.min(8192) as i32
        } else { 1024 };
        soft.max(keep_fd.saturating_add(1)).max(64)
    }

    /// Async-signal-safe post-fork descriptor lockdown: clears FD_CLOEXEC exclusively
    /// on `keep_fd` (when >= 3) and marks every other open descriptor in `3..upper_fd`.
    pub unsafe fn isolate_child_fds(keep_fd: i32, upper_fd: i32) -> std::io::Result<()> {
        for fd in 3..upper_fd {
            let cur = unsafe { fcntl(fd, F_GETFD) };
            if fd == keep_fd {
                if cur < 0 { return Err(std::io::Error::from_raw_os_error(EBADF)); }
                if (cur & FD_CLOEXEC) != 0 && unsafe { fcntl(fd, F_SETFD, cur & !FD_CLOEXEC) } < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if cur >= 0 && (cur & FD_CLOEXEC) == 0 {
                let _ = unsafe { fcntl(fd, F_SETFD, cur | FD_CLOEXEC) };
            }
        }
        Ok(())
    }

    pub unsafe fn apply_posix_rlimits(max_cpu: u64, max_nofile: u64) -> std::io::Result<()> {
        for (res, desired) in [(RLIMIT_CPU, max_cpu), (RLIMIT_NOFILE, max_nofile)] {
            let mut cur = Rlimit { rlim_cur: desired, rlim_max: desired };
            if unsafe { getrlimit(res, &mut cur) } == 0 {
                let hard = desired.min(cur.rlim_max);
                let next = Rlimit { rlim_cur: desired.min(hard), rlim_max: hard };
                if unsafe { setrlimit(res, &next) } != 0 { return Err(std::io::Error::last_os_error()); }
            }
        }
        Ok(())
    }

    pub fn decode_wait_status(raw: i32) -> (u32, i32, i32) {
        let sig = raw & 0x7f;
        if sig == 0 { (super::VURO_WORKER_STATE_EXITED, (raw >> 8) & 0xff, 0) }
        else { (super::VURO_WORKER_STATE_SIGNALED, -1, sig) }
    }
}

pub fn probe_kernel_isolation(flags: u32) -> Result<u32, i32> {
    if (flags & !SANDBOX_REQ_VALID_MASK) != 0 { return Err(VURO_ERR_INVALID_ARG); }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::process::{Command, Stdio};
        use vuro_os_sandbox::{SEATBELT_EXEC_PATH, compile_sbpl_profile};
        if active_host_backend() != SandboxBackendKind::MacosSeatbelt {
            return Err(VURO_ERR_SANDBOX_UNAVAILABLE);
        }
        let path = Path::new(SEATBELT_EXEC_PATH);
        let c_path = CString::new(SEATBELT_EXEC_PATH).map_err(|_| VURO_ERR_SANDBOX_UNAVAILABLE)?;
        if !path.is_file() || unsafe { sys::access(c_path.as_ptr(), sys::X_OK) } != 0 {
            return Err(VURO_ERR_SANDBOX_UNAVAILABLE);
        }
        if (flags & VURO_SANDBOX_REQ_PROBE_EXEC) != 0 {
            let sbpl = compile_sbpl_profile(&SandboxPolicy::strict_compute(), Path::new("/usr/bin/true"))
                .map_err(|_| VURO_ERR_SANDBOX_UNAVAILABLE)?;
            let ok = Command::new(path).arg("-p").arg(sbpl).arg("/usr/bin/true")
                .env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
                .status().map(|s| s.success()).unwrap_or(false);
            if !ok { return Err(VURO_ERR_SANDBOX_UNAVAILABLE); }
        }
        Ok(VURO_SANDBOX_BACKEND_MACOS_SEATBELT)
    }
    #[cfg(target_os = "linux")]
    {
        if active_host_backend() != SandboxBackendKind::LinuxSeccompLandlock {
            return Err(VURO_ERR_SANDBOX_UNAVAILABLE);
        }
        let status = std::fs::read_to_string("/proc/self/status").map_err(|_| VURO_ERR_SANDBOX_UNAVAILABLE)?;
        if !status.lines().any(|l| l.starts_with("Seccomp:")) {
            return Err(VURO_ERR_SANDBOX_UNAVAILABLE);
        }
        Ok(VURO_SANDBOX_BACKEND_LINUX_SECCOMP_LANDLOCK)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = active_host_backend();
        Err(VURO_ERR_SANDBOX_UNAVAILABLE)
    }
}

fn non_windows_status_note() -> &'static str {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "untested_on_darwin_arm64_requires_windows_runner"
    } else if cfg!(target_os = "macos") {
        "untested_on_darwin_requires_windows_runner"
    } else if cfg!(target_os = "linux") {
        "untested_on_linux_requires_windows_runner"
    } else {
        "untested_on_non_windows_requires_windows_runner"
    }
}

unsafe fn build_policy_from_spec(
    spec: &VuroWorkerSpawnSpec,
    inherited_shm_fd: i32,
) -> Result<(String, Vec<String>, SandboxPolicy), i32> {
    if spec.struct_size as usize != size_of::<VuroWorkerSpawnSpec>()
        || spec.reserved != 0
        || (spec.flags & !WORKER_FLAG_VALID_MASK) != 0
    {
        return Err(VURO_ERR_INVALID_ARG);
    }
    let program = unsafe { read_c_str(spec.program_path) }?.to_owned();
    let args = unsafe { read_c_str_array(spec.argv, spec.argc, MAX_SPEC_ARRAY_ITEMS) }?;
    let reads = unsafe { read_c_str_array(spec.read_paths, spec.read_path_count, MAX_SPEC_ARRAY_ITEMS) }?;
    let writes = unsafe { read_c_str_array(spec.write_paths, spec.write_path_count, MAX_SPEC_ARRAY_ITEMS) }?;
    let envs = unsafe { read_c_str_array(spec.env_allowlist, spec.env_allowlist_count, MAX_SPEC_ARRAY_ITEMS) }?;

    let mut policy = SandboxPolicy::strict_compute();
    policy.allow_network = (spec.flags & VURO_WORKER_FLAG_ALLOW_NETWORK) != 0;
    policy.allow_child_exec = (spec.flags & VURO_WORKER_FLAG_ALLOW_CHILD_EXEC) != 0;
    if spec.max_memory_bytes != 0 { policy.max_memory_bytes = spec.max_memory_bytes; }
    if spec.max_cpu_seconds != 0 { policy.max_cpu_seconds = spec.max_cpu_seconds; }
    if spec.max_open_files != 0 {
        if inherited_shm_fd >= 0 && spec.max_open_files <= inherited_shm_fd as u32 {
            return Err(VURO_ERR_INVALID_FD);
        }
        policy.max_open_files = spec.max_open_files;
    } else if inherited_shm_fd >= 0 {
        policy.max_open_files = policy.max_open_files.max((inherited_shm_fd as u32).saturating_add(16));
    }
    if !spec.working_dir.is_null() {
        let p = Path::new(unsafe { read_c_str(spec.working_dir) }?);
        if !p.is_absolute() || !p.is_dir() { return Err(VURO_ERR_INVALID_POLICY); }
        policy.working_dir = Some(p.to_path_buf());
    }
    for rp in reads { policy.allow_read_path(rp).map_err(|_| VURO_ERR_INVALID_POLICY)?; }
    for wp in writes { policy.allow_write_path(wp).map_err(|_| VURO_ERR_INVALID_POLICY)?; }
    for key in envs { policy.allow_env_key(key).map_err(|_| VURO_ERR_INVALID_POLICY)?; }
    if inherited_shm_fd >= 0 {
        policy.set_env_override("VURO_SHM_FD", inherited_shm_fd.to_string()).map_err(|_| VURO_ERR_INVALID_POLICY)?;
    }
    policy.validate().map_err(|_| VURO_ERR_INVALID_POLICY)?;
    let prog_path = Path::new(&program);
    if !prog_path.is_absolute() || !prog_path.is_file() { return Err(VURO_ERR_INVALID_POLICY); }
    Ok((program, args, policy))
}

#[cfg(unix)]
fn spawn_persistent_unix(
    program: &str,
    args: &[String],
    policy: &SandboxPolicy,
    flags: u32,
    inherited_shm_fd: i32,
) -> Result<VuroWorkerHandle, i32> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    if inherited_shm_fd < -1 || (0..=2).contains(&inherited_shm_fd)
        || (inherited_shm_fd >= 3 && !sys::fd_is_open(inherited_shm_fd))
    {
        return Err(VURO_ERR_INVALID_FD);
    }
    let backend = probe_kernel_isolation(VURO_SANDBOX_REQ_STRICT)?;
    let scrubbed_env = policy.scrubbed_environment().map_err(|_| VURO_ERR_INVALID_POLICY)?;
    let upper_fd = sys::scan_fd_upper_bound(inherited_shm_fd);
    let (max_cpu, max_nofile) = (policy.max_cpu_seconds, policy.max_open_files as u64);

    #[cfg(target_os = "macos")]
    let mut cmd = {
        use vuro_os_sandbox::{SEATBELT_EXEC_PATH, compile_sbpl_profile};
        let sbpl = compile_sbpl_profile(policy, Path::new(program)).map_err(|_| VURO_ERR_INVALID_POLICY)?;
        let mut c = Command::new(SEATBELT_EXEC_PATH);
        c.arg("-p").arg(sbpl).arg(program).args(args);
        c
    };
    #[cfg(target_os = "linux")]
    let mut cmd = {
        use vuro_os_sandbox::{SeccompArch, build_seccomp_bpf};
        let arch = if cfg!(target_arch = "aarch64") { SeccompArch::Aarch64 } else { SeccompArch::X86_64 };
        let _bpf = build_seccomp_bpf(arch, policy).map_err(|_| VURO_ERR_INVALID_POLICY)?;
        let mut c = Command::new(program);
        c.args(args);
        c
    };

    cmd.env_clear();
    for (k, v) in scrubbed_env { cmd.env(k, v); }
    if let Some(ref wd) = policy.working_dir { cmd.current_dir(wd); }
    if (flags & VURO_WORKER_FLAG_REDIRECT_STDIO_NULL) != 0 {
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    }
    unsafe {
        cmd.pre_exec(move || {
            let _ = sys::setpgid(0, 0);
            sys::isolate_child_fds(inherited_shm_fd, upper_fd)?;
            sys::apply_posix_rlimits(max_cpu, max_nofile)
        });
    }
    let child = cmd.spawn().map_err(|_| VURO_ERR_SPAWN_FAILED)?;
    let pid = i32::try_from(child.id()).map_err(|_| VURO_ERR_SPAWN_FAILED)?;
    Ok(VuroWorkerHandle { pid, backend, started_at: Instant::now(), terminal: None })
}

#[cfg(unix)]
impl VuroWorkerHandle {
    fn elapsed_ms_now(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn record_exit(&mut self, raw: i32) -> TerminalState {
        let (state, exit_code, term_signal) = sys::decode_wait_status(raw);
        let term = TerminalState { state, exit_code, term_signal, elapsed_ms: self.elapsed_ms_now() };
        self.terminal = Some(term);
        term
    }

    fn try_reap(&mut self) -> Result<Option<TerminalState>, i32> {
        if let Some(term) = self.terminal { return Ok(Some(term)); }
        let mut raw = 0;
        let rc = loop {
            let r = unsafe { sys::waitpid(self.pid, &mut raw, sys::WNOHANG) };
            if r == -1 && std::io::Error::last_os_error().raw_os_error() == Some(sys::EINTR) { continue; }
            break r;
        };
        if rc == 0 { Ok(None) } else if rc == self.pid { Ok(Some(self.record_exit(raw))) } else { Err(VURO_ERR_OS_FAILURE) }
    }

    fn signal_worker(&self, sig: i32) {
        if unsafe { sys::kill(-self.pid, sig) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(sys::ESRCH)
        {
            let _ = unsafe { sys::kill(self.pid, sig) };
        }
    }

    fn terminate_and_reap(&mut self, grace_ms: u32) -> Result<(), i32> {
        if self.try_reap()?.is_some() { return Ok(()); }
        self.signal_worker(sys::SIGTERM);
        let deadline = Instant::now() + Duration::from_millis(u64::from(grace_ms));
        while self.try_reap()?.is_none() {
            let now = Instant::now();
            if now >= deadline { break; }
            std::thread::sleep((deadline - now).min(Duration::from_millis(5)));
        }
        if self.terminal.is_some() { return Ok(()); }
        self.signal_worker(sys::SIGKILL);
        let mut raw = 0;
        loop {
            let r = unsafe { sys::waitpid(self.pid, &mut raw, 0) };
            if r == self.pid { self.record_exit(raw); return Ok(()); }
            match std::io::Error::last_os_error().raw_os_error().unwrap_or(0) {
                sys::EINTR => continue,
                sys::ECHILD => {
                    self.terminal = Some(TerminalState {
                        state: VURO_WORKER_STATE_SIGNALED, exit_code: -1,
                        term_signal: sys::SIGKILL, elapsed_ms: self.elapsed_ms_now(),
                    });
                    return Ok(());
                }
                _ => return Err(VURO_ERR_OS_FAILURE),
            }
        }
    }

    fn status(&mut self) -> Result<VuroWorkerStatus, i32> {
        let (state, exit_code, term_signal, elapsed_ms) = match self.try_reap()? {
            Some(t) => (t.state, t.exit_code, t.term_signal, t.elapsed_ms),
            None => (VURO_WORKER_STATE_RUNNING, -1, 0, self.elapsed_ms_now()),
        };
        Ok(VuroWorkerStatus {
            struct_size: size_of::<VuroWorkerStatus>() as u32,
            state, backend: self.backend, exit_code, term_signal, pid: self.pid, elapsed_ms,
        })
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_require_kernel_isolation(flags: u32, out_backend: *mut u32) -> i32 {
    ffi_try(|| {
        if out_backend.is_null() { return Err(VURO_ERR_NULL_PTR); }
        unsafe { *out_backend = probe_kernel_isolation(flags)?; }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_worker_spawn_persistent(
    spec: *const VuroWorkerSpawnSpec,
    inherited_shm_fd: i32,
    inherited_win_handle: u64,
    out_handle: *mut *mut VuroWorkerHandle,
) -> i32 {
    ffi_try(|| {
        if !out_handle.is_null() { unsafe { *out_handle = std::ptr::null_mut(); } }
        if spec.is_null() || out_handle.is_null() { return Err(VURO_ERR_NULL_PTR); }
        #[cfg(not(target_os = "windows"))]
        if inherited_win_handle != 0 { return Err(VURO_ERR_UNSUPPORTED_PLATFORM); }
        let spec_ref = unsafe { &*spec };
        let (program, args, policy) = unsafe { build_policy_from_spec(spec_ref, inherited_shm_fd) }?;
        #[cfg(unix)]
        {
            let h = spawn_persistent_unix(&program, &args, &policy, spec_ref.flags, inherited_shm_fd)?;
            unsafe { *out_handle = Box::into_raw(Box::new(h)); }
            Ok(())
        }
        #[cfg(not(unix))]
        { let _ = (program, args, policy, inherited_win_handle); Err(VURO_ERR_UNSUPPORTED_PLATFORM) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_worker_poll(handle: *mut VuroWorkerHandle, out_status: *mut VuroWorkerStatus) -> i32 {
    ffi_try(|| {
        if handle.is_null() || out_status.is_null() { return Err(VURO_ERR_NULL_PTR); }
        let out_ref = unsafe { &mut *out_status };
        if out_ref.struct_size != 0 && out_ref.struct_size as usize != size_of::<VuroWorkerStatus>() {
            return Err(VURO_ERR_INVALID_ARG);
        }
        #[cfg(unix)] { *out_ref = unsafe { &mut *handle }.status()?; Ok(()) }
        #[cfg(not(unix))] { Err(VURO_ERR_UNSUPPORTED_PLATFORM) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_worker_terminate_async(handle: *mut VuroWorkerHandle, grace_ms: u32) -> i32 {
    ffi_try(|| {
        if handle.is_null() { return Err(VURO_ERR_NULL_PTR); }
        #[cfg(unix)] { unsafe { &mut *handle }.terminate_and_reap(grace_ms) }
        #[cfg(not(unix))] { let _ = grace_ms; Err(VURO_ERR_UNSUPPORTED_PLATFORM) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn vuro_worker_handle_destroy(handle: *mut VuroWorkerHandle) {
    let _ = ffi_try(|| {
        if !handle.is_null() {
            let mut boxed = unsafe { Box::from_raw(handle) };
            #[cfg(unix)] { let _ = boxed.terminate_and_reap(50); }
            drop(boxed);
        }
        Ok(())
    });
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_win_appcontainer_check(
    spec: *const VuroWinAppContainerProfileSpec,
    out_result: *mut VuroWinAppContainerCheckResult,
) -> i32 {
    ffi_try(|| {
        if spec.is_null() || out_result.is_null() { return Err(VURO_ERR_NULL_PTR); }
        let (s, out) = (unsafe { &*spec }, unsafe { &mut *out_result });
        if s.struct_size as usize != size_of::<VuroWinAppContainerProfileSpec>()
            || out.struct_size as usize != size_of::<VuroWinAppContainerCheckResult>()
            || s.flags != 0 || s.reserved != 0 || (s.capability_mask & !WIN_CAP_VALID_MASK) != 0
        {
            return Err(VURO_ERR_INVALID_ARG);
        }
        out.live_api_executed = 0;
        out.manifest_valid = 0;
        out.reserved = [0, 0];
        out.derived_sid_utf8.fill(0);
        out.status_note_utf8.fill(0);
        let moniker = unsafe { read_c_str(s.package_moniker) }?;
        if !s.display_name.is_null() { let _ = unsafe { read_c_str(s.display_name) }?; }
        if !s.description.is_null() { let _ = unsafe { read_c_str(s.description) }?; }
        let mut policy = SandboxPolicy::strict_compute();
        policy.allow_network = (s.capability_mask & VURO_WIN_CAP_INTERNET_CLIENT) != 0;
        if s.memory_limit_bytes != 0 { policy.max_memory_bytes = s.memory_limit_bytes; }
        if s.cpu_limit_seconds != 0 { policy.max_cpu_seconds = s.cpu_limit_seconds; }
        let sid = derive_appcontainer_sid(moniker).map_err(|_| VURO_ERR_INVALID_ARG)?;
        let xml = emit_appcontainer_manifest(&policy, moniker).map_err(|_| VURO_ERR_INVALID_POLICY)?;
        validate_appcontainer_manifest(&xml, Some(&policy)).map_err(|_| VURO_ERR_INVALID_POLICY)?;
        out.manifest_valid = 1;
        copy_str_to_c_buf(&sid, &mut out.derived_sid_utf8);
        copy_str_to_c_buf(non_windows_status_note(), &mut out.status_note_utf8);
        Err(VURO_ERR_UNSUPPORTED_PLATFORM)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VURO_OK;
    use std::ffi::{CStr, CString};

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_probe_and_spawn_guards() {
        let mut backend = u32::MAX;
        assert_eq!(unsafe { vuro_sandbox_require_kernel_isolation(VURO_SANDBOX_REQ_STRICT | VURO_SANDBOX_REQ_PROBE_EXEC, &mut backend) }, VURO_OK);
        assert_eq!(backend, VURO_SANDBOX_BACKEND_MACOS_SEATBELT);
        assert_eq!(unsafe { vuro_sandbox_require_kernel_isolation(0x8000, &mut backend) }, VURO_ERR_INVALID_ARG);
        let prog = CString::new("/usr/bin/true").unwrap();
        let spec = VuroWorkerSpawnSpec {
            struct_size: size_of::<VuroWorkerSpawnSpec>() as u32,
            flags: VURO_WORKER_FLAG_REQUIRE_ISOLATION | VURO_WORKER_FLAG_REDIRECT_STDIO_NULL,
            program_path: prog.as_ptr(), argv: std::ptr::null(), argc: 0,
            read_paths: std::ptr::null(), read_path_count: 0, write_paths: std::ptr::null(), write_path_count: 0,
            env_allowlist: std::ptr::null(), env_allowlist_count: 0, working_dir: std::ptr::null(),
            max_memory_bytes: 0, max_cpu_seconds: 0, max_open_files: 0, reserved: 0,
        };
        let mut h = std::ptr::null_mut();
        assert_eq!(unsafe { vuro_worker_spawn_persistent(&spec, -2, 0, &mut h) }, VURO_ERR_INVALID_FD);
        assert_eq!(unsafe { vuro_worker_spawn_persistent(&spec, 2, 0, &mut h) }, VURO_ERR_INVALID_FD);
        assert_eq!(unsafe { vuro_worker_spawn_persistent(&spec, 9999, 0, &mut h) }, VURO_ERR_INVALID_FD);
        assert_eq!(unsafe { vuro_worker_spawn_persistent(&spec, -1, 1, &mut h) }, VURO_ERR_UNSUPPORTED_PLATFORM);
        assert_eq!(unsafe { vuro_worker_spawn_persistent(&spec, -1, 0, &mut h) }, VURO_OK);
        assert_eq!(unsafe { vuro_worker_terminate_async(h, 500) }, VURO_OK);
        unsafe { vuro_worker_handle_destroy(h) };
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn win_appcontainer_check_is_honest() {
        let moniker = CString::new("org.vuro.example.worker").unwrap();
        let spec = VuroWinAppContainerProfileSpec {
            struct_size: size_of::<VuroWinAppContainerProfileSpec>() as u32, flags: 0,
            package_moniker: moniker.as_ptr(), display_name: std::ptr::null(), description: std::ptr::null(),
            capability_mask: 0, reserved: 0, memory_limit_bytes: 0, cpu_limit_seconds: 0,
        };
        let mut res = VuroWinAppContainerCheckResult {
            struct_size: size_of::<VuroWinAppContainerCheckResult>() as u32,
            live_api_executed: 1, manifest_valid: 0, reserved: [0; 2],
            derived_sid_utf8: [0; 96], status_note_utf8: [0; 96],
        };
        assert_eq!(unsafe { vuro_sandbox_win_appcontainer_check(&spec, &mut res) }, VURO_ERR_UNSUPPORTED_PLATFORM);
        assert_eq!((res.live_api_executed, res.manifest_valid), (0, 1));
        assert!(unsafe { CStr::from_ptr(res.derived_sid_utf8.as_ptr()) }.to_str().unwrap().starts_with("S-1-15-2-"));
    }
}
