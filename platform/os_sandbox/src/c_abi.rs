//! C11 ABI entry points exported in `libvuro_os_sandbox.a` (`include/vuro_os_sandbox.h`).

use std::ffi::CStr;
use std::os::raw::c_char;
use std::path::Path;
use std::{ptr, slice};

use crate::SandboxError;
use crate::macos_seatbelt::compile_sbpl_profile;
use crate::policy::SandboxPolicy;
use crate::runner::{SandboxCommand, run_sandboxed};
use crate::wasm_guard::WasmGuardCage;
use crate::windows_appcontainer::emit_appcontainer_manifest;

pub const VURO_SANDBOX_OK: i32 = 0;
pub const VURO_SANDBOX_ERR_NULL_PTR: i32 = -1;
pub const VURO_SANDBOX_ERR_INVALID_POLICY: i32 = -2;
pub const VURO_SANDBOX_ERR_INVALID_PATH: i32 = -3;
pub const VURO_SANDBOX_ERR_FORBIDDEN_ENV: i32 = -4;
pub const VURO_SANDBOX_ERR_BUFFER_TOO_SMALL: i32 = -5;
pub const VURO_SANDBOX_ERR_QUOTA_EXCEEDED: i32 = -6;
pub const VURO_SANDBOX_ERR_OUT_OF_BOUNDS: i32 = -7;
pub const VURO_SANDBOX_ERR_SPAWN_FAILED: i32 = -8;
pub const VURO_SANDBOX_ERR_OS_FAILURE: i32 = -9;
pub const VURO_SANDBOX_ERR_UTF8: i32 = -10;

/// C11-compatible execution result descriptor matching `VuroSandboxExecResult` in `vuro_os_sandbox.h`.
#[repr(C)]
pub struct VuroSandboxExecResult {
    pub backend: u32,
    pub exit_kind: u32,
    pub exit_code: i32,
    pub term_signal: i32,
    pub timed_out: bool,
    pub _pad: [u8; 7],
    pub elapsed_ms: u64,
    pub stdout_len: usize,
    pub stderr_len: usize,
}

fn map_err(err: SandboxError) -> i32 {
    match err {
        SandboxError::InvalidLimit(_) | SandboxError::ManifestInvalid(_) => VURO_SANDBOX_ERR_INVALID_POLICY,
        SandboxError::InvalidPath(_) => VURO_SANDBOX_ERR_INVALID_PATH,
        SandboxError::ForbiddenEnv(_) => VURO_SANDBOX_ERR_FORBIDDEN_ENV,
        SandboxError::QuotaExceeded { .. } => VURO_SANDBOX_ERR_QUOTA_EXCEEDED,
        SandboxError::OutOfBounds { .. } => VURO_SANDBOX_ERR_OUT_OF_BOUNDS,
        SandboxError::SpawnFailed(_) => VURO_SANDBOX_ERR_SPAWN_FAILED,
        SandboxError::OsError { .. } => VURO_SANDBOX_ERR_OS_FAILURE,
    }
}

unsafe fn read_cstr<'a>(raw: *const c_char) -> Result<&'a str, i32> {
    if raw.is_null() { return Err(VURO_SANDBOX_ERR_NULL_PTR); }
    CStr::from_ptr(raw).to_str().map_err(|_| VURO_SANDBOX_ERR_UTF8)
}

unsafe fn write_str_out(text: &str, out_buf: *mut c_char, buf_cap: usize, out_len: *mut usize) -> i32 {
    let bytes = text.as_bytes();
    if !out_len.is_null() { *out_len = bytes.len(); }
    if out_buf.is_null() {
        return if buf_cap == 0 { VURO_SANDBOX_OK } else { VURO_SANDBOX_ERR_NULL_PTR };
    }
    if buf_cap <= bytes.len() { return VURO_SANDBOX_ERR_BUFFER_TOO_SMALL; }
    ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf as *mut u8, bytes.len());
    *(out_buf as *mut u8).add(bytes.len()) = 0;
    VURO_SANDBOX_OK
}

// --- Declarative SandboxPolicy C-ABI ---

#[no_mangle]
pub extern "C" fn vuro_sandbox_policy_create_strict() -> *mut SandboxPolicy {
    Box::into_raw(Box::new(SandboxPolicy::strict_compute()))
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_policy_destroy(policy: *mut SandboxPolicy) {
    if !policy.is_null() { drop(Box::from_raw(policy)); }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_policy_allow_read(policy: *mut SandboxPolicy, abs_path: *const c_char) -> i32 {
    let Some(p) = policy.as_mut() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    match read_cstr(abs_path) { Ok(s) => p.allow_read_path(s).map_or_else(map_err, |_| VURO_SANDBOX_OK), Err(rc) => rc }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_policy_allow_write(policy: *mut SandboxPolicy, abs_path: *const c_char) -> i32 {
    let Some(p) = policy.as_mut() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    match read_cstr(abs_path) { Ok(s) => p.allow_write_path(s).map_or_else(map_err, |_| VURO_SANDBOX_OK), Err(rc) => rc }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_policy_allow_env(policy: *mut SandboxPolicy, env_key: *const c_char) -> i32 {
    let Some(p) = policy.as_mut() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    match read_cstr(env_key) { Ok(s) => p.allow_env_key(s).map_or_else(map_err, |_| VURO_SANDBOX_OK), Err(rc) => rc }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_policy_set_network(policy: *mut SandboxPolicy, allow_network: bool) -> i32 {
    let Some(p) = policy.as_mut() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    p.allow_network = allow_network;
    VURO_SANDBOX_OK
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_policy_set_child_exec(policy: *mut SandboxPolicy, allow_child_exec: bool) -> i32 {
    let Some(p) = policy.as_mut() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    p.allow_child_exec = allow_child_exec;
    VURO_SANDBOX_OK
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_policy_set_limits(
    policy: *mut SandboxPolicy,
    max_memory_bytes: u64,
    max_cpu_seconds: u64,
    wall_timeout_ms: u64,
    max_open_files: u32,
) -> i32 {
    let Some(p) = policy.as_mut() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    let prev = (p.max_memory_bytes, p.max_cpu_seconds, p.wall_timeout_ms, p.max_open_files);
    p.max_memory_bytes = max_memory_bytes;
    p.max_cpu_seconds = max_cpu_seconds;
    p.wall_timeout_ms = wall_timeout_ms;
    p.max_open_files = max_open_files;
    if let Err(e) = p.validate() {
        (p.max_memory_bytes, p.max_cpu_seconds, p.wall_timeout_ms, p.max_open_files) = prev;
        return map_err(e);
    }
    VURO_SANDBOX_OK
}

// --- Policy Compilation & Sandboxed Execution C-ABI ---

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_compile_macos_sbpl(
    policy: *const SandboxPolicy,
    program_path: *const c_char,
    out_buf: *mut c_char,
    buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let Some(p) = policy.as_ref() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    let prog = match read_cstr(program_path) { Ok(v) => v, Err(rc) => return rc };
    compile_sbpl_profile(p, Path::new(prog)).map_or_else(map_err, |s| write_str_out(&s, out_buf, buf_cap, out_len))
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_emit_appcontainer_manifest(
    policy: *const SandboxPolicy,
    package_moniker: *const c_char,
    out_buf: *mut c_char,
    buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let Some(p) = policy.as_ref() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    let moniker = match read_cstr(package_moniker) { Ok(v) => v, Err(rc) => return rc };
    emit_appcontainer_manifest(p, moniker).map_or_else(map_err, |x| write_str_out(&x, out_buf, buf_cap, out_len))
}

#[no_mangle]
pub unsafe extern "C" fn vuro_sandbox_exec(
    policy: *const SandboxPolicy,
    program_path: *const c_char,
    argv: *const *const c_char,
    argc: usize,
    out_result: *mut VuroSandboxExecResult,
) -> i32 {
    let Some(p) = policy.as_ref() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    if out_result.is_null() || (argc > 0 && argv.is_null()) { return VURO_SANDBOX_ERR_NULL_PTR; }
    let prog = match read_cstr(program_path) { Ok(v) => v, Err(rc) => return rc };
    let mut args = Vec::with_capacity(argc);
    for i in 0..argc {
        match read_cstr(*argv.add(i)) { Ok(s) => args.push(s.to_string()), Err(rc) => return rc }
    }
    match run_sandboxed(p, &SandboxCommand::new(prog).args(args)) {
        Ok(rep) => {
            *out_result = VuroSandboxExecResult {
                backend: rep.backend as u32,
                exit_kind: rep.exit_reason.c_kind(),
                exit_code: rep.exit_code.unwrap_or(-1),
                term_signal: rep.term_signal.unwrap_or(0),
                timed_out: rep.timed_out,
                _pad: [0u8; 7],
                elapsed_ms: rep.elapsed_ms,
                stdout_len: rep.stdout.len(),
                stderr_len: rep.stderr.len(),
            };
            VURO_SANDBOX_OK
        }
        Err(e) => map_err(e),
    }
}

// --- Wasm Linear-Memory PROT_NONE Guard Cage C-ABI ---

#[no_mangle]
pub extern "C" fn vuro_wasm_cage_create(initial_pages: u32, max_pages: u32, memory_quota_bytes: u64) -> *mut WasmGuardCage {
    WasmGuardCage::new(initial_pages, max_pages, memory_quota_bytes).map_or(ptr::null_mut(), |c| Box::into_raw(Box::new(c)))
}

#[no_mangle]
pub unsafe extern "C" fn vuro_wasm_cage_destroy(cage: *mut WasmGuardCage) {
    if !cage.is_null() { drop(Box::from_raw(cage)); }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_wasm_cage_committed_pages(cage: *const WasmGuardCage) -> u32 {
    cage.as_ref().map_or(0, WasmGuardCage::committed_pages)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_wasm_cage_base_ptr(cage: *const WasmGuardCage) -> *const u8 {
    cage.as_ref().map_or(ptr::null(), WasmGuardCage::base_ptr)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_wasm_cage_grow(cage: *mut WasmGuardCage, delta_pages: u32, out_old_pages: *mut u32) -> i32 {
    let Some(c) = cage.as_mut() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    match c.grow(delta_pages) {
        Ok(old) => { if !out_old_pages.is_null() { *out_old_pages = old; } VURO_SANDBOX_OK }
        Err(e) => map_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn vuro_wasm_cage_write(cage: *mut WasmGuardCage, offset: usize, src: *const u8, len: usize) -> i32 {
    let Some(c) = cage.as_mut() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    if len > 0 && src.is_null() { return VURO_SANDBOX_ERR_NULL_PTR; }
    let bytes = if len == 0 { &[] } else { slice::from_raw_parts(src, len) };
    c.write_bytes(offset, bytes).map_or_else(map_err, |_| VURO_SANDBOX_OK)
}

#[no_mangle]
pub unsafe extern "C" fn vuro_wasm_cage_read(cage: *const WasmGuardCage, offset: usize, dst: *mut u8, len: usize) -> i32 {
    let Some(c) = cage.as_ref() else { return VURO_SANDBOX_ERR_NULL_PTR; };
    if len > 0 && dst.is_null() { return VURO_SANDBOX_ERR_NULL_PTR; }
    let out = if len == 0 { &mut [] } else { slice::from_raw_parts_mut(dst, len) };
    c.read_bytes(offset, out).map_or_else(map_err, |_| VURO_SANDBOX_OK)
}
