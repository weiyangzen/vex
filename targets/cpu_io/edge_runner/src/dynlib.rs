//! Pure-Rust dynamic loader (`dlopen`/`dlsym`/`dlclose`) for `.vuro`-compiled FaaS handlers.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;

use vuro_hardening::VuroStackGuard;

#[cfg(target_os = "macos")]
const RTLD_NOW_LOCAL: c_int = 0x2 | 0x4;

#[cfg(not(target_os = "macos"))]
const RTLD_NOW_LOCAL: c_int = 0x2;

#[cfg_attr(target_os = "linux", link(name = "dl"))]
extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dlerror() -> *const c_char;
}

pub type EdgeInvokeGuardedFn = unsafe extern "C" fn(
    payload: *const u8,
    len: usize,
    max_depth: u64,
    seed_lo: u64,
    seed_hi: u64,
    guard: *const VuroStackGuard,
    spin_dos: i32,
    out_digest: *mut u64,
) -> i32;

pub type FaasInvokeFn = unsafe extern "C" fn(
    req_json: *const c_char,
    resp_buf: *mut c_char,
    resp_cap: usize,
) -> i32;

/// RAII handle to a `dlopen`-loaded `.vuro`-compiled shared library.
pub struct LoadedEdgeHandler {
    handle: *mut c_void,
    invoke_guarded: EdgeInvokeGuardedFn,
    faas_invoke: FaasInvokeFn,
}

// The loaded native handler holds only immutable code pointers and invokes
// pure/guarded `.vuro` functions with caller-owned per-tenant state.
unsafe impl Send for LoadedEdgeHandler {}
unsafe impl Sync for LoadedEdgeHandler {}

impl LoadedEdgeHandler {
    pub fn load(lib_path: &Path) -> Result<Self, String> {
        let c_path = CString::new(lib_path.to_string_lossy().as_bytes())
            .map_err(|_| "invalid library path containing NUL".to_string())?;
        let handle = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW_LOCAL) };
        if handle.is_null() {
            return Err(format!("dlopen({}) failed: {}", lib_path.display(), last_dlerror()));
        }

        let sym_guarded = resolve_symbol(handle, "vuro_edge_invoke_guarded").map_err(|e| {
            unsafe { dlclose(handle) };
            e
        })?;
        let sym_faas = resolve_symbol(handle, "vuro_faas_invoke").map_err(|e| {
            unsafe { dlclose(handle) };
            e
        })?;

        let invoke_guarded: EdgeInvokeGuardedFn = unsafe { std::mem::transmute(sym_guarded) };
        let faas_invoke: FaasInvokeFn = unsafe { std::mem::transmute(sym_faas) };
        Ok(Self { handle, invoke_guarded, faas_invoke })
    }

    /// Invokes the `.vuro`-compiled handler under a caller-owned `VuroStackGuard`.
    pub fn invoke_guarded(
        &self,
        payload: &[u8],
        max_depth: u64,
        seed_lo: u64,
        seed_hi: u64,
        guard: &VuroStackGuard,
        spin_dos: bool,
    ) -> Result<u64, i32> {
        let mut digest: u64 = 0;
        let ptr = if payload.is_empty() { std::ptr::null() } else { payload.as_ptr() };
        let rc = unsafe {
            (self.invoke_guarded)(
                ptr,
                payload.len(),
                max_depth,
                seed_lo,
                seed_hi,
                guard as *const VuroStackGuard,
                if spin_dos { 1 } else { 0 },
                &mut digest as *mut u64,
            )
        };
        if rc == 0 { Ok(digest) } else { Err(rc) }
    }

    /// Calls the `vuro-c11` `TargetKind::Faas` generated `vuro_faas_invoke` entrypoint.
    pub fn call_faas_smoke(&self, req_json: &str) -> Result<String, i32> {
        let c_req = CString::new(req_json).map_err(|_| -2i32)?;
        let mut buf = vec![0u8; 256];
        let rc = unsafe {
            (self.faas_invoke)(c_req.as_ptr(), buf.as_mut_ptr() as *mut c_char, buf.len())
        };
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let text = String::from_utf8_lossy(&buf[..end]).into_owned();
        if rc == 0 || !text.is_empty() { Ok(text) } else { Err(rc) }
    }
}

impl Drop for LoadedEdgeHandler {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { dlclose(self.handle) };
            self.handle = std::ptr::null_mut();
        }
    }
}

fn resolve_symbol(handle: *mut c_void, name: &str) -> Result<*mut c_void, String> {
    let c_sym = CString::new(name).map_err(|_| format!("invalid symbol name '{name}'"))?;
    let ptr = unsafe { dlsym(handle, c_sym.as_ptr()) };
    if ptr.is_null() {
        return Err(format!("dlsym('{name}') failed: {}", last_dlerror()));
    }
    Ok(ptr)
}

fn last_dlerror() -> String {
    unsafe {
        let err = dlerror();
        if err.is_null() {
            "unknown dlerror".to_string()
        } else {
            CStr::from_ptr(err).to_string_lossy().into_owned()
        }
    }
}
