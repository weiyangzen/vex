//! VURO OS-Level Process & Wasm Linear-Memory Sandbox Substrate (`vuro-os-sandbox`).
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! Replaces in-process-only isolation with real operating-system kernel enforcement:
//! - [`policy`]: Declarative [`SandboxPolicy`] (read/write filesystem allowlists, network toggle,
//!   memory/CPU/FD/wall-clock quotas, and dynamic-linker-safe environment scrubbing).
//! - [`macos_seatbelt`]: Apple Seatbelt SBPL profile compiler (`(version 1) (deny default) ...`)
//!   with firmlink/symlink canonicalization and injection-proof string escaping.
//! - [`linux_seccomp`]: Linux `prctl(PR_SET_NO_NEW_PRIVS, 1)`, classic BPF `seccomp` syscall filter
//!   (`x86_64` & `aarch64`), Landlock LSM filesystem/network rulesets, unprivileged `userns` probe,
//!   and `RLIMIT_AS` virtual memory enforcement.
//! - [`windows_appcontainer`]: Deterministic SHA-256 UTF-16LE AppContainer SID derivation
//!   (`S-1-15-2-...`), capability SID mapping, Job Object quota emitter, and XML manifest validator.
//! - [`wasm_guard`]: Hardware MMU `PROT_NONE` leading/trailing guard-page Wasm linear-memory cage
//!   (`mmap` / `mprotect` + `vuro-hardening` atomic `SandboxQuota`).
//! - [`runner`]: Cross-OS process supervisor with `/usr/bin/sandbox-exec`, Linux `pre_exec` kernel
//!   lockdown, POSIX `setrlimit`, bounded stdio capture, and parent `SIGKILL` wall-clock watchdog.
//! - [`c_abi`]: Strict C11 ABI entry points (`include/vuro_os_sandbox.h`).

pub mod c_abi;
pub mod linux_seccomp;
pub mod macos_seatbelt;
pub mod policy;
pub mod runner;
pub mod wasm_guard;
pub mod windows_appcontainer;

use std::fmt;

pub use linux_seccomp::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, LandlockPlan, LinuxLayerMask, SECCOMP_RET_ALLOW,
    SECCOMP_RET_ERRNO_EPERM, SECCOMP_RET_KILL_PROCESS, SeccompArch, SockFilter,
    build_landlock_plan, build_seccomp_bpf, simulate_seccomp_bpf,
};
pub use macos_seatbelt::{SEATBELT_EXEC_PATH, compile_sbpl_profile};
pub use policy::{
    DEFAULT_MAX_CPU_SECONDS, DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_OPEN_FILES,
    DEFAULT_WALL_TIMEOUT_MS, MIN_MAX_MEMORY_BYTES, MIN_OPEN_FILES, SandboxPolicy,
};
pub use runner::{
    SandboxBackendKind, SandboxCommand, SandboxExitReason, SandboxRunReport, active_host_backend,
    compute_deterministic_digest, run_sandboxed,
};
pub use wasm_guard::{DEFAULT_WASM_GUARD_BYTES, WASM_32_MAX_ADDRESS_SPACE, WasmGuardCage};
pub use windows_appcontainer::{
    ValidatedAppContainerManifest, WinCapability, derive_appcontainer_sid,
    emit_appcontainer_manifest, validate_appcontainer_manifest,
};

/// Unified error returned across OS sandbox policy compilation, execution, and memory guard cages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    /// Policy numeric resource limit is out of valid range.
    InvalidLimit(&'static str),
    /// Filesystem path is empty, non-absolute, contains NUL/control bytes, or uses `..` traversal.
    InvalidPath(String),
    /// Environment variable key or value violates loader-hijack scrubbing rules.
    ForbiddenEnv(String),
    /// Manifest or profile validation failed.
    ManifestInvalid(String),
    /// Wasm linear-memory or process memory quota exceeded.
    QuotaExceeded { requested: u64, limit: u64 },
    /// Wasm linear-memory offset + length lies outside committed pages.
    OutOfBounds { offset: usize, len: usize, committed: usize },
    /// Failed to spawn or supervise sandboxed child process.
    SpawnFailed(String),
    /// Underlying operating-system kernel call returned an error code.
    OsError { context: &'static str, errno: i32 },
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SandboxError::InvalidLimit(msg) => write!(f, "invalid sandbox resource limit: {msg}"),
            SandboxError::InvalidPath(p) => write!(f, "invalid sandbox path: {p}"),
            SandboxError::ForbiddenEnv(k) => write!(f, "forbidden sandbox environment variable: {k}"),
            SandboxError::ManifestInvalid(m) => write!(f, "invalid sandbox manifest: {m}"),
            SandboxError::QuotaExceeded { requested, limit } => {
                write!(f, "sandbox memory quota exceeded ({requested} > {limit} bytes)")
            }
            SandboxError::OutOfBounds { offset, len, committed } => {
                write!(
                    f,
                    "wasm guard cage out-of-bounds access (offset={offset}, len={len}, committed={committed})"
                )
            }
            SandboxError::SpawnFailed(msg) => write!(f, "sandbox child spawn failed: {msg}"),
            SandboxError::OsError { context, errno } => {
                write!(f, "sandbox OS kernel error in {context} (errno={errno})")
            }
        }
    }
}

impl std::error::Error for SandboxError {}
