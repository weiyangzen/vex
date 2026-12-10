//! Declarative cross-OS [`SandboxPolicy`] with path-traversal rejection and environment scrubbing.

use std::path::{Component, Path, PathBuf};

use crate::SandboxError;

/// Default per-process virtual/physical memory cap (256 MiB).
pub const DEFAULT_MAX_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// Minimum allowed `max_memory_bytes` (64 KiB = 1 Wasm page).
pub const MIN_MAX_MEMORY_BYTES: u64 = 64 * 1024;
/// Default CPU time quota in seconds (`RLIMIT_CPU` / Job Object user-time).
pub const DEFAULT_MAX_CPU_SECONDS: u64 = 5;
/// Default parent watchdog wall-clock timeout in milliseconds.
pub const DEFAULT_WALL_TIMEOUT_MS: u64 = 2_000;
/// Default open file descriptor limit (`RLIMIT_NOFILE`).
pub const DEFAULT_MAX_OPEN_FILES: u32 = 64;
/// Minimum open file descriptors required for stdio + dynamic loader bootstrap.
pub const MIN_OPEN_FILES: u32 = 8;

/// Dynamic-linker and shell-startup variables unconditionally blocked from passing into sandboxes.
const FORBIDDEN_ENV_PREFIXES: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_PROFILE",
    "DYLD_",
    "BASH_ENV",
    "ENV",
    "IFS",
    "CDPATH",
    "GLOBIGNORE",
    "BASH_FUNC_",
];

/// Declarative security policy compiled into OS kernel enforcement primitives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// Absolute filesystem paths granted read-only access inside the sandbox.
    pub read_allowlist: Vec<PathBuf>,
    /// Absolute filesystem paths granted read + write + create + truncate access inside the sandbox.
    pub write_allowlist: Vec<PathBuf>,
    /// Whether outbound/inbound IP & socket networking is allowed (`false` by default).
    pub allow_network: bool,
    /// Whether the sandboxed worker may `execve` secondary child binaries (`false` by default).
    pub allow_child_exec: bool,
    /// Maximum virtual/committed memory budget in bytes (`RLIMIT_AS` / Job Object / Wasm quota).
    pub max_memory_bytes: u64,
    /// Maximum user+system CPU seconds (`RLIMIT_CPU`).
    pub max_cpu_seconds: u64,
    /// Hard wall-clock timeout in milliseconds enforced by parent `SIGKILL` watchdog.
    pub wall_timeout_ms: u64,
    /// Maximum open file descriptors (`RLIMIT_NOFILE`).
    pub max_open_files: u32,
    /// Explicit host environment variable names permitted to pass through environment scrubbing.
    pub env_allowlist: Vec<String>,
    /// Explicit `(key, value)` environment pairs injected after clearing host environment.
    pub env_overrides: Vec<(String, String)>,
    /// Optional absolute working directory for the sandboxed child process.
    pub working_dir: Option<PathBuf>,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self::strict_compute()
    }
}

impl SandboxPolicy {
    /// Least-privilege pure-compute sandbox policy:
    /// zero network, zero filesystem write paths, zero extra read paths, scrubbed environment.
    pub fn strict_compute() -> Self {
        Self {
            read_allowlist: Vec::new(),
            write_allowlist: Vec::new(),
            allow_network: false,
            allow_child_exec: false,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_cpu_seconds: DEFAULT_MAX_CPU_SECONDS,
            wall_timeout_ms: DEFAULT_WALL_TIMEOUT_MS,
            max_open_files: DEFAULT_MAX_OPEN_FILES,
            env_allowlist: Vec::new(),
            env_overrides: Vec::new(),
            working_dir: None,
        }
    }

    /// Builder-style helper adding a validated read-only allowlist path.
    pub fn allow_read_path(&mut self, path: impl AsRef<Path>) -> Result<&mut Self, SandboxError> {
        let p = validate_clean_abs_path(path.as_ref())?;
        if !self.read_allowlist.contains(&p) {
            self.read_allowlist.push(p);
        }
        Ok(self)
    }

    /// Builder-style helper adding a validated read-write allowlist path.
    pub fn allow_write_path(&mut self, path: impl AsRef<Path>) -> Result<&mut Self, SandboxError> {
        let p = validate_clean_abs_path(path.as_ref())?;
        if !self.write_allowlist.contains(&p) {
            self.write_allowlist.push(p);
        }
        Ok(self)
    }

    /// Builder-style helper permitting an environment variable key through scrubbing.
    pub fn allow_env_key(&mut self, key: impl Into<String>) -> Result<&mut Self, SandboxError> {
        let k = key.into();
        validate_env_key(&k)?;
        if !self.env_allowlist.contains(&k) {
            self.env_allowlist.push(k);
        }
        Ok(self)
    }

    /// Builder-style helper setting a static environment key/value override inside the sandbox.
    pub fn set_env_override(
        &mut self,
        key: impl Into<String>,
        val: impl Into<String>,
    ) -> Result<&mut Self, SandboxError> {
        let k = key.into();
        let v = val.into();
        validate_env_key(&k)?;
        if v.bytes().any(|b| b == 0) {
            return Err(SandboxError::ForbiddenEnv(format!("{k} contains NUL byte")));
        }
        if let Some(slot) = self.env_overrides.iter_mut().find(|(ek, _)| ek == &k) {
            slot.1 = v;
        } else {
            self.env_overrides.push((k, v));
        }
        Ok(self)
    }

    /// Validates all numeric limits, filesystem paths, and environment variable rules.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.max_memory_bytes < MIN_MAX_MEMORY_BYTES {
            return Err(SandboxError::InvalidLimit("max_memory_bytes must be >= 65536"));
        }
        if self.max_cpu_seconds == 0 {
            return Err(SandboxError::InvalidLimit("max_cpu_seconds must be >= 1"));
        }
        if self.wall_timeout_ms == 0 || self.wall_timeout_ms > 3_600_000 {
            return Err(SandboxError::InvalidLimit(
                "wall_timeout_ms must be in 1..=3_600_000",
            ));
        }
        if self.max_open_files < MIN_OPEN_FILES {
            return Err(SandboxError::InvalidLimit("max_open_files must be >= 8"));
        }

        for p in &self.read_allowlist {
            validate_clean_abs_path(p)?;
        }
        for p in &self.write_allowlist {
            validate_clean_abs_path(p)?;
        }
        if let Some(wd) = &self.working_dir {
            validate_clean_abs_path(wd)?;
        }
        for k in &self.env_allowlist {
            validate_env_key(k)?;
        }
        for (k, v) in &self.env_overrides {
            validate_env_key(k)?;
            if v.bytes().any(|b| b == 0) {
                return Err(SandboxError::ForbiddenEnv(format!("{k} contains NUL byte")));
            }
        }
        Ok(())
    }

    /// Produces a deterministic, scrubbed environment map (`PATH` + `LANG` + allowlisted keys).
    pub fn scrubbed_environment(&self) -> Result<Vec<(String, String)>, SandboxError> {
        self.validate()?;
        let mut env_out: Vec<(String, String)> = vec![
            ("PATH".to_string(), "/usr/bin:/bin".to_string()),
            ("LANG".to_string(), "C".to_string()),
            ("LC_ALL".to_string(), "C".to_string()),
        ];

        for key in &self.env_allowlist {
            if let Ok(val) = std::env::var(key) {
                if !val.bytes().any(|b| b == 0) {
                    upsert_env(&mut env_out, key.clone(), val);
                }
            }
        }
        for (k, v) in &self.env_overrides {
            upsert_env(&mut env_out, k.clone(), v.clone());
        }
        Ok(env_out)
    }
}

fn upsert_env(list: &mut Vec<(String, String)>, key: String, val: String) {
    if let Some(existing) = list.iter_mut().find(|(k, _)| k == &key) {
        existing.1 = val;
    } else {
        list.push((key, val));
    }
}

/// Validates that an environment variable key is non-empty, ASCII identifier-clean, and not a
/// dynamic-linker hijack vector (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, etc.).
pub fn validate_env_key(key: &str) -> Result<(), SandboxError> {
    if key.is_empty()
        || key.bytes().any(|b| b == 0 || b == b'=' || b < 0x20)
        || key.as_bytes()[0].is_ascii_digit()
    {
        return Err(SandboxError::ForbiddenEnv(key.to_string()));
    }
    let upper = key.to_ascii_uppercase();
    for prefix in FORBIDDEN_ENV_PREFIXES {
        if upper == *prefix || (prefix.ends_with('_') && upper.starts_with(prefix)) {
            return Err(SandboxError::ForbiddenEnv(key.to_string()));
        }
    }
    Ok(())
}

/// Validates that `path` is UTF-8 clean, strictly absolute, free of NUL/CR/LF control characters,
/// and contains zero `.` or `..` traversal components.
pub fn validate_clean_abs_path(path: &Path) -> Result<PathBuf, SandboxError> {
    let raw = path
        .to_str()
        .ok_or_else(|| SandboxError::InvalidPath("non-UTF-8 path".to_string()))?;
    if raw.is_empty() || raw.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(SandboxError::InvalidPath(raw.to_string()));
    }
    let is_win_drive_abs = raw.len() >= 3
        && raw.as_bytes()[0].is_ascii_alphabetic()
        && raw.as_bytes()[1] == b':'
        && (raw.as_bytes()[2] == b'\\' || raw.as_bytes()[2] == b'/');
    if !path.is_absolute() && !is_win_drive_abs {
        return Err(SandboxError::InvalidPath(format!(
            "path must be absolute: {raw}"
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(SandboxError::InvalidPath(format!(
                "path must not contain '.' or '..' traversal: {raw}"
            )));
        }
    }
    Ok(path.to_path_buf())
}

/// Resolves symlinks along the deepest existing ancestor of `path` so macOS firmlinks/symlinks
/// (`/tmp` -> `/private/tmp`, `/var` -> `/private/var`, `/etc` -> `/private/etc`) and Linux
/// `/bin` -> `/usr/bin` aliases match real kernel vnodes even when leaf files do not exist yet.
pub fn resolve_existing_ancestor(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    while let Some(parent) = cursor.parent() {
        if let Some(name) = cursor.file_name() {
            suffix.push(name.to_os_string());
        }
        if let Ok(mut canon_parent) = std::fs::canonicalize(parent) {
            for part in suffix.into_iter().rev() {
                canon_parent.push(part);
            }
            return canon_parent;
        }
        if parent == cursor {
            break;
        }
        cursor = parent;
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_relative_traversal_and_loader_hijack_env() {
        let mut p = SandboxPolicy::strict_compute();
        assert!(p.allow_read_path("relative/dir").is_err());
        assert!(p.allow_write_path("/tmp/../etc/passwd").is_err());
        assert!(p.allow_write_path("/tmp/bad\n(allow default)").is_err());
        assert!(p.allow_env_key("LD_PRELOAD").is_err());
        assert!(p.allow_env_key("DYLD_INSERT_LIBRARIES").is_err());
        assert!(p.allow_env_key("dyld_library_path").is_err());
        assert!(p.set_env_override("SAFE_KEY", "bad\0val").is_err());

        p.allow_read_path("/usr/share").expect("valid read path");
        p.allow_write_path("/tmp/vuro_work").expect("valid write path");
        p.set_env_override("VURO_WORKER_ID", "42").expect("valid env");
        let env = p.scrubbed_environment().expect("scrubbed env");
        assert!(env.iter().any(|(k, v)| k == "VURO_WORKER_ID" && v == "42"));
        assert!(!env.iter().any(|(k, _)| k.starts_with("DYLD_") || k.starts_with("LD_")));
    }
}
