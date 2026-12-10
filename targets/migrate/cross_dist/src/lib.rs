//! VURO 9950X3D2 Single-Host Cross-OS Release Matrix (`vuro-cross-dist`).
//!
//! Compiles real `.vuro` sources through `vuro-frontend` -> `vuro-hir` -> `vuro-mlir-backend`
//! -> `mlir-opt-20` -> `mlir-translate-20` -> `clang-20` across all 8 OS/arch targets
//! declared in `platform/pal/targets.toml`, verifies every emitted binary format header
//! via `llvm-readobj-20`, links native Linux ELF (`ld.lld-20`) and standalone WebAssembly
//! (`wasm-ld-20`), emits deterministic JIT-less AOT release manifests (`dist_manifest.json`),
//! and collects statistically verified `N=7` `W8` 100k-LOC self-compilation receipts.

pub mod matrix;
pub mod package;
pub mod w8_bench;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Escapes a UTF-8 string into a JSON string literal (without outer quotes).
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Atomically writes `bytes` to `path` via sibling temporary file + rename (`C-ZIG` Rule ZIG-2).
pub fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("artifact");
    let tmp = path.with_file_name(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), path.display())
    })
}

/// Resolves the canonical repository path to `platform/pal/targets.toml`.
pub fn default_targets_toml_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let rel = manifest_dir.join("../../../platform/pal/targets.toml");
    if rel.is_file() {
        return rel;
    }
    PathBuf::from("platform/pal/targets.toml")
}
