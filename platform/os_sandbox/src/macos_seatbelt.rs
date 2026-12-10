//! macOS Apple Seatbelt SBPL (`sandbox-exec`) compiler with symlink/firmlink expansion
//! and injection-proof string literal quoting.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::SandboxError;
use crate::policy::{SandboxPolicy, resolve_existing_ancestor, validate_clean_abs_path};

/// System binary path for macOS kernel Seatbelt profile execution.
pub const SEATBELT_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

/// Minimal read-only system paths required by macOS `dyld` shared cache & Mach bootstrap.
const MACOS_DYLD_READ_SUBPATHS: &[&str] = &[
    "/usr/lib",
    "/System",
    "/Library/Apple",
    "/private/var/db",
];

const MACOS_DEVICE_LITERALS: &[&str] = &[
    "/dev/null",
    "/dev/random",
    "/dev/urandom",
    "/dev/zero",
];

/// Compiles a declarative [`SandboxPolicy`] and target `program_path` into a strict
/// `(version 1) (deny default)` Apple Seatbelt SBPL profile.
pub fn compile_sbpl_profile(
    policy: &SandboxPolicy,
    program_path: &Path,
) -> Result<String, SandboxError> {
    policy.validate()?;
    let clean_prog = validate_clean_abs_path(program_path)?;

    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "(version 1)");
    let _ = writeln!(out, "(deny default)");

    // Process execution & self-signaling permissions.
    let prog_variants = expand_macos_path_variants(&clean_prog)?;
    let _ = writeln!(out, "(allow process-exec");
    for pv in &prog_variants {
        let _ = writeln!(out, "  (literal \"{}\")", escape_sbpl_literal(pv)?);
    }
    if policy.allow_child_exec {
        let _ = writeln!(out, "  (subpath \"/usr/bin\")");
        let _ = writeln!(out, "  (subpath \"/bin\")");
        for rp in &policy.read_allowlist {
            for variant in expand_macos_path_variants(rp)? {
                let _ = writeln!(out, "  (subpath \"{}\")", escape_sbpl_literal(&variant)?);
            }
        }
    }
    let _ = writeln!(out, ")");
    let _ = writeln!(out, "(allow process-fork)");
    let _ = writeln!(out, "(allow signal (target self))");
    let _ = writeln!(out, "(allow sysctl-read)");
    let _ = writeln!(out, "(allow mach-lookup)");
    let _ = writeln!(out, "(allow ipc-posix-shm-read*)");
    let _ = writeln!(out, "(allow file-read-metadata)");

    // Read allowlist: minimal dyld runtime + target executable + policy read/write allowlists.
    let _ = writeln!(out, "(allow file-read*");
    let _ = writeln!(out, "  (literal \"/\")");
    for pv in &prog_variants {
        let _ = writeln!(out, "  (literal \"{}\")", escape_sbpl_literal(pv)?);
    }
    for sys_sub in MACOS_DYLD_READ_SUBPATHS {
        let _ = writeln!(out, "  (subpath \"{sys_sub}\")");
    }
    for dev_lit in MACOS_DEVICE_LITERALS {
        let _ = writeln!(out, "  (literal \"{dev_lit}\")");
    }
    if policy.allow_child_exec {
        let _ = writeln!(out, "  (subpath \"/usr/bin\")");
        let _ = writeln!(out, "  (subpath \"/bin\")");
    }

    let mut seen_reads: Vec<String> = Vec::new();
    for p in policy.read_allowlist.iter().chain(policy.write_allowlist.iter()) {
        for variant in expand_macos_path_variants(p)? {
            if !seen_reads.contains(&variant) {
                let _ = writeln!(out, "  (subpath \"{}\")", escape_sbpl_literal(&variant)?);
                seen_reads.push(variant);
            }
        }
    }
    let _ = writeln!(out, ")");

    // Explicit network gate.
    if policy.allow_network {
        let _ = writeln!(out, "(allow network*)");
    } else {
        let _ = writeln!(out, "(deny network*)");
    }

    // Explicit filesystem write gate: deny all writes outside /dev/null and write_allowlist.
    let _ = writeln!(out, "(deny file-write*)");
    let _ = writeln!(out, "(allow file-write*");
    let _ = writeln!(out, "  (literal \"/dev/null\")");
    let mut seen_writes: Vec<String> = Vec::new();
    for wp in &policy.write_allowlist {
        for variant in expand_macos_path_variants(wp)? {
            if !seen_writes.contains(&variant) {
                let _ = writeln!(out, "  (subpath \"{}\")", escape_sbpl_literal(&variant)?);
                seen_writes.push(variant);
            }
        }
    }
    let _ = writeln!(out, ")");

    Ok(out)
}

/// Expands a validated absolute path into its original representation, its ancestor-canonicalized
/// target, and deterministic macOS `/tmp`, `/var`, `/etc` <-> `/private/...` symlink equivalents.
pub fn expand_macos_path_variants(path: &Path) -> Result<Vec<String>, SandboxError> {
    let clean = validate_clean_abs_path(path)?;
    let mut out = Vec::with_capacity(3);

    let push_unique = |vec: &mut Vec<String>, candidate: PathBuf| -> Result<(), SandboxError> {
        let s = candidate
            .to_str()
            .ok_or_else(|| SandboxError::InvalidPath("non-UTF-8 canonical path".to_string()))?;
        let trimmed = if s.len() > 1 { s.trim_end_matches('/') } else { s };
        if !vec.iter().any(|x| x == trimmed) {
            vec.push(trimmed.to_string());
        }
        Ok(())
    };

    push_unique(&mut out, clean.clone())?;
    let resolved = resolve_existing_ancestor(&clean);
    push_unique(&mut out, resolved)?;

    let raw = out[0].clone();
    for (alias, real) in [
        ("/tmp", "/private/tmp"),
        ("/var", "/private/var"),
        ("/etc", "/private/etc"),
    ] {
        if raw == alias {
            push_unique(&mut out, PathBuf::from(real))?;
        } else if let Some(rest) = raw.strip_prefix(&format!("{alias}/")) {
            push_unique(&mut out, PathBuf::from(format!("{real}/{rest}")))?;
        } else if raw == real {
            push_unique(&mut out, PathBuf::from(alias))?;
        } else if let Some(rest) = raw.strip_prefix(&format!("{real}/")) {
            push_unique(&mut out, PathBuf::from(format!("{alias}/{rest}")))?;
        }
    }

    Ok(out)
}

/// Escapes `"`, `\`, and rejects all ASCII control bytes (`< 0x20` or `0x7F`) to guarantee
/// untrusted path strings cannot break out of an SBPL `(subpath "...")` clause.
pub fn escape_sbpl_literal(raw: &str) -> Result<String, SandboxError> {
    if raw.is_empty() {
        return Err(SandboxError::InvalidPath("empty SBPL path literal".to_string()));
    }
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7F {
            return Err(SandboxError::InvalidPath(format!(
                "control character 0x{code:02X} forbidden in SBPL literal"
            )));
        }
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            _ => escaped.push(ch),
        }
    }
    Ok(escaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbpl_compiler_enforces_deny_default_and_escapes_quotes() {
        let mut policy = SandboxPolicy::strict_compute();
        policy.allow_write_path("/tmp/vuro_work").unwrap();
        policy
            .allow_read_path("/opt/data/quote\"inject)(allow default)")
            .unwrap();

        let sbpl = compile_sbpl_profile(&policy, Path::new("/usr/bin/true")).unwrap();
        assert!(sbpl.starts_with("(version 1)\n(deny default)\n"));
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains("(deny file-write*)"));
        assert!(sbpl.contains("(subpath \"/tmp/vuro_work\")"));
        assert!(sbpl.contains("(subpath \"/private/tmp/vuro_work\")"));
        assert!(sbpl.contains("\\\"inject)(allow default)\""));
        assert!(!sbpl.contains("\n(allow default)"));
    }
}
