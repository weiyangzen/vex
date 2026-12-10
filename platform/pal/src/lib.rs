//! VURO minimal cross-OS Platform Abstraction Layer (`vuro-pal`).
//!
//! Provides a unified, dependency-free OS substrate across Linux (`io_uring`,
//! `mmap`, `futex`, `sched_setaffinity`), macOS/iOS (`kqueue`, `mmap`, `ulock`),
//! Windows (`IOCP`, `VirtualAlloc`, `WaitOnAddress`), and WASI fallbacks,
//! together with `extern "C"` entry points exported in `libvuro_pal.a`.

pub mod c_api;
pub mod clock;
pub mod io_poll;
pub mod sync;
pub mod vmem;

use std::fmt;

/// Unified error type returned by PAL operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PalError {
    /// Invalid caller-supplied argument (e.g., zero size, non-power-of-two alignment, null pointer).
    InvalidArgument,
    /// Out of memory or address-space exhaustion.
    OutOfMemory,
    /// Queue or ring is full; caller should submit/drain and retry.
    QueueFull,
    /// Operation is not supported on the current operating system.
    Unsupported,
    /// Underlying operating system error code (`errno` on Unix, Win32 error on Windows).
    Os(i32),
}

/// Convenience result alias for PAL functions.
pub type PalResult<T> = Result<T, PalError>;

impl PalError {
    #[inline]
    pub(crate) fn last_os() -> Self {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if code == 12 {
            // ENOMEM on Linux/Darwin/BSD/WASI
            PalError::OutOfMemory
        } else {
            PalError::Os(code)
        }
    }

    /// Converts a negative POSIX errno (as returned by `liburing` / Linux syscalls) into [`PalError`].
    #[inline]
    pub fn from_neg_errno(neg_err: i32) -> Self {
        let code = neg_err.saturating_neg();
        match code {
            12 => PalError::OutOfMemory,
            22 => PalError::InvalidArgument,
            11 | 35 => PalError::QueueFull,
            38 | 78 | 95 => PalError::Unsupported,
            _ => PalError::Os(code),
        }
    }
}

impl fmt::Display for PalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PalError::InvalidArgument => write!(f, "PAL invalid argument"),
            PalError::OutOfMemory => write!(f, "PAL out of memory"),
            PalError::QueueFull => write!(f, "PAL submission queue full"),
            PalError::Unsupported => write!(f, "PAL operation unsupported on this OS"),
            PalError::Os(code) => write!(f, "PAL OS error ({code})"),
        }
    }
}

impl std::error::Error for PalError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_toml_declares_full_cross_os_matrix() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("targets.toml");
        let text = std::fs::read_to_string(&path).expect("targets.toml must exist");
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
            "x86_64-pc-windows-gnu",
            "aarch64-apple-darwin",
            "aarch64-apple-ios",
            "aarch64-linux-android",
            "wasm32-wasip2",
        ] {
            assert!(
                text.contains(triple),
                "targets.toml missing target triple: {triple}"
            );
        }
        for driver in ["clang-20", "ld.lld", "lld-link", "ld64.lld", "wasm-ld"] {
            assert!(
                text.contains(driver),
                "targets.toml missing toolchain driver: {driver}"
            );
        }
    }

    #[test]
    fn pal_error_display_and_errno_mapping() {
        assert_eq!(PalError::from_neg_errno(-12), PalError::OutOfMemory);
        assert_eq!(PalError::from_neg_errno(-22), PalError::InvalidArgument);
        assert_eq!(PalError::from_neg_errno(-11), PalError::QueueFull);
        assert!(!PalError::Unsupported.to_string().is_empty());
    }
}
