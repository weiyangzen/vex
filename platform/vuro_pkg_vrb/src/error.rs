// SPDX-License-Identifier: Apache-2.0
//! Structured diagnostic and error types for `vuro-pkg-vrb`, bridged to `vuro_v14_core::types::DiagV14`.

use std::fmt;
use vuro_v14_core::types::{escape_json, DiagV14, Span};

/// Stable machine-readable diagnostic kind for manifest, lockfile, firewall, and VRB2 checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorKind {
    ManifestSyntax,
    ForbiddenLifecycleHook { key: String },
    InvalidPackageMeta,
    InvalidDependencySpec,
    UnknownEffect { name: String },
    UnknownEffectBits { mask: u64 },
    EffectEscalation { chain: Vec<String>, requested: u64, allowed: u64, denied: u64 },
    DependencyCycle { cycle: Vec<String> },
    MissingDependency { parent: String, dependency: String },
    VersionMismatch { parent: String, dependency: String },
    LockfileSyntax,
    LockfileTampered,
    InvalidMagic,
    UnsupportedVrbVersion { version: u16 },
    InvalidTargetIsa { raw: u8 },
    InvalidVrbFlags { flags: u32 },
    MalformedEnvelope,
    IntegrityMismatch,
    MissingSignatureTrailer,
    MalformedSignatureTrailer,
    AttestationMismatch,
    InvalidSignature,
    InvalidDebugSection,
    IoError,
}

impl ErrorKind {
    /// Returns the stable `E22xx` diagnostic code for this failure kind.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ManifestSyntax => "E2201",
            Self::ForbiddenLifecycleHook { .. } => "E2202",
            Self::InvalidPackageMeta => "E2203",
            Self::InvalidDependencySpec => "E2204",
            Self::UnknownEffect { .. } | Self::UnknownEffectBits { .. } => "E2205",
            Self::EffectEscalation { .. } => "E2206",
            Self::DependencyCycle { .. } => "E2207",
            Self::MissingDependency { .. } | Self::VersionMismatch { .. } => "E2208",
            Self::LockfileSyntax => "E2209",
            Self::LockfileTampered => "E2210",
            Self::InvalidMagic | Self::UnsupportedVrbVersion { .. } => "E2211",
            Self::InvalidTargetIsa { .. } => "E2212",
            Self::InvalidVrbFlags { .. } | Self::MalformedEnvelope => "E2213",
            Self::IntegrityMismatch => "E2214",
            Self::MissingSignatureTrailer | Self::MalformedSignatureTrailer => "E2215",
            Self::AttestationMismatch => "E2216",
            Self::InvalidSignature => "E2217",
            Self::InvalidDebugSection => "E2218",
            Self::IoError => "E2219",
        }
    }
}

/// Structured package-manager and VRB2 verification error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgError {
    pub kind: ErrorKind,
    pub message: String,
    pub line: usize,
    pub fix_hint: String,
}

impl PkgError {
    pub fn new(kind: ErrorKind, message: impl Into<String>, line: usize, fix_hint: impl Into<String>) -> Self {
        Self { kind, message: message.into(), line, fix_hint: fix_hint.into() }
    }

    pub const fn code(&self) -> &'static str { self.kind.code() }

    /// Converts this error into the shared Vuro v1.4 diagnostic structure.
    pub fn to_v14_diag(&self) -> DiagV14 {
        DiagV14::error(self.code(), self.message.clone(), Span::new(self.line, usize::from(self.line > 0), 0), self.fix_hint.clone())
    }

    /// Renders a deterministic RFC 8259 JSON error object.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"status\":\"error\",\"code\":\"{}\",\"line\":{},\"message\":\"{}\",\"fix_hint\":\"{}\"}}",
            self.code(), self.line, escape_json(&self.message), escape_json(&self.fix_hint),
        )
    }

    pub fn io(context: &str, err: std::io::Error) -> Self {
        Self::new(ErrorKind::IoError, format!("{context}: {err}"), 0, "verify path exists and is accessible")
    }
}

pub(crate) fn fail<T>(kind: ErrorKind, msg: impl Into<String>, line: usize, hint: impl Into<String>) -> Result<T, PkgError> {
    Err(PkgError::new(kind, msg, line, hint))
}

impl fmt::Display for PkgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "error[{} @ line {}]: {} (hint: {})", self.code(), self.line, self.message, self.fix_hint)
        } else {
            write!(f, "error[{}]: {} (hint: {})", self.code(), self.message, self.fix_hint)
        }
    }
}

impl std::error::Error for PkgError {}
