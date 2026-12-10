// SPDX-License-Identifier: Apache-2.0
//! Structured diagnostic and fail-closed error types for `vuro-sovereign-registry`.

use std::fmt;
use vuro_pkg_vrb::{ErrorKind as PkgErrorKind, PkgError};
use vuro_vuroui_protocol::SoaCodecError;

/// Stable machine-readable diagnostic kind for registry and pure-sovereign build checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryErrorKind {
    InvalidInput,
    ForbiddenLifecycleHook { key: String },
    InvalidVrb2,
    UnsignedArtifact,
    AttestationMismatch,
    SriMismatch,
    ForbiddenTargetIsa { isa: String },
    NamespaceHijack { namespace: String, package: String },
    ImmutableVersionOverwrite { package: String, version: String },
    NonMonotonicVersion { package: String, attempted: String, latest: String },
    UnauthorizedSigner,
    ReleaseNotFound { package: String, version: String },
    AlreadyYanked { package: String, version: String },
    ReleaseYanked { package: String, version: String },
    RevokedPublisherKey { namespace: String },
    MissingDependency { parent: String, dependency: String },
    DependencyCycle { cycle: Vec<String> },
    EffectEscalation { chain: Vec<String>, requested: u64, allowed: u64, denied: u64 },
    InvalidMerkleProof,
    InvalidCheckpoint,
    CheckpointRollback,
    ReadOnlyMirror,
    SnapshotTampered,
    PureSovereignViolation { path: String, reason: String },
    ModuleCheckFailed,
    UndeclaredModuleEffect { module: String, requested: u64, declared: u64 },
    InvalidSceneLayout,
    InvalidWebAbiImport { symbol: String },
    IoError,
}

impl RegistryErrorKind {
    /// Returns the stable `E24xx` diagnostic code for this error category.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput => "E2401",
            Self::ForbiddenLifecycleHook { .. } => "E2402",
            Self::InvalidVrb2 => "E2403",
            Self::UnsignedArtifact => "E2404",
            Self::AttestationMismatch => "E2405",
            Self::SriMismatch => "E2406",
            Self::ForbiddenTargetIsa { .. } => "E2407",
            Self::NamespaceHijack { .. } => "E2408",
            Self::ImmutableVersionOverwrite { .. } => "E2409",
            Self::NonMonotonicVersion { .. } => "E2410",
            Self::UnauthorizedSigner => "E2411",
            Self::ReleaseNotFound { .. } => "E2412",
            Self::AlreadyYanked { .. } => "E2413",
            Self::ReleaseYanked { .. } => "E2414",
            Self::RevokedPublisherKey { .. } => "E2415",
            Self::MissingDependency { .. } => "E2416",
            Self::DependencyCycle { .. } => "E2417",
            Self::EffectEscalation { .. } => "E2418",
            Self::InvalidMerkleProof => "E2419",
            Self::InvalidCheckpoint => "E2420",
            Self::CheckpointRollback => "E2421",
            Self::ReadOnlyMirror => "E2422",
            Self::SnapshotTampered => "E2423",
            Self::PureSovereignViolation { .. } => "E2424",
            Self::ModuleCheckFailed => "E2425",
            Self::UndeclaredModuleEffect { .. } => "E2426",
            Self::InvalidSceneLayout => "E2427",
            Self::InvalidWebAbiImport { .. } => "E2428",
            Self::IoError => "E2429",
        }
    }
}

/// Fail-closed error carrying diagnostic kind, message, and remediation hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryError {
    pub kind: RegistryErrorKind,
    pub message: String,
    pub hint: &'static str,
}

impl RegistryError {
    pub fn new(kind: RegistryErrorKind, message: impl Into<String>, hint: &'static str) -> Self {
        Self { kind, message: message.into(), hint }
    }

    pub fn io(ctx: &str, err: std::io::Error) -> Self {
        Self::new(RegistryErrorKind::IoError, format!("{ctx}: {err}"), "check path permissions and integrity")
    }
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {} (hint: {})", self.kind.code(), self.message, self.hint)
    }
}

impl std::error::Error for RegistryError {}

impl From<PkgError> for RegistryError {
    fn from(err: PkgError) -> Self {
        let kind = match err.kind {
            PkgErrorKind::ForbiddenLifecycleHook { key } => RegistryErrorKind::ForbiddenLifecycleHook { key },
            PkgErrorKind::MissingSignatureTrailer => RegistryErrorKind::UnsignedArtifact,
            PkgErrorKind::AttestationMismatch => RegistryErrorKind::AttestationMismatch,
            PkgErrorKind::IntegrityMismatch => RegistryErrorKind::SriMismatch,
            PkgErrorKind::DependencyCycle { cycle } => RegistryErrorKind::DependencyCycle { cycle },
            PkgErrorKind::EffectEscalation { chain, requested, allowed, denied } => {
                RegistryErrorKind::EffectEscalation { chain, requested, allowed, denied }
            }
            PkgErrorKind::MissingDependency { parent, dependency } => {
                RegistryErrorKind::MissingDependency { parent, dependency }
            }
            PkgErrorKind::InvalidMagic
            | PkgErrorKind::UnsupportedVrbVersion { .. }
            | PkgErrorKind::InvalidTargetIsa { .. }
            | PkgErrorKind::InvalidVrbFlags { .. }
            | PkgErrorKind::MalformedEnvelope
            | PkgErrorKind::MalformedSignatureTrailer
            | PkgErrorKind::InvalidSignature => RegistryErrorKind::InvalidVrb2,
            PkgErrorKind::IoError => RegistryErrorKind::IoError,
            _ => RegistryErrorKind::InvalidInput,
        };
        Self::new(kind, err.message, "fix manifest, dependency graph, or VRB2 envelope")
    }
}

impl From<SoaCodecError> for RegistryError {
    fn from(err: SoaCodecError) -> Self {
        Self::new(RegistryErrorKind::InvalidSceneLayout, format!("invalid VUROSOA1 scene: {err:?}"), "supply valid 64B-aligned acyclic VUROSOA1 bytes")
    }
}

pub(crate) fn fail<T>(kind: RegistryErrorKind, message: impl Into<String>, hint: &'static str) -> Result<T, RegistryError> {
    Err(RegistryError::new(kind, message, hint))
}
