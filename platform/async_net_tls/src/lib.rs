//! VURO Production Multi-Op Async Network & TLS 1.3 Reactor (`vuro-async-net-tls`, `PLT-019`).
//! SPDX-License-Identifier: Apache-2.0

pub mod c_abi;
pub mod crypto;
pub mod dst;
pub mod reactor;
pub mod ssrf_dialer;
pub mod tls13_stream;

use std::fmt;

pub use crypto::{
    AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN, SHA256_LEN, X25519_LEN, Sha256,
    chacha20_poly1305_open, chacha20_poly1305_seal, constant_time_eq, hkdf_expand,
    hkdf_expand_label, hkdf_extract, hmac_sha256, sha256, x25519, x25519_public_key,
};
pub use dst::{DstFaultProfile, DstNetworkOracle, DstRunReport, DstSeed, DstVirtualPeer};
pub use reactor::{
    DEFAULT_MAX_SOCKETS, LINUX_URING_QUEUE_DEPTH, NetReactor, ReactorBackendKind, ReactorCompletion,
    ReactorConfig, ReactorEventFlags, ReactorOpKind, SocketToken,
};
pub use ssrf_dialer::{
    DnsResolver, EgressDenyReason, EgressPolicy, PinnedEndpoint, SsrfDialer, SystemDnsResolver,
    classify_ip_egress, validate_socket_addr_egress,
};
pub use tls13_stream::{
    MAX_TLS13_CIPHERTEXT_LEN, MAX_TLS13_PLAINTEXT_LEN, TLS13_CIPHER_CHACHA20_POLY1305_SHA256,
    TLS13_LEGACY_RECORD_VERSION, OsSystemTlsBridge, SystemTlsBridge, SystemTlsDecision,
    SystemTlsPeerContext, Tls13ContentType, Tls13KeySchedule, Tls13RecordCodec, Tls13Role,
    Tls13Stream, Tls13TrafficKeys, TlsAlertDescription,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetTlsError {
    InvalidArgument(&'static str),
    QuotaOrCapacityExceeded(&'static str),
    StaleSocketToken,
    WouldBlock,
    SsrfBlocked(EgressDenyReason),
    DnsResolutionFailed(String),
    PinExpired,
    TlsAlert(TlsAlertDescription),
    SystemTlsRejected(&'static str),
    OsError { context: &'static str, code: i32 },
}

pub type NetTlsResult<T> = Result<T, NetTlsError>;

impl fmt::Display for NetTlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Self::QuotaOrCapacityExceeded(m) => write!(f, "capacity/quota exceeded: {m}"),
            Self::StaleSocketToken => write!(f, "stale or closed generational socket token"),
            Self::WouldBlock => write!(f, "non-blocking operation would block"),
            Self::SsrfBlocked(r) => write!(f, "SSRF egress blocked: {r:?}"),
            Self::DnsResolutionFailed(h) => write!(f, "DNS resolution failed for '{h}'"),
            Self::PinExpired => write!(f, "pinned endpoint TTL expired"),
            Self::TlsAlert(a) => write!(f, "TLS 1.3 alert: {a:?}"),
            Self::SystemTlsRejected(m) => write!(f, "system-TLS bridge rejected peer: {m}"),
            Self::OsError { context, code } => write!(f, "OS error in {context} (code={code})"),
        }
    }
}

impl std::error::Error for NetTlsError {}
