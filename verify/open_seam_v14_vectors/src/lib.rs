// SPDX-License-Identifier: Apache-2.0
//! Vuro Open-Seam `v1.4.0` (`top#M-012`) conformance library.
//!
//! Deterministically builds and verifies positive and negative binary wire vectors directly
//! against `vuro-pkg-vrb` (`VRB2`, `PLT-022`), `vuro-vuroui-protocol` (`VUROSOA1`, `VUROPAT1`,
//! `VLS2SCN1`, `PLT-026`), `vuro-web-abi-v1` (`VuroWebABI v1`, `PLT-023`), and
//! `vuro-open-idls` (`PLT-018`), together with the RFC 9110 HTTP content-negotiation profile
//! and the product-agnostic configurable `host_launch_uri_template` validator.

#![forbid(unsafe_code)]

pub mod content_neg;
pub mod launch_uri;
pub mod vectors;

use std::fmt;

/// Manifest schema tag frozen by `top#M-012`.
pub const MANIFEST_SCHEMA: &str = "vuro.open_seam_v1_4_manifest.v1";
/// Golden vector file schema tag frozen by `top#M-012`.
pub const VECTORS_SCHEMA: &str = "vuro.open_seam_v1_4_vectors.v1";
/// Frozen target semantic version (tag created only upon master acceptance).
pub const TARGET_SEMVER: &str = "1.4.0";
/// Release tag status prior to master acceptance tagging.
pub const RELEASE_TAG_STATUS: &str = "pending_master_acceptance_tag_v1_4_0";

/// Pinned `VuroWebABI v1` IR SHA-256 fingerprint (`PLT-023`).
pub const PINNED_WEB_ABI_SHA256: &str =
    "4349f0e0c850758d0b172ccb51d0a91f1f716e00f8ed6a127d0e8d90930cde5a";
/// Pinned SHA-256 digest of emitted `web_abi_v1.vuro`.
pub const PINNED_WEB_ABI_VURO_SHA256: &str =
    "bb603d476c1d54e814ee390f7461bb63ed9de1fa7171b7b81564b7ad42095fa9";
/// Pinned SHA-256 digest of emitted `vuro_web_abi_v1.h`.
pub const PINNED_WEB_ABI_HEADER_SHA256: &str =
    "24f5002173c2c5112919feaeb679da8d293be89284a07a19be694688f7a6effa";
/// Pinned SHA-256 digest of emitted `web_abi_v1_manifest.json`.
pub const PINNED_WEB_ABI_MANIFEST_SHA256: &str =
    "87e702827d93175a1a7e9c7caa61bc2253a902d7317ed5c7fc1dec1456e9ead9";

/// Pinned WebIDL domain count for `VuroWebABI v1`.
pub const PINNED_WEB_ABI_DOMAINS: usize = 9;
/// Pinned WebIDL container count (68 interfaces + 1 callback interface + 3 namespaces).
pub const PINNED_WEB_ABI_CONTAINERS: usize = 72;
/// Pinned dispatch opcode count for `VuroWebABI v1`.
pub const PINNED_WEB_ABI_OPCODES: usize = 543;
/// Pinned `[SecureContext]`-required opcode count for `VuroWebABI v1`.
pub const PINNED_WEB_ABI_SECURE_OPCODES: usize = 115;

/// Unified error reported by conformance generation and verification routines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceError {
    pub context: String,
    pub detail: String,
}

impl ConformanceError {
    pub fn new(context: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { context: context.into(), detail: detail.into() }
    }
}

impl fmt::Display for ConformanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "[{}] {}", self.context, self.detail) }
}

impl std::error::Error for ConformanceError {}

/// Escapes an arbitrary UTF-8 string into an RFC 8259 JSON string body (without outer quotes).
pub fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Decodes an even-length hexadecimal string into raw bytes.
pub fn decode_hex(input: &str) -> Result<Vec<u8>, ConformanceError> {
    let bytes = input.as_bytes();
    if bytes.len() % 2 != 0 { return Err(ConformanceError::new("hex", "odd hex input length")); }
    let nibble = |b: u8| -> Result<u8, ConformanceError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(ConformanceError::new("hex", format!("invalid hex byte 0x{b:02x}"))),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) { out.push((nibble(pair[0])? << 4) | nibble(pair[1])?); }
    Ok(out)
}

/// Computes lowercase SHA-256 hex digest using `vuro-open-idls`.
pub fn sha256_hex(bytes: &[u8]) -> String { vuro_pkg_vrb::crypto::hex_encode(&vuro_open_idls::crypto::sha256(bytes)) }
