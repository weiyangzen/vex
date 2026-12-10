// SPDX-License-Identifier: Apache-2.0
//! Binary `VRB2` verified module envelope codec and cryptographic verifier aligning with the
//! Vuro v1.4 open-seam schema: explicit 4-value `target_isa` enum, FIPS 180-4 SHA-384 header
//! integrity digest, and mandatory canonical `effect(...)` attestation + RFC 8032 Ed25519
//! signature trailer whenever `VRB_FLAG_CAPABILITY_SIGNED` is set.

use std::fmt;
use crate::crypto::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, format_sri_sha384, sha256, sha384_slices};
use crate::effects::EffectSet;
use crate::error::{fail, ErrorKind, PkgError};

pub const VRB2_MAGIC: [u8; 4] = *b"VRB2";
pub const VRB2_VERSION: u16 = 2;
/// Fixed little-endian header size (`merkle_root` at 32, `sri_sha384` at 64).
pub const VRB2_HEADER_LEN: usize = 112;
pub const VRB_FLAG_CAPABILITY_SIGNED: u32 = 0x0001;
pub const VRB_FLAG_HAS_SOURCEMAP: u32 = 0x0002;
pub const VRB_FLAG_HAS_DWARF: u32 = 0x0004;
pub const VRB_KNOWN_FLAGS: u32 = VRB_FLAG_CAPABILITY_SIGNED | VRB_FLAG_HAS_SOURCEMAP | VRB_FLAG_HAS_DWARF;
pub const VRB2_SIGNING_DOMAIN: &[u8] = b"vuro.vrb2.module.v1\0";
pub const VRB2_ATTEST_MAGIC: [u8; 4] = *b"VEAT";
pub const VRB2_ATTEST_VERSION: u16 = 1;
pub const VRB2_ATTEST_FIXED_LEN: usize = 52;
pub const VRB2_MIN_TRAILER_LEN: usize = VRB2_ATTEST_FIXED_LEN + 32 + 64;
pub const VRB2_MIME_VENDOR: &str = "application/vnd.vuro.vrb";
pub const VRB2_MIME_SHORT: &str = "application/vuro";

/// Explicit 4-value execution target ISA discriminant for `VRB2` modules.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetIsa {
    Wasm32MvpSimd = 1,
    NativeAotArm64 = 2,
    NativeAotX86_64 = 3,
    VuroHirBc = 4,
}

impl TargetIsa {
    pub const ALL: [Self; 4] = [Self::Wasm32MvpSimd, Self::NativeAotArm64, Self::NativeAotX86_64, Self::VuroHirBc];
    pub const fn as_u8(self) -> u8 { self as u8 }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wasm32MvpSimd => "wasm32_mvp_simd", Self::NativeAotArm64 => "native_aot_arm64",
            Self::NativeAotX86_64 => "native_aot_x86_64", Self::VuroHirBc => "vurohir_bc",
        }
    }
    pub fn from_u8(raw: u8) -> Result<Self, PkgError> {
        match raw {
            1 => Ok(Self::Wasm32MvpSimd), 2 => Ok(Self::NativeAotArm64), 3 => Ok(Self::NativeAotX86_64), 4 => Ok(Self::VuroHirBc),
            other => fail(ErrorKind::InvalidTargetIsa { raw: other }, format!("invalid VRB2 target_isa 0x{other:02x}"), 0, "expected 1..=4"),
        }
    }
    pub fn from_str_name(name: &str) -> Result<Self, PkgError> {
        Self::ALL.into_iter().find(|i| i.as_str() == name).ok_or_else(|| {
            PkgError::new(ErrorKind::InvalidTargetIsa { raw: 0 }, format!("unknown target_isa `{name}`"), 0, "use wasm32_mvp_simd|native_aot_arm64|native_aot_x86_64|vurohir_bc")
        })
    }
}
impl fmt::Display for TargetIsa { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vrb2Header {
    pub version: u16, pub target_isa: TargetIsa, pub flags: u32, pub effect_mask: u64,
    pub payload_len: u32, pub metadata_len: u32, pub sourcemap_len: u32,
    pub merkle_root: [u8; 32], pub sri_sha384: [u8; 48],
}

impl Vrb2Header {
    pub fn prefix_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&VRB2_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6] = self.target_isa.as_u8();
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..20].copy_from_slice(&self.effect_mask.to_le_bytes());
        out[20..24].copy_from_slice(&self.payload_len.to_le_bytes());
        out[24..28].copy_from_slice(&self.metadata_len.to_le_bytes());
        out[28..32].copy_from_slice(&self.sourcemap_len.to_le_bytes());
        out[32..64].copy_from_slice(&self.merkle_root);
        out
    }

    pub fn to_bytes(&self) -> [u8; VRB2_HEADER_LEN] {
        let mut out = [0u8; VRB2_HEADER_LEN];
        out[0..64].copy_from_slice(&self.prefix_bytes());
        out[64..112].copy_from_slice(&self.sri_sha384);
        out
    }

    pub fn sri_string(&self) -> String { format_sri_sha384(&self.sri_sha384) }
    pub const fn is_capability_signed(&self) -> bool { (self.flags & VRB_FLAG_CAPABILITY_SIGNED) != 0 }
    pub fn effects(&self) -> Result<EffectSet, PkgError> { EffectSet::from_mask(self.effect_mask) }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, PkgError> {
        if buf.len() < VRB2_HEADER_LEN { return fail(ErrorKind::MalformedEnvelope, "VRB2 header truncated", 0, "provide >=112 bytes"); }
        if buf[0..4] != VRB2_MAGIC { return fail(ErrorKind::InvalidMagic, "invalid VRB2 magic", 0, "expected `VRB2`"); }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != VRB2_VERSION { return fail(ErrorKind::UnsupportedVrbVersion { version }, format!("unsupported VRB version {version}"), 0, "expected 2"); }
        let target_isa = TargetIsa::from_u8(buf[6])?;
        if buf[7] != 0 { return fail(ErrorKind::MalformedEnvelope, "non-zero reserved header byte", 0, "offset 7 must be 0"); }
        let flags = u32::from_le_bytes(buf[8..12].try_into().expect("4"));
        if (flags & !VRB_KNOWN_FLAGS) != 0 { return fail(ErrorKind::InvalidVrbFlags { flags }, format!("unknown VRB2 flags 0x{flags:08x}"), 0, "clear reserved flags"); }
        let effect_mask = u64::from_le_bytes(buf[12..20].try_into().expect("8"));
        EffectSet::from_mask(effect_mask)?;
        let payload_len = u32::from_le_bytes(buf[20..24].try_into().expect("4"));
        let metadata_len = u32::from_le_bytes(buf[24..28].try_into().expect("4"));
        let sourcemap_len = u32::from_le_bytes(buf[28..32].try_into().expect("4"));
        if ((flags & (VRB_FLAG_HAS_SOURCEMAP | VRB_FLAG_HAS_DWARF)) != 0) != (sourcemap_len > 0) {
            return fail(ErrorKind::MalformedEnvelope, "debug flags disagree with sourcemap_len", 0, "set debug flag iff sourcemap_len > 0");
        }
        Ok(Self {
            version, target_isa, flags, effect_mask, payload_len, metadata_len, sourcemap_len,
            merkle_root: buf[32..64].try_into().expect("32"),
            sri_sha384: buf[64..112].try_into().expect("48"),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectAttestation {
    pub schema_version: u16, pub target_isa: TargetIsa, pub effect_mask: u64,
    pub v14_effect_row_bits: u16, pub merkle_root: [u8; 32], pub canonical_text: String,
}

impl EffectAttestation {
    pub fn for_header(header: &Vrb2Header) -> Result<Self, PkgError> {
        let eff = EffectSet::from_mask(header.effect_mask)?;
        Ok(Self {
            schema_version: VRB2_ATTEST_VERSION, target_isa: header.target_isa, effect_mask: header.effect_mask,
            v14_effect_row_bits: eff.to_v14_row().bits(), merkle_root: header.merkle_root,
            canonical_text: eff.canonical_attestation_str(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let tb = self.canonical_text.as_bytes();
        let mut out = Vec::with_capacity(VRB2_ATTEST_FIXED_LEN + tb.len());
        out.extend_from_slice(&VRB2_ATTEST_MAGIC);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(&[self.target_isa.as_u8(), 0]);
        out.extend_from_slice(&self.effect_mask.to_le_bytes());
        out.extend_from_slice(&self.v14_effect_row_bits.to_le_bytes());
        out.extend_from_slice(&self.merkle_root);
        out.extend_from_slice(&(tb.len() as u16).to_le_bytes());
        out.extend_from_slice(tb);
        out
    }

    fn decode(buf: &[u8]) -> Result<(Self, usize), PkgError> {
        if buf.len() < VRB2_ATTEST_FIXED_LEN { return fail(ErrorKind::MissingSignatureTrailer, "truncated VEAT attestation", 0, "attach full trailer"); }
        if buf[0..4] != VRB2_ATTEST_MAGIC { return fail(ErrorKind::MalformedSignatureTrailer, "invalid attestation magic", 0, "expected `VEAT`"); }
        let schema_version = u16::from_le_bytes([buf[4], buf[5]]);
        if schema_version != VRB2_ATTEST_VERSION || buf[7] != 0 { return fail(ErrorKind::MalformedSignatureTrailer, "unsupported VEAT version or reserved byte", 0, "use v1"); }
        let target_isa = TargetIsa::from_u8(buf[6])?;
        let text_len = usize::from(u16::from_le_bytes([buf[50], buf[51]]));
        let end = VRB2_ATTEST_FIXED_LEN.checked_add(text_len).ok_or_else(|| PkgError::new(ErrorKind::MalformedSignatureTrailer, "attestation overflow", 0, ""))?;
        if buf.len() < end { return fail(ErrorKind::MissingSignatureTrailer, "truncated attestation text", 0, "attach full trailer"); }
        let canonical_text = std::str::from_utf8(&buf[VRB2_ATTEST_FIXED_LEN..end])
            .map_err(|_| PkgError::new(ErrorKind::MalformedSignatureTrailer, "non-UTF-8 attestation text", 0, "use UTF-8"))?.to_string();
        Ok((Self {
            schema_version, target_isa,
            effect_mask: u64::from_le_bytes(buf[8..16].try_into().expect("8")),
            v14_effect_row_bits: u16::from_le_bytes([buf[16], buf[17]]),
            merkle_root: buf[18..50].try_into().expect("32"),
            canonical_text,
        }, end))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vrb2Trailer { pub attestation: EffectAttestation, pub public_key: [u8; 32], pub signature: [u8; 64] }

#[derive(Debug, Clone)]
pub struct Vrb2BuildSpec<'a> {
    pub target_isa: TargetIsa, pub debug_flags: u32, pub effects: EffectSet, pub merkle_root: [u8; 32],
    pub payload: &'a [u8], pub metadata: &'a [u8], pub sourcemap: &'a [u8], pub signing_seed: Option<&'a [u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vrb2Module { pub header: Vrb2Header, pub payload: Vec<u8>, pub metadata: Vec<u8>, pub sourcemap: Vec<u8>, pub trailer: Option<Vrb2Trailer> }

pub fn compute_envelope_sri_sha384(prefix_64: &[u8; 64], payload: &[u8], metadata: &[u8], sourcemap: &[u8]) -> [u8; 48] {
    sha384_slices(&[prefix_64, payload, metadata, sourcemap])
}

/// Builds the canonical domain-separated bytes signed by Ed25519:
/// `b"vuro.vrb2.module.v1\0" || header_112 || sha256(payload) || sha256(metadata) || sha256(sourcemap) || veat_bytes`.
pub fn vrb2_canonical_signing_bytes(
    header: &Vrb2Header, payload: &[u8], metadata: &[u8], sourcemap: &[u8], attestation: &EffectAttestation,
) -> Result<Vec<u8>, PkgError> {
    EffectSet::from_mask(header.effect_mask)?;
    let att = attestation.to_bytes();
    let mut msg = Vec::with_capacity(VRB2_SIGNING_DOMAIN.len() + VRB2_HEADER_LEN + 96 + att.len());
    msg.extend_from_slice(VRB2_SIGNING_DOMAIN);
    msg.extend_from_slice(&header.to_bytes());
    msg.extend_from_slice(&sha256(payload));
    msg.extend_from_slice(&sha256(metadata));
    msg.extend_from_slice(&sha256(sourcemap));
    msg.extend_from_slice(&att);
    Ok(msg)
}

pub fn encode_vrb2(spec: &Vrb2BuildSpec<'_>) -> Result<Vec<u8>, PkgError> {
    if (spec.debug_flags & !(VRB_FLAG_HAS_SOURCEMAP | VRB_FLAG_HAS_DWARF)) != 0 {
        return fail(ErrorKind::InvalidVrbFlags { flags: spec.debug_flags }, "invalid debug_flags", 0, "use SOURCEMAP/DWARF flags only");
    }
    if (spec.debug_flags != 0) != !spec.sourcemap.is_empty() {
        return fail(ErrorKind::MalformedEnvelope, "debug_flags mismatch sourcemap bytes", 0, "set flag iff sourcemap non-empty");
    }
    let u32_len = |n: usize| u32::try_from(n).map_err(|_| PkgError::new(ErrorKind::MalformedEnvelope, "section exceeds u32", 0, ""));
    let flags = spec.debug_flags | if spec.signing_seed.is_some() { VRB_FLAG_CAPABILITY_SIGNED } else { 0 };
    let mut header = Vrb2Header {
        version: VRB2_VERSION, target_isa: spec.target_isa, flags, effect_mask: spec.effects.bits(),
        payload_len: u32_len(spec.payload.len())?, metadata_len: u32_len(spec.metadata.len())?, sourcemap_len: u32_len(spec.sourcemap.len())?,
        merkle_root: spec.merkle_root, sri_sha384: [0u8; 48],
    };
    header.sri_sha384 = compute_envelope_sri_sha384(&header.prefix_bytes(), spec.payload, spec.metadata, spec.sourcemap);
    let mut out = Vec::with_capacity(VRB2_HEADER_LEN + spec.payload.len() + spec.metadata.len() + spec.sourcemap.len() + 200);
    out.extend_from_slice(&header.to_bytes());
    out.extend_from_slice(spec.payload);
    out.extend_from_slice(spec.metadata);
    out.extend_from_slice(spec.sourcemap);
    if let Some(seed) = spec.signing_seed {
        let att = EffectAttestation::for_header(&header)?;
        let msg = vrb2_canonical_signing_bytes(&header, spec.payload, spec.metadata, spec.sourcemap, &att)?;
        out.extend_from_slice(&att.to_bytes());
        out.extend_from_slice(&ed25519_public_key(seed));
        out.extend_from_slice(&ed25519_sign(seed, &msg));
    }
    Ok(out)
}

pub fn decode_and_verify_vrb2(bytes: &[u8], expected_pubkey: Option<&[u8; 32]>) -> Result<Vrb2Module, PkgError> {
    let header = Vrb2Header::from_bytes(bytes)?;
    let add = |a: usize, b: u32| a.checked_add(b as usize).ok_or_else(|| PkgError::new(ErrorKind::MalformedEnvelope, "section length overflow", 0, ""));
    let p_end = add(VRB2_HEADER_LEN, header.payload_len)?;
    let m_end = add(p_end, header.metadata_len)?;
    let s_end = add(m_end, header.sourcemap_len)?;
    if bytes.len() < s_end { return fail(ErrorKind::MalformedEnvelope, "VRB2 body truncated", 0, "provide complete artifact"); }
    let (payload, metadata, sourcemap, rest) = (&bytes[VRB2_HEADER_LEN..p_end], &bytes[p_end..m_end], &bytes[m_end..s_end], &bytes[s_end..]);

    let trailer = if header.is_capability_signed() {
        if rest.len() < VRB2_MIN_TRAILER_LEN { return fail(ErrorKind::MissingSignatureTrailer, "missing or truncated signed VRB2 trailer", 0, "attach VEAT + pubkey + sig"); }
        let (att, used) = EffectAttestation::decode(rest)?;
        let tail = &rest[used..];
        if tail.len() < 96 { return fail(ErrorKind::MissingSignatureTrailer, "truncated Ed25519 pubkey/signature", 0, "attach 96 trailer bytes"); }
        if tail.len() > 96 { return fail(ErrorKind::MalformedSignatureTrailer, "trailing garbage after Ed25519 signature", 0, "strip extra bytes"); }
        if att != EffectAttestation::for_header(&header)? { return fail(ErrorKind::AttestationMismatch, "VEAT attestation disagrees with VRB2 header", 0, "re-sign cleanly"); }
        Some(Vrb2Trailer { attestation: att, public_key: tail[0..32].try_into().expect("32"), signature: tail[32..96].try_into().expect("64") })
    } else if expected_pubkey.is_some() {
        return fail(ErrorKind::MissingSignatureTrailer, "unsigned module rejected when trusted key is pinned", 0, "sign module");
    } else if !rest.is_empty() {
        return fail(ErrorKind::MalformedEnvelope, "trailing bytes on unsigned VRB2 module", 0, "strip trailing bytes");
    } else {
        None
    };

    let computed_sri = compute_envelope_sri_sha384(&header.prefix_bytes(), payload, metadata, sourcemap);
    if !ct_eq(&computed_sri, &header.sri_sha384) {
        return fail(ErrorKind::IntegrityMismatch, "VRB2 SHA-384 header digest mismatch", 0, "reject tampered artifact");
    }
    if let Some(ref tr) = trailer {
        if expected_pubkey.is_some_and(|pk| !ct_eq(&tr.public_key, pk)) {
            return fail(ErrorKind::InvalidSignature, "signer public key does not match expected trusted key", 0, "use pinned signer");
        }
        let msg = vrb2_canonical_signing_bytes(&header, payload, metadata, sourcemap, &tr.attestation)?;
        if !ed25519_verify(&tr.public_key, &msg, &tr.signature) {
            return fail(ErrorKind::InvalidSignature, "RFC 8032 Ed25519 signature verification failed", 0, "reject forged module");
        }
    }
    Ok(Vrb2Module { header, payload: payload.to_vec(), metadata: metadata.to_vec(), sourcemap: sourcemap.to_vec(), trailer })
}
