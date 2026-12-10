// SPDX-License-Identifier: Apache-2.0
//! Zero-dependency cryptographic facade over `vuro-open-idls`.
//!
//! Re-exports SHA-256, SHA-512, constant-time byte equality (`ct_eq`), and RFC 8032 Ed25519
//! from `vuro_open_idls`; provides RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, lowercase hex,
//! strict unpadded RFC 4648 §5 base64url, and constant-time RFC 8439 ChaCha20-Poly1305 AEAD.

use std::fmt;

pub use vuro_open_idls::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, sha256, sha512};

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const CHACHA_CONST: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
const MASK26: u64 = 0x03ff_ffff;

/// Error returned by encoding, KDF, or AEAD helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidHexLength,
    InvalidHexByte { byte: u8, index: usize },
    InvalidBase64Length,
    InvalidBase64Byte { byte: u8, index: usize },
    NonCanonicalBase64Padding,
    HkdfLengthExceeded { requested: usize, max: usize },
    CounterOverflow,
    AuthTagMismatch,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHexLength => f.write_str("hex string must have even length"),
            Self::InvalidHexByte { byte, index } => write!(f, "invalid hex byte 0x{byte:02x} at {index}"),
            Self::InvalidBase64Length => f.write_str("invalid unpadded base64url length"),
            Self::InvalidBase64Byte { byte, index } => write!(f, "invalid base64url byte 0x{byte:02x} at {index}"),
            Self::NonCanonicalBase64Padding => f.write_str("non-zero trailing bits in base64url"),
            Self::HkdfLengthExceeded { requested, max } => write!(f, "HKDF length {requested} exceeds {max}"),
            Self::CounterOverflow => f.write_str("ChaCha20 block counter overflow"),
            Self::AuthTagMismatch => f.write_str("ChaCha20-Poly1305 authentication tag mismatch"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Computes RFC 2104 HMAC-SHA256 reusing `vuro_open_idls::sha256`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 { k_block[..32].copy_from_slice(&sha256(key)); } else { k_block[..key.len()].copy_from_slice(key); }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend(k_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);
    let mut outer = [0u8; 96];
    for (dst, b) in outer[..64].iter_mut().zip(k_block) { *dst = b ^ 0x5c; }
    outer[64..].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Verifies an HMAC-SHA256 tag in constant time.
pub fn hmac_sha256_verify(key: &[u8], message: &[u8], tag: &[u8; 32]) -> bool {
    ct_eq(&hmac_sha256(key, message), tag)
}

/// RFC 5869 §2.2 HKDF-Extract using SHA-256.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(if salt.is_empty() { &[0u8; 32] } else { salt }, ikm)
}

/// RFC 5869 §2.3 HKDF-Expand using SHA-256 (`out_len <= 255 * 32`).
pub fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], out_len: usize) -> Result<Vec<u8>, CryptoError> {
    const MAX_LEN: usize = 255 * 32;
    if out_len > MAX_LEN { return Err(CryptoError::HkdfLengthExceeded { requested: out_len, max: MAX_LEN }); }
    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Option<[u8; 32]> = None;
    for counter in 1..=out_len.div_ceil(32) {
        let mut input = Vec::with_capacity(32 + info.len() + 1);
        if let Some(p) = &prev { input.extend_from_slice(p); }
        input.extend_from_slice(info);
        input.push(counter as u8);
        let block = hmac_sha256(prk, &input);
        let take = (out_len - okm.len()).min(32);
        okm.extend_from_slice(&block[..take]);
        prev = Some(block);
    }
    Ok(okm)
}

/// Combined RFC 5869 HKDF-SHA256 extract-and-expand derivation.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>, CryptoError> {
    hkdf_sha256_expand(&hkdf_sha256_extract(salt, ikm), info, out_len)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    let raw = input.as_bytes();
    if raw.len() % 2 != 0 { return Err(CryptoError::InvalidHexLength); }
    let nib = |b: u8, index: usize| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        byte => Err(CryptoError::InvalidHexByte { byte, index }),
    };
    let mut out = Vec::with_capacity(raw.len() / 2);
    for i in (0..raw.len()).step_by(2) { out.push((nib(raw[i], i)? << 4) | nib(raw[i + 1], i + 1)?); }
    Ok(out)
}

pub fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let t = (u32::from(c[0]) << 16)
            | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(c.get(2).copied().unwrap_or(0));
        out.push(B64URL[((t >> 18) & 0x3f) as usize] as char);
        out.push(B64URL[((t >> 12) & 0x3f) as usize] as char);
        if c.len() > 1 { out.push(B64URL[((t >> 6) & 0x3f) as usize] as char); }
        if c.len() > 2 { out.push(B64URL[(t & 0x3f) as usize] as char); }
    }
    out
}

pub fn base64url_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    let raw = input.as_bytes();
    let rem = raw.len() % 4;
    if rem == 1 { return Err(CryptoError::InvalidBase64Length); }
    let val = |b: u8, index: usize| match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        byte => Err(CryptoError::InvalidBase64Byte { byte, index }),
    };
    let full = raw.len() - rem;
    let mut out = Vec::with_capacity((raw.len() / 4) * 3 + rem.saturating_sub(1));
    for i in (0..full).step_by(4) {
        let t = (u32::from(val(raw[i], i)?) << 18)
            | (u32::from(val(raw[i + 1], i + 1)?) << 12)
            | (u32::from(val(raw[i + 2], i + 2)?) << 6)
            | u32::from(val(raw[i + 3], i + 3)?);
        out.extend_from_slice(&[(t >> 16) as u8, (t >> 8) as u8, t as u8]);
    }
    if rem == 2 {
        let (v0, v1) = (val(raw[full], full)?, val(raw[full + 1], full + 1)?);
        if (v1 & 0x0f) != 0 { return Err(CryptoError::NonCanonicalBase64Padding); }
        out.push((v0 << 2) | (v1 >> 4));
    } else if rem == 3 {
        let (v0, v1, v2) = (val(raw[full], full)?, val(raw[full + 1], full + 1)?, val(raw[full + 2], full + 2)?);
        if (v2 & 0x03) != 0 { return Err(CryptoError::NonCanonicalBase64Padding); }
        out.extend_from_slice(&[(v0 << 2) | (v1 >> 4), (v1 << 4) | (v2 >> 2)]);
    }
    Ok(out)
}

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// Computes one 64-byte RFC 8439 §2.3 ChaCha20 keystream block.
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let le = |s: &[u8]| u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&CHACHA_CONST);
    for i in 0..8 { init[4 + i] = le(&key[i * 4..i * 4 + 4]); }
    init[12] = counter;
    for i in 0..3 { init[13 + i] = le(&nonce[i * 4..i * 4 + 4]); }
    let mut w = init;
    for _ in 0..10 {
        quarter_round(&mut w, 0, 4, 8, 12); quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14); quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15); quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13); quarter_round(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 { out[i * 4..i * 4 + 4].copy_from_slice(&w[i].wrapping_add(init[i]).to_le_bytes()); }
    out
}

/// Encrypts or decrypts `data` using RFC 8439 §2.4 ChaCha20 XOR stream mode.
pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (mut out, mut counter) = (Vec::with_capacity(data.len()), initial_counter);
    for (idx, chunk) in data.chunks(64).enumerate() {
        if idx > 0 { counter = counter.checked_add(1).ok_or(CryptoError::CounterOverflow)?; }
        let stream = chacha20_block(key, counter, nonce);
        out.extend(chunk.iter().zip(stream.iter()).map(|(&p, &k)| p ^ k));
    }
    Ok(out)
}

/// Computes the 16-byte RFC 8439 §2.5 Poly1305 tag via constant-time radix-2^26 limbs.
pub fn poly1305_mac(one_time_key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut rb = [0u8; 16];
    rb.copy_from_slice(&one_time_key[..16]);
    for i in [3, 7, 11, 15] { rb[i] &= 15; }
    for i in [4, 8, 12] { rb[i] &= 252; }
    let r = u128::from_le_bytes(rb);
    let r0 = u128::from((r as u64) & MASK26);
    let r1 = u128::from(((r >> 26) as u64) & MASK26);
    let r2 = u128::from(((r >> 52) as u64) & MASK26);
    let r3 = u128::from(((r >> 78) as u64) & MASK26);
    let r4 = u128::from(((r >> 104) as u64) & MASK26);
    let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u64, 0u64, 0u64, 0u64, 0u64);

    for chunk in msg.chunks(16) {
        let mut blk = [0u8; 17];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 1;
        let lo = u128::from_le_bytes(blk[..16].try_into().expect("16B"));
        h0 += (lo as u64) & MASK26;
        h1 += ((lo >> 26) as u64) & MASK26;
        h2 += ((lo >> 52) as u64) & MASK26;
        h3 += ((lo >> 78) as u64) & MASK26;
        h4 += ((lo >> 104) as u64) | (u64::from(blk[16]) << 24);
        let (a0, a1, a2, a3, a4) = (u128::from(h0), u128::from(h1), u128::from(h2), u128::from(h3), u128::from(h4));
        let d0 = a0 * r0 + a1 * s4 + a2 * s3 + a3 * s2 + a4 * s1;
        let d1 = a0 * r1 + a1 * r0 + a2 * s4 + a3 * s3 + a4 * s2 + (d0 >> 26);
        let d2 = a0 * r2 + a1 * r1 + a2 * r0 + a3 * s4 + a4 * s3 + (d1 >> 26);
        let d3 = a0 * r3 + a1 * r2 + a2 * r1 + a3 * r0 + a4 * s4 + (d2 >> 26);
        let d4 = a0 * r4 + a1 * r3 + a2 * r2 + a3 * r1 + a4 * r0 + (d3 >> 26);
        h0 = ((d0 as u64) & MASK26) + ((d4 >> 26) as u64) * 5;
        h1 = ((d1 as u64) & MASK26) + (h0 >> 26);
        h0 &= MASK26;
        h2 = (d2 as u64) & MASK26;
        h3 = (d3 as u64) & MASK26;
        h4 = (d4 as u64) & MASK26;
    }

    let mut c = h1 >> 26; h1 &= MASK26;
    h2 += c; c = h2 >> 26; h2 &= MASK26;
    h3 += c; c = h3 >> 26; h3 &= MASK26;
    h4 += c; c = h4 >> 26; h4 &= MASK26;
    h0 += c * 5; c = h0 >> 26; h0 &= MASK26;
    h1 += c;

    let mut g0 = h0.wrapping_add(5); c = g0 >> 26; g0 &= MASK26;
    let mut g1 = h1.wrapping_add(c); c = g1 >> 26; g1 &= MASK26;
    let mut g2 = h2.wrapping_add(c); c = g2 >> 26; g2 &= MASK26;
    let mut g3 = h3.wrapping_add(c); c = g3 >> 26; g3 &= MASK26;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);
    let mask = (g4 >> 63).wrapping_sub(1);
    h0 = (h0 & !mask) | (g0 & mask);
    h1 = (h1 & !mask) | (g1 & mask);
    h2 = (h2 & !mask) | (g2 & mask);
    h3 = (h3 & !mask) | (g3 & mask);
    h4 = (h4 & !mask) | (g4 & mask);

    let acc = u128::from(h0) | (u128::from(h1) << 26) | (u128::from(h2) << 52) | (u128::from(h3) << 78) | (u128::from(h4) << 104);
    acc.wrapping_add(u128::from_le_bytes(one_time_key[16..32].try_into().expect("16B"))).to_le_bytes()
}

fn aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let otk: [u8; 32] = chacha20_block(key, 0, nonce)[..32].try_into().expect("32B");
    let (ap, cp) = ((16 - (aad.len() % 16)) % 16, (16 - (ct.len() % 16)) % 16);
    let mut mac = Vec::with_capacity(aad.len() + ap + ct.len() + cp + 16);
    mac.extend_from_slice(aad); mac.resize(mac.len() + ap, 0);
    mac.extend_from_slice(ct); mac.resize(mac.len() + cp, 0);
    mac.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    poly1305_mac(&otk, &mac)
}

/// Seals `plaintext` and authenticates `aad` via RFC 8439 §2.8 AEAD_CHACHA20_POLY1305.
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 16]), CryptoError> {
    let ct = chacha20_xor(key, 1, nonce, plaintext)?;
    let tag = aead_tag(key, nonce, aad, &ct);
    Ok((ct, tag))
}

/// Verifies the RFC 8439 §2.8 tag in constant time before decrypting `ciphertext`.
pub fn aead_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8], tag: &[u8; 16]) -> Result<Vec<u8>, CryptoError> {
    if !ct_eq(&aead_tag(key, nonce, aad, ciphertext), tag) { return Err(CryptoError::AuthTagMismatch); }
    chacha20_xor(key, 1, nonce, ciphertext)
}
