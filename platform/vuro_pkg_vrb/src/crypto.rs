// SPDX-License-Identifier: Apache-2.0
//! Cryptographic primitives: re-exports constant-time SHA-256 and RFC 8032 Ed25519 from
//! `vuro-open-idls`, implements FIPS 180-4 SHA-384, strict RFC 4648 Base64/SRI, canonical
//! lowercase hex, and second-preimage-resistant binary Merkle trees with inclusion proofs.

use crate::error::{fail, ErrorKind, PkgError};
pub use vuro_open_idls::crypto::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, sha256};

/// Canonical W3C Subresource Integrity prefix for SHA-384 digests.
pub const SRI_SHA384_PREFIX: &str = "sha384-";

const SHA384_IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];
const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

/// Streaming FIPS 180-4 SHA-384 hasher.
#[derive(Clone)]
pub struct Sha384 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Default for Sha384 { fn default() -> Self { Self::new() } }

impl Sha384 {
    pub const fn new() -> Self { Self { state: SHA384_IV, buf: [0u8; 128], buf_len: 0, total_len: 0 } }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u128);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 128 {
                let block = self.buf;
                compress_sha512(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while input.len() >= 128 {
            let block: [u8; 128] = input[..128].try_into().expect("128 bytes");
            compress_sha512(&mut self.state, &block);
            input = &input[128..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 48] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            self.buf[self.buf_len..128].fill(0);
            let block = self.buf;
            compress_sha512(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..112].fill(0);
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress_sha512(&mut self.state, &block);
        let mut out = [0u8; 48];
        for (i, w) in self.state.iter().take(6).enumerate() { out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes()); }
        out
    }
}

fn compress_sha512(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (i, c) in block.chunks_exact(8).enumerate() { w[i] = u64::from_be_bytes(c.try_into().expect("8")); }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        h = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(s0.wrapping_add(maj));
    }
    for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) { *slot = slot.wrapping_add(delta); }
}

pub fn sha384(data: &[u8]) -> [u8; 48] { sha384_slices(&[data]) }

pub fn sha384_slices(parts: &[&[u8]]) -> [u8; 48] {
    let mut h = Sha384::new();
    for p in parts { h.update(p); }
    h.finalize()
}

const B64_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `bytes` using canonical RFC 4648 standard Base64 with `=` padding.
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(c.get(2).copied().unwrap_or(0));
        out.push(B64_ENC[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_ENC[((n >> 12) & 0x3f) as usize] as char);
        out.push(if c.len() > 1 { B64_ENC[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { B64_ENC[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

pub(crate) fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decodes canonical RFC 4648 Base64, rejecting non-zero padding bits and stray bytes.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, PkgError> {
    let raw = input.as_bytes();
    let bad = |m: &str| PkgError::new(ErrorKind::IntegrityMismatch, m, 0, "use canonical padded RFC 4648 base64");
    if raw.len() % 4 != 0 { return Err(bad("base64 length is not a multiple of 4")); }
    let mut out = Vec::with_capacity((raw.len() / 4) * 3);
    let total = raw.len() / 4;
    for (idx, c) in raw.chunks_exact(4).enumerate() {
        let (v0, v1) = (b64_val(c[0]).ok_or_else(|| bad("invalid base64 byte"))?, b64_val(c[1]).ok_or_else(|| bad("invalid base64 byte"))?);
        let (p2, p3) = (c[2] == b'=', c[3] == b'=');
        if ((p2 || p3) && idx + 1 != total) || (p2 && !p3) { return Err(bad("malformed base64 padding")); }
        if p2 {
            if (v1 & 0x0f) != 0 { return Err(bad("non-canonical base64 padding bits")); }
            out.push((v0 << 2) | (v1 >> 4));
        } else if p3 {
            let v2 = b64_val(c[2]).ok_or_else(|| bad("invalid base64 byte"))?;
            if (v2 & 0x03) != 0 { return Err(bad("non-canonical base64 padding bits")); }
            out.extend_from_slice(&[(v0 << 2) | (v1 >> 4), (v1 << 4) | (v2 >> 2)]);
        } else {
            let (v2, v3) = (b64_val(c[2]).ok_or_else(|| bad("invalid base64 byte"))?, b64_val(c[3]).ok_or_else(|| bad("invalid base64 byte"))?);
            out.extend_from_slice(&[(v0 << 2) | (v1 >> 4), (v1 << 4) | (v2 >> 2), (v2 << 6) | v3]);
        }
    }
    Ok(out)
}

pub fn format_sri_sha384(digest: &[u8; 48]) -> String { format!("{SRI_SHA384_PREFIX}{}", base64_encode(digest)) }
pub fn compute_sri_sha384(data: &[u8]) -> String { format_sri_sha384(&sha384(data)) }

pub fn parse_sri_sha384(sri: &str) -> Result<[u8; 48], PkgError> {
    let rest = sri.strip_prefix(SRI_SHA384_PREFIX).ok_or_else(|| {
        PkgError::new(ErrorKind::IntegrityMismatch, format!("digest `{sri}` missing `{SRI_SHA384_PREFIX}` prefix"), 0, "use `sha384-<base64>`")
    })?;
    base64_decode(rest)?.try_into().map_err(|v: Vec<u8>| {
        PkgError::new(ErrorKind::IntegrityMismatch, format!("sha384 SRI decoded to {} bytes (expected 48)", v.len()), 0, "provide 48-byte SHA-384")
    })
}

pub fn verify_sri_sha384(data: &[u8], expected_sri: &str) -> Result<[u8; 48], PkgError> {
    let expected = parse_sri_sha384(expected_sri)?;
    let actual = sha384(data);
    if !ct_eq(&actual, &expected) {
        return fail(ErrorKind::IntegrityMismatch, format!("SRI mismatch: expected {expected_sri}, got {}", format_sri_sha384(&actual)), 0, "inspect artifact");
    }
    Ok(actual)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes { out.push(HEX[(b >> 4) as usize] as char); out.push(HEX[(b & 0x0f) as usize] as char); }
    out
}

pub fn hex_decode_exact<const N: usize>(input: &str) -> Result<[u8; N], PkgError> {
    let raw = input.as_bytes();
    if raw.len() != N * 2 {
        return fail(ErrorKind::LockfileSyntax, format!("expected {} lowercase hex chars, found {}", N * 2, raw.len()), 0, "use lowercase hex");
    }
    let nib = |b: u8| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => fail(ErrorKind::LockfileSyntax, format!("non-canonical hex byte 0x{b:02x}"), 0, "use lowercase 0-9, a-f"),
    };
    let mut out = [0u8; N];
    for (i, pair) in raw.chunks_exact(2).enumerate() { out[i] = (nib(pair[0])? << 4) | nib(pair[1])?; }
    Ok(out)
}

/// Domain-separated SHA-256 Merkle leaf hash (`0x00 || len(path) || path || len(content) || content`).
pub fn merkle_leaf_hash(rel_path: &str, content: &[u8]) -> [u8; 32] {
    let pb = rel_path.as_bytes();
    let mut buf = Vec::with_capacity(13 + pb.len() + content.len());
    buf.push(0x00);
    buf.extend_from_slice(&(pb.len() as u32).to_le_bytes());
    buf.extend_from_slice(pb);
    buf.extend_from_slice(&(content.len() as u64).to_le_bytes());
    buf.extend_from_slice(content);
    sha256(&buf)
}

/// Domain-separated SHA-256 Merkle internal node hash (`0x01 || left || right`).
pub fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf)
}

fn next_merkle_level(level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    level.chunks(2).map(|p| if p.len() == 2 { merkle_node_hash(&p[0], &p[1]) } else { p[0] }).collect()
}

/// Deterministic binary Merkle root promoting odd trailing nodes (no duplicate-tail ambiguity).
pub fn merkle_root(sorted_leaves: &[[u8; 32]]) -> [u8; 32] {
    if sorted_leaves.is_empty() { return sha256(&[0x02]); }
    let mut level = sorted_leaves.to_vec();
    while level.len() > 1 { level = next_merkle_level(&level); }
    level[0]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProofStep { pub sibling: [u8; 32], pub sibling_is_left: bool }

pub fn build_merkle_proof(sorted_leaves: &[[u8; 32]], leaf_index: usize) -> Option<Vec<MerkleProofStep>> {
    if leaf_index >= sorted_leaves.len() { return None; }
    let (mut steps, mut level, mut idx) = (Vec::new(), sorted_leaves.to_vec(), leaf_index);
    while level.len() > 1 {
        if idx % 2 == 0 && idx + 1 < level.len() {
            steps.push(MerkleProofStep { sibling: level[idx + 1], sibling_is_left: false });
        } else if idx % 2 == 1 {
            steps.push(MerkleProofStep { sibling: level[idx - 1], sibling_is_left: true });
        }
        level = next_merkle_level(&level);
        idx /= 2;
    }
    Some(steps)
}

pub fn verify_merkle_proof(leaf: &[u8; 32], steps: &[MerkleProofStep], expected_root: &[u8; 32]) -> bool {
    let acc = steps.iter().fold(*leaf, |a, s| {
        if s.sibling_is_left { merkle_node_hash(&s.sibling, &a) } else { merkle_node_hash(&a, &s.sibling) }
    });
    ct_eq(&acc, expected_root)
}
