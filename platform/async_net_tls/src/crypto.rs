//! Pure-Rust zero-dep TLS 1.3 crypto: SHA-256, HMAC/HKDF-SHA256, ChaCha20-Poly1305 AEAD, X25519.
//! SPDX-License-Identifier: Apache-2.0

use crate::{NetTlsError, NetTlsResult, TlsAlertDescription};

pub const SHA256_LEN: usize = 32;
pub const AEAD_KEY_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;
pub const X25519_LEN: usize = 32;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() { diff |= a[i] ^ b[i]; }
    std::hint::black_box(diff) == 0
}

#[inline]
pub(crate) fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() { unsafe { std::ptr::write_volatile(b, 0) }; }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[derive(Clone)]
pub struct Sha256 { state: [u32; 8], block: [u8; 64], block_len: usize, total_bytes: u64 }

impl Default for Sha256 { fn default() -> Self { Self::new() } }

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            block: [0u8; 64], block_len: 0, total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 { let blk = self.block; self.compress(&blk); self.block_len = 0; }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() { self.block[..data.len()].copy_from_slice(data); self.block_len = data.len(); }
    }

    pub fn finalize(mut self) -> [u8; SHA256_LEN] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let blk = self.block;
            self.compress(&blk);
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        self.compress(&blk);
        let mut out = [0u8; SHA256_LEN];
        for (i, &w) in self.state.iter().enumerate() { out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes()); }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 { let o = i * 4; w[i] = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            h = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(s0.wrapping_add(maj));
        }
        for (st, add) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) { *st = st.wrapping_add(add); }
    }
}

pub fn sha256(data: &[u8]) -> [u8; SHA256_LEN] { let mut h = Sha256::new(); h.update(data); h.finalize() }

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; SHA256_LEN] {
    let mut kb = [0u8; 64];
    if key.len() > 64 { kb[..32].copy_from_slice(&sha256(key)); } else { kb[..key.len()].copy_from_slice(key); }
    let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
    for i in 0..64 { ipad[i] ^= kb[i]; opad[i] ^= kb[i]; }
    let mut inner = Sha256::new();
    inner.update(&ipad); inner.update(message);
    let idig = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad); outer.update(&idig);
    zeroize_slice(&mut kb); zeroize_slice(&mut ipad); zeroize_slice(&mut opad);
    outer.finalize()
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; SHA256_LEN] {
    let zeros = [0u8; SHA256_LEN];
    hmac_sha256(if salt.is_empty() { &zeros[..] } else { salt }, ikm)
}

pub fn hkdf_expand(prk: &[u8; SHA256_LEN], info: &[u8], out: &mut [u8]) -> NetTlsResult<()> {
    if out.len() > 255 * SHA256_LEN { return Err(NetTlsError::InvalidArgument("HKDF output > 255*HashLen")); }
    let (mut prev, mut prev_len, mut written, mut ctr) = ([0u8; SHA256_LEN], 0usize, 0usize, 1u8);
    while written < out.len() {
        let mut msg = Vec::with_capacity(prev_len + info.len() + 1);
        msg.extend_from_slice(&prev[..prev_len]); msg.extend_from_slice(info); msg.push(ctr);
        prev = hmac_sha256(prk, &msg); prev_len = SHA256_LEN;
        let take = (out.len() - written).min(SHA256_LEN);
        out[written..written + take].copy_from_slice(&prev[..take]);
        written += take; ctr = ctr.wrapping_add(1);
    }
    zeroize_slice(&mut prev);
    Ok(())
}

pub fn hkdf_expand_label(secret: &[u8; SHA256_LEN], label: &[u8], ctx: &[u8], out: &mut [u8]) -> NetTlsResult<()> {
    if label.len() > 249 || ctx.len() > 255 || out.len() > u16::MAX as usize {
        return Err(NetTlsError::InvalidArgument("invalid TLS 1.3 HkdfLabel bounds"));
    }
    let mut hl = Vec::with_capacity(10 + label.len() + ctx.len());
    hl.extend_from_slice(&(out.len() as u16).to_be_bytes());
    hl.push((6 + label.len()) as u8);
    hl.extend_from_slice(b"tls13 "); hl.extend_from_slice(label);
    hl.push(ctx.len() as u8); hl.extend_from_slice(ctx);
    hkdf_expand(secret, &hl, out)
}

#[inline]
fn qround(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; AEAD_KEY_LEN], counter: u32, nonce: &[u8; AEAD_NONCE_LEN]) -> [u8; 64] {
    let mut st = [0u32; 16];
    st[0..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for i in 0..8 { let o = i * 4; st[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]); }
    st[12] = counter;
    for i in 0..3 { let o = i * 4; st[13 + i] = u32::from_le_bytes([nonce[o], nonce[o + 1], nonce[o + 2], nonce[o + 3]]); }
    let mut w = st;
    for _ in 0..10 {
        qround(&mut w, 0, 4, 8, 12); qround(&mut w, 1, 5, 9, 13); qround(&mut w, 2, 6, 10, 14); qround(&mut w, 3, 7, 11, 15);
        qround(&mut w, 0, 5, 10, 15); qround(&mut w, 1, 6, 11, 12); qround(&mut w, 2, 7, 8, 13); qround(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 { out[i * 4..(i + 1) * 4].copy_from_slice(&w[i].wrapping_add(st[i]).to_le_bytes()); }
    out
}

fn chacha20_xor(key: &[u8; AEAD_KEY_LEN], mut ctr: u32, nonce: &[u8; AEAD_NONCE_LEN], buf: &mut [u8]) {
    for chunk in buf.chunks_mut(64) {
        let ks = chacha20_block(key, ctr, nonce);
        for (b, &k) in chunk.iter_mut().zip(ks.iter()) { *b ^= k; }
        ctr = ctr.wrapping_add(1);
    }
}

struct Poly1305 { r: [u64; 5], s: [u32; 4], h: [u64; 5] }

impl Poly1305 {
    fn new(otk: &[u8; 32]) -> Self {
        let t = |o: usize| u32::from_le_bytes([otk[o], otk[o + 1], otk[o + 2], otk[o + 3]]) as u64;
        let (t0, t1, t2, t3) = (t(0), t(4), t(8), t(12));
        let r = [
            t0 & 0x03ff_ffff, ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03,
            ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff, ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff, (t3 >> 8) & 0x000f_ffff,
        ];
        let s = [t(16) as u32, t(20) as u32, t(24) as u32, t(28) as u32];
        Self { r, s, h: [0; 5] }
    }

    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            self.block(&blk, 1u64 << 24);
        }
    }

    fn block(&mut self, blk: &[u8; 16], hibit: u64) {
        let u = |o: usize| u32::from_le_bytes([blk[o], blk[o + 1], blk[o + 2], blk[o + 3]]) as u64;
        let (t0, t1, t2, t3) = (u(0), u(4), u(8), u(12));
        let (h0, h1, h2, h3, h4) = (
            self.h[0] + (t0 & 0x03ff_ffff), self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff),
            self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff), self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff),
            self.h[4] + (t3 >> 8) + hibit,
        );
        let [r0, r1, r2, r3, r4] = self.r;
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2 + (d0 >> 26);
        let mut o0 = d0 & 0x03ff_ffff;
        let mut o1 = d1 & 0x03ff_ffff;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3 + (d1 >> 26);
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4 + (d2 >> 26);
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0 + (d3 >> 26);
        o0 += (d4 >> 26) * 5; o1 += o0 >> 26; o0 &= 0x03ff_ffff;
        d1 = o1;
        self.h = [o0, d1, d2 & 0x03ff_ffff, d3 & 0x03ff_ffff, d4 & 0x03ff_ffff];
    }

    fn finalize(self) -> [u8; AEAD_TAG_LEN] {
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26; h1 &= 0x03ff_ffff;
        h2 += c; c = h2 >> 26; h2 &= 0x03ff_ffff;
        h3 += c; c = h3 >> 26; h3 &= 0x03ff_ffff;
        h4 += c; c = h4 >> 26; h4 &= 0x03ff_ffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x03ff_ffff; h1 += c;

        let mut g0 = h0.wrapping_add(5); c = g0 >> 26; g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c); c = g1 >> 26; g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c); c = g2 >> 26; g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c); c = g3 >> 26; g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1u64 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask); h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask); h3 = (h3 & !mask) | (g3 & mask); h4 = (h4 & !mask) | (g4 & mask);

        let w = [
            (h0 | (h1 << 26)) & 0xffff_ffff, ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff,
            ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff, ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff,
        ];
        let mut f = 0u64;
        let mut tag = [0u8; AEAD_TAG_LEN];
        for i in 0..4 {
            f = w[i] + self.s[i] as u64 + (f >> 32);
            tag[i * 4..(i + 1) * 4].copy_from_slice(&(f as u32).to_le_bytes());
        }
        tag
    }
}

fn poly1305_aead_tag(key: &[u8; AEAD_KEY_LEN], nonce: &[u8; AEAD_NONCE_LEN], aad: &[u8], ct: &[u8]) -> [u8; AEAD_TAG_LEN] {
    let mut b0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&b0[..32]);
    let mut mac = Poly1305::new(&otk);
    mac.update_padded(aad); mac.update_padded(ct);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    mac.block(&lens, 1u64 << 24);
    zeroize_slice(&mut b0); zeroize_slice(&mut otk);
    mac.finalize()
}

pub fn chacha20_poly1305_seal(key: &[u8; AEAD_KEY_LEN], nonce: &[u8; AEAD_NONCE_LEN], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pt.len() + AEAD_TAG_LEN);
    out.extend_from_slice(pt);
    chacha20_xor(key, 1, nonce, &mut out);
    let tag = poly1305_aead_tag(key, nonce, aad, &out);
    out.extend_from_slice(&tag);
    out
}

pub fn chacha20_poly1305_open(key: &[u8; AEAD_KEY_LEN], nonce: &[u8; AEAD_NONCE_LEN], aad: &[u8], ct_and_tag: &[u8]) -> NetTlsResult<Vec<u8>> {
    if ct_and_tag.len() < AEAD_TAG_LEN { return Err(NetTlsError::TlsAlert(TlsAlertDescription::BadRecordMac)); }
    let (ct, rtag) = ct_and_tag.split_at(ct_and_tag.len() - AEAD_TAG_LEN);
    if !constant_time_eq(&poly1305_aead_tag(key, nonce, aad, ct), rtag) {
        return Err(NetTlsError::TlsAlert(TlsAlertDescription::BadRecordMac));
    }
    let mut pt = ct.to_vec();
    chacha20_xor(key, 1, nonce, &mut pt);
    Ok(pt)
}

type Fe = [i64; 16];
#[inline] fn fe_add(a: &Fe, b: &Fe) -> Fe { let mut o = [0i64; 16]; for i in 0..16 { o[i] = a[i] + b[i]; } o }
#[inline] fn fe_sub(a: &Fe, b: &Fe) -> Fe { let mut o = [0i64; 16]; for i in 0..16 { o[i] = a[i] - b[i]; } o }
#[inline] fn fe_cswap(p: &mut Fe, q: &mut Fe, bit: i64) {
    let m = !(bit - 1);
    for i in 0..16 { let t = m & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}
#[inline] fn fe_carry(o: &mut Fe) {
    for _ in 0..2 {
        for i in 0..16 {
            let c = o[i] >> 16; o[i] -= c << 16;
            if i < 15 { o[i + 1] += c; } else { o[0] += 38 * c; }
        }
    }
}
fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 { for j in 0..16 { t[i + j] += a[i] * b[j]; } }
    for i in 0..15 { t[i] += 38 * t[i + 16]; }
    let mut o = [0i64; 16]; o.copy_from_slice(&t[..16]); fe_carry(&mut o); o
}
fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() { c = fe_mul(&c, &c); if a != 2 && a != 4 { c = fe_mul(&c, i); } }
    c
}
fn fe_to_bytes(n: &Fe) -> [u8; 32] {
    let mut t = *n; fe_carry(&mut t); fe_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 { m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1); m[i - 1] &= 0xffff; }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1; m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 { out[2 * i] = (t[i] & 0xff) as u8; out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8; }
    out
}

pub fn x25519(scalar: &[u8; X25519_LEN], point: &[u8; X25519_LEN]) -> [u8; X25519_LEN] {
    let mut z = *scalar; z[0] &= 248; z[31] = (z[31] & 127) | 64;
    let mut x = [0i64; 16];
    for i in 0..16 { x[i] = (point[2 * i] as i64) + ((point[2 * i + 1] as i64) << 8); }
    x[15] &= 0x7fff;
    let (mut a, mut b, mut c, mut d, mut a24) = ([0i64; 16], x, [0i64; 16], [0i64; 16], [0i64; 16]);
    a[0] = 1; d[0] = 1; a24[0] = 0xdb41; a24[1] = 1;
    for pos in (0..255).rev() {
        let bit = ((z[pos >> 3] >> (pos & 7)) & 1) as i64;
        fe_cswap(&mut a, &mut b, bit); fe_cswap(&mut c, &mut d, bit);
        let (e, a_sub, c_add, b_sub) = (fe_add(&a, &c), fe_sub(&a, &c), fe_add(&b, &d), fe_sub(&b, &d));
        let (d_sq, f_sq, a_mul, c_mul) = (fe_mul(&e, &e), fe_mul(&a_sub, &a_sub), fe_mul(&c_add, &a_sub), fe_mul(&b_sub, &e));
        let (e_sum, a_dif, c_dif) = (fe_add(&a_mul, &c_mul), fe_sub(&a_mul, &c_mul), fe_sub(&d_sq, &f_sq));
        a = fe_mul(&d_sq, &f_sq);
        c = fe_mul(&c_dif, &fe_add(&fe_mul(&c_dif, &a24), &d_sq));
        b = fe_mul(&e_sum, &e_sum);
        d = fe_mul(&x, &fe_mul(&a_dif, &a_dif));
        fe_cswap(&mut a, &mut b, bit); fe_cswap(&mut c, &mut d, bit);
    }
    zeroize_slice(&mut z);
    fe_to_bytes(&fe_mul(&a, &fe_inv(&c)))
}

pub fn x25519_public_key(secret: &[u8; X25519_LEN]) -> [u8; X25519_LEN] {
    let mut base = [0u8; X25519_LEN]; base[0] = 9; x25519(secret, &base)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes().chunks_exact(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect()
    }
    #[test]
    fn sha256_fips_180_4_vectors() {
        assert_eq!(&sha256(b"")[..], &unhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")[..]);
        assert_eq!(&sha256(b"abc")[..], &unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")[..]);
    }
    #[test]
    fn hmac_and_hkdf_rfc5869_vectors() {
        let prk = hkdf_extract(&unhex("000102030405060708090a0b0c"), &[0x0bu8; 22]);
        assert_eq!(&prk[..], &unhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")[..]);
        let mut okm = [0u8; 42];
        hkdf_expand(&prk, &unhex("f0f1f2f3f4f5f6f7f8f9"), &mut okm).unwrap();
        assert_eq!(&okm[..], &unhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")[..]);
    }
    #[test]
    fn chacha20_poly1305_rfc8439_aead_and_tamper_vectors() {
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let mut key = [0u8; 32]; for (i, b) in key.iter_mut().enumerate() { *b = 0x80 + i as u8; }
        let nonce = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let mut sealed = chacha20_poly1305_seal(&key, &nonce, &aad, pt);
        assert_eq!(&sealed[pt.len()..], &unhex("1ae10b594f09e26a7e902ecbd0600691")[..]);
        assert_eq!(&chacha20_poly1305_open(&key, &nonce, &aad, &sealed).unwrap()[..], &pt[..]);
        sealed[5] ^= 1;
        assert!(chacha20_poly1305_open(&key, &nonce, &aad, &sealed).is_err());
    }
    #[test]
    fn x25519_rfc7748_ecdhe_vector() {
        let ask: [u8; 32] = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").try_into().unwrap();
        let bsk: [u8; 32] = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb").try_into().unwrap();
        let (apk, bpk) = (x25519_public_key(&ask), x25519_public_key(&bsk));
        assert_eq!(x25519(&ask, &bpk), x25519(&bsk, &apk));
        assert_eq!(&x25519(&ask, &bpk)[..], &unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")[..]);
    }
}
