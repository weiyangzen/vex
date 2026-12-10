//! Seeded SipHash-1-3 string/byte hasher with CSPRNG process seed, deterministic DST override,
//! and non-zero sentinel `K_ZERO_HASH = 27` (`G11`).

use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

/// Non-zero hash sentinel matching V8 `StringHasher::kZeroHash = 27` (never returns `0`).
pub const K_ZERO_HASH: u64 = 27;

const V0_INIT: u64 = 0x736f_6d65_7073_6575;
const V1_INIT: u64 = 0x646f_7261_6e64_6f6d;
const V2_INIT: u64 = 0x6c79_6765_6e65_7261;
const V3_INIT: u64 = 0x7465_6462_7974_6573;

#[inline(always)]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1); *v1 = v1.rotate_left(13); *v1 ^= *v0; *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3); *v3 = v3.rotate_left(16); *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3); *v3 = v3.rotate_left(21); *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1); *v1 = v1.rotate_left(17); *v1 ^= *v2; *v2 = v2.rotate_left(32);
}

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
pub const fn finalize_nonzero(raw: u64) -> u64 { if raw == 0 { K_ZERO_HASH } else { raw } }

/// Process-wide 128-bit CSPRNG seed (from `/dev/urandom` on Unix, with portable entropy fallback).
pub fn process_seed() -> (u64, u64) {
    static PROCESS_SEED: OnceLock<(u64, u64)> = OnceLock::new();
    *PROCESS_SEED.get_or_init(sample_os_seed)
}

fn sample_os_seed() -> (u64, u64) {
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let mut buf = [0u8; 16];
            if f.read_exact(&mut buf).is_ok() {
                let k0 = u64::from_le_bytes(buf[0..8].try_into().unwrap());
                let k1 = u64::from_le_bytes(buf[8..16].try_into().unwrap());
                if (k0 | k1) != 0 { return (k0, k1); }
            }
        }
    }
    use std::collections::hash_map::RandomState;
    use std::time::{SystemTime, UNIX_EPOCH};
    let (mut h1, mut h2) = (RandomState::new().build_hasher(), RandomState::new().build_hasher());
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0x5645_5853_4545_4431, |d| d.as_nanos() as u64);
    h1.write_u64(nanos ^ (std::process::id() as u64));
    h2.write_u64(((&nanos as *const u64) as usize as u64).rotate_left(17));
    (splitmix64(h1.finish()), splitmix64(h2.finish()))
}

#[derive(Debug, Clone)]
pub struct SeededHasher {
    k0: u64, k1: u64,
    v0: u64, v1: u64, v2: u64, v3: u64,
    tail: u64, tail_len: usize, total_len: usize,
}

impl Default for SeededHasher { fn default() -> Self { Self::new() } }

impl SeededHasher {
    #[inline] pub fn new() -> Self { let (k0, k1) = process_seed(); Self::with_seed(k0, k1) }

    #[inline]
    pub const fn with_seed(k0: u64, k1: u64) -> Self {
        Self { k0, k1, v0: V0_INIT ^ k0, v1: V1_INIT ^ k1, v2: V2_INIT ^ k0, v3: V3_INIT ^ k1, tail: 0, tail_len: 0, total_len: 0 }
    }

    #[inline]
    pub const fn from_cli_seed(seed: u64) -> Self {
        let k0 = splitmix64(seed);
        Self::with_seed(k0, splitmix64(k0 ^ 0xA5A5_A5A5_5A5A_5A5A))
    }

    #[inline] pub const fn keys(&self) -> (u64, u64) { (self.k0, self.k1) }

    pub fn hash_bytes_with_seed(bytes: &[u8], k0: u64, k1: u64) -> u64 {
        let (mut v0, mut v1, mut v2, mut v3) = (V0_INIT ^ k0, V1_INIT ^ k1, V2_INIT ^ k0, V3_INIT ^ k1);
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let m = u64::from_le_bytes(c.try_into().unwrap());
            v3 ^= m; sipround(&mut v0, &mut v1, &mut v2, &mut v3); v0 ^= m;
        }
        let mut b = ((bytes.len() as u64) & 0xFF) << 56;
        for (i, &byte) in chunks.remainder().iter().enumerate() { b |= (byte as u64) << (i * 8); }
        v3 ^= b; sipround(&mut v0, &mut v1, &mut v2, &mut v3); v0 ^= b;
        v2 ^= 0xFF;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        finalize_nonzero(v0 ^ v1 ^ v2 ^ v3)
    }

    #[inline] pub fn hash_bytes(&self, bytes: &[u8]) -> u64 { Self::hash_bytes_with_seed(bytes, self.k0, self.k1) }
    #[inline] pub fn hash_str(&self, s: &str) -> u64 { self.hash_bytes(s.as_bytes()) }
}

impl Hasher for SeededHasher {
    fn write(&mut self, bytes: &[u8]) {
        self.total_len = self.total_len.wrapping_add(bytes.len());
        let mut i = 0usize;
        if self.tail_len > 0 {
            while i < bytes.len() && self.tail_len < 8 {
                self.tail |= (bytes[i] as u64) << (self.tail_len * 8);
                self.tail_len += 1; i += 1;
            }
            if self.tail_len == 8 {
                let m = self.tail;
                self.v3 ^= m; sipround(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3); self.v0 ^= m;
                self.tail = 0; self.tail_len = 0;
            }
        }
        let mut chunks = bytes[i..].chunks_exact(8);
        for c in &mut chunks {
            let m = u64::from_le_bytes(c.try_into().unwrap());
            self.v3 ^= m; sipround(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3); self.v0 ^= m;
        }
        for &byte in chunks.remainder() {
            self.tail |= (byte as u64) << (self.tail_len * 8);
            self.tail_len += 1;
        }
    }

    fn finish(&self) -> u64 {
        let (mut v0, mut v1, mut v2, mut v3) = (self.v0, self.v1, self.v2, self.v3);
        let b = (((self.total_len as u64) & 0xFF) << 56) | self.tail;
        v3 ^= b; sipround(&mut v0, &mut v1, &mut v2, &mut v3); v0 ^= b;
        v2 ^= 0xFF;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        finalize_nonzero(v0 ^ v1 ^ v2 ^ v3)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SeededBuildHasher { k0: u64, k1: u64 }
impl Default for SeededBuildHasher { fn default() -> Self { Self::new() } }
impl SeededBuildHasher {
    pub fn new() -> Self { let (k0, k1) = process_seed(); Self { k0, k1 } }
    pub const fn with_seed(k0: u64, k1: u64) -> Self { Self { k0, k1 } }
}
impl BuildHasher for SeededBuildHasher {
    type Hasher = SeededHasher;
    #[inline] fn build_hasher(&self) -> SeededHasher { SeededHasher::with_seed(self.k0, self.k1) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;

    #[test]
    fn siphash13_vectors_streaming_sentinel_and_seed_isolation() {
        for &p in &[b"".as_slice(), b"a", b"vuro-hardening", b"01234567", b"012345678", b"The quick brown fox jumps over the lazy dog 1234567890!"] {
            let mut std_h = DefaultHasher::new();
            std_h.write(p);
            assert_eq!(SeededHasher::hash_bytes_with_seed(p, 0, 0), finalize_nonzero(std_h.finish()));

            let mut stream = SeededHasher::with_seed(0x0706_0504_0302_0100, 0x0F0E_0D0C_0B0A_0908);
            for chunk in p.chunks(3) { stream.write(chunk); }
            assert_eq!(stream.finish(), SeededHasher::hash_bytes_with_seed(p, 0x0706_0504_0302_0100, 0x0F0E_0D0C_0B0A_0908));
        }
        assert_eq!((finalize_nonzero(0), K_ZERO_HASH, finalize_nonzero(42)), (27, 27, 42));
        let (pk0, pk1) = process_seed();
        assert_ne!(pk0 | pk1, 0);
        let a = SeededHasher::from_cli_seed(1).hash_str("collision-target");
        let b = SeededHasher::from_cli_seed(2).hash_str("collision-target");
        assert!(a != b && a != 0 && b != 0);
        assert_eq!(SeededHasher::from_cli_seed(999).hash_str("dst"), SeededHasher::from_cli_seed(999).hash_str("dst"));
        let h = SeededHasher::new();
        for i in 0u32..4096 { assert_ne!(h.hash_bytes(&i.to_le_bytes()), 0); }
    }
}
