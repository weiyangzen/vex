//! Zero-dependency IEEE 802.3 CRC-32 (`0xEDB8_8320`) and rolling 64-bit IPC parity digest.

const CRC32_POLY_REFLECTED: u32 = 0xEDB8_8320;

const fn build_crc32_table() -> [u32; 256] {
    let (mut table, mut i) = ([0u32; 256], 0usize);
    while i < 256 {
        let (mut crc, mut bit) = (i as u32, 0);
        while bit < 8 {
            crc = if (crc & 1) != 0 { (crc >> 1) ^ CRC32_POLY_REFLECTED } else { crc >> 1 };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

#[inline]
pub fn crc32_ieee(bytes: &[u8]) -> u32 { crc32_update(0, bytes) }

#[inline]
pub fn crc32_update(prev_crc: u32, bytes: &[u8]) -> u32 {
    let mut crc = !prev_crc;
    for &b in bytes {
        crc = (crc >> 8) ^ CRC32_TABLE[((crc ^ (b as u32)) & 0xFF) as usize];
    }
    !crc
}

/// Order-sensitive 64-bit rolling stream digest and commutative MPSC token mixer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameStreamDigest {
    state: u64,
    frames: u64,
}

impl Default for FrameStreamDigest {
    fn default() -> Self { Self::new() }
}

impl FrameStreamDigest {
    pub const OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
    pub const PRIME: u64 = 0x0000_0100_0000_01B3;

    #[inline] pub const fn new() -> Self { Self { state: Self::OFFSET_BASIS, frames: 0 } }
    #[inline] pub const fn finish(self) -> u64 { self.state ^ self.frames.rotate_left(13) }
    #[inline] pub const fn count(self) -> u64 { self.frames }

    #[inline]
    pub fn record_frame(&mut self, seq_index: u64, msg_type: u32, payload: &[u8]) {
        let crc = crc32_ieee(payload) as u64;
        let mut h = (self.state ^ seq_index.rotate_left(17)).wrapping_mul(Self::PRIME);
        h = (h ^ (((msg_type as u64) << 32) | (payload.len() as u64))).wrapping_mul(Self::PRIME);
        h ^= crc | crc.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.state = h.rotate_left(29).wrapping_add(0x9E37_79B9_7F4A_7C15);
        self.frames = self.frames.wrapping_add(1);
    }

    #[inline]
    pub fn frame_token(producer_id: u32, local_seq: u64, msg_type: u32, payload: &[u8]) -> u64 {
        let crc = crc32_ieee(payload) as u64;
        let mut z = ((producer_id as u64) << 48)
            ^ local_seq.wrapping_mul(0xBF58_476D_1CE4_E5B9)
            ^ ((msg_type as u64) << 16)
            ^ ((payload.len() as u64) << 32)
            ^ crc;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}
