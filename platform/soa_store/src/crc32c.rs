//! Zero-dependency Castagnoli CRC-32C (`0x82F6_3B78` reflected polynomial) with 4-way
//! slicing lookup tables for high-throughput WAL frame and column block integrity.

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_tables() -> [[u32; 256]; 4] {
    let mut tables = [[0u32; 256]; 4];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ CRC32C_POLY_REFLECTED
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 4 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
}

const CRC32C_TABLES: [[u32; 256]; 4] = build_crc32c_tables();

/// Computes the Castagnoli CRC-32C checksum over `bytes` (`crc32c(b"123456789") == 0xE306_9283`).
#[inline]
pub fn crc32c(bytes: &[u8]) -> u32 {
    crc32c_update(0, bytes)
}

/// Incrementally updates a Castagnoli CRC-32C checksum using 4-byte slicing.
#[inline]
pub fn crc32c_update(prev_crc: u32, bytes: &[u8]) -> u32 {
    let mut crc = !prev_crc;
    let mut chunks = bytes.chunks_exact(4);
    for chunk in &mut chunks {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ crc;
        crc = CRC32C_TABLES[3][(word & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((word >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((word >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][((word >> 24) & 0xFF) as usize];
    }
    for &b in chunks.remainder() {
        crc = (crc >> 8) ^ CRC32C_TABLES[0][((crc ^ (b as u32)) & 0xFF) as usize];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn castagnoli_standard_check_vector_and_streaming() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);

        let payload = b"VURO persistent mmap SoaStore WAL frame integrity check payload!";
        let mut rolling = 0u32;
        for part in payload.chunks(5) {
            rolling = crc32c_update(rolling, part);
        }
        assert_eq!(rolling, crc32c(payload));
    }
}
