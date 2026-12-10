//! VURO Compile-Time Schema-Specialized SIMD JSON/HTTP/Binary Codecs &
//! GB/s AVX-512/AVX2/NEON UTF-8 + BLAKE3 Scan Pipeline (`vuro-codecs`).
//!
//! Zero external crate dependencies; built strictly on `vuro-pal`,
//! `vuro-runtime-mem` (64B-aligned bump `Arena`), and `vuro-io-runtime`.

pub mod blake3_simd;
pub mod json_schema;
pub mod simd_scan;

use std::fmt;

/// Unified codec error type across SIMD scanners, schema JSON/binary codecs, and HTTP framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    InvalidUtf8(usize),
    InvalidJson(usize),
    BufferTooSmall,
    InvalidBinaryFrame,
    InvalidHttp,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodecError::InvalidUtf8(p) => write!(f, "invalid UTF-8 near byte {p}"),
            CodecError::InvalidJson(p) => write!(f, "invalid JSON near byte {p}"),
            CodecError::BufferTooSmall => write!(f, "output buffer too small"),
            CodecError::InvalidBinaryFrame => write!(f, "invalid VURO binary frame"),
            CodecError::InvalidHttp => write!(f, "invalid HTTP/1.1 frame"),
        }
    }
}
impl std::error::Error for CodecError {}

/// Deterministic SplitMix32 PRNG — bit-exact mirror of `benchmarks/v8/common.mjs`.
#[derive(Debug, Clone, Copy)]
pub struct SplitMix32 { state: u32 }

impl SplitMix32 {
    #[inline]
    pub const fn new(seed: u32) -> Self { Self { state: if seed == 0 { 0x9e37_79b9 } else { seed } } }

    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        self.state = self.state.wrapping_add(0x9e37_79b9);
        let mut z = self.state;
        z = (z ^ (z >> 16)).wrapping_mul(0x85eb_ca6b);
        z = (z ^ (z >> 13)).wrapping_mul(0xc2b2_ae35);
        z ^ (z >> 16)
    }
}

/// Deterministic FNV-1a 64-bit hash — bit-exact mirror of `benchmarks/v8/common.mjs`.
#[derive(Debug, Clone, Copy)]
pub struct Fnv1a64 { h: u64 }

impl Default for Fnv1a64 { fn default() -> Self { Self::new() } }

impl Fnv1a64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    #[inline] pub const fn new() -> Self { Self { h: Self::OFFSET } }

    #[inline]
    pub fn update_bytes(&mut self, bytes: &[u8]) {
        let mut h = self.h;
        for &b in bytes { h = (h ^ b as u64).wrapping_mul(Self::PRIME); }
        self.h = h;
    }

    #[inline] pub fn finish(&self) -> u64 { self.h }
    pub fn hex(&self) -> String { format!("{:016x}", self.h) }
}

/// Parsed CLI options for VURO oracle benchmark binaries (`--mode fast|full --seed <u32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchOpts { pub is_full: bool, pub seed: u32 }

impl BenchOpts {
    pub fn parse_env_args() -> Result<Self, String> {
        let mut is_full = false;
        let mut seed = std::env::var("B3_ORACLE_SEED")
            .ok().and_then(|s| s.parse::<i64>().ok()).map(|v| v as u32).filter(|&v| v != 0).unwrap_or(1337);
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--mode" && i + 1 < args.len() { i += 1; is_full = parse_mode(&args[i])?; }
            else if let Some(v) = arg.strip_prefix("--mode=") { is_full = parse_mode(v)?; }
            else if arg == "--seed" && i + 1 < args.len() {
                i += 1;
                seed = args[i].parse::<i64>().map_err(|_| format!("invalid --seed '{}'", args[i]))? as u32;
            } else if let Some(v) = arg.strip_prefix("--seed=") {
                seed = v.parse::<i64>().map_err(|_| format!("invalid --seed '{v}'"))? as u32;
            }
            i += 1;
        }
        Ok(Self { is_full, seed })
    }

    #[inline] pub const fn mode_str(&self) -> &'static str { if self.is_full { "full" } else { "fast" } }
}

fn parse_mode(val: &str) -> Result<bool, String> {
    match val { "fast" => Ok(false), "full" => Ok(true), o => Err(format!("invalid --mode '{o}'")) }
}

/// Reads Linux Peak RSS (`VmHWM` in KiB), falling back to POSIX `getrusage(RUSAGE_SELF)`.
pub fn peak_rss_kb() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(raw) = std::fs::read_to_string("/proc/self/status") {
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                if let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                    if v > 0 { return v; }
                }
            }
        }
    }
    #[cfg(unix)]
    {
        #[repr(C)]
        struct Rusage { _t: [i64; 4], ru_maxrss: isize, _rest: [isize; 13] }
        extern "C" { fn getrusage(who: i32, usage: *mut Rusage) -> i32; }
        let mut ru = std::mem::MaybeUninit::<Rusage>::zeroed();
        if unsafe { getrusage(0, ru.as_mut_ptr()) } == 0 {
            let maxrss = unsafe { ru.assume_init().ru_maxrss };
            if maxrss > 0 {
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                return ((maxrss as u64) + 512) / 1024;
                #[cfg(not(any(target_os = "macos", target_os = "ios")))]
                return maxrss as u64;
            }
        }
    }
    1024
}

pub use blake3_simd::{blake3_hash, blake3_hex, Blake3Hasher};
pub use json_schema::{
    decode_records_binary_into_arena, encode_batch_summary_json, encode_records_binary,
    encode_records_json, parse_and_aggregate_records_json, parse_batch_summary_json,
    parse_http1_request_fast, parse_http1_response_fast, parse_records_json_into_arena,
    write_http1_json_response, write_http1_post_header, BatchSummary, RegionAgg, SchemaRecord,
};
pub use simd_scan::{
    detect_isa, find_crlfcrlf, index_json_structural, parse_f64_fast, parse_i64_fast,
    parse_u64_fast, scan_json_block64, scan_utf8_log_range, scan_utf8_logs, validate_utf8,
    write_f64_fast, write_i64_fast, write_u64_fast, JsonStructuralMask, SimdIsa, Utf8LogStats,
    Utf8ScanState,
};
