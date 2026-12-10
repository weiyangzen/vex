//! Persistent `mmap`-backed `SoaStore<T>` Columnar Bridge (`vuro-soa-store`, `[PLT-016]`).
//!
//! Pure-Rust, zero-external-dependency columnar storage and hybrid retrieval substrate:
//! - [`mmap_seg`]: 64-byte aligned POSIX `MAP_SHARED` segments with inline `PerceusHeader` & 30-bit sticky read pins.
//! - [`wal`]: Append-only Write-Ahead Log (`WAL`) with Castagnoli CRC32C checksums, atomic checkpoints, & torn-tail recovery.
//! - [`fts`]: Inverted token + 3-char trigram Full-Text Search with 16-bit Roaring containers & MaxScore Okapi BM25.
//! - [`vector`]: Hardware SIMD quantized `i8` dot-product Top-K search & Reciprocal Rank Fusion (`RRF`) executor.
//! - [`store`]: Typed `SoaStore<T>` and zero-copy `Table<'a, T>` views over columns, blobs, WAL, FTS, and vectors.
//! - [`c_abi`]: Strict ISO C11 ABI (`include/vuro_soa_store.h`).

pub mod c_abi;
pub mod crc32c;
pub mod fts;
pub mod mmap_seg;
pub mod store;
pub mod vector;
pub mod wal;

use std::fmt;
use std::mem::{align_of, size_of};

/// Unified error type for `vuro-soa-store`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoaError {
    InvalidSchema(&'static str),
    SchemaMismatch,
    InvalidColumn { index: usize, count: usize },
    TypeMismatch { expected: ColKind, actual: ColKind },
    OutOfBounds { index: usize, len: usize },
    VectorDimMismatch { expected: usize, actual: usize },
    StorePinned { active_pins: u32 },
    WriterActive,
    PinOverflow,
    CapacityOverflow,
    InvalidUtf8,
    CorruptHeader(&'static str),
    Crc32cMismatch { context: &'static str, expected: u32, actual: u32 },
    IoOs { syscall: &'static str, errno: i32 },
}

impl fmt::Display for SoaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSchema(msg) => write!(f, "invalid SoA schema: {msg}"),
            Self::SchemaMismatch => write!(f, "on-disk checkpoint schema does not match store type"),
            Self::InvalidColumn { index, count } => write!(f, "column {index} out of bounds ({count})"),
            Self::TypeMismatch { expected, actual } => write!(f, "type mismatch: expected {expected:?}, got {actual:?}"),
            Self::OutOfBounds { index, len } => write!(f, "index {index} out of bounds (len={len})"),
            Self::VectorDimMismatch { expected, actual } => write!(f, "vector dim mismatch: {expected} != {actual}"),
            Self::StorePinned { active_pins } => write!(f, "mutation rejected: {active_pins} active Perceus pin(s)"),
            Self::WriterActive => write!(f, "concurrent writer active on SoaStore"),
            Self::PinOverflow => write!(f, "30-bit Perceus sticky pin counter overflow"),
            Self::CapacityOverflow => write!(f, "capacity or byte offset overflow"),
            Self::InvalidUtf8 => write!(f, "blob slice is not valid UTF-8"),
            Self::CorruptHeader(msg) => write!(f, "corrupt persistent segment: {msg}"),
            Self::Crc32cMismatch { context, expected, actual } => {
                write!(f, "CRC32C mismatch in {context}: expected {expected:#010x}, got {actual:#010x}")
            }
            Self::IoOs { syscall, errno } => write!(f, "OS I/O error in {syscall} (errno={errno})"),
        }
    }
}

impl std::error::Error for SoaError {}

/// Supported 64-byte-aligned persistent column element kinds.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColKind { U64 = 0, I64 = 1, F32 = 2, U32 = 3, BlobRef = 4 }

impl ColKind {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::U64), 1 => Some(Self::I64), 2 => Some(Self::F32),
            3 => Some(Self::U32), 4 => Some(Self::BlobRef), _ => None,
        }
    }
    #[inline]
    pub const fn elem_size(self) -> usize {
        match self {
            Self::U64 | Self::I64 => 8,
            Self::F32 | Self::U32 => 4,
            Self::BlobRef => size_of::<BlobRef>(),
        }
    }
    #[inline] pub const fn seg_tag(self) -> u16 { 0x4300 | (self as u16) }
}

/// 16-byte persistent descriptor into the 64-byte-aligned `blobs.vcol` arena with Castagnoli CRC32C.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlobRef {
    pub offset: u64,
    pub len: u32,
    pub crc32c: u32,
}

/// Named column specification in a [`SoaSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnSpec {
    pub name: &'static str,
    pub kind: ColKind,
}

impl ColumnSpec {
    #[inline] pub const fn new(name: &'static str, kind: ColKind) -> Self { Self { name, kind } }
}

/// Type-safe trait linking Rust scalar/descriptor types to persistent `ColKind` segments.
pub trait ColScalar: Copy + Sync + Send + 'static { const KIND: ColKind; }
impl ColScalar for u64 { const KIND: ColKind = ColKind::U64; }
impl ColScalar for i64 { const KIND: ColKind = ColKind::I64; }
impl ColScalar for f32 { const KIND: ColKind = ColKind::F32; }
impl ColScalar for u32 { const KIND: ColKind = ColKind::U32; }
impl ColScalar for BlobRef { const KIND: ColKind = ColKind::BlobRef; }

/// Zero-allocation row encoder writing column values directly into a WAL batch buffer.
pub struct RowEncoder<'a> {
    buf: &'a mut Vec<u8>,
    schema: &'a [ColumnSpec],
    vector_dim: usize,
    col_cursor: usize,
    wrote_vec: bool,
}

impl<'a> RowEncoder<'a> {
    pub(crate) fn new(buf: &'a mut Vec<u8>, schema: &'a [ColumnSpec], vector_dim: usize) -> Self {
        Self { buf, schema, vector_dim, col_cursor: 0, wrote_vec: vector_dim == 0 }
    }

    #[inline] pub fn put_u64(&mut self, v: u64) {
        assert_eq!(self.schema[self.col_cursor].kind, ColKind::U64);
        self.buf.extend_from_slice(&v.to_le_bytes()); self.col_cursor += 1;
    }
    #[inline] pub fn put_i64(&mut self, v: i64) {
        assert_eq!(self.schema[self.col_cursor].kind, ColKind::I64);
        self.buf.extend_from_slice(&v.to_le_bytes()); self.col_cursor += 1;
    }
    #[inline] pub fn put_f32(&mut self, v: f32) {
        assert_eq!(self.schema[self.col_cursor].kind, ColKind::F32);
        self.buf.extend_from_slice(&v.to_bits().to_le_bytes()); self.col_cursor += 1;
    }
    #[inline] pub fn put_u32(&mut self, v: u32) {
        assert_eq!(self.schema[self.col_cursor].kind, ColKind::U32);
        self.buf.extend_from_slice(&v.to_le_bytes()); self.col_cursor += 1;
    }
    #[inline] pub fn put_blob(&mut self, bytes: &[u8]) {
        assert_eq!(self.schema[self.col_cursor].kind, ColKind::BlobRef);
        let len32 = u32::try_from(bytes.len()).expect("blob exceeds u32::MAX");
        self.buf.extend_from_slice(&len32.to_le_bytes());
        self.buf.extend_from_slice(bytes);
        self.col_cursor += 1;
    }
    #[inline] pub fn put_str(&mut self, s: &str) { self.put_blob(s.as_bytes()); }

    #[inline]
    pub fn put_vector_i8(&mut self, scale: f32, vec_i8: &[i8]) {
        assert_eq!(vec_i8.len(), self.vector_dim, "vector_i8 length != schema vector_dim");
        self.buf.extend_from_slice(&scale.to_bits().to_le_bytes());
        let bytes = unsafe { std::slice::from_raw_parts(vec_i8.as_ptr() as *const u8, vec_i8.len()) };
        self.buf.extend_from_slice(bytes);
        self.wrote_vec = true;
    }

    pub fn put_vector_f32(&mut self, vec_f32: &[f32]) {
        assert_eq!(vec_f32.len(), self.vector_dim, "vector_f32 length != schema vector_dim");
        let mut stack_q = [0i8; 256];
        if self.vector_dim <= stack_q.len() {
            let scale = vector::quantize_f32_to_i8(vec_f32, &mut stack_q[..self.vector_dim]);
            self.put_vector_i8(scale, &stack_q[..self.vector_dim]);
        } else {
            let mut heap_q = vec![0i8; self.vector_dim];
            let scale = vector::quantize_f32_to_i8(vec_f32, &mut heap_q);
            self.put_vector_i8(scale, &heap_q);
        }
    }

    pub(crate) fn assert_complete(&self) {
        assert_eq!(self.col_cursor, self.schema.len(), "incomplete row columns encoded");
        assert!(self.wrote_vec, "missing vector encoding for schema with vector_dim > 0");
    }
}

/// Typed SoA record bridge trait enabling `SoaStore<T>` and zero-copy `Table<'a, T>` views.
pub trait SoaSchema: Sized {
    fn schema() -> &'static [ColumnSpec];
    fn vector_dim() -> usize { 0 }
    fn fts_text_col() -> Option<usize> { None }
    fn encode_row(&self, enc: &mut RowEncoder<'_>);
    fn decode_row(table: &Table<'_, Self>, row_id: usize) -> Result<Self, SoaError>;
}

/// Built-in 5-column hybrid document record (`u64`, `i64`, `f32`, `u32`, `BlobRef` + 32-dim `i8` vector).
#[derive(Debug, Clone, PartialEq)]
pub struct StandardDoc32 {
    pub doc_id: u64,
    pub timestamp: i64,
    pub weight: f32,
    pub flags: u32,
    pub body: String,
    pub embedding_i8: [i8; 32],
    pub embedding_scale: f32,
}

const STANDARD_DOC_COLS: [ColumnSpec; 5] = [
    ColumnSpec::new("doc_id", ColKind::U64),
    ColumnSpec::new("timestamp", ColKind::I64),
    ColumnSpec::new("weight", ColKind::F32),
    ColumnSpec::new("flags", ColKind::U32),
    ColumnSpec::new("body", ColKind::BlobRef),
];

impl SoaSchema for StandardDoc32 {
    fn schema() -> &'static [ColumnSpec] { &STANDARD_DOC_COLS }
    fn vector_dim() -> usize { 32 }
    fn fts_text_col() -> Option<usize> { Some(4) }
    fn encode_row(&self, enc: &mut RowEncoder<'_>) {
        enc.put_u64(self.doc_id);
        enc.put_i64(self.timestamp);
        enc.put_f32(self.weight);
        enc.put_u32(self.flags);
        enc.put_str(&self.body);
        enc.put_vector_i8(self.embedding_scale, &self.embedding_i8);
    }
    fn decode_row(table: &Table<'_, Self>, row_id: usize) -> Result<Self, SoaError> {
        let mut embedding_i8 = [0i8; 32];
        embedding_i8.copy_from_slice(table.vector_row(row_id)?);
        let bref = table.col_slice::<BlobRef>(4)?[row_id];
        Ok(Self {
            doc_id: table.col_slice::<u64>(0)?[row_id],
            timestamp: table.col_slice::<i64>(1)?[row_id],
            weight: table.col_slice::<f32>(2)?[row_id],
            flags: table.col_slice::<u32>(3)?[row_id],
            body: table.blob_str(bref)?.to_owned(),
            embedding_i8,
            embedding_scale: table.vector_scales()[row_id],
        })
    }
}

const _: () = {
    assert!(size_of::<BlobRef>() == 16 && align_of::<BlobRef>() == 8);
};

pub use crc32c::{crc32c, crc32c_update};
pub use fts::{FtsHit, FtsIndex, RoaringPostings, ROARING_ARRAY_MAX};
pub use mmap_seg::{
    MmapSegment, MmapSegmentHeader, PinnedColumnView, PERCEUS_MAX_READ_PINS, PERCEUS_PIN_MASK,
    PERCEUS_STICKY_BASE,
};
pub use store::{HybridQuery, SoaStore, Table};
pub use vector::{dot_i8_scalar, dot_i8_simd, fuse_hybrid_rrf, quantize_f32_to_i8, HybridHit, VectorHit};
pub use wal::{CheckpointMeta, RecoveryStats, WalOpKind};
