// SPDX-License-Identifier: Apache-2.0
//! `VUROSOA1` 64-byte-aligned 9-column columnar UI scene codec.
//!
//! Fixed 192-byte (`3 * 64`) little-endian wire header layout:
//! - `0..8`: `magic` (`b"VUROSOA1"`), `8..10`: `version` (`1`), `10..12`: `flags`
//! - `12..16`: `node_count` (`<= MAX_NODES`), `16..20`: `dirty_count`, `20..24`: `total_bytes`
//! - `24..32`: `generation`, `32..36`: `crc32` (IEEE CRC-32 with `32..36` zeroed), `36..40`: `reserved` (`0`)
//! - `40..112`: `col_offsets: [u64; 9]` (`>= 192`, 64B-aligned, strictly pairwise disjoint)
//! - `112..148`: `col_byte_lens: [u32; 9]` (`node_count * COL_ELEM_SIZES[i]`)
//! - `148..152`: `aux_offset_pad` (`0`), `152..160`: `aux_offset`, `160..164`: `aux_byte_len`
//! - `164..168`: `base_node_count`, `168..192`: `header_pad: [u8; 24]` (all `0`)

use std::collections::HashMap;
use std::fmt;

use vuro_host_abi_v2::crc32::crc32_update;
use vuro_host_abi_v2::VURO_HOST_ABI_CACHE_LINE;

use crate::patch::{
    DirtyPatchV1, COL_MASK_HEIGHT, COL_MASK_KIND_FLAGS, COL_MASK_NODE_ID, COL_MASK_PARENT_IDX,
    COL_MASK_RGBA_COLOR, COL_MASK_STYLE_TEXT_REF, COL_MASK_WIDTH, COL_MASK_X, COL_MASK_Y,
};

pub const VUROSOA1_MAGIC: [u8; 8] = *b"VUROSOA1";
pub const VUROSOA1_VERSION: u16 = 1;
pub const COLUMN_COUNT: usize = 9;
pub const CACHE_LINE_BYTES: usize = VURO_HOST_ABI_CACHE_LINE;
pub const HEADER_LEN: usize = 192;
pub const MAX_NODES: u32 = 1_048_576;
pub const MAX_AUX_BYTES: u32 = 64 * 1024 * 1024;
pub const ROOT_PARENT: u32 = u32::MAX;
pub const STYLE_REF_SPAN_TAG: u64 = 1u64 << 63;

pub const FLAG_DELTA_PATCH: u16 = 1 << 0;
pub const FLAG_HAS_AUX_TABLE: u16 = 1 << 1;
pub const FLAG_ALLOW_EMPTY_SHARED: u16 = 1 << 2;
pub const FLAG_DAG_VERIFIED: u16 = 1 << 3;
pub const KNOWN_FLAGS_MASK: u16 =
    FLAG_DELTA_PATCH | FLAG_HAS_AUX_TABLE | FLAG_ALLOW_EMPTY_SHARED | FLAG_DAG_VERIFIED;

pub const OFF_MAGIC: usize = 0; pub const OFF_VERSION: usize = 8; pub const OFF_FLAGS: usize = 10;
pub const OFF_NODE_COUNT: usize = 12; pub const OFF_DIRTY_COUNT: usize = 16; pub const OFF_TOTAL_BYTES: usize = 20;
pub const OFF_GENERATION: usize = 24; pub const OFF_CRC32: usize = 32; pub const OFF_RESERVED: usize = 36;
pub const OFF_COL_OFFSETS: usize = 40; pub const OFF_COL_BYTE_LENS: usize = 112; pub const OFF_AUX_OFFSET_PAD: usize = 148;
pub const OFF_AUX_OFFSET: usize = 152; pub const OFF_AUX_BYTE_LEN: usize = 160; pub const OFF_BASE_NODE_COUNT: usize = 164;
pub const OFF_HEADER_PAD: usize = 168; pub const HEADER_PAD_LEN: usize = 24;
pub const COL_ELEM_SIZES: [usize; COLUMN_COUNT] = [4, 4, 4, 4, 4, 4, 4, 4, 8];

const _: () = {
    assert!(CACHE_LINE_BYTES == 64 && HEADER_LEN == 192 && HEADER_LEN % CACHE_LINE_BYTES == 0);
    assert!(OFF_COL_OFFSETS + COLUMN_COUNT * 8 == OFF_COL_BYTE_LENS);
    assert!(OFF_COL_BYTE_LENS + COLUMN_COUNT * 4 == OFF_AUX_OFFSET_PAD);
    assert!(OFF_AUX_OFFSET == 152 && OFF_AUX_OFFSET % 8 == 0);
    assert!(OFF_HEADER_PAD + HEADER_PAD_LEN == HEADER_LEN);
};

pub const NODE_VISIBLE: u32 = 1 << 8; pub const NODE_CLIP: u32 = 1 << 9;
pub const NODE_FOCUSABLE: u32 = 1 << 10; pub const NODE_FOCUSED: u32 = 1 << 11;
pub const NODE_INTERACTIVE: u32 = 1 << 12; pub const NODE_DIRTY: u32 = 1 << 13;
pub const NODE_DISABLED: u32 = 1 << 14; pub const NODE_ABSOLUTE: u32 = 1 << 15;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ColumnId {
    NodeId = 0, ParentIdx = 1, KindFlags = 2, X = 3, Y = 4,
    Width = 5, Height = 6, RgbaColor = 7, StyleTextRef = 8,
}

impl ColumnId {
    pub const ALL: [Self; COLUMN_COUNT] = [
        Self::NodeId, Self::ParentIdx, Self::KindFlags, Self::X, Self::Y,
        Self::Width, Self::Height, Self::RgbaColor, Self::StyleTextRef,
    ];
    #[inline] pub const fn index(self) -> usize { self as usize }
    #[inline] pub const fn elem_size(self) -> usize { COL_ELEM_SIZES[self as usize] }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WidgetKind {
    Container, Text, Button, Image, Input, ScrollView, Canvas, ListRow, Spacer, Custom(u8),
}

impl WidgetKind {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Container => 0, Self::Text => 1, Self::Button => 2, Self::Image => 3,
            Self::Input => 4, Self::ScrollView => 5, Self::Canvas => 6, Self::ListRow => 7,
            Self::Spacer => 8, Self::Custom(t) => t,
        }
    }

    #[inline]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Container, 1 => Self::Text, 2 => Self::Button, 3 => Self::Image,
            4 => Self::Input, 5 => Self::ScrollView, 6 => Self::Canvas, 7 => Self::ListRow,
            8 => Self::Spacer, other => Self::Custom(other),
        }
    }
}

#[inline] pub const fn pack_kind_flags(kind: WidgetKind, flags: u32) -> u32 { (kind.to_u8() as u32) | (flags & !0xFF) }
#[inline] pub const fn unpack_kind_flags(packed: u32) -> (WidgetKind, u32) { (WidgetKind::from_u8((packed & 0xFF) as u8), packed & !0xFF) }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum StyleTextRef { #[default] None, Token(u64), AuxSpan { offset: u32, len: u32 } }

impl StyleTextRef {
    pub const MAX_TOKEN: u64 = (1u64 << 63) - 1;
    pub const MAX_SPAN_OFFSET: u32 = (1u32 << 31) - 1;

    #[inline]
    pub const fn token(id: u64) -> Result<Self, SoaCodecError> {
        if id == 0 { Ok(Self::None) }
        else if id > Self::MAX_TOKEN { Err(SoaCodecError::InvalidStyleRef { raw: id }) }
        else { Ok(Self::Token(id)) }
    }

    #[inline]
    pub const fn aux_span(offset: u32, len: u32) -> Result<Self, SoaCodecError> {
        if offset > Self::MAX_SPAN_OFFSET {
            Err(SoaCodecError::AuxSpanOutOfBounds { index: 0, offset, len, aux_len: Self::MAX_SPAN_OFFSET })
        } else {
            Ok(Self::AuxSpan { offset, len })
        }
    }

    #[inline]
    pub const fn to_raw(self) -> u64 {
        match self {
            Self::None => 0,
            Self::Token(id) => id & Self::MAX_TOKEN,
            Self::AuxSpan { offset, len } => STYLE_REF_SPAN_TAG | (((offset & Self::MAX_SPAN_OFFSET) as u64) << 32) | (len as u64),
        }
    }

    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        if raw == 0 { Self::None }
        else if (raw & STYLE_REF_SPAN_TAG) == 0 { Self::Token(raw) }
        else { Self::AuxSpan { offset: ((raw & !STYLE_REF_SPAN_TAG) >> 32) as u32, len: raw as u32 } }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SceneNodeRow {
    pub node_id: u32, pub parent_idx: u32, pub kind_flags: u32,
    pub x: f32, pub y: f32, pub width: f32, pub height: f32,
    pub rgba_color: u32, pub style_text_ref: u64,
}

impl SceneNodeRow {
    #[inline]
    pub const fn new(
        node_id: u32, parent_idx: u32, kind: WidgetKind, flags: u32,
        rect: [f32; 4], rgba_color: u32, style_text_ref: u64,
    ) -> Self {
        Self { node_id, parent_idx, kind_flags: pack_kind_flags(kind, flags), x: rect[0], y: rect[1], width: rect[2], height: rect[3], rgba_color, style_text_ref }
    }

    #[inline]
    pub fn bit_eq(&self, other: &Self) -> bool {
        self.node_id == other.node_id && self.parent_idx == other.parent_idx
            && self.kind_flags == other.kind_flags && self.rgba_color == other.rgba_color
            && self.style_text_ref == other.style_text_ref
            && self.x.to_bits() == other.x.to_bits() && self.y.to_bits() == other.y.to_bits()
            && self.width.to_bits() == other.width.to_bits() && self.height.to_bits() == other.height.to_bits()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeOptions {
    pub verify_acyclic: bool,
    pub require_unique_node_ids: bool,
}

impl Default for DecodeOptions {
    fn default() -> Self { Self { verify_acyclic: true, require_unique_node_ids: false } }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SceneHeader {
    pub version: u16, pub flags: u16, pub node_count: u32, pub dirty_count: u32,
    pub total_bytes: u32, pub generation: u64, pub crc32: u32,
    pub col_offsets: [u64; COLUMN_COUNT], pub col_byte_lens: [u32; COLUMN_COUNT],
    pub aux_offset: u64, pub aux_byte_len: u32, pub base_node_count: u32,
}

impl SceneHeader {
    #[inline] pub const fn is_delta(&self) -> bool { (self.flags & FLAG_DELTA_PATCH) != 0 }
    #[inline] pub const fn has_aux_table(&self) -> bool { (self.flags & FLAG_HAS_AUX_TABLE) != 0 }

    pub fn write_into(&self, dst: &mut [u8; HEADER_LEN]) {
        dst.fill(0);
        dst[OFF_MAGIC..OFF_MAGIC + 8].copy_from_slice(&VUROSOA1_MAGIC);
        dst[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&self.version.to_le_bytes());
        dst[OFF_FLAGS..OFF_FLAGS + 2].copy_from_slice(&self.flags.to_le_bytes());
        dst[OFF_NODE_COUNT..OFF_NODE_COUNT + 4].copy_from_slice(&self.node_count.to_le_bytes());
        dst[OFF_DIRTY_COUNT..OFF_DIRTY_COUNT + 4].copy_from_slice(&self.dirty_count.to_le_bytes());
        dst[OFF_TOTAL_BYTES..OFF_TOTAL_BYTES + 4].copy_from_slice(&self.total_bytes.to_le_bytes());
        dst[OFF_GENERATION..OFF_GENERATION + 8].copy_from_slice(&self.generation.to_le_bytes());
        dst[OFF_CRC32..OFF_CRC32 + 4].copy_from_slice(&self.crc32.to_le_bytes());
        for i in 0..COLUMN_COUNT {
            dst[OFF_COL_OFFSETS + i * 8..OFF_COL_OFFSETS + i * 8 + 8].copy_from_slice(&self.col_offsets[i].to_le_bytes());
            dst[OFF_COL_BYTE_LENS + i * 4..OFF_COL_BYTE_LENS + i * 4 + 4].copy_from_slice(&self.col_byte_lens[i].to_le_bytes());
        }
        dst[OFF_AUX_OFFSET..OFF_AUX_OFFSET + 8].copy_from_slice(&self.aux_offset.to_le_bytes());
        dst[OFF_AUX_BYTE_LEN..OFF_AUX_BYTE_LEN + 4].copy_from_slice(&self.aux_byte_len.to_le_bytes());
        dst[OFF_BASE_NODE_COUNT..OFF_BASE_NODE_COUNT + 4].copy_from_slice(&self.base_node_count.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoaCodecError {
    BufferTooShort { actual: usize, min: usize },
    InvalidMagic { found: [u8; 8] },
    UnsupportedVersion { found: u16 },
    UnsupportedFlags { flags: u16 },
    NonZeroReserved { offset: usize },
    TotalBytesMismatch { header: u32, actual: usize },
    TooManyNodes { count: u32, max: u32 },
    InvalidDirtyCount { dirty_count: u32, node_count: u32, is_delta: bool },
    InvalidBaseNodeCount { base_node_count: u32, node_count: u32 },
    CrcMismatch { expected: u32, actual: u32 },
    ColumnOffsetInHeader { col: u8, offset: u64 },
    UnalignedColumnOffset { col: u8, offset: u64, align: u64 },
    ColumnLengthMismatch { col: u8, expected: u32, actual: u32 },
    ArithmeticOverflow { col: u8 },
    ColumnOutOfBounds { col: u8, offset: u64, len: u32, total_bytes: u32 },
    OverlappingColumns { col_a: u8, col_b: u8 },
    AuxTableUnexpected { offset: u64, len: u32 },
    AuxTableTooLarge { len: u32, max: u32 },
    AuxTableUnaligned { offset: u64, align: u64 },
    AuxTableOutOfBounds { offset: u64, len: u32, total_bytes: u32 },
    OverlappingAuxTable { col: u8 },
    AuxSpanMissingTable { index: u32 },
    AuxSpanOutOfBounds { index: u32, offset: u32, len: u32, aux_len: u32 },
    InvalidStyleRef { raw: u64 },
    NonFiniteFloat { col: u8, index: u32, bits: u32 },
    NegativeDimension { col: u8, index: u32, bits: u32 },
    InvalidParentIndex { index: u32, parent_idx: u32, limit: u32 },
    SelfParent { index: u32 },
    ParentCycle { node: u32 },
    DuplicateNodeId { node_id: u32 },
    UnknownNodeId { node_id: u32 },
    NotADeltaFrame,
    SceneLengthMismatch { expected: usize, actual: usize },
    GenerationMismatch { expected: u64, target: u64, actual: u64 },
    NodeIndexOutOfBounds { index: u32, len: usize },
    InvalidPatchRecord { index: u32, reason: &'static str },
    EncodedSizeOverflow,
}

impl fmt::Display for SoaCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for SoaCodecError {}

#[inline]
pub const fn align_up_64(value: usize) -> Option<usize> {
    match value.checked_add(CACHE_LINE_BYTES - 1) {
        Some(v) => Some(v & !(CACHE_LINE_BYTES - 1)),
        None => None,
    }
}

#[inline]
pub fn compute_header_crc32(frame: &[u8]) -> u32 {
    debug_assert!(frame.len() >= HEADER_LEN);
    let c0 = crc32_update(0, &frame[..OFF_CRC32]);
    crc32_update(crc32_update(c0, &[0u8; 4]), &frame[OFF_CRC32 + 4..])
}

#[inline] pub(crate) fn read_u16_le(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }
#[inline] pub(crate) fn read_u32_le(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }
#[inline]
pub(crate) fn read_u64_le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}

#[inline]
pub(crate) fn validate_finite_f32(col: ColumnId, index: u32, val: f32) -> Result<(), SoaCodecError> {
    if !val.is_finite() { return Err(SoaCodecError::NonFiniteFloat { col: col as u8, index, bits: val.to_bits() }); }
    Ok(())
}

#[inline]
pub(crate) fn validate_dim_f32(col: ColumnId, index: u32, val: f32) -> Result<(), SoaCodecError> {
    validate_finite_f32(col, index, val)?;
    if val < 0.0 { return Err(SoaCodecError::NegativeDimension { col: col as u8, index, bits: val.to_bits() }); }
    Ok(())
}

pub(crate) fn validate_style_ref(index: u32, raw: u64, has_aux: bool, aux_len: u32) -> Result<(), SoaCodecError> {
    if let StyleTextRef::AuxSpan { offset, len } = StyleTextRef::from_raw(raw) {
        if !has_aux { return Err(SoaCodecError::AuxSpanMissingTable { index }); }
        let end = offset.checked_add(len).ok_or(SoaCodecError::AuxSpanOutOfBounds { index, offset, len, aux_len })?;
        if end > aux_len { return Err(SoaCodecError::AuxSpanOutOfBounds { index, offset, len, aux_len }); }
    }
    Ok(())
}

/// Iterative O(N) three-color cycle check over a parent-index mapping (stack-overflow-safe).
pub fn verify_parents_acyclic<F>(node_count: usize, mut parent_of: F) -> Result<(), SoaCodecError>
where
    F: FnMut(usize) -> u32,
{
    let mut state = vec![0u8; node_count];
    let mut trail = Vec::new();
    for start in 0..node_count {
        if state[start] != 0 { continue; }
        trail.clear();
        let mut cur = start;
        loop {
            match state[cur] {
                0 => {
                    state[cur] = 1;
                    trail.push(cur);
                    let p = parent_of(cur);
                    if p == ROOT_PARENT { break; }
                    if (p as usize) >= node_count {
                        return Err(SoaCodecError::InvalidParentIndex { index: cur as u32, parent_idx: p, limit: node_count as u32 });
                    }
                    cur = p as usize;
                }
                1 => return Err(SoaCodecError::ParentCycle { node: cur as u32 }),
                _ => break,
            }
        }
        for visited in trail.drain(..) { state[visited] = 2; }
    }
    Ok(())
}

/// Borrowed validated view over an encoded `VUROSOA1` frame (safe regardless of base alignment).
#[derive(Debug, Clone, Copy)]
pub struct SoaSceneView<'a> {
    raw: &'a [u8],
    header: SceneHeader,
    columns: [&'a [u8]; COLUMN_COUNT],
    aux: &'a [u8],
}

impl<'a> SoaSceneView<'a> {
    #[inline] pub const fn header(&self) -> &SceneHeader { &self.header }
    #[inline] pub const fn raw_bytes(&self) -> &'a [u8] { self.raw }
    #[inline] pub const fn node_count(&self) -> usize { self.header.node_count as usize }
    #[inline] pub const fn dirty_count(&self) -> usize { self.header.dirty_count as usize }
    #[inline] pub const fn base_node_count(&self) -> u32 { self.header.base_node_count }
    #[inline] pub const fn generation(&self) -> u64 { self.header.generation }
    #[inline] pub const fn is_empty(&self) -> bool { self.header.node_count == 0 }
    #[inline] pub const fn is_delta(&self) -> bool { self.header.is_delta() }
    #[inline] pub const fn has_aux_table(&self) -> bool { self.header.has_aux_table() }
    #[inline] pub const fn column_bytes(&self, col: ColumnId) -> &'a [u8] { self.columns[col as usize] }
    #[inline] pub const fn aux_bytes(&self) -> &'a [u8] { self.aux }
    #[inline] pub fn is_base_cache_line_aligned(&self) -> bool { (self.raw.as_ptr() as usize) % CACHE_LINE_BYTES == 0 }
    #[inline] fn u32_at(&self, col: ColumnId, idx: usize) -> Option<u32> { (idx < self.node_count()).then(|| read_u32_le(self.columns[col as usize], idx * 4)) }

    #[inline] pub fn node_id(&self, i: usize) -> Option<u32> { self.u32_at(ColumnId::NodeId, i) }
    #[inline] pub fn parent_idx(&self, i: usize) -> Option<u32> { self.u32_at(ColumnId::ParentIdx, i) }
    #[inline] pub fn kind_flags(&self, i: usize) -> Option<u32> { self.u32_at(ColumnId::KindFlags, i) }
    #[inline] pub fn x(&self, i: usize) -> Option<f32> { self.u32_at(ColumnId::X, i).map(f32::from_bits) }
    #[inline] pub fn y(&self, i: usize) -> Option<f32> { self.u32_at(ColumnId::Y, i).map(f32::from_bits) }
    #[inline] pub fn width(&self, i: usize) -> Option<f32> { self.u32_at(ColumnId::Width, i).map(f32::from_bits) }
    #[inline] pub fn height(&self, i: usize) -> Option<f32> { self.u32_at(ColumnId::Height, i).map(f32::from_bits) }
    #[inline] pub fn rgba_color(&self, i: usize) -> Option<u32> { self.u32_at(ColumnId::RgbaColor, i) }
    #[inline] pub fn style_text_ref(&self, i: usize) -> Option<u64> { (i < self.node_count()).then(|| read_u64_le(self.columns[8], i * 8)) }

    pub fn style_aux_slice(&self, idx: usize) -> Option<&'a [u8]> {
        match StyleTextRef::from_raw(self.style_text_ref(idx)?) {
            StyleTextRef::AuxSpan { offset, len } => self.aux.get(offset as usize..(offset as usize).checked_add(len as usize)?),
            _ => None,
        }
    }

    pub fn row(&self, idx: usize) -> Option<SceneNodeRow> {
        if idx >= self.node_count() { return None; }
        let p4 = idx * 4;
        Some(SceneNodeRow {
            node_id: read_u32_le(self.columns[0], p4),
            parent_idx: read_u32_le(self.columns[1], p4),
            kind_flags: read_u32_le(self.columns[2], p4),
            x: f32::from_bits(read_u32_le(self.columns[3], p4)),
            y: f32::from_bits(read_u32_le(self.columns[4], p4)),
            width: f32::from_bits(read_u32_le(self.columns[5], p4)),
            height: f32::from_bits(read_u32_le(self.columns[6], p4)),
            rgba_color: read_u32_le(self.columns[7], p4),
            style_text_ref: read_u64_le(self.columns[8], idx * 8),
        })
    }

    pub fn verify_acyclic(&self) -> Result<(), SoaCodecError> {
        if self.is_delta() { return Ok(()); }
        verify_parents_acyclic(self.node_count(), |i| read_u32_le(self.columns[1], i * 4))
    }

    pub fn to_owned_scene(&self) -> Result<SoaScene, SoaCodecError> {
        if self.is_delta() {
            return Err(SoaCodecError::InvalidDirtyCount { dirty_count: self.header.dirty_count, node_count: self.header.node_count, is_delta: true });
        }
        let n = self.node_count();
        let mut s = SoaScene::with_capacity(n);
        s.generation = self.header.generation;
        s.dirty_count = self.header.dirty_count;
        s.aux_bytes.extend_from_slice(self.aux);
        for i in 0..n { if let Some(r) = self.row(i) { s.push_row_raw(r); } }
        Ok(s)
    }
}

pub fn decode_scene(buf: &[u8]) -> Result<SoaSceneView<'_>, SoaCodecError> {
    decode_scene_with_options(buf, DecodeOptions::default())
}

pub fn decode_scene_with_options(buf: &[u8], opts: DecodeOptions) -> Result<SoaSceneView<'_>, SoaCodecError> {
    let header = parse_header(buf)?;
    let (columns, aux) = slice_disjoint_regions(buf, &header)?;
    validate_columns(&header, &columns, opts)?;
    Ok(SoaSceneView { raw: buf, header, columns, aux })
}

fn parse_header(buf: &[u8]) -> Result<SceneHeader, SoaCodecError> {
    if buf.len() < HEADER_LEN { return Err(SoaCodecError::BufferTooShort { actual: buf.len(), min: HEADER_LEN }); }
    let magic: [u8; 8] = buf[OFF_MAGIC..OFF_MAGIC + 8].try_into().unwrap();
    if magic != VUROSOA1_MAGIC { return Err(SoaCodecError::InvalidMagic { found: magic }); }
    let version = read_u16_le(buf, OFF_VERSION);
    if version != VUROSOA1_VERSION { return Err(SoaCodecError::UnsupportedVersion { found: version }); }
    let flags = read_u16_le(buf, OFF_FLAGS);
    if (flags & !KNOWN_FLAGS_MASK) != 0 { return Err(SoaCodecError::UnsupportedFlags { flags }); }
    let node_count = read_u32_le(buf, OFF_NODE_COUNT);
    if node_count > MAX_NODES { return Err(SoaCodecError::TooManyNodes { count: node_count, max: MAX_NODES }); }
    let is_delta = (flags & FLAG_DELTA_PATCH) != 0;
    let dirty_count = read_u32_le(buf, OFF_DIRTY_COUNT);
    if (!is_delta && dirty_count > node_count) || (is_delta && dirty_count != node_count) {
        return Err(SoaCodecError::InvalidDirtyCount { dirty_count, node_count, is_delta });
    }
    let total_bytes = read_u32_le(buf, OFF_TOTAL_BYTES);
    if total_bytes as usize != buf.len() { return Err(SoaCodecError::TotalBytesMismatch { header: total_bytes, actual: buf.len() }); }
    if read_u32_le(buf, OFF_RESERVED) != 0 { return Err(SoaCodecError::NonZeroReserved { offset: OFF_RESERVED }); }
    if read_u32_le(buf, OFF_AUX_OFFSET_PAD) != 0 { return Err(SoaCodecError::NonZeroReserved { offset: OFF_AUX_OFFSET_PAD }); }
    if let Some(i) = buf[OFF_HEADER_PAD..HEADER_LEN].iter().position(|&b| b != 0) {
        return Err(SoaCodecError::NonZeroReserved { offset: OFF_HEADER_PAD + i });
    }
    let expected_crc = read_u32_le(buf, OFF_CRC32);
    let actual_crc = compute_header_crc32(buf);
    if expected_crc != actual_crc { return Err(SoaCodecError::CrcMismatch { expected: expected_crc, actual: actual_crc }); }

    let col_offsets = std::array::from_fn(|i| read_u64_le(buf, OFF_COL_OFFSETS + i * 8));
    let col_byte_lens = std::array::from_fn(|i| read_u32_le(buf, OFF_COL_BYTE_LENS + i * 4));
    let base_node_count = read_u32_le(buf, OFF_BASE_NODE_COUNT);
    if (!is_delta && base_node_count != node_count) || (is_delta && (base_node_count > MAX_NODES || node_count > base_node_count)) {
        return Err(SoaCodecError::InvalidBaseNodeCount { base_node_count, node_count });
    }
    Ok(SceneHeader {
        version, flags, node_count, dirty_count, total_bytes,
        generation: read_u64_le(buf, OFF_GENERATION), crc32: expected_crc,
        col_offsets, col_byte_lens,
        aux_offset: read_u64_le(buf, OFF_AUX_OFFSET),
        aux_byte_len: read_u32_le(buf, OFF_AUX_BYTE_LEN),
        base_node_count,
    })
}

fn slice_disjoint_regions<'a>(buf: &'a [u8], h: &SceneHeader) -> Result<([&'a [u8]; COLUMN_COUNT], &'a [u8]), SoaCodecError> {
    let align_mask = (CACHE_LINE_BYTES as u64) - 1;
    let total_u64 = h.total_bytes as u64;
    let allow_empty_shared = (h.flags & FLAG_ALLOW_EMPTY_SHARED) != 0 && h.node_count == 0;
    let mut spans = [(0u64, 0u64, 0u8); COLUMN_COUNT];
    let mut columns: [&'a [u8]; COLUMN_COUNT] = [&[]; COLUMN_COUNT];

    for i in 0..COLUMN_COUNT {
        let (col, off, len) = (i as u8, h.col_offsets[i], h.col_byte_lens[i]);
        if off < HEADER_LEN as u64 { return Err(SoaCodecError::ColumnOffsetInHeader { col, offset: off }); }
        if (off & align_mask) != 0 { return Err(SoaCodecError::UnalignedColumnOffset { col, offset: off, align: CACHE_LINE_BYTES as u64 }); }
        let exp = (h.node_count as u64).checked_mul(COL_ELEM_SIZES[i] as u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(SoaCodecError::ArithmeticOverflow { col })?;
        if len != exp { return Err(SoaCodecError::ColumnLengthMismatch { col, expected: exp, actual: len }); }
        let end = off.checked_add(len as u64).ok_or(SoaCodecError::ArithmeticOverflow { col })?;
        if end > total_u64 { return Err(SoaCodecError::ColumnOutOfBounds { col, offset: off, len, total_bytes: h.total_bytes }); }
        columns[i] = &buf[off as usize..end as usize];
        spans[i] = (off, end, col);
    }

    spans.sort_unstable_by_key(|&(start, end, col)| (start, end, col));
    for w in spans.windows(2) {
        let ((sa, ea, ca), (sb, _, cb)) = (w[0], w[1]);
        if ea > sb || (!allow_empty_shared && sa == sb) {
            return Err(SoaCodecError::OverlappingColumns { col_a: ca.min(cb), col_b: ca.max(cb) });
        }
    }

    let aux = if h.has_aux_table() {
        let (off, len) = (h.aux_offset, h.aux_byte_len);
        let oob = || SoaCodecError::AuxTableOutOfBounds { offset: off, len, total_bytes: h.total_bytes };
        if len > MAX_AUX_BYTES { return Err(SoaCodecError::AuxTableTooLarge { len, max: MAX_AUX_BYTES }); }
        if off < HEADER_LEN as u64 || (off & align_mask) != 0 {
            return Err(SoaCodecError::AuxTableUnaligned { offset: off, align: CACHE_LINE_BYTES as u64 });
        }
        let end = off.checked_add(len as u64).ok_or_else(oob)?;
        if end > total_u64 { return Err(oob()); }
        for &(start, col_end, col) in &spans {
            if (off < col_end && start < end) || (!allow_empty_shared && off == start) {
                return Err(SoaCodecError::OverlappingAuxTable { col });
            }
        }
        &buf[off as usize..end as usize]
    } else {
        if h.aux_offset != 0 || h.aux_byte_len != 0 {
            return Err(SoaCodecError::AuxTableUnexpected { offset: h.aux_offset, len: h.aux_byte_len });
        }
        &[]
    };
    Ok((columns, aux))
}

fn validate_columns(h: &SceneHeader, cols: &[&[u8]; COLUMN_COUNT], opts: DecodeOptions) -> Result<(), SoaCodecError> {
    let (n, is_delta, has_aux, aux_len) = (h.node_count as usize, h.is_delta(), h.has_aux_table(), h.aux_byte_len);
    let parent_limit = if is_delta { h.base_node_count } else { h.node_count };
    for i in 0..n {
        let (idx, p4) = (i as u32, i * 4);
        let parent = read_u32_le(cols[1], p4);
        if parent != ROOT_PARENT {
            if parent >= parent_limit { return Err(SoaCodecError::InvalidParentIndex { index: idx, parent_idx: parent, limit: parent_limit }); }
            if !is_delta && parent == idx { return Err(SoaCodecError::SelfParent { index: idx }); }
        }
        validate_finite_f32(ColumnId::X, idx, f32::from_bits(read_u32_le(cols[3], p4)))?;
        validate_finite_f32(ColumnId::Y, idx, f32::from_bits(read_u32_le(cols[4], p4)))?;
        validate_dim_f32(ColumnId::Width, idx, f32::from_bits(read_u32_le(cols[5], p4)))?;
        validate_dim_f32(ColumnId::Height, idx, f32::from_bits(read_u32_le(cols[6], p4)))?;
        if !is_delta || has_aux { validate_style_ref(idx, read_u64_le(cols[8], i * 8), has_aux, aux_len)?; }
    }
    if opts.require_unique_node_ids && n > 1 {
        let mut ids: Vec<u32> = (0..n).map(|i| read_u32_le(cols[0], i * 4)).collect();
        ids.sort_unstable();
        if let Some(w) = ids.windows(2).find(|w| w[0] == w[1]) {
            return Err(SoaCodecError::DuplicateNodeId { node_id: w[0] });
        }
    }
    if opts.verify_acyclic && !is_delta && n > 0 {
        verify_parents_acyclic(n, |i| read_u32_le(cols[1], i * 4))?;
    }
    Ok(())
}

/// Owned structure-of-arrays UI scene builder with deterministic 64-byte-padded serialization.
#[derive(Debug, Clone, Default)]
pub struct SoaScene {
    pub generation: u64, pub dirty_count: u32,
    pub node_id: Vec<u32>, pub parent_idx: Vec<u32>, pub kind_flags: Vec<u32>,
    pub x: Vec<f32>, pub y: Vec<f32>, pub width: Vec<f32>, pub height: Vec<f32>,
    pub rgba_color: Vec<u32>, pub style_text_ref: Vec<u64>, pub aux_bytes: Vec<u8>,
}

impl SoaScene {
    pub fn new() -> Self { Self::default() }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            generation: 0, dirty_count: 0,
            node_id: Vec::with_capacity(cap), parent_idx: Vec::with_capacity(cap),
            kind_flags: Vec::with_capacity(cap), x: Vec::with_capacity(cap),
            y: Vec::with_capacity(cap), width: Vec::with_capacity(cap),
            height: Vec::with_capacity(cap), rgba_color: Vec::with_capacity(cap),
            style_text_ref: Vec::with_capacity(cap), aux_bytes: Vec::new(),
        }
    }

    #[inline] pub fn len(&self) -> usize { self.node_id.len() }
    #[inline] pub fn is_empty(&self) -> bool { self.node_id.is_empty() }
    #[inline] pub fn bump_generation(&mut self) -> u64 { self.generation = self.generation.wrapping_add(1); self.generation }

    pub fn intern_aux_bytes(&mut self, bytes: &[u8]) -> Result<StyleTextRef, SoaCodecError> {
        let big = || SoaCodecError::AuxTableTooLarge { len: u32::MAX, max: MAX_AUX_BYTES };
        let off = u32::try_from(self.aux_bytes.len()).map_err(|_| big())?;
        let len = u32::try_from(bytes.len()).map_err(|_| big())?;
        let end = off.checked_add(len).ok_or_else(big)?;
        if end > MAX_AUX_BYTES { return Err(SoaCodecError::AuxTableTooLarge { len: end, max: MAX_AUX_BYTES }); }
        let sref = StyleTextRef::aux_span(off, len)?;
        self.aux_bytes.extend_from_slice(bytes);
        Ok(sref)
    }

    pub fn push_node(&mut self, r: SceneNodeRow) -> Result<u32, SoaCodecError> {
        let idx = u32::try_from(self.node_id.len()).map_err(|_| SoaCodecError::TooManyNodes { count: u32::MAX, max: MAX_NODES })?;
        if idx >= MAX_NODES { return Err(SoaCodecError::TooManyNodes { count: idx + 1, max: MAX_NODES }); }
        validate_finite_f32(ColumnId::X, idx, r.x)?;
        validate_finite_f32(ColumnId::Y, idx, r.y)?;
        validate_dim_f32(ColumnId::Width, idx, r.width)?;
        validate_dim_f32(ColumnId::Height, idx, r.height)?;
        validate_style_ref(idx, r.style_text_ref, !self.aux_bytes.is_empty(), self.aux_bytes.len() as u32)?;
        self.push_row_raw(r);
        Ok(idx)
    }

    pub(crate) fn push_row_raw(&mut self, r: SceneNodeRow) {
        self.node_id.push(r.node_id); self.parent_idx.push(r.parent_idx); self.kind_flags.push(r.kind_flags);
        self.x.push(r.x); self.y.push(r.y); self.width.push(r.width); self.height.push(r.height);
        self.rgba_color.push(r.rgba_color); self.style_text_ref.push(r.style_text_ref);
    }

    pub fn row(&self, i: usize) -> Option<SceneNodeRow> {
        (i < self.len()).then(|| SceneNodeRow {
            node_id: self.node_id[i], parent_idx: self.parent_idx[i], kind_flags: self.kind_flags[i],
            x: self.x[i], y: self.y[i], width: self.width[i], height: self.height[i],
            rgba_color: self.rgba_color[i], style_text_ref: self.style_text_ref[i],
        })
    }

    pub fn bit_eq(&self, o: &Self) -> bool {
        self.len() == o.len() && self.generation == o.generation && self.aux_bytes == o.aux_bytes
            && self.node_id == o.node_id && self.parent_idx == o.parent_idx
            && self.kind_flags == o.kind_flags && self.rgba_color == o.rgba_color
            && self.style_text_ref == o.style_text_ref
            && (0..self.len()).all(|i| {
                self.x[i].to_bits() == o.x[i].to_bits() && self.y[i].to_bits() == o.y[i].to_bits()
                    && self.width[i].to_bits() == o.width[i].to_bits() && self.height[i].to_bits() == o.height[i].to_bits()
            })
    }

    fn check_lens(&self) -> Result<usize, SoaCodecError> {
        let n = self.node_id.len();
        let lens = [
            self.parent_idx.len(), self.kind_flags.len(), self.x.len(), self.y.len(),
            self.width.len(), self.height.len(), self.rgba_color.len(), self.style_text_ref.len(),
        ];
        if let Some(&bad) = lens.iter().find(|&&l| l != n) {
            return Err(SoaCodecError::SceneLengthMismatch { expected: n, actual: bad });
        }
        Ok(n)
    }

    fn validate_all_styles(&self, overrides: &HashMap<usize, u64>, aux_len: usize) -> Result<(), SoaCodecError> {
        for i in 0..self.len() {
            let sref = overrides.get(&i).copied().unwrap_or(self.style_text_ref[i]);
            validate_style_ref(i as u32, sref, aux_len > 0, aux_len as u32)?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), SoaCodecError> {
        let n = self.check_lens()?;
        let n_u32 = u32::try_from(n).map_err(|_| SoaCodecError::TooManyNodes { count: u32::MAX, max: MAX_NODES })?;
        if n_u32 > MAX_NODES { return Err(SoaCodecError::TooManyNodes { count: n_u32, max: MAX_NODES }); }
        let aux_len = u32::try_from(self.aux_bytes.len()).map_err(|_| SoaCodecError::AuxTableTooLarge { len: u32::MAX, max: MAX_AUX_BYTES })?;
        if aux_len > MAX_AUX_BYTES { return Err(SoaCodecError::AuxTableTooLarge { len: aux_len, max: MAX_AUX_BYTES }); }
        for i in 0..n {
            let (idx, p) = (i as u32, self.parent_idx[i]);
            if p != ROOT_PARENT {
                if p >= n_u32 { return Err(SoaCodecError::InvalidParentIndex { index: idx, parent_idx: p, limit: n_u32 }); }
                if p == idx { return Err(SoaCodecError::SelfParent { index: idx }); }
            }
            validate_finite_f32(ColumnId::X, idx, self.x[i])?;
            validate_finite_f32(ColumnId::Y, idx, self.y[i])?;
            validate_dim_f32(ColumnId::Width, idx, self.width[i])?;
            validate_dim_f32(ColumnId::Height, idx, self.height[i])?;
            validate_style_ref(idx, self.style_text_ref[i], aux_len > 0, aux_len)?;
        }
        verify_parents_acyclic(n, |i| self.parent_idx[i])
    }

    /// Encode a full 64B-aligned `VUROSOA1` frame with distinct column offsets and zero padding.
    pub fn encode(&self) -> Result<Vec<u8>, SoaCodecError> { self.encode_inner(false) }

    /// Encode an empty scene in 192 bytes using `FLAG_ALLOW_EMPTY_SHARED`.
    pub fn encode_compact_empty(&self) -> Result<Vec<u8>, SoaCodecError> {
        self.encode_inner(self.is_empty() && self.aux_bytes.is_empty())
    }

    fn encode_inner(&self, compact_empty: bool) -> Result<Vec<u8>, SoaCodecError> {
        self.validate()?;
        let n = self.len() as u32;
        let mut flags = FLAG_DAG_VERIFIED;
        if !self.aux_bytes.is_empty() { flags |= FLAG_HAS_AUX_TABLE; }
        if compact_empty { flags |= FLAG_ALLOW_EMPTY_SHARED; }
        let rows: Vec<SceneNodeRow> = (0..self.len()).filter_map(|i| self.row(i)).collect();
        encode_rows_vurosoa1(&rows, self.generation, self.dirty_count.min(n), n, flags, &self.aux_bytes, compact_empty)
    }

    fn apply_masked_row(&mut self, i: usize, m: u16, r: SceneNodeRow) {
        if (m & COL_MASK_NODE_ID) != 0 { self.node_id[i] = r.node_id; }
        if (m & COL_MASK_PARENT_IDX) != 0 { self.parent_idx[i] = r.parent_idx; }
        if (m & COL_MASK_KIND_FLAGS) != 0 { self.kind_flags[i] = r.kind_flags; }
        if (m & COL_MASK_X) != 0 { self.x[i] = r.x; }
        if (m & COL_MASK_Y) != 0 { self.y[i] = r.y; }
        if (m & COL_MASK_WIDTH) != 0 { self.width[i] = r.width; }
        if (m & COL_MASK_HEIGHT) != 0 { self.height[i] = r.height; }
        if (m & COL_MASK_RGBA_COLOR) != 0 { self.rgba_color[i] = r.rgba_color; }
        if (m & COL_MASK_STYLE_TEXT_REF) != 0 { self.style_text_ref[i] = r.style_text_ref; }
    }
    fn commit_aux(&mut self, replace: bool, bytes: &[u8]) {
        if replace { self.aux_bytes.clear(); self.aux_bytes.extend_from_slice(bytes); }
    }
    pub fn apply_dirty_patch(&mut self, patch: &DirtyPatchV1) -> Result<usize, SoaCodecError> {
        self.apply_patch_mode(patch, true)
    }

    pub fn apply_dirty_patch_strict(&mut self, patch: &DirtyPatchV1) -> Result<usize, SoaCodecError> {
        self.apply_patch_mode(patch, false)
    }

    fn apply_patch_mode(&mut self, patch: &DirtyPatchV1, allow_replay: bool) -> Result<usize, SoaCodecError> {
        let n = self.check_lens()?;
        if n != patch.base_node_count as usize {
            return Err(SoaCodecError::SceneLengthMismatch { expected: patch.base_node_count as usize, actual: n });
        }
        if self.generation != patch.base_generation && !(allow_replay && self.generation == patch.target_generation) {
            return Err(SoaCodecError::GenerationMismatch { expected: patch.base_generation, target: patch.target_generation, actual: self.generation });
        }
        patch.validate()?;
        let aux_len = if patch.replace_aux { patch.aux_bytes.len() } else { self.aux_bytes.len() };
        let (mut parents, mut styles) = (HashMap::new(), HashMap::new());
        for rec in &patch.records {
            if (rec.field_mask & COL_MASK_PARENT_IDX) != 0 { parents.insert(rec.row_index as usize, rec.row.parent_idx); }
            if (rec.field_mask & COL_MASK_STYLE_TEXT_REF) != 0 {
                validate_style_ref(rec.row_index, rec.row.style_text_ref, aux_len > 0, aux_len as u32)?;
                styles.insert(rec.row_index as usize, rec.row.style_text_ref);
            }
        }
        if patch.replace_aux { self.validate_all_styles(&styles, aux_len)?; }
        if !parents.is_empty() {
            verify_parents_acyclic(n, |i| parents.get(&i).copied().unwrap_or(self.parent_idx[i]))?;
        }
        for rec in &patch.records { self.apply_masked_row(rec.row_index as usize, rec.field_mask, rec.row); }
        self.commit_aux(patch.replace_aux, &patch.aux_bytes);
        self.generation = patch.target_generation;
        self.dirty_count = patch.records.len() as u32;
        Ok(patch.records.len())
    }

    /// Atomically and idempotently apply a sparse `FLAG_DELTA_PATCH` `VUROSOA1` view by `node_id`.
    pub fn apply_delta_vurosoa1(&mut self, view: &SoaSceneView<'_>) -> Result<usize, SoaCodecError> {
        if !view.is_delta() { return Err(SoaCodecError::NotADeltaFrame); }
        let n = self.check_lens()?;
        if n != view.base_node_count() as usize {
            return Err(SoaCodecError::SceneLengthMismatch { expected: view.base_node_count() as usize, actual: n });
        }
        let mut id_map = HashMap::with_capacity(n);
        for (i, &nid) in self.node_id.iter().enumerate() {
            if id_map.insert(nid, i).is_some() { return Err(SoaCodecError::DuplicateNodeId { node_id: nid }); }
        }
        let replace_aux = view.has_aux_table();
        let aux_len = if replace_aux { view.aux_bytes().len() } else { self.aux_bytes.len() };
        let (mut staged, mut parents, mut styles) = (Vec::with_capacity(view.node_count()), HashMap::new(), HashMap::new());
        for r in 0..view.node_count() {
            let row = view.row(r).ok_or(SoaCodecError::NodeIndexOutOfBounds { index: r as u32, len: view.node_count() })?;
            let &idx = id_map.get(&row.node_id).ok_or(SoaCodecError::UnknownNodeId { node_id: row.node_id })?;
            if styles.insert(idx, row.style_text_ref).is_some() { return Err(SoaCodecError::DuplicateNodeId { node_id: row.node_id }); }
            if row.parent_idx == idx as u32 { return Err(SoaCodecError::SelfParent { index: idx as u32 }); }
            validate_style_ref(idx as u32, row.style_text_ref, aux_len > 0, aux_len as u32)?;
            parents.insert(idx, row.parent_idx);
            staged.push((idx, row));
        }
        if replace_aux { self.validate_all_styles(&styles, aux_len)?; }
        verify_parents_acyclic(n, |i| parents.get(&i).copied().unwrap_or(self.parent_idx[i]))?;
        let mask = crate::patch::COL_MASK_ALL & !COL_MASK_NODE_ID;
        for (idx, row) in staged.iter().copied() { self.apply_masked_row(idx, mask, row); }
        self.commit_aux(replace_aux, view.aux_bytes());
        self.generation = view.generation();
        self.dirty_count = staged.len() as u32;
        Ok(staged.len())
    }
}

pub(crate) fn encode_rows_vurosoa1(
    rows: &[SceneNodeRow], generation: u64, dirty_count: u32,
    base_node_count: u32, flags: u16, aux_bytes: &[u8], compact_empty: bool,
) -> Result<Vec<u8>, SoaCodecError> {
    let n_u32 = u32::try_from(rows.len()).map_err(|_| SoaCodecError::TooManyNodes { count: u32::MAX, max: MAX_NODES })?;
    if n_u32 > MAX_NODES { return Err(SoaCodecError::TooManyNodes { count: n_u32, max: MAX_NODES }); }
    let aux_len_u32 = u32::try_from(aux_bytes.len()).map_err(|_| SoaCodecError::AuxTableTooLarge { len: u32::MAX, max: MAX_AUX_BYTES })?;
    if aux_len_u32 > MAX_AUX_BYTES { return Err(SoaCodecError::AuxTableTooLarge { len: aux_len_u32, max: MAX_AUX_BYTES }); }

    let (mut col_offsets, mut col_byte_lens, mut cursor) = ([0u64; COLUMN_COUNT], [0u32; COLUMN_COUNT], HEADER_LEN);
    for i in 0..COLUMN_COUNT {
        let raw_len = rows.len().checked_mul(COL_ELEM_SIZES[i]).ok_or(SoaCodecError::EncodedSizeOverflow)?;
        col_offsets[i] = cursor as u64;
        col_byte_lens[i] = u32::try_from(raw_len).map_err(|_| SoaCodecError::EncodedSizeOverflow)?;
        if !(compact_empty && raw_len == 0) {
            let slot = if raw_len == 0 { CACHE_LINE_BYTES } else { align_up_64(raw_len).ok_or(SoaCodecError::EncodedSizeOverflow)? };
            cursor = cursor.checked_add(slot).ok_or(SoaCodecError::EncodedSizeOverflow)?;
        }
    }
    let (aux_offset, aux_byte_len) = if (flags & FLAG_HAS_AUX_TABLE) != 0 {
        let slot = if aux_bytes.is_empty() { CACHE_LINE_BYTES } else { align_up_64(aux_bytes.len()).ok_or(SoaCodecError::EncodedSizeOverflow)? };
        let off = cursor as u64;
        cursor = cursor.checked_add(slot).ok_or(SoaCodecError::EncodedSizeOverflow)?;
        (off, aux_len_u32)
    } else {
        (0u64, 0u32)
    };
    let total_bytes = u32::try_from(cursor).map_err(|_| SoaCodecError::EncodedSizeOverflow)?;
    let mut out = vec![0u8; cursor];
    let mut hdr_bytes = [0u8; HEADER_LEN];
    SceneHeader {
        version: VUROSOA1_VERSION, flags, node_count: n_u32, dirty_count, total_bytes,
        generation, crc32: 0, col_offsets, col_byte_lens, aux_offset, aux_byte_len, base_node_count,
    }.write_into(&mut hdr_bytes);
    out[..HEADER_LEN].copy_from_slice(&hdr_bytes);

    let o = col_offsets.map(|v| v as usize);
    for (i, r) in rows.iter().enumerate() {
        let (p4, p8) = (i * 4, i * 8);
        out[o[0] + p4..o[0] + p4 + 4].copy_from_slice(&r.node_id.to_le_bytes());
        out[o[1] + p4..o[1] + p4 + 4].copy_from_slice(&r.parent_idx.to_le_bytes());
        out[o[2] + p4..o[2] + p4 + 4].copy_from_slice(&r.kind_flags.to_le_bytes());
        out[o[3] + p4..o[3] + p4 + 4].copy_from_slice(&r.x.to_bits().to_le_bytes());
        out[o[4] + p4..o[4] + p4 + 4].copy_from_slice(&r.y.to_bits().to_le_bytes());
        out[o[5] + p4..o[5] + p4 + 4].copy_from_slice(&r.width.to_bits().to_le_bytes());
        out[o[6] + p4..o[6] + p4 + 4].copy_from_slice(&r.height.to_bits().to_le_bytes());
        out[o[7] + p4..o[7] + p4 + 4].copy_from_slice(&r.rgba_color.to_le_bytes());
        out[o[8] + p8..o[8] + p8 + 8].copy_from_slice(&r.style_text_ref.to_le_bytes());
    }
    if (flags & FLAG_HAS_AUX_TABLE) != 0 && !aux_bytes.is_empty() {
        out[aux_offset as usize..aux_offset as usize + aux_bytes.len()].copy_from_slice(aux_bytes);
    }
    let crc = compute_header_crc32(&out);
    out[OFF_CRC32..OFF_CRC32 + 4].copy_from_slice(&crc.to_le_bytes());
    Ok(out)
}
