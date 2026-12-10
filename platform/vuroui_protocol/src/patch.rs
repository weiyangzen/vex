// SPDX-License-Identifier: Apache-2.0
//! Compact dirty bitsets, column-masked `VUROPAT1` patches, and sparse `VUROSOA1` delta packing.

use vuro_host_abi_v2::crc32::crc32_update;

use crate::soa_codec::{
    encode_rows_vurosoa1, read_u16_le, read_u32_le, read_u64_le, validate_dim_f32,
    validate_finite_f32, ColumnId, SceneNodeRow, SoaCodecError, SoaScene, FLAG_ALLOW_EMPTY_SHARED,
    FLAG_DELTA_PATCH, FLAG_HAS_AUX_TABLE, MAX_AUX_BYTES, MAX_NODES, ROOT_PARENT,
};

pub const DIRTY_PATCH_MAGIC: [u8; 8] = *b"VUROPAT1";
pub const DIRTY_PATCH_VERSION: u16 = 1;
pub const DIRTY_PATCH_HEADER_LEN: usize = 48;
pub const PATCH_FLAG_REPLACE_AUX: u16 = 1 << 0;

pub const COL_MASK_NODE_ID: u16 = 1 << 0;
pub const COL_MASK_PARENT_IDX: u16 = 1 << 1;
pub const COL_MASK_KIND_FLAGS: u16 = 1 << 2;
pub const COL_MASK_X: u16 = 1 << 3;
pub const COL_MASK_Y: u16 = 1 << 4;
pub const COL_MASK_WIDTH: u16 = 1 << 5;
pub const COL_MASK_HEIGHT: u16 = 1 << 6;
pub const COL_MASK_RGBA_COLOR: u16 = 1 << 7;
pub const COL_MASK_STYLE_TEXT_REF: u16 = 1 << 8;
pub const COL_MASK_ALL: u16 = (1 << 9) - 1;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirtyBitset { bits: Vec<u64>, len: usize }

impl DirtyBitset {
    pub fn new(len: usize) -> Self { Self { bits: vec![0u64; len.div_ceil(64)], len } }

    pub fn resize(&mut self, new_len: usize) {
        self.bits.resize(new_len.div_ceil(64), 0);
        if new_len < self.len && (new_len % 64) != 0 {
            if let Some(last) = self.bits.last_mut() { *last &= (1u64 << (new_len % 64)) - 1; }
        }
        self.len = new_len;
    }

    #[inline] pub fn set(&mut self, idx: usize) { if idx >= self.len { self.resize(idx + 1); } self.bits[idx / 64] |= 1u64 << (idx % 64); }
    #[inline] pub fn clear(&mut self, idx: usize) { if idx < self.len { self.bits[idx / 64] &= !(1u64 << (idx % 64)); } }
    #[inline] pub fn contains(&self, idx: usize) -> bool { idx < self.len && ((self.bits[idx / 64] >> (idx % 64)) & 1) != 0 }
    #[inline] pub fn clear_all(&mut self) { self.bits.fill(0); }
    #[inline] pub fn is_empty(&self) -> bool { self.bits.iter().all(|&w| w == 0) }
    #[inline] pub fn count_ones(&self) -> usize { self.bits.iter().map(|w| w.count_ones() as usize).sum() }

    pub fn collect_sorted(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.count_ones());
        for (wi, &word) in self.bits.iter().enumerate() {
            let (mut w, base) = (word, wi * 64);
            while w != 0 {
                let idx = base + w.trailing_zeros() as usize;
                if idx < self.len { out.push(idx as u32); }
                w &= w - 1;
            }
        }
        out
    }
}

/// Tracks dirty scene node rows alongside each row's 9-bit modified-column mask.
#[derive(Debug, Clone, Default)]
pub struct SceneDirtyTracker { nodes: DirtyBitset, masks: Vec<u16>, aux_dirty: bool }

impl SceneDirtyTracker {
    pub fn new(node_count: usize) -> Self { Self { nodes: DirtyBitset::new(node_count), masks: vec![0u16; node_count], aux_dirty: false } }

    pub fn mark(&mut self, row_index: u32, col_mask: u16) {
        let masked = col_mask & COL_MASK_ALL;
        if masked == 0 { return; }
        let idx = row_index as usize;
        if idx >= self.masks.len() { self.masks.resize(idx + 1, 0); }
        self.masks[idx] |= masked;
        self.nodes.set(idx);
    }

    #[inline] pub fn mark_aux_dirty(&mut self) { self.aux_dirty = true; }
    #[inline] pub fn is_aux_dirty(&self) -> bool { self.aux_dirty }
    #[inline] pub fn dirty_count(&self) -> usize { self.nodes.count_ones() }
    #[inline] pub fn is_empty(&self) -> bool { self.nodes.is_empty() && !self.aux_dirty }
    #[inline] pub fn sorted_indices(&self) -> Vec<u32> { self.nodes.collect_sorted() }
    #[inline] pub fn field_mask(&self, row_index: u32) -> u16 { self.masks.get(row_index as usize).copied().unwrap_or(0) }

    pub fn clear(&mut self) {
        for idx in self.nodes.collect_sorted() { self.masks[idx as usize] = 0; }
        self.nodes.clear_all();
        self.aux_dirty = false;
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DirtyPatchRecord { pub row_index: u32, pub field_mask: u16, pub row: SceneNodeRow }

/// Column-masked minimal diff payload serializable as `VUROPAT1` or sparse `VUROSOA1`.
#[derive(Debug, Clone)]
pub struct DirtyPatchV1 {
    pub base_generation: u64,
    pub target_generation: u64,
    pub base_node_count: u32,
    pub replace_aux: bool,
    pub records: Vec<DirtyPatchRecord>,
    pub aux_bytes: Vec<u8>,
}

fn patch_crc32(buf: &[u8]) -> u32 {
    crc32_update(crc32_update(crc32_update(0, &buf[..40]), &[0u8; 4]), &buf[44..])
}

impl DirtyPatchV1 {
    pub fn from_diff(before: &SoaScene, after: &SoaScene) -> Result<Self, SoaCodecError> {
        if before.len() != after.len() {
            return Err(SoaCodecError::SceneLengthMismatch { expected: before.len(), actual: after.len() });
        }
        after.validate()?;
        let mut records = Vec::new();
        for i in 0..before.len() {
            let mut m = 0u16;
            if before.node_id[i] != after.node_id[i] { m |= COL_MASK_NODE_ID; }
            if before.parent_idx[i] != after.parent_idx[i] { m |= COL_MASK_PARENT_IDX; }
            if before.kind_flags[i] != after.kind_flags[i] { m |= COL_MASK_KIND_FLAGS; }
            if before.x[i].to_bits() != after.x[i].to_bits() { m |= COL_MASK_X; }
            if before.y[i].to_bits() != after.y[i].to_bits() { m |= COL_MASK_Y; }
            if before.width[i].to_bits() != after.width[i].to_bits() { m |= COL_MASK_WIDTH; }
            if before.height[i].to_bits() != after.height[i].to_bits() { m |= COL_MASK_HEIGHT; }
            if before.rgba_color[i] != after.rgba_color[i] { m |= COL_MASK_RGBA_COLOR; }
            if before.style_text_ref[i] != after.style_text_ref[i] { m |= COL_MASK_STYLE_TEXT_REF; }
            if m != 0 {
                let row = after.row(i).ok_or(SoaCodecError::NodeIndexOutOfBounds { index: i as u32, len: after.len() })?;
                records.push(DirtyPatchRecord { row_index: i as u32, field_mask: m, row });
            }
        }
        let replace_aux = before.aux_bytes != after.aux_bytes;
        Ok(Self {
            base_generation: before.generation, target_generation: after.generation,
            base_node_count: after.len() as u32, replace_aux, records,
            aux_bytes: if replace_aux { after.aux_bytes.clone() } else { Vec::new() },
        })
    }

    pub fn validate(&self) -> Result<(), SoaCodecError> {
        if self.base_node_count > MAX_NODES { return Err(SoaCodecError::TooManyNodes { count: self.base_node_count, max: MAX_NODES }); }
        if self.aux_bytes.len() > MAX_AUX_BYTES as usize {
            return Err(SoaCodecError::AuxTableTooLarge { len: self.aux_bytes.len() as u32, max: MAX_AUX_BYTES });
        }
        if !self.replace_aux && !self.aux_bytes.is_empty() {
            return Err(SoaCodecError::AuxTableUnexpected { offset: 0, len: self.aux_bytes.len() as u32 });
        }
        let mut prev: Option<u32> = None;
        for rec in &self.records {
            let (idx, m) = (rec.row_index, rec.field_mask);
            if idx >= self.base_node_count { return Err(SoaCodecError::NodeIndexOutOfBounds { index: idx, len: self.base_node_count as usize }); }
            if prev.is_some_and(|p| idx <= p) {
                return Err(SoaCodecError::InvalidPatchRecord { index: idx, reason: "records must be strictly ascending" });
            }
            prev = Some(idx);
            if m == 0 || (m & !COL_MASK_ALL) != 0 {
                return Err(SoaCodecError::InvalidPatchRecord { index: idx, reason: "invalid field_mask" });
            }
            if (m & COL_MASK_PARENT_IDX) != 0 && rec.row.parent_idx != ROOT_PARENT {
                if rec.row.parent_idx >= self.base_node_count {
                    return Err(SoaCodecError::InvalidParentIndex { index: idx, parent_idx: rec.row.parent_idx, limit: self.base_node_count });
                }
                if rec.row.parent_idx == idx { return Err(SoaCodecError::SelfParent { index: idx }); }
            }
            if (m & COL_MASK_X) != 0 { validate_finite_f32(ColumnId::X, idx, rec.row.x)?; }
            if (m & COL_MASK_Y) != 0 { validate_finite_f32(ColumnId::Y, idx, rec.row.y)?; }
            if (m & COL_MASK_WIDTH) != 0 { validate_dim_f32(ColumnId::Width, idx, rec.row.width)?; }
            if (m & COL_MASK_HEIGHT) != 0 { validate_dim_f32(ColumnId::Height, idx, rec.row.height)?; }
        }
        Ok(())
    }

    pub fn encode_bytes(&self) -> Result<Vec<u8>, SoaCodecError> {
        self.validate()?;
        let mut out = vec![0u8; DIRTY_PATCH_HEADER_LEN];
        for rec in &self.records {
            let (m, r) = (rec.field_mask, rec.row);
            out.extend_from_slice(&rec.row_index.to_le_bytes());
            out.extend_from_slice(&m.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            if (m & COL_MASK_NODE_ID) != 0 { out.extend_from_slice(&r.node_id.to_le_bytes()); }
            if (m & COL_MASK_PARENT_IDX) != 0 { out.extend_from_slice(&r.parent_idx.to_le_bytes()); }
            if (m & COL_MASK_KIND_FLAGS) != 0 { out.extend_from_slice(&r.kind_flags.to_le_bytes()); }
            if (m & COL_MASK_X) != 0 { out.extend_from_slice(&r.x.to_bits().to_le_bytes()); }
            if (m & COL_MASK_Y) != 0 { out.extend_from_slice(&r.y.to_bits().to_le_bytes()); }
            if (m & COL_MASK_WIDTH) != 0 { out.extend_from_slice(&r.width.to_bits().to_le_bytes()); }
            if (m & COL_MASK_HEIGHT) != 0 { out.extend_from_slice(&r.height.to_bits().to_le_bytes()); }
            if (m & COL_MASK_RGBA_COLOR) != 0 { out.extend_from_slice(&r.rgba_color.to_le_bytes()); }
            if (m & COL_MASK_STYLE_TEXT_REF) != 0 { out.extend_from_slice(&r.style_text_ref.to_le_bytes()); }
        }
        if self.replace_aux { out.extend_from_slice(&self.aux_bytes); }
        let total = u32::try_from(out.len()).map_err(|_| SoaCodecError::EncodedSizeOverflow)?;
        let flags = if self.replace_aux { PATCH_FLAG_REPLACE_AUX } else { 0u16 };
        out[0..8].copy_from_slice(&DIRTY_PATCH_MAGIC);
        out[8..10].copy_from_slice(&DIRTY_PATCH_VERSION.to_le_bytes());
        out[10..12].copy_from_slice(&flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.base_node_count.to_le_bytes());
        out[16..20].copy_from_slice(&(self.records.len() as u32).to_le_bytes());
        out[20..28].copy_from_slice(&self.base_generation.to_le_bytes());
        out[28..36].copy_from_slice(&self.target_generation.to_le_bytes());
        out[36..40].copy_from_slice(&(self.aux_bytes.len() as u32).to_le_bytes());
        out[44..48].copy_from_slice(&total.to_le_bytes());
        let crc = patch_crc32(&out).to_le_bytes();
        out[40..44].copy_from_slice(&crc);
        Ok(out)
    }

    pub fn decode_bytes(buf: &[u8]) -> Result<Self, SoaCodecError> {
        if buf.len() < DIRTY_PATCH_HEADER_LEN {
            return Err(SoaCodecError::BufferTooShort { actual: buf.len(), min: DIRTY_PATCH_HEADER_LEN });
        }
        let magic: [u8; 8] = buf[0..8].try_into().unwrap();
        if magic != DIRTY_PATCH_MAGIC { return Err(SoaCodecError::InvalidMagic { found: magic }); }
        let version = read_u16_le(buf, 8);
        if version != DIRTY_PATCH_VERSION { return Err(SoaCodecError::UnsupportedVersion { found: version }); }
        let flags = read_u16_le(buf, 10);
        if (flags & !PATCH_FLAG_REPLACE_AUX) != 0 { return Err(SoaCodecError::UnsupportedFlags { flags }); }
        let total = read_u32_le(buf, 44);
        if total as usize != buf.len() { return Err(SoaCodecError::TotalBytesMismatch { header: total, actual: buf.len() }); }
        let (exp_crc, act_crc) = (read_u32_le(buf, 40), patch_crc32(buf));
        if exp_crc != act_crc { return Err(SoaCodecError::CrcMismatch { expected: exp_crc, actual: act_crc }); }
        let (base_node_count, rec_count, aux_len) = (read_u32_le(buf, 12), read_u32_le(buf, 16) as usize, read_u32_le(buf, 36) as usize);
        let replace_aux = (flags & PATCH_FLAG_REPLACE_AUX) != 0;
        if !replace_aux && aux_len != 0 { return Err(SoaCodecError::AuxTableUnexpected { offset: 0, len: aux_len as u32 }); }
        let body_end = buf.len().checked_sub(aux_len)
            .filter(|&e| e >= DIRTY_PATCH_HEADER_LEN)
            .ok_or(SoaCodecError::BufferTooShort { actual: buf.len(), min: DIRTY_PATCH_HEADER_LEN + aux_len })?;
        let mut cur = DIRTY_PATCH_HEADER_LEN;
        let take = |c: &mut usize, n: usize| -> Result<usize, SoaCodecError> {
            let start = *c;
            let end = start.checked_add(n).ok_or(SoaCodecError::EncodedSizeOverflow)?;
            if end > body_end { return Err(SoaCodecError::BufferTooShort { actual: body_end, min: end }); }
            *c = end;
            Ok(start)
        };
        let mut records = Vec::with_capacity(rec_count.min(1024));
        for _ in 0..rec_count {
            let h = take(&mut cur, 8)?;
            let (row_index, m) = (read_u32_le(buf, h), read_u16_le(buf, h + 4));
            if read_u16_le(buf, h + 6) != 0 { return Err(SoaCodecError::NonZeroReserved { offset: h + 6 }); }
            let mut r = SceneNodeRow { node_id: 0, parent_idx: ROOT_PARENT, kind_flags: 0, x: 0.0, y: 0.0, width: 0.0, height: 0.0, rgba_color: 0, style_text_ref: 0 };
            if (m & COL_MASK_NODE_ID) != 0 { r.node_id = read_u32_le(buf, take(&mut cur, 4)?); }
            if (m & COL_MASK_PARENT_IDX) != 0 { r.parent_idx = read_u32_le(buf, take(&mut cur, 4)?); }
            if (m & COL_MASK_KIND_FLAGS) != 0 { r.kind_flags = read_u32_le(buf, take(&mut cur, 4)?); }
            if (m & COL_MASK_X) != 0 { r.x = f32::from_bits(read_u32_le(buf, take(&mut cur, 4)?)); }
            if (m & COL_MASK_Y) != 0 { r.y = f32::from_bits(read_u32_le(buf, take(&mut cur, 4)?)); }
            if (m & COL_MASK_WIDTH) != 0 { r.width = f32::from_bits(read_u32_le(buf, take(&mut cur, 4)?)); }
            if (m & COL_MASK_HEIGHT) != 0 { r.height = f32::from_bits(read_u32_le(buf, take(&mut cur, 4)?)); }
            if (m & COL_MASK_RGBA_COLOR) != 0 { r.rgba_color = read_u32_le(buf, take(&mut cur, 4)?); }
            if (m & COL_MASK_STYLE_TEXT_REF) != 0 { r.style_text_ref = read_u64_le(buf, take(&mut cur, 8)?); }
            records.push(DirtyPatchRecord { row_index, field_mask: m, row: r });
        }
        if cur != body_end { return Err(SoaCodecError::TotalBytesMismatch { header: total, actual: cur + aux_len }); }
        let patch = Self {
            base_generation: read_u64_le(buf, 20), target_generation: read_u64_le(buf, 28),
            base_node_count, replace_aux, records,
            aux_bytes: if replace_aux { buf[body_end..].to_vec() } else { Vec::new() },
        };
        patch.validate()?;
        Ok(patch)
    }

    /// Emit a sparse 64B-aligned `VUROSOA1` delta buffer containing only mutated rows.
    pub fn to_sparse_vurosoa1(&self) -> Result<Vec<u8>, SoaCodecError> {
        self.validate()?;
        let rows: Vec<SceneNodeRow> = self.records.iter().map(|r| r.row).collect();
        let compact = rows.is_empty() && !self.replace_aux;
        let flags = FLAG_DELTA_PATCH
            | if self.replace_aux { FLAG_HAS_AUX_TABLE } else { 0 }
            | if compact { FLAG_ALLOW_EMPTY_SHARED } else { 0 };
        encode_rows_vurosoa1(&rows, self.target_generation, rows.len() as u32, self.base_node_count, flags, &self.aux_bytes, compact)
    }
}

pub fn pack_dirty_patch(scene: &SoaScene, tracker: &SceneDirtyTracker, base_generation: u64) -> Result<DirtyPatchV1, SoaCodecError> {
    let indices = tracker.sorted_indices();
    let mut records = Vec::with_capacity(indices.len());
    for row_index in indices {
        let row = scene.row(row_index as usize).ok_or(SoaCodecError::NodeIndexOutOfBounds { index: row_index, len: scene.len() })?;
        records.push(DirtyPatchRecord { row_index, field_mask: tracker.field_mask(row_index), row });
    }
    let replace_aux = tracker.is_aux_dirty();
    let patch = DirtyPatchV1 {
        base_generation, target_generation: scene.generation, base_node_count: scene.len() as u32,
        replace_aux, records, aux_bytes: if replace_aux { scene.aux_bytes.clone() } else { Vec::new() },
    };
    patch.validate()?;
    Ok(patch)
}

pub fn pack_sparse_delta_vurosoa1(scene: &SoaScene, tracker: &SceneDirtyTracker, base_generation: u64) -> Result<Vec<u8>, SoaCodecError> {
    pack_dirty_patch(scene, tracker, base_generation)?.to_sparse_vurosoa1()
}
