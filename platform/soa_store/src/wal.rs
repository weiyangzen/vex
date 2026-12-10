//! Append-only Write-Ahead Log (`WAL`) with Castagnoli CRC32C frame checksums,
//! atomic `temp + fsync + rename` checkpointing, and deterministic torn-tail recovery.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{fence, Ordering};

use vuro_runtime_mem::align_up;

use crate::crc32c::{crc32c, crc32c_update};
use crate::mmap_seg::{MmapSegment, VURO_SEG_HEADER_BYTES};
use crate::{ColKind, ColumnSpec, SoaError};

pub const SEG_KIND_WAL: u16 = 0x574C; // "WL"
pub const WAL_FRAME_MAGIC: u32 = 0x5657_414C; // "VWAL"
pub const WAL_FRAME_HDR_BYTES: usize = 32;
pub const CHECKPOINT_MAGIC: u64 = 0x5655_524F_434B_5054; // "VUROCKPT"
pub const CHECKPOINT_META_BYTES: usize = 128;
pub const MAX_SCHEMA_COLS: usize = 32;

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalOpKind { AppendBatch = 1, UpdateScalar = 2, TruncateRows = 3 }

impl WalOpKind {
    #[inline]
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v { 1 => Some(Self::AppendBatch), 2 => Some(Self::UpdateScalar), 3 => Some(Self::TruncateRows), _ => None }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct WalFrameView<'a> {
    pub op: WalOpKind,
    pub lsn: u64,
    pub row_start: u32,
    pub row_count: u32,
    pub payload: &'a [u8],
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryStats {
    pub checkpoint_lsn: u64,
    pub final_lsn: u64,
    pub replayed_frames: u64,
    pub skipped_checkpointed_frames: u64,
    pub torn_or_corrupt_frames: u64,
    pub truncated_torn_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointMeta {
    pub version: u32,
    pub col_count: u32,
    pub vector_dim: u32,
    pub fts_col_idx: i32,
    pub checkpoint_lsn: u64,
    pub committed_rows: u64,
    pub committed_blob_bytes: u64,
    pub schema_digest: u64,
    pub col_kinds: [u8; MAX_SCHEMA_COLS],
}

impl CheckpointMeta {
    pub fn compute_schema_digest(cols: &[ColumnSpec], vector_dim: usize, fts_col: Option<usize>) -> u64 {
        let (mut c0, mut c1) = (0u32, 0x9E37_79B9u32);
        for (idx, col) in cols.iter().enumerate() {
            let tag = [idx as u8, col.kind as u8];
            c0 = crc32c_update(crc32c_update(c0, &tag), col.name.as_bytes());
            c1 = crc32c_update(crc32c_update(c1, col.name.as_bytes()), &tag);
        }
        c0 = crc32c_update(c0, &(vector_dim as u32).to_le_bytes());
        c1 = crc32c_update(c1, &(fts_col.map_or(-1i32, |i| i as i32) as u32).to_le_bytes());
        ((c1 as u64) << 32) | (c0 as u64)
    }

    pub fn new_initial(cols: &[ColumnSpec], vector_dim: usize, fts_col: Option<usize>) -> Result<Self, SoaError> {
        if cols.is_empty() || cols.len() > MAX_SCHEMA_COLS {
            return Err(SoaError::InvalidSchema("column count must be in 1..=32"));
        }
        let mut col_kinds = [0xFFu8; MAX_SCHEMA_COLS];
        for (i, c) in cols.iter().enumerate() { col_kinds[i] = c.kind as u8; }
        Ok(Self {
            version: 1, col_count: cols.len() as u32, vector_dim: vector_dim as u32,
            fts_col_idx: fts_col.map_or(-1, |i| i as i32), checkpoint_lsn: 0,
            committed_rows: 0, committed_blob_bytes: 0,
            schema_digest: Self::compute_schema_digest(cols, vector_dim, fts_col), col_kinds,
        })
    }

    pub fn encode(&self) -> [u8; CHECKPOINT_META_BYTES] {
        let mut buf = [0u8; CHECKPOINT_META_BYTES];
        buf[0..8].copy_from_slice(&CHECKPOINT_MAGIC.to_le_bytes());
        buf[8..12].copy_from_slice(&self.version.to_le_bytes());
        buf[12..16].copy_from_slice(&self.col_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.vector_dim.to_le_bytes());
        buf[20..24].copy_from_slice(&self.fts_col_idx.to_le_bytes());
        buf[24..32].copy_from_slice(&self.checkpoint_lsn.to_le_bytes());
        buf[32..40].copy_from_slice(&self.committed_rows.to_le_bytes());
        buf[40..48].copy_from_slice(&self.committed_blob_bytes.to_le_bytes());
        buf[48..56].copy_from_slice(&self.schema_digest.to_le_bytes());
        buf[56..88].copy_from_slice(&self.col_kinds);
        let digest = crc32c(&buf[0..124]);
        buf[124..128].copy_from_slice(&digest.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, SoaError> {
        if buf.len() != CHECKPOINT_META_BYTES { return Err(SoaError::CorruptHeader("checkpoint.meta size != 128")); }
        let expected_crc = u32::from_le_bytes(buf[124..128].try_into().unwrap());
        let actual_crc = crc32c(&buf[0..124]);
        if actual_crc != expected_crc {
            return Err(SoaError::Crc32cMismatch { context: "checkpoint.meta", expected: expected_crc, actual: actual_crc });
        }
        if u64::from_le_bytes(buf[0..8].try_into().unwrap()) != CHECKPOINT_MAGIC {
            return Err(SoaError::CorruptHeader("checkpoint.meta bad magic"));
        }
        let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let col_count = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        if version != 1 || col_count == 0 || col_count as usize > MAX_SCHEMA_COLS {
            return Err(SoaError::CorruptHeader("checkpoint.meta invalid version or col_count"));
        }
        let mut col_kinds = [0xFFu8; MAX_SCHEMA_COLS];
        col_kinds.copy_from_slice(&buf[56..88]);
        for &k in &col_kinds[..col_count as usize] {
            if ColKind::from_u8(k).is_none() { return Err(SoaError::CorruptHeader("checkpoint.meta unknown ColKind")); }
        }
        Ok(Self {
            version, col_count,
            vector_dim: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            fts_col_idx: i32::from_le_bytes(buf[20..24].try_into().unwrap()),
            checkpoint_lsn: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
            committed_rows: u64::from_le_bytes(buf[32..40].try_into().unwrap()),
            committed_blob_bytes: u64::from_le_bytes(buf[40..48].try_into().unwrap()),
            schema_digest: u64::from_le_bytes(buf[48..56].try_into().unwrap()),
            col_kinds,
        })
    }

    pub fn write_atomic(&self, dir: &Path) -> Result<(), SoaError> {
        let (final_path, tmp_path) = (dir.join("checkpoint.meta"), dir.join("checkpoint.meta.tmp"));
        {
            let mut f = OpenOptions::new().write(true).create(true).truncate(true).open(&tmp_path)
                .map_err(|e| SoaError::IoOs { syscall: "open(checkpoint.meta.tmp)", errno: e.raw_os_error().unwrap_or(-1) })?;
            f.write_all(&self.encode())
                .map_err(|e| SoaError::IoOs { syscall: "write(checkpoint.meta.tmp)", errno: e.raw_os_error().unwrap_or(-1) })?;
            f.sync_all()
                .map_err(|e| SoaError::IoOs { syscall: "fsync(checkpoint.meta.tmp)", errno: e.raw_os_error().unwrap_or(-1) })?;
        }
        fs::rename(&tmp_path, &final_path)
            .map_err(|e| SoaError::IoOs { syscall: "rename(checkpoint.meta)", errno: e.raw_os_error().unwrap_or(-1) })?;
        if let Ok(dir_fd) = File::open(dir) { let _ = dir_fd.sync_all(); }
        Ok(())
    }

    pub fn read_if_exists(dir: &Path) -> Result<Option<Self>, SoaError> {
        let path = dir.join("checkpoint.meta");
        if !path.exists() { return Ok(None); }
        let bytes = fs::read(&path).map_err(|e| SoaError::IoOs { syscall: "read(checkpoint.meta)", errno: e.raw_os_error().unwrap_or(-1) })?;
        Self::decode(&bytes).map(Some)
    }
}

pub struct WalSegment {
    seg: MmapSegment,
    next_lsn: u64,
    path: PathBuf,
}

impl WalSegment {
    pub fn open(dir: &Path, initial_lsn: u64) -> Result<Self, SoaError> {
        let path = dir.join("store.wal");
        let seg = MmapSegment::open_or_create(&path, SEG_KIND_WAL, 1, 65_536 - VURO_SEG_HEADER_BYTES)?;
        Ok(Self { seg, next_lsn: initial_lsn + 1, path })
    }

    #[inline] pub fn mmap_segment(&self) -> &MmapSegment { &self.seg }
    #[inline] pub fn last_lsn(&self) -> u64 { self.next_lsn.saturating_sub(1) }
    #[inline] pub fn wal_path(&self) -> &Path { &self.path }
    #[inline] pub fn committed_bytes(&self) -> usize { self.seg.len_elems() }

    pub fn append_frame(&mut self, op: WalOpKind, row_start: u32, row_count: u32, payload: &[u8]) -> Result<u64, SoaError> {
        let payload_u32 = u32::try_from(payload.len()).map_err(|_| SoaError::CapacityOverflow)?;
        let raw_len = WAL_FRAME_HDR_BYTES.checked_add(payload.len()).ok_or(SoaError::CapacityOverflow)?;
        let padded_len = align_up(raw_len, 8).ok_or(SoaError::CapacityOverflow)?;
        let cursor = self.seg.len_elems();
        let needed = cursor.checked_add(padded_len).and_then(|n| n.checked_add(8)).ok_or(SoaError::CapacityOverflow)?;
        self.seg.ensure_capacity(needed)?;

        let lsn = self.next_lsn;
        let mut hdr = [0u8; WAL_FRAME_HDR_BYTES];
        hdr[4..6].copy_from_slice(&(op as u16).to_le_bytes());
        hdr[8..16].copy_from_slice(&lsn.to_le_bytes());
        hdr[16..20].copy_from_slice(&row_start.to_le_bytes());
        hdr[20..24].copy_from_slice(&row_count.to_le_bytes());
        hdr[24..28].copy_from_slice(&payload_u32.to_le_bytes());
        let crc = crc32c_update(crc32c(&hdr[4..28]), payload);
        hdr[28..32].copy_from_slice(&crc.to_le_bytes());

        let buf = self.seg.full_capacity_bytes_mut();
        buf[cursor..cursor + WAL_FRAME_HDR_BYTES].copy_from_slice(&hdr);
        buf[cursor + WAL_FRAME_HDR_BYTES..cursor + raw_len].copy_from_slice(payload);
        if padded_len > raw_len { buf[cursor + raw_len..cursor + padded_len].fill(0); }
        buf[cursor + padded_len..cursor + padded_len + 8].fill(0);
        fence(Ordering::Release);
        buf[cursor..cursor + 4].copy_from_slice(&WAL_FRAME_MAGIC.to_le_bytes());
        fence(Ordering::Release);

        self.seg.header_mut().len_elems = (cursor + padded_len) as u64;
        self.next_lsn = lsn + 1;
        Ok(lsn)
    }

    pub fn recover_and_replay<F>(&mut self, checkpoint_lsn: u64, mut replay_fn: F) -> Result<RecoveryStats, SoaError>
    where
        F: FnMut(WalFrameView<'_>) -> Result<(), SoaError>,
    {
        let (recorded_len, disk_limit, scan_cap) = (self.seg.len_elems(), self.seg.disk_payload_bytes_on_open(), self.seg.cap_elems());
        let effective_limit = if disk_limit > 0 && disk_limit < recorded_len {
            disk_limit.min(scan_cap)
        } else {
            recorded_len.max(disk_limit.min(scan_cap))
        };

        let mut stats = RecoveryStats { checkpoint_lsn, final_lsn: checkpoint_lsn, ..RecoveryStats::default() };
        let mut valid_offsets: Vec<(usize, usize)> = Vec::new();
        let mut cursor = 0usize;
        let mut expected_prev_lsn: Option<u64> = None;

        {
            let bytes = &self.seg.full_capacity_bytes()[..effective_limit];
            while cursor < bytes.len() {
                let rem = &bytes[cursor..];
                if rem.len() < 4 {
                    if rem.iter().any(|&b| b != 0) {
                        stats.torn_or_corrupt_frames += 1;
                        stats.truncated_torn_bytes += rem.len();
                    }
                    break;
                }
                let magic = u32::from_le_bytes(rem[0..4].try_into().unwrap());
                if magic == 0 {
                    let check_end = rem.len().min(recorded_len.saturating_sub(cursor).max(64));
                    if cursor < recorded_len || rem[..check_end].iter().any(|&b| b != 0) {
                        stats.torn_or_corrupt_frames += 1;
                        stats.truncated_torn_bytes += recorded_len.saturating_sub(cursor).max(4);
                    }
                    break;
                }
                if magic != WAL_FRAME_MAGIC || rem.len() < WAL_FRAME_HDR_BYTES {
                    stats.torn_or_corrupt_frames += 1;
                    stats.truncated_torn_bytes += recorded_len.max(cursor + rem.len().min(WAL_FRAME_HDR_BYTES)) - cursor;
                    break;
                }
                let op_raw = u16::from_le_bytes(rem[4..6].try_into().unwrap());
                let lsn = u64::from_le_bytes(rem[8..16].try_into().unwrap());
                let payload_len = u32::from_le_bytes(rem[24..28].try_into().unwrap()) as usize;
                let stored_crc = u32::from_le_bytes(rem[28..32].try_into().unwrap());

                let (Some(_), Some(raw_len)) = (WalOpKind::from_u16(op_raw), WAL_FRAME_HDR_BYTES.checked_add(payload_len)) else {
                    stats.torn_or_corrupt_frames += 1;
                    stats.truncated_torn_bytes += recorded_len.saturating_sub(cursor).max(WAL_FRAME_HDR_BYTES);
                    break;
                };
                let Some(padded_len) = align_up(raw_len, 8) else { stats.torn_or_corrupt_frames += 1; break; };
                if raw_len > rem.len() || (disk_limit > 0 && cursor + raw_len > disk_limit) {
                    stats.torn_or_corrupt_frames += 1;
                    stats.truncated_torn_bytes += rem.len();
                    break;
                }
                if expected_prev_lsn.is_some_and(|prev| lsn != prev + 1) || lsn == 0 {
                    stats.torn_or_corrupt_frames += 1;
                    stats.truncated_torn_bytes += recorded_len.saturating_sub(cursor).max(raw_len);
                    break;
                }
                let payload = &rem[WAL_FRAME_HDR_BYTES..raw_len];
                if crc32c_update(crc32c(&rem[4..28]), payload) != stored_crc {
                    stats.torn_or_corrupt_frames += 1;
                    stats.truncated_torn_bytes += recorded_len.saturating_sub(cursor).max(raw_len);
                    break;
                }
                expected_prev_lsn = Some(lsn);
                valid_offsets.push((cursor, raw_len));
                if padded_len <= rem.len() { cursor += padded_len; } else { cursor += raw_len; break; }
            }
        }

        {
            let bytes = self.seg.full_capacity_bytes();
            for &(off, raw_len) in &valid_offsets {
                let frame = &bytes[off..off + raw_len];
                let op = WalOpKind::from_u16(u16::from_le_bytes(frame[4..6].try_into().unwrap())).unwrap();
                let lsn = u64::from_le_bytes(frame[8..16].try_into().unwrap());
                let row_start = u32::from_le_bytes(frame[16..20].try_into().unwrap());
                let row_count = u32::from_le_bytes(frame[20..24].try_into().unwrap());
                let payload = &frame[WAL_FRAME_HDR_BYTES..raw_len];
                if lsn <= checkpoint_lsn {
                    stats.skipped_checkpointed_frames += 1;
                } else {
                    replay_fn(WalFrameView { op, lsn, row_start, row_count, payload })?;
                    stats.replayed_frames += 1;
                }
                if lsn > stats.final_lsn { stats.final_lsn = lsn; }
            }
        }

        let scrub_end = recorded_len.max(cursor + 64).min(self.seg.cap_elems());
        self.seg.header_mut().len_elems = cursor as u64;
        self.seg.scrub_tail(scrub_end);
        self.next_lsn = stats.final_lsn + 1;
        Ok(stats)
    }

    pub fn reset_after_checkpoint(&mut self, checkpoint_lsn: u64) -> Result<(), SoaError> {
        let prev_len = self.seg.len_elems().min(self.seg.cap_elems());
        self.seg.header_mut().len_elems = 0;
        self.seg.header_mut().checkpoint_lsn = checkpoint_lsn;
        self.seg.scrub_tail(prev_len.min(4096).max(64));
        self.next_lsn = checkpoint_lsn + 1;
        self.seg.sync_durable()
    }

    pub fn sync_durable(&self) -> Result<(), SoaError> { self.seg.sync_durable() }
}
