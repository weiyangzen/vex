//! Lock-free SPSC & MPSC shared-memory ring buffer with acquire/release `AtomicU64` sequence stamps,
//! backpressure (`RingFull` / `RingEmpty`), optional CRC-32 payload integrity, and zero-copy Arena slab slots.

use std::hint::spin_loop;
use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use vuro_runtime_mem::{align_up, CACHE_LINE_ALIGN};

use crate::arena_slab::{SharedArenaSlab, SlabError, SlabTicket};
use crate::crc32::crc32_ieee;
use crate::shm::{ShmError, ShmRegion};
use crate::{
    VuroFrameDesc, VuroShmRingHdr, VURO_CAP_RING_DEFAULT, VURO_CAP_RING_RECV, VURO_CAP_RING_SEND,
    VURO_CAP_SLAB_ALLOC, VURO_CHANNEL_CLOSED, VURO_CHANNEL_OPEN, VURO_FRAME_FLAG_CRC32,
    VURO_FRAME_FLAG_INLINE, VURO_FRAME_FLAG_LEASE_REF, VURO_FRAME_FLAG_SLAB_SLOT,
    VURO_FRAME_INLINE_CAP, VURO_HOST_ABI_V2_VERSION, VURO_RING_FLAG_CRC32,
    VURO_RING_FLAG_ZERO_COPY_SLAB, VURO_RING_MODE_MPSC, VURO_RING_MODE_SPSC, VURO_SHM_RING_MAGIC,
    VURO_SLAB_SLOT_NONE, VURO_SLAB_STATE_ALLOCATED, VURO_SLAB_STATE_PUBLISHED,
};

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingMode {
    Spsc = VURO_RING_MODE_SPSC,
    Mpsc = VURO_RING_MODE_MPSC,
}

impl RingMode {
    #[inline]
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v { VURO_RING_MODE_SPSC => Some(Self::Spsc), VURO_RING_MODE_MPSC => Some(Self::Mpsc), _ => None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingConfig {
    pub mode: RingMode,
    pub ring_capacity: u32,
    pub slab_slot_count: u32,
    pub slab_slot_size: u32,
    pub enable_crc32: bool,
    pub capabilities: u32,
}

impl RingConfig {
    pub const fn spsc_default(ring_capacity: u32, slab_slot_size: u32, enable_crc32: bool) -> Self {
        Self { mode: RingMode::Spsc, ring_capacity, slab_slot_count: ring_capacity * 2, slab_slot_size, enable_crc32, capabilities: VURO_CAP_RING_DEFAULT }
    }
    pub const fn mpsc_default(ring_capacity: u32, slab_slot_size: u32, enable_crc32: bool) -> Self {
        Self { mode: RingMode::Mpsc, ring_capacity, slab_slot_count: ring_capacity * 2, slab_slot_size, enable_crc32, capabilities: VURO_CAP_RING_DEFAULT }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingError {
    InvalidConfig(&'static str),
    Shm(ShmError),
    BadMagic { found: u64 },
    UnsupportedVersion { found: u16 },
    CapabilityDenied { required: u32, available: u32 },
    RingClosed,
    RingFull,
    RingEmpty,
    PayloadTooLarge { len: usize, max_supported: usize },
    Slab(SlabError),
    CrcMismatch { expected: u32, actual: u32, msg_type: u32 },
    BufferTooSmall { needed: u32, provided: u32 },
    CorruptDescriptor(&'static str),
}

impl From<ShmError> for RingError { fn from(e: ShmError) -> Self { Self::Shm(e) } }
impl From<SlabError> for RingError { fn from(e: SlabError) -> Self { Self::Slab(e) } }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingLayout {
    pub desc_offset: usize,
    pub slab_ctrl_offset: usize,
    pub slab_data_offset: usize,
    pub total_bytes: usize,
    pub aligned_slot_size: u32,
}

pub fn compute_ring_layout(ring_capacity: u32, slab_slot_count: u32, slab_slot_size: u32) -> Result<RingLayout, RingError> {
    if ring_capacity < 2 || !ring_capacity.is_power_of_two() || ring_capacity > (1 << 20) {
        return Err(RingError::InvalidConfig("ring_capacity must be power-of-two in 2..=1048576"));
    }
    let aligned_slot_size = if slab_slot_count == 0 || slab_slot_size == 0 {
        if slab_slot_count != 0 || slab_slot_size != 0 {
            return Err(RingError::InvalidConfig("slab_slot_count and slab_slot_size must both be 0 or > 0"));
        }
        0u32
    } else {
        if !slab_slot_count.is_power_of_two() || slab_slot_count > (1 << 20) {
            return Err(RingError::InvalidConfig("slab_slot_count must be a power of two"));
        }
        let s = align_up(slab_slot_size as usize, CACHE_LINE_ALIGN).ok_or(RingError::InvalidConfig("slab_slot_size overflow"))?;
        u32::try_from(s).map_err(|_| RingError::InvalidConfig("slab_slot_size exceeds u32::MAX"))?
    };

    let desc_offset = size_of::<VuroShmRingHdr>();
    let desc_bytes = (ring_capacity as usize).checked_mul(size_of::<VuroFrameDesc>()).ok_or(RingError::InvalidConfig("desc overflow"))?;
    let slab_ctrl_offset = align_up(desc_offset.checked_add(desc_bytes).ok_or(RingError::InvalidConfig("ctrl overflow"))?, CACHE_LINE_ALIGN)
        .ok_or(RingError::InvalidConfig("ctrl align overflow"))?;
    let ctrl_bytes = (slab_slot_count as usize).checked_mul(size_of::<AtomicU64>()).ok_or(RingError::InvalidConfig("ctrl bytes overflow"))?;
    let slab_data_offset = align_up(slab_ctrl_offset.checked_add(ctrl_bytes).ok_or(RingError::InvalidConfig("data off overflow"))?, CACHE_LINE_ALIGN)
        .ok_or(RingError::InvalidConfig("data align overflow"))?;
    let data_bytes = (slab_slot_count as usize).checked_mul(aligned_slot_size as usize).ok_or(RingError::InvalidConfig("data bytes overflow"))?;
    let total_bytes = align_up(slab_data_offset.checked_add(data_bytes).ok_or(RingError::InvalidConfig("total overflow"))?, CACHE_LINE_ALIGN)
        .ok_or(RingError::InvalidConfig("total align overflow"))?;

    Ok(RingLayout { desc_offset, slab_ctrl_offset, slab_data_offset, total_bytes, aligned_slot_size })
}

pub struct ShmRing<'a> {
    hdr: &'a VuroShmRingHdr,
    descs: &'a [VuroFrameDesc],
    slab: SharedArenaSlab<'a>,
    mode: RingMode,
    caller_caps: u32,
}

impl<'a> ShmRing<'a> {
    pub fn init_in_shm(shm: &'a ShmRegion, ring_offset: usize, cfg: RingConfig) -> Result<Self, RingError> {
        let layout = compute_ring_layout(cfg.ring_capacity, cfg.slab_slot_count, cfg.slab_slot_size)?;
        let base = shm.validate_range(ring_offset, layout.total_bytes, CACHE_LINE_ALIGN)?;
        let init_flags = (if cfg.enable_crc32 { VURO_RING_FLAG_CRC32 } else { 0 })
            | (if cfg.slab_slot_count > 0 { VURO_RING_FLAG_ZERO_COPY_SLAB } else { 0 });

        unsafe {
            ptr::write_bytes(base, 0, layout.total_bytes);
            let h = &mut *(base as *mut VuroShmRingHdr);
            h.abi_version = VURO_HOST_ABI_V2_VERSION;
            h.mode = cfg.mode as u16;
            h.capabilities = cfg.capabilities;
            h.init_flags = init_flags;
            h.ring_capacity = cfg.ring_capacity;
            h.slab_slot_size = layout.aligned_slot_size;
            h.slab_slot_count = cfg.slab_slot_count;
            h.desc_offset = layout.desc_offset as u64;
            h.slab_ctrl_offset = layout.slab_ctrl_offset as u64;
            h.slab_data_offset = layout.slab_data_offset as u64;
            h.total_shm_bytes = layout.total_bytes as u64;
            h.channel_state.store(VURO_CHANNEL_OPEN, Ordering::Relaxed);

            let desc_base = base.add(layout.desc_offset) as *mut VuroFrameDesc;
            for i in 0..(cfg.ring_capacity as usize) {
                let d = &mut *desc_base.add(i);
                d.seq.store(i as u64, Ordering::Relaxed);
                d.slab_slot_idx = VURO_SLAB_SLOT_NONE;
            }
            let slab = SharedArenaSlab::from_raw_parts(
                base.add(layout.slab_ctrl_offset) as *const AtomicU64,
                base.add(layout.slab_data_offset),
                cfg.slab_slot_count,
                layout.aligned_slot_size,
            );
            slab.reset_all();
            std::sync::atomic::fence(Ordering::Release);
            ptr::write_volatile(&mut h.magic, VURO_SHM_RING_MAGIC);
        }
        Self::attach_in_shm(shm, ring_offset, cfg.capabilities)
    }

    pub fn attach_in_shm(shm: &'a ShmRegion, ring_offset: usize, caller_caps: u32) -> Result<Self, RingError> {
        let hdr_ptr = shm.validate_range(ring_offset, size_of::<VuroShmRingHdr>(), CACHE_LINE_ALIGN)? as *const VuroShmRingHdr;
        let hdr = unsafe { &*hdr_ptr };
        std::sync::atomic::fence(Ordering::Acquire);
        let magic = unsafe { ptr::read_volatile(&hdr.magic) };
        if magic != VURO_SHM_RING_MAGIC { return Err(RingError::BadMagic { found: magic }); }
        if hdr.abi_version != VURO_HOST_ABI_V2_VERSION {
            return Err(RingError::UnsupportedVersion { found: hdr.abi_version });
        }
        let mode = RingMode::from_u16(hdr.mode).ok_or(RingError::InvalidConfig("unknown ring mode"))?;
        let layout = compute_ring_layout(hdr.ring_capacity, hdr.slab_slot_count, hdr.slab_slot_size)?;
        if hdr.desc_offset != layout.desc_offset as u64
            || hdr.slab_ctrl_offset != layout.slab_ctrl_offset as u64
            || hdr.slab_data_offset != layout.slab_data_offset as u64
            || hdr.total_shm_bytes != layout.total_bytes as u64
        {
            return Err(RingError::CorruptDescriptor("header geometry mismatch"));
        }
        let base = shm.validate_range(ring_offset, layout.total_bytes, CACHE_LINE_ALIGN)?;
        unsafe {
            let descs = std::slice::from_raw_parts(base.add(layout.desc_offset) as *const VuroFrameDesc, hdr.ring_capacity as usize);
            let slab = SharedArenaSlab::from_raw_parts(
                base.add(layout.slab_ctrl_offset) as *const AtomicU64,
                base.add(layout.slab_data_offset),
                hdr.slab_slot_count,
                hdr.slab_slot_size,
            );
            Ok(Self { hdr, descs, slab, mode, caller_caps: caller_caps & hdr.capabilities })
        }
    }

    #[inline] pub const fn header(&self) -> &'a VuroShmRingHdr { self.hdr }
    #[inline] pub const fn mode(&self) -> RingMode { self.mode }
    #[inline] pub const fn capacity(&self) -> u32 { self.hdr.ring_capacity }
    #[inline] pub const fn capabilities(&self) -> u32 { self.caller_caps }
    #[inline] pub fn max_payload_len(&self) -> usize {
        if self.slab.slot_count() > 0 { self.slab.slot_size() as usize } else { VURO_FRAME_INLINE_CAP }
    }
    #[inline] pub fn close(&self) { self.hdr.channel_state.store(VURO_CHANNEL_CLOSED, Ordering::Release); }
    #[inline] pub fn is_closed(&self) -> bool { self.hdr.channel_state.load(Ordering::Acquire) != VURO_CHANNEL_OPEN }

    #[inline]
    fn require_caps(&self, req: u32) -> Result<(), RingError> {
        if (self.caller_caps & req) != req { Err(RingError::CapabilityDenied { required: req, available: self.caller_caps }) } else { Ok(()) }
    }

    #[inline]
    pub fn try_send(&self, msg_type: u32, payload: &[u8]) -> Result<(), RingError> {
        self.try_send_zero_copy_with(msg_type, payload.len(), |dst| dst.copy_from_slice(payload))
    }

    pub fn try_send_zero_copy_with<F>(&self, msg_type: u32, payload_len: usize, writer: F) -> Result<(), RingError>
    where F: FnOnce(&mut [u8]) {
        self.require_caps(VURO_CAP_RING_SEND)?;
        if self.is_closed() { return Err(RingError::RingClosed); }
        let max_len = self.max_payload_len();
        if payload_len > max_len {
            return Err(RingError::PayloadTooLarge { len: payload_len, max_supported: max_len });
        }

        let crc_enabled = (self.hdr.init_flags & VURO_RING_FLAG_CRC32) != 0;
        let mut inline_buf = [0u8; VURO_FRAME_INLINE_CAP];
        let mut frame_flags: u32;
        let mut crc_val = 0u32;
        let mut slab_ticket: Option<SlabTicket> = None;

        if payload_len <= VURO_FRAME_INLINE_CAP {
            frame_flags = VURO_FRAME_FLAG_INLINE;
            writer(&mut inline_buf[..payload_len]);
            if crc_enabled {
                frame_flags |= VURO_FRAME_FLAG_CRC32;
                crc_val = crc32_ieee(&inline_buf[..payload_len]);
            }
        } else {
            self.require_caps(VURO_CAP_SLAB_ALLOC)?;
            frame_flags = VURO_FRAME_FLAG_SLAB_SLOT;
            let ticket = self.slab.try_alloc(&self.hdr.slab_alloc_cursor, payload_len)?;
            let written = match self.slab.write_allocated(ticket, payload_len, writer) {
                Ok(s) => s,
                Err(e) => { self.slab.abort_ticket(ticket, VURO_SLAB_STATE_ALLOCATED); return Err(RingError::Slab(e)); }
            };
            if crc_enabled {
                frame_flags |= VURO_FRAME_FLAG_CRC32;
                crc_val = crc32_ieee(written);
            }
            if let Err(e) = self.slab.publish(ticket) {
                self.slab.abort_ticket(ticket, VURO_SLAB_STATE_ALLOCATED);
                return Err(RingError::Slab(e));
            }
            slab_ticket = Some(ticket);
        }

        let pos = match self.claim_producer_slot() {
            Ok(p) => p,
            Err(e) => {
                if let Some(t) = slab_ticket { self.slab.abort_ticket(t, VURO_SLAB_STATE_PUBLISHED); }
                return Err(e);
            }
        };

        let mask = (self.hdr.ring_capacity as usize) - 1;
        unsafe {
            let d = &mut *(self.descs.as_ptr().add((pos as usize) & mask) as *mut VuroFrameDesc);
            d.msg_type = msg_type;
            d.flags = frame_flags;
            d.payload_len = payload_len as u32;
            d.payload_crc32 = crc_val;
            if let Some(t) = slab_ticket {
                d.slab_slot_idx = t.slot_idx;
                d.slab_gen = t.aba_gen;
            } else {
                d.slab_slot_idx = VURO_SLAB_SLOT_NONE;
                d.slab_gen = 0;
                d.inline_data = inline_buf;
            }
            d.lease_offset = 0;
            d.seq.store(pos.wrapping_add(1), Ordering::Release);
        }
        self.hdr.prod_enqueued.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn try_send_lease_ref(&self, msg_type: u32, lease_ctrl_offset: u64, lease_epoch_low32: u32, inline_meta: &[u8]) -> Result<(), RingError> {
        self.require_caps(VURO_CAP_RING_SEND)?;
        if self.is_closed() { return Err(RingError::RingClosed); }
        if inline_meta.len() > VURO_FRAME_INLINE_CAP {
            return Err(RingError::PayloadTooLarge { len: inline_meta.len(), max_supported: VURO_FRAME_INLINE_CAP });
        }
        let pos = self.claim_producer_slot()?;
        let mut inline_buf = [0u8; VURO_FRAME_INLINE_CAP];
        inline_buf[..inline_meta.len()].copy_from_slice(inline_meta);
        let crc_enabled = (self.hdr.init_flags & VURO_RING_FLAG_CRC32) != 0;
        let flags = VURO_FRAME_FLAG_LEASE_REF | VURO_FRAME_FLAG_INLINE | if crc_enabled { VURO_FRAME_FLAG_CRC32 } else { 0 };
        let crc_val = if crc_enabled { crc32_ieee(inline_meta) } else { 0 };

        let mask = (self.hdr.ring_capacity as usize) - 1;
        unsafe {
            let d = &mut *(self.descs.as_ptr().add((pos as usize) & mask) as *mut VuroFrameDesc);
            d.msg_type = msg_type;
            d.flags = flags;
            d.payload_len = inline_meta.len() as u32;
            d.payload_crc32 = crc_val;
            d.slab_slot_idx = VURO_SLAB_SLOT_NONE;
            d.slab_gen = lease_epoch_low32;
            d.lease_offset = lease_ctrl_offset;
            d.inline_data = inline_buf;
            d.seq.store(pos.wrapping_add(1), Ordering::Release);
        }
        self.hdr.prod_enqueued.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[inline]
    fn claim_producer_slot(&self) -> Result<u64, RingError> {
        let cap = self.hdr.ring_capacity as u64;
        let mask = (self.hdr.ring_capacity as usize) - 1;
        match self.mode {
            RingMode::Spsc => {
                let pos = self.hdr.head_seq.load(Ordering::Relaxed);
                let mut cached_tail = self.hdr.cached_tail.load(Ordering::Relaxed);
                if pos.wrapping_sub(cached_tail) >= cap {
                    cached_tail = self.hdr.tail_seq.load(Ordering::Acquire);
                    self.hdr.cached_tail.store(cached_tail, Ordering::Relaxed);
                    if pos.wrapping_sub(cached_tail) >= cap {
                        self.hdr.prod_backpressure.fetch_add(1, Ordering::Relaxed);
                        return Err(RingError::RingFull);
                    }
                }
                if self.descs[(pos as usize) & mask].seq.load(Ordering::Acquire) != pos {
                    self.hdr.prod_backpressure.fetch_add(1, Ordering::Relaxed);
                    return Err(RingError::RingFull);
                }
                self.hdr.head_seq.store(pos.wrapping_add(1), Ordering::Relaxed);
                Ok(pos)
            }
            RingMode::Mpsc => {
                let mut pos = self.hdr.head_seq.load(Ordering::Relaxed);
                loop {
                    let seq = self.descs[(pos as usize) & mask].seq.load(Ordering::Acquire);
                    let diff = (seq.wrapping_sub(pos)) as i64;
                    if diff == 0 {
                        match self.hdr.head_seq.compare_exchange_weak(pos, pos.wrapping_add(1), Ordering::Relaxed, Ordering::Relaxed) {
                            Ok(_) => return Ok(pos),
                            Err(actual) => pos = actual,
                        }
                    } else if diff < 0 {
                        self.hdr.prod_backpressure.fetch_add(1, Ordering::Relaxed);
                        return Err(RingError::RingFull);
                    } else {
                        pos = self.hdr.head_seq.load(Ordering::Relaxed);
                    }
                    spin_loop();
                }
            }
        }
    }

    pub fn try_recv_zero_copy<'b>(&'b self) -> Result<ZeroCopyFrame<'b>, RingError>
    where 'a: 'b {
        self.require_caps(VURO_CAP_RING_RECV)?;
        let cap = self.hdr.ring_capacity as u64;
        let mask = (self.hdr.ring_capacity as usize) - 1;
        let pos = self.hdr.tail_seq.load(Ordering::Relaxed);
        let desc = &self.descs[(pos as usize) & mask];
        let diff = (desc.seq.load(Ordering::Acquire).wrapping_sub(pos.wrapping_add(1))) as i64;
        if diff < 0 {
            return Err(if self.is_closed() { RingError::RingClosed } else { RingError::RingEmpty });
        }
        if diff > 0 { return Err(RingError::CorruptDescriptor("unexpected future descriptor sequence")); }

        let (msg_type, flags, payload_len, expected_crc) = (desc.msg_type, desc.flags, desc.payload_len as usize, desc.payload_crc32);
        let (slab_slot_idx, slab_gen, lease_offset, inline_data) = (desc.slab_slot_idx, desc.slab_gen, desc.lease_offset, desc.inline_data);

        desc.seq.store(pos.wrapping_add(cap), Ordering::Release);
        self.hdr.tail_seq.store(pos.wrapping_add(1), Ordering::Release);
        self.hdr.cons_dequeued.fetch_add(1, Ordering::Relaxed);

        let verify_crc = ((self.hdr.init_flags & VURO_RING_FLAG_CRC32) != 0) || ((flags & VURO_FRAME_FLAG_CRC32) != 0);
        if (flags & VURO_FRAME_FLAG_SLAB_SLOT) != 0 {
            let slab_bytes = self.slab.read_published(slab_slot_idx, slab_gen, payload_len)?;
            let frame = ZeroCopyFrame {
                ring: self, msg_type, flags, payload_len, lease_offset, lease_epoch_low32: 0,
                backing: FrameBacking::Slab { bytes: slab_bytes, slot_idx: slab_slot_idx, aba_gen: slab_gen },
            };
            if verify_crc {
                let actual = crc32_ieee(slab_bytes);
                if actual != expected_crc {
                    self.hdr.cons_crc_failures.fetch_add(1, Ordering::Relaxed);
                    drop(frame);
                    return Err(RingError::CrcMismatch { expected: expected_crc, actual, msg_type });
                }
            }
            Ok(frame)
        } else {
            if payload_len > VURO_FRAME_INLINE_CAP {
                return Err(RingError::CorruptDescriptor("inline payload_len exceeds 24 bytes"));
            }
            if verify_crc {
                let actual = crc32_ieee(&inline_data[..payload_len]);
                if actual != expected_crc {
                    self.hdr.cons_crc_failures.fetch_add(1, Ordering::Relaxed);
                    return Err(RingError::CrcMismatch { expected: expected_crc, actual, msg_type });
                }
            }
            Ok(ZeroCopyFrame {
                ring: self, msg_type, flags, payload_len, lease_offset, lease_epoch_low32: slab_gen,
                backing: FrameBacking::Inline(inline_data),
            })
        }
    }
}

enum FrameBacking<'a> {
    Inline([u8; VURO_FRAME_INLINE_CAP]),
    Slab { bytes: &'a [u8], slot_idx: u32, aba_gen: u32 },
}

pub struct ZeroCopyFrame<'a> {
    ring: &'a ShmRing<'a>,
    msg_type: u32,
    flags: u32,
    payload_len: usize,
    lease_offset: u64,
    lease_epoch_low32: u32,
    backing: FrameBacking<'a>,
}

impl<'a> ZeroCopyFrame<'a> {
    #[inline] pub const fn msg_type(&self) -> u32 { self.msg_type }
    #[inline] pub const fn flags(&self) -> u32 { self.flags }
    #[inline] pub const fn is_zero_copy_slab(&self) -> bool { matches!(self.backing, FrameBacking::Slab { .. }) }
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.backing { FrameBacking::Inline(buf) => &buf[..self.payload_len], FrameBacking::Slab { bytes, .. } => bytes }
    }
    #[inline]
    pub const fn lease_reference(&self) -> Option<(u64, u32)> {
        if (self.flags & VURO_FRAME_FLAG_LEASE_REF) != 0 { Some((self.lease_offset, self.lease_epoch_low32)) } else { None }
    }
}

impl Drop for ZeroCopyFrame<'_> {
    fn drop(&mut self) {
        if let FrameBacking::Slab { slot_idx, aba_gen, .. } = self.backing {
            if self.ring.slab.release_published(slot_idx, aba_gen).is_ok() {
                self.ring.hdr.cons_slab_freed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
