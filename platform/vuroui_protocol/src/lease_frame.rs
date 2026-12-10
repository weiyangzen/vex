// SPDX-License-Identifier: Apache-2.0
//! Atomic `"VLS2"` lease framing and `"VURORING"` scene transport over `vuro-host-abi-v2`.

use std::fmt;
use std::mem::size_of;
use std::sync::atomic::Ordering;

use vuro_host_abi_v2::crc32::crc32_ieee;
use vuro_host_abi_v2::lease_v2::{ExternalBufferLeaseV2, LeaseV2Error, ReadLeaseGuardV2};
use vuro_host_abi_v2::ring::{compute_ring_layout, RingConfig, RingError, RingMode, ShmRing};
use vuro_host_abi_v2::shm::{ShmError, ShmRegion};
use vuro_host_abi_v2::{
    VuroBufferLeaseV2, VuroFrameDesc, VuroShmRingHdr, VURO_BUF_V2_DETACHED, VURO_CAP_BUF_ALL,
    VURO_CAP_BUF_READ, VURO_CAP_RING_DEFAULT, VURO_FRAME_INLINE_CAP, VURO_LEASE_V2_MAGIC,
    VURO_SHM_RING_MAGIC,
};

use crate::soa_codec::{
    align_up_64, decode_scene, decode_scene_with_options, read_u16_le, read_u32_le, read_u64_le,
    DecodeOptions, SceneHeader, SoaCodecError, SoaScene, SoaSceneView, CACHE_LINE_BYTES,
    FLAG_DELTA_PATCH, HEADER_LEN,
};

pub const VLS2_ENVELOPE_MAGIC: [u8; 8] = *b"VLS2SCN1";
pub const VLS2_ENVELOPE_BYTES: usize = 64;
pub const MSG_TYPE_SCENE_SNAPSHOT: u32 = 0x5655_0001;
pub const MSG_TYPE_SCENE_DELTA: u32 = 0x5655_0002;
pub const MAX_CHANNEL_SLOTS: usize = 16;

const _: () = {
    assert!(size_of::<VuroBufferLeaseV2>() == CACHE_LINE_BYTES);
    assert!(size_of::<VuroFrameDesc>() == CACHE_LINE_BYTES);
    assert!(size_of::<VuroShmRingHdr>() == 192);
    assert!(VLS2_ENVELOPE_BYTES == CACHE_LINE_BYTES && VURO_FRAME_INLINE_CAP == 24);
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseFrameError {
    Shm(ShmError),
    Lease(LeaseV2Error),
    Ring(RingError),
    Codec(SoaCodecError),
    InvalidChannelConfig(&'static str),
    InvalidSlotIndex { index: usize, count: usize },
    InvalidEnvelopeMagic { found: [u8; 8] },
    EnvelopeCrcMismatch { expected: u32, actual: u32 },
    EnvelopeReservedNonZero,
    BadLeaseMagic { found: u32 },
    BufferIdMismatch { expected: u64, actual: u64 },
    ControlOffsetMismatch { expected: u64, actual: u64 },
    StaleEpoch { expected: u64, actual: u64 },
    StaleAbaGeneration { expected: u64, actual: u64 },
    PayloadExceedsCapacity { len: usize, max: usize },
    LengthMismatch { lease_len: usize, expected_len: usize },
    CrcMismatch { expected: u32, actual: u32 },
    GenerationMismatch { envelope: u64, payload: u64 },
    UnexpectedMessageType { msg_type: u32 },
    MissingLeaseReference,
    InvalidRingMetadata { len: usize },
}

impl From<ShmError> for LeaseFrameError { fn from(e: ShmError) -> Self { Self::Shm(e) } }
impl From<LeaseV2Error> for LeaseFrameError { fn from(e: LeaseV2Error) -> Self { Self::Lease(e) } }
impl From<RingError> for LeaseFrameError { fn from(e: RingError) -> Self { Self::Ring(e) } }
impl From<SoaCodecError> for LeaseFrameError { fn from(e: SoaCodecError) -> Self { Self::Codec(e) } }
impl fmt::Display for LeaseFrameError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") } }
impl std::error::Error for LeaseFrameError {}

/// Cache-line-sized (64-byte) framed descriptor binding a `VUROSOA1` payload to a `"VLS2"` lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vls2SceneEnvelope {
    pub buffer_id: u64, pub ctrl_offset: u64, pub epoch: u64, pub aba_gen: u64,
    pub generation: u64, pub byte_len: u32, pub crc32: u32, pub flags: u16, pub reserved: u16,
}

impl Vls2SceneEnvelope {
    pub fn to_bytes(&self) -> [u8; VLS2_ENVELOPE_BYTES] {
        let mut out = [0u8; VLS2_ENVELOPE_BYTES];
        out[0..8].copy_from_slice(&VLS2_ENVELOPE_MAGIC);
        out[8..16].copy_from_slice(&self.buffer_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.ctrl_offset.to_le_bytes());
        out[24..32].copy_from_slice(&self.epoch.to_le_bytes());
        out[32..40].copy_from_slice(&self.aba_gen.to_le_bytes());
        out[40..48].copy_from_slice(&self.generation.to_le_bytes());
        out[48..52].copy_from_slice(&self.byte_len.to_le_bytes());
        out[52..56].copy_from_slice(&self.crc32.to_le_bytes());
        out[56..58].copy_from_slice(&self.flags.to_le_bytes());
        out[58..60].copy_from_slice(&self.reserved.to_le_bytes());
        let crc = crc32_ieee(&out[..60]).to_le_bytes();
        out[60..64].copy_from_slice(&crc);
        out
    }

    pub fn from_bytes(raw: &[u8; VLS2_ENVELOPE_BYTES]) -> Result<Self, LeaseFrameError> {
        let magic: [u8; 8] = raw[0..8].try_into().unwrap();
        if magic != VLS2_ENVELOPE_MAGIC { return Err(LeaseFrameError::InvalidEnvelopeMagic { found: magic }); }
        let (expected, actual) = (read_u32_le(raw, 60), crc32_ieee(&raw[..60]));
        if expected != actual { return Err(LeaseFrameError::EnvelopeCrcMismatch { expected, actual }); }
        let reserved = read_u16_le(raw, 58);
        if reserved != 0 { return Err(LeaseFrameError::EnvelopeReservedNonZero); }
        Ok(Self {
            buffer_id: read_u64_le(raw, 8), ctrl_offset: read_u64_le(raw, 16),
            epoch: read_u64_le(raw, 24), aba_gen: read_u64_le(raw, 32),
            generation: read_u64_le(raw, 40), byte_len: read_u32_le(raw, 48),
            crc32: read_u32_le(raw, 52), flags: read_u16_le(raw, 56), reserved,
        })
    }

    fn encode_ring_inline(&self) -> Result<[u8; VURO_FRAME_INLINE_CAP], LeaseFrameError> {
        let slot_id = u16::try_from(self.buffer_id).map_err(|_| LeaseFrameError::InvalidChannelConfig("buffer_id exceeds u16"))?;
        let mut meta = [0u8; VURO_FRAME_INLINE_CAP];
        meta[0..8].copy_from_slice(&self.generation.to_le_bytes());
        meta[8..12].copy_from_slice(&self.byte_len.to_le_bytes());
        meta[12..16].copy_from_slice(&self.crc32.to_le_bytes());
        meta[16..18].copy_from_slice(&slot_id.to_le_bytes());
        meta[18..20].copy_from_slice(&(self.aba_gen as u16).to_le_bytes());
        meta[20..24].copy_from_slice(&((self.epoch >> 32) as u32).to_le_bytes());
        Ok(meta)
    }
}

/// Owned, verified copy-out snapshot extracted from a `"VLS2"` shared-memory lease buffer.
#[derive(Debug, Clone)]
pub struct VerifiedSceneFrame {
    pub envelope: Vls2SceneEnvelope,
    pub header: SceneHeader,
    payload: Vec<u8>,
}

impl VerifiedSceneFrame {
    #[inline] pub fn payload(&self) -> &[u8] { &self.payload }
    pub fn view(&self) -> Result<SoaSceneView<'_>, SoaCodecError> { decode_scene(&self.payload) }
    pub fn to_owned_scene(&self) -> Result<SoaScene, SoaCodecError> { self.view()?.to_owned_scene() }
}

/// Safe wrapper binding an `ExternalBufferLeaseV2` slot in `ShmRegion` to `VUROSOA1` frames.
pub struct SceneLeaseSlot<'a> {
    buffer_id: u64,
    ctrl_offset: usize,
    lease: ExternalBufferLeaseV2<'a>,
}

impl<'a> SceneLeaseSlot<'a> {
    pub fn init_resizable(
        shm: &'a ShmRegion, buffer_id: u64, ctrl_offset: usize, data_offset: usize, max_bytes: usize, caps: u32,
    ) -> Result<Self, LeaseFrameError> {
        let lease = ExternalBufferLeaseV2::init_resizable(shm, ctrl_offset, data_offset, 0, max_bytes as u64, caps)?;
        Ok(Self { buffer_id, ctrl_offset, lease })
    }

    pub fn attach(shm: &'a ShmRegion, buffer_id: u64, ctrl_offset: usize, caller_caps: u32) -> Result<Self, LeaseFrameError> {
        Ok(Self { buffer_id, ctrl_offset, lease: ExternalBufferLeaseV2::attach(shm, ctrl_offset, caller_caps)? })
    }

    #[inline] pub const fn buffer_id(&self) -> u64 { self.buffer_id }
    #[inline] pub const fn ctrl_offset(&self) -> usize { self.ctrl_offset }
    #[inline] pub const fn control_magic(&self) -> u32 { self.lease.control_block().magic }
    #[inline] pub fn state(&self) -> u32 { self.lease.state() }
    #[inline] pub fn epoch(&self) -> u64 { self.lease.epoch() }
    #[inline] pub fn aba_gen(&self) -> u64 { self.lease.aba_gen() }
    #[inline] pub fn byte_len(&self) -> usize { self.lease.byte_len() }
    #[inline] pub fn max_byte_len(&self) -> usize { self.lease.max_byte_len() }
    pub fn detach(&self) -> Result<(), LeaseFrameError> { Ok(self.lease.detach()?) }
    pub fn resize(&self, new_len: usize) -> Result<(), LeaseFrameError> { Ok(self.lease.resize(new_len)?) }
    pub fn freeze_immutable(&self) -> Result<(), LeaseFrameError> { Ok(self.lease.freeze_immutable()?) }
    pub fn acquire_read_guard(&self) -> Result<ReadLeaseGuardV2<'_>, LeaseV2Error> { self.lease.acquire_read() }

    /// Validate `payload`, bump `"VLS2"` epoch via `resize`, copy under an exclusive write lease.
    pub fn publish(&self, payload: &[u8]) -> Result<Vls2SceneEnvelope, LeaseFrameError> {
        let view = decode_scene(payload)?;
        if payload.len() > self.lease.max_byte_len() {
            return Err(LeaseFrameError::PayloadExceedsCapacity { len: payload.len(), max: self.lease.max_byte_len() });
        }
        let byte_len = u32::try_from(payload.len())
            .map_err(|_| LeaseFrameError::PayloadExceedsCapacity { len: payload.len(), max: u32::MAX as usize })?;
        self.lease.resize(payload.len())?;
        let mut guard = self.lease.acquire_write()?;
        let dst = guard.as_mut_slice()?;
        if dst.len() != payload.len() {
            return Err(LeaseFrameError::LengthMismatch { lease_len: dst.len(), expected_len: payload.len() });
        }
        dst.copy_from_slice(payload);
        let (epoch, aba_gen) = (guard.epoch(), guard.aba_gen());
        drop(guard);
        Ok(Vls2SceneEnvelope {
            buffer_id: self.buffer_id, ctrl_offset: self.ctrl_offset as u64, epoch, aba_gen,
            generation: view.generation(), byte_len, crc32: crc32_ieee(payload), flags: view.header().flags, reserved: 0,
        })
    }

    /// Mutate resident bytes under a write lease without advancing epoch (same-epoch tamper test hook).
    pub fn overwrite_in_place(&self, offset: usize, bytes: &[u8]) -> Result<(), LeaseFrameError> {
        let mut guard = self.lease.acquire_write()?;
        let dst = guard.as_mut_slice()?;
        let end = offset.checked_add(bytes.len()).ok_or(LeaseV2Error::OutOfBounds)?;
        if end > dst.len() { return Err(LeaseFrameError::Lease(LeaseV2Error::OutOfBounds)); }
        dst[offset..end].copy_from_slice(bytes);
        Ok(())
    }

    fn verify_fenced_guard(&self, env: &Vls2SceneEnvelope) -> Result<ReadLeaseGuardV2<'_>, LeaseFrameError> {
        if env.buffer_id != self.buffer_id {
            return Err(LeaseFrameError::BufferIdMismatch { expected: self.buffer_id, actual: env.buffer_id });
        }
        if env.ctrl_offset != self.ctrl_offset as u64 {
            return Err(LeaseFrameError::ControlOffsetMismatch { expected: self.ctrl_offset as u64, actual: env.ctrl_offset });
        }
        let magic = self.lease.control_block().magic;
        if magic != VURO_LEASE_V2_MAGIC { return Err(LeaseFrameError::BadLeaseMagic { found: magic }); }
        if self.lease.control_block().state.load(Ordering::Acquire) == VURO_BUF_V2_DETACHED {
            return Err(LeaseFrameError::Lease(LeaseV2Error::Detached));
        }
        let guard = self.lease.acquire_read()?;
        self.check_epoch_aba(env, guard.epoch(), guard.aba_gen())?;
        Ok(guard)
    }

    fn check_epoch_aba(&self, env: &Vls2SceneEnvelope, cur_epoch: u64, cur_aba: u64) -> Result<(), LeaseFrameError> {
        if cur_aba != env.aba_gen { return Err(LeaseFrameError::StaleAbaGeneration { expected: cur_aba, actual: env.aba_gen }); }
        if cur_epoch != env.epoch { return Err(LeaseFrameError::StaleEpoch { expected: cur_epoch, actual: env.epoch }); }
        Ok(())
    }

    fn decode_verified<'b>(env: &Vls2SceneEnvelope, bytes: &'b [u8], opts: DecodeOptions) -> Result<SoaSceneView<'b>, LeaseFrameError> {
        let actual_crc = crc32_ieee(bytes);
        if actual_crc != env.crc32 { return Err(LeaseFrameError::CrcMismatch { expected: env.crc32, actual: actual_crc }); }
        let view = decode_scene_with_options(bytes, opts)?;
        if view.generation() != env.generation {
            return Err(LeaseFrameError::GenerationMismatch { envelope: env.generation, payload: view.generation() });
        }
        Ok(view)
    }

    /// Copy-out safe verification: double-fences `"VLS2"` state/epoch/ABA around cloning to an owned buffer.
    pub fn read_copy_out(&self, env: &Vls2SceneEnvelope, opts: DecodeOptions) -> Result<VerifiedSceneFrame, LeaseFrameError> {
        let expected_len = env.byte_len as usize;
        let guard = self.verify_fenced_guard(env)?;
        let slice = guard.as_slice()?;
        if expected_len < HEADER_LEN || slice.len() != expected_len {
            return Err(LeaseFrameError::LengthMismatch { lease_len: slice.len(), expected_len });
        }
        let copied = slice.to_vec();
        if self.lease.state() == VURO_BUF_V2_DETACHED { return Err(LeaseFrameError::Lease(LeaseV2Error::Detached)); }
        self.check_epoch_aba(env, self.lease.epoch(), self.lease.aba_gen())?;
        drop(guard);
        let header = *Self::decode_verified(env, &copied, opts)?.header();
        Ok(VerifiedSceneFrame { envelope: *env, header, payload: copied })
    }

    /// Borrow a validated zero-copy `SoaSceneView` while the `"VLS2"` buffer stays reader-pinned.
    pub fn with_pinned_view<R, F: FnOnce(&SoaSceneView<'_>) -> R>(
        &self, env: &Vls2SceneEnvelope, opts: DecodeOptions, f: F,
    ) -> Result<R, LeaseFrameError> {
        let expected_len = env.byte_len as usize;
        let guard = self.verify_fenced_guard(env)?;
        let slice = guard.as_slice()?;
        if expected_len < HEADER_LEN || slice.len() != expected_len {
            return Err(LeaseFrameError::LengthMismatch { lease_len: slice.len(), expected_len });
        }
        let view = Self::decode_verified(env, slice, opts)?;
        Ok(f(&view))
    }
}

/// Self-contained `MAP_SHARED` channel combining a `"VURORING"` SPSC ring with `1..=16` `"VLS2"` slots.
pub struct SceneLeaseChannel {
    shm: ShmRegion,
    slot_ctrl_offsets: Vec<usize>,
    slot_max_bytes: usize,
}

impl SceneLeaseChannel {
    pub fn new(ring_capacity: u32, slot_count: usize, slot_max_bytes: usize) -> Result<Self, LeaseFrameError> {
        if slot_count == 0 || slot_count > MAX_CHANNEL_SLOTS {
            return Err(LeaseFrameError::InvalidChannelConfig("slot_count must be in 1..=16"));
        }
        let aligned_slot = align_up_64(slot_max_bytes.max(HEADER_LEN))
            .ok_or(LeaseFrameError::InvalidChannelConfig("slot_max_bytes overflow"))?;
        let cfg = RingConfig {
            mode: RingMode::Spsc, ring_capacity, slab_slot_count: 1,
            slab_slot_size: CACHE_LINE_BYTES as u32, enable_crc32: true, capabilities: VURO_CAP_RING_DEFAULT,
        };
        let layout = compute_ring_layout(cfg.ring_capacity, cfg.slab_slot_count, cfg.slab_slot_size)?;
        let mut cursor = align_up_64(layout.total_bytes).ok_or(LeaseFrameError::InvalidChannelConfig("ring overflow"))?;
        let (mut ctrls, mut datas) = (Vec::with_capacity(slot_count), Vec::with_capacity(slot_count));
        for _ in 0..slot_count {
            ctrls.push(cursor);
            cursor = cursor.checked_add(size_of::<VuroBufferLeaseV2>()).ok_or(LeaseFrameError::InvalidChannelConfig("shm overflow"))?;
            datas.push(cursor);
            cursor = cursor.checked_add(aligned_slot).ok_or(LeaseFrameError::InvalidChannelConfig("shm overflow"))?;
        }
        let shm = ShmRegion::new_anonymous(cursor)?;
        let _ = ShmRing::init_in_shm(&shm, 0, cfg)?;
        for i in 0..slot_count {
            let _ = SceneLeaseSlot::init_resizable(&shm, i as u64, ctrls[i], datas[i], aligned_slot, VURO_CAP_BUF_ALL)?;
        }
        Ok(Self { shm, slot_ctrl_offsets: ctrls, slot_max_bytes: aligned_slot })
    }

    #[inline] pub fn slot_count(&self) -> usize { self.slot_ctrl_offsets.len() }
    #[inline] pub const fn slot_max_bytes(&self) -> usize { self.slot_max_bytes }
    #[inline] pub const fn expected_ring_magic() -> u64 { VURO_SHM_RING_MAGIC }

    fn attach_slot(&self, slot_idx: usize, caps: u32) -> Result<SceneLeaseSlot<'_>, LeaseFrameError> {
        let &ctrl = self.slot_ctrl_offsets.get(slot_idx)
            .ok_or(LeaseFrameError::InvalidSlotIndex { index: slot_idx, count: self.slot_ctrl_offsets.len() })?;
        SceneLeaseSlot::attach(&self.shm, slot_idx as u64, ctrl, caps)
    }

    pub fn slot_writer(&self, slot_idx: usize) -> Result<SceneLeaseSlot<'_>, LeaseFrameError> { self.attach_slot(slot_idx, VURO_CAP_BUF_ALL) }
    pub fn slot_reader(&self, slot_idx: usize) -> Result<SceneLeaseSlot<'_>, LeaseFrameError> { self.attach_slot(slot_idx, VURO_CAP_BUF_READ) }

    pub fn publish(&self, slot_idx: usize, payload: &[u8]) -> Result<Vls2SceneEnvelope, LeaseFrameError> {
        let env = self.slot_writer(slot_idx)?.publish(payload)?;
        let msg_type = if (env.flags & FLAG_DELTA_PATCH) != 0 { MSG_TYPE_SCENE_DELTA } else { MSG_TYPE_SCENE_SNAPSHOT };
        let ring = ShmRing::attach_in_shm(&self.shm, 0, VURO_CAP_RING_DEFAULT)?;
        ring.try_send_lease_ref(msg_type, env.ctrl_offset, env.epoch as u32, &env.encode_ring_inline()?)?;
        Ok(env)
    }

    pub fn try_recv(&self, opts: DecodeOptions) -> Result<VerifiedSceneFrame, LeaseFrameError> {
        let ring = ShmRing::attach_in_shm(&self.shm, 0, VURO_CAP_RING_DEFAULT)?;
        let frame = ring.try_recv_zero_copy()?;
        let is_delta = match frame.msg_type() {
            MSG_TYPE_SCENE_SNAPSHOT => false,
            MSG_TYPE_SCENE_DELTA => true,
            msg_type => return Err(LeaseFrameError::UnexpectedMessageType { msg_type }),
        };
        let (ctrl_offset, epoch_lo) = frame.lease_reference().ok_or(LeaseFrameError::MissingLeaseReference)?;
        let meta = frame.as_bytes();
        if meta.len() != VURO_FRAME_INLINE_CAP { return Err(LeaseFrameError::InvalidRingMetadata { len: meta.len() }); }
        let (generation, byte_len, crc32) = (read_u64_le(meta, 0), read_u32_le(meta, 8), read_u32_le(meta, 12));
        let (slot_idx, aba_lo, epoch_hi) = (read_u16_le(meta, 16) as usize, read_u16_le(meta, 18), read_u32_le(meta, 20));
        drop(frame);
        let slot = self.slot_reader(slot_idx)?;
        let cur_aba = slot.aba_gen();
        if (cur_aba as u16) != aba_lo {
            return Err(LeaseFrameError::StaleAbaGeneration { expected: cur_aba, actual: aba_lo as u64 });
        }
        let env = Vls2SceneEnvelope {
            buffer_id: slot_idx as u64, ctrl_offset,
            epoch: ((epoch_hi as u64) << 32) | (epoch_lo as u64), aba_gen: cur_aba,
            generation, byte_len, crc32, flags: if is_delta { FLAG_DELTA_PATCH } else { 0 }, reserved: 0,
        };
        slot.read_copy_out(&env, opts)
    }
}
