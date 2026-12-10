//! `VuroHostABI v2` (`vuro-host-abi-v2`) — Apache-2.0 Zero-Copy Shared-Memory IPC & Host Boundary (`PLT-015`).

pub mod arena_slab;
pub mod c_abi;
pub mod crc32;
pub mod idl_bridge;
pub mod lease_v2;
pub mod ring;
pub mod shm;

use std::mem::{align_of, offset_of, size_of};
use std::sync::atomic::{AtomicU32, AtomicU64};

pub const VURO_HOST_ABI_V2_VERSION: u16 = 2;
pub const VURO_HOST_ABI_CACHE_LINE: usize = 64;
pub const VURO_FRAME_INLINE_CAP: usize = 24;
pub const VURO_SHM_RING_MAGIC: u64 = 0x5655_524F_5249_4E47; // "VURORING"
pub const VURO_LEASE_V2_MAGIC: u32 = 0x564C_5332; // "VLS2"

pub const VURO_RING_MODE_SPSC: u16 = 1;
pub const VURO_RING_MODE_MPSC: u16 = 2;
pub const VURO_RING_FLAG_CRC32: u32 = 1 << 0;
pub const VURO_RING_FLAG_ZERO_COPY_SLAB: u32 = 1 << 1;
pub const VURO_CHANNEL_OPEN: u64 = 0;
pub const VURO_CHANNEL_CLOSED: u64 = 1;

pub const VURO_FRAME_FLAG_INLINE: u32 = 1 << 0;
pub const VURO_FRAME_FLAG_SLAB_SLOT: u32 = 1 << 1;
pub const VURO_FRAME_FLAG_LEASE_REF: u32 = 1 << 2;
pub const VURO_FRAME_FLAG_CRC32: u32 = 1 << 3;
pub const VURO_FRAME_FLAG_IDL_CALL: u32 = 1 << 4;
pub const VURO_SLAB_SLOT_NONE: u32 = 0xFFFF_FFFF;

pub const VURO_SLAB_STATE_FREE: u32 = 0;
pub const VURO_SLAB_STATE_ALLOCATED: u32 = 1;
pub const VURO_SLAB_STATE_PUBLISHED: u32 = 2;

pub const VURO_CAP_RING_SEND: u32 = 1 << 0;
pub const VURO_CAP_RING_RECV: u32 = 1 << 1;
pub const VURO_CAP_SLAB_ALLOC: u32 = 1 << 2;
pub const VURO_CAP_BUF_READ: u32 = 1 << 3;
pub const VURO_CAP_BUF_WRITE: u32 = 1 << 4;
pub const VURO_CAP_BUF_DETACH: u32 = 1 << 5;
pub const VURO_CAP_BUF_RESIZE: u32 = 1 << 6;
pub const VURO_CAP_BUF_WASM_GROW: u32 = 1 << 7;
pub const VURO_CAP_BUF_SAB_ATOMIC: u32 = 1 << 8;
pub const VURO_CAP_BUF_FREEZE: u32 = 1 << 9;
pub const VURO_CAP_RING_DEFAULT: u32 = VURO_CAP_RING_SEND | VURO_CAP_RING_RECV | VURO_CAP_SLAB_ALLOC;
pub const VURO_CAP_BUF_ALL: u32 = VURO_CAP_BUF_READ | VURO_CAP_BUF_WRITE | VURO_CAP_BUF_DETACH
    | VURO_CAP_BUF_RESIZE | VURO_CAP_BUF_WASM_GROW | VURO_CAP_BUF_SAB_ATOMIC | VURO_CAP_BUF_FREEZE;
pub const VURO_CAP_ALL: u32 = 0x0000_03FF;

pub const VURO_BUF_V2_ATTACHED: u32 = 0;
pub const VURO_BUF_V2_PINNED: u32 = 1;
pub const VURO_BUF_V2_DETACHED: u32 = 2;
pub const VURO_BUF_V2_OUT_OF_BOUNDS: u32 = 3;
pub const VURO_BUF_V2_SHARED: u32 = 4;
pub const VURO_BUF_V2_IMMUTABLE: u32 = 5;

pub const VURO_LEASE_FLAG_RESIZABLE: u32 = 1 << 0;
pub const VURO_LEASE_FLAG_WASM_MEM: u32 = 1 << 1;
pub const VURO_LEASE_FLAG_SHARED_ARRAY: u32 = 1 << 2;
pub const VURO_LEASE_FLAG_ZERO_ON_GROW: u32 = 1 << 3;
pub const VURO_LEASE_READERS_MASK: u64 = 0x0000_0000_FFFF_FFFF;
pub const VURO_LEASE_WRITER_BIT: u64 = 1 << 32;
pub const VURO_LEASE_TRANSITION_BIT: u64 = 1 << 33;

#[repr(C, align(64))]
pub struct VuroShmRingHdr {
    pub magic: u64,
    pub abi_version: u16,
    pub mode: u16,
    pub capabilities: u32,
    pub init_flags: u32,
    pub ring_capacity: u32,
    pub slab_slot_size: u32,
    pub slab_slot_count: u32,
    pub desc_offset: u64,
    pub slab_ctrl_offset: u64,
    pub slab_data_offset: u64,
    pub total_shm_bytes: u64,

    pub head_seq: AtomicU64,
    pub cached_tail: AtomicU64,
    pub prod_epoch: AtomicU64,
    pub prod_enqueued: AtomicU64,
    pub prod_backpressure: AtomicU64,
    pub slab_alloc_cursor: AtomicU64,
    pub aba_epoch: AtomicU64,
    pub prod_reserved: u64,

    pub tail_seq: AtomicU64,
    pub cached_head: AtomicU64,
    pub cons_epoch: AtomicU64,
    pub cons_dequeued: AtomicU64,
    pub cons_crc_failures: AtomicU64,
    pub channel_state: AtomicU64,
    pub cons_slab_freed: AtomicU64,
    pub cons_reserved: u64,
}

#[repr(C, align(64))]
pub struct VuroFrameDesc {
    pub seq: AtomicU64,
    pub msg_type: u32,
    pub flags: u32,
    pub payload_len: u32,
    pub payload_crc32: u32,
    pub slab_slot_idx: u32,
    pub slab_gen: u32,
    pub lease_offset: u64,
    pub inline_data: [u8; VURO_FRAME_INLINE_CAP],
}

#[repr(C, align(64))]
pub struct VuroBufferLeaseV2 {
    pub magic: u32,
    pub state: AtomicU32,
    pub epoch: AtomicU64,
    pub aba_gen: AtomicU64,
    pub lease_counts: AtomicU64,
    pub byte_len: AtomicU64,
    pub max_byte_len: u64,
    pub data_offset: u64,
    pub capabilities: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VuroLeaseTokenV2 {
    pub epoch: u64,
    pub aba_gen: u64,
    pub is_write: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<VuroShmRingHdr>() == 192 && align_of::<VuroShmRingHdr>() == 64);
    assert!(offset_of!(VuroShmRingHdr, head_seq) == 64 && offset_of!(VuroShmRingHdr, tail_seq) == 128);
    assert!(size_of::<VuroFrameDesc>() == 64 && align_of::<VuroFrameDesc>() == 64);
    assert!(offset_of!(VuroFrameDesc, inline_data) == 40);
    assert!(size_of::<VuroBufferLeaseV2>() == 64 && align_of::<VuroBufferLeaseV2>() == 64);
    assert!(offset_of!(VuroBufferLeaseV2, epoch) == 8 && offset_of!(VuroBufferLeaseV2, aba_gen) == 16);
    assert!(offset_of!(VuroBufferLeaseV2, lease_counts) == 24 && offset_of!(VuroBufferLeaseV2, byte_len) == 32);
    assert!(size_of::<VuroLeaseTokenV2>() == 24);
};

pub use arena_slab::{SharedArenaSlab, SlabError, SlabTicket};
pub use crc32::{crc32_ieee, crc32_update, FrameStreamDigest};
pub use idl_bridge::{
    compute_method_opcode, decode_wire_zero_copy, encode_wire_into, encoded_wire_len, send_idl_call,
    HostInterfaceSpec, HostMethodSpec, HostParamSpec, IdlDialect, IdlError, IdlType, IdlWireVal,
};
pub use lease_v2::{
    check_bounds_shift, ExternalBufferLeaseV2, LeaseV2Error, ReadLeaseGuardV2, ValidatedViewV2, WriteLeaseGuardV2,
};
pub use ring::{compute_ring_layout, RingConfig, RingError, RingLayout, RingMode, ShmRing, ZeroCopyFrame};
pub use shm::{child_exit_now, fork_process, os_page_size, wait_for_child, ForkOutcome, ShmError, ShmRegion};
