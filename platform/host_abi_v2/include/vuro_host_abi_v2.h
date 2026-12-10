/*
 * Apache-2.0 — VuroHostABI v2 Shared-Memory Ring IPC & Cross-Process ExternalBufferLease
 * ISO C11 Zero-Copy Host Boundary Header (libvuro_host_abi_v2.a)
 */
#ifndef VURO_HOST_ABI_V2_H
#define VURO_HOST_ABI_V2_H

#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if !defined(__cplusplus) && !defined(__STDC_NO_ATOMICS__)
#include <stdatomic.h>
typedef _Atomic(uint32_t) vuro_atomic_u32_t;
typedef _Atomic(uint64_t) vuro_atomic_u64_t;
#else
typedef volatile uint32_t vuro_atomic_u32_t;
typedef volatile uint64_t vuro_atomic_u64_t;
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define VURO_HOST_ABI_V2_VERSION        2u
#define VURO_HOST_ABI_CACHE_LINE        64u
#define VURO_FRAME_INLINE_CAP           24u
#define VURO_SHM_RING_MAGIC             0x5655524F52494E47ULL /* "VURORING" */
#define VURO_LEASE_V2_MAGIC             0x564C5332u           /* "VLS2"     */

#define VURO_RING_MODE_SPSC             1u
#define VURO_RING_MODE_MPSC             2u
#define VURO_RING_FLAG_CRC32            (1u << 0)
#define VURO_RING_FLAG_ZERO_COPY_SLAB   (1u << 1)
#define VURO_CHANNEL_OPEN               0ULL
#define VURO_CHANNEL_CLOSED             1ULL

#define VURO_FRAME_FLAG_INLINE          (1u << 0)
#define VURO_FRAME_FLAG_SLAB_SLOT       (1u << 1)
#define VURO_FRAME_FLAG_LEASE_REF       (1u << 2)
#define VURO_FRAME_FLAG_CRC32           (1u << 3)
#define VURO_FRAME_FLAG_IDL_CALL        (1u << 4)
#define VURO_SLAB_SLOT_NONE             0xFFFFFFFFu

#define VURO_SLAB_STATE_FREE            0u
#define VURO_SLAB_STATE_ALLOCATED       1u
#define VURO_SLAB_STATE_PUBLISHED       2u

/* Least-privilege cross-process capability bitmasks */
#define VURO_CAP_RING_SEND              (1u << 0)
#define VURO_CAP_RING_RECV              (1u << 1)
#define VURO_CAP_SLAB_ALLOC             (1u << 2)
#define VURO_CAP_BUF_READ               (1u << 3)
#define VURO_CAP_BUF_WRITE              (1u << 4)
#define VURO_CAP_BUF_DETACH             (1u << 5)
#define VURO_CAP_BUF_RESIZE             (1u << 6)
#define VURO_CAP_BUF_WASM_GROW          (1u << 7)
#define VURO_CAP_BUF_SAB_ATOMIC         (1u << 8)
#define VURO_CAP_BUF_FREEZE             (1u << 9)
#define VURO_CAP_RING_DEFAULT           (VURO_CAP_RING_SEND | VURO_CAP_RING_RECV | VURO_CAP_SLAB_ALLOC)
#define VURO_CAP_BUF_ALL                (VURO_CAP_BUF_READ | VURO_CAP_BUF_WRITE | VURO_CAP_BUF_DETACH | \
                                        VURO_CAP_BUF_RESIZE | VURO_CAP_BUF_WASM_GROW | \
                                        VURO_CAP_BUF_SAB_ATOMIC | VURO_CAP_BUF_FREEZE)
#define VURO_CAP_ALL                    0x000003FFu

/* Cross-process ExternalBufferLeaseV2 states, flags & packed counter bits */
#define VURO_BUF_V2_ATTACHED            0u
#define VURO_BUF_V2_PINNED              1u
#define VURO_BUF_V2_DETACHED            2u
#define VURO_BUF_V2_OUT_OF_BOUNDS       3u
#define VURO_BUF_V2_SHARED              4u
#define VURO_BUF_V2_IMMUTABLE           5u

#define VURO_LEASE_FLAG_RESIZABLE       (1u << 0)
#define VURO_LEASE_FLAG_WASM_MEM        (1u << 1)
#define VURO_LEASE_FLAG_SHARED_ARRAY    (1u << 2)
#define VURO_LEASE_FLAG_ZERO_ON_GROW    (1u << 3)

#define VURO_LEASE_READERS_MASK         0x00000000FFFFFFFFULL
#define VURO_LEASE_WRITER_BIT           (1ULL << 32)
#define VURO_LEASE_TRANSITION_BIT       (1ULL << 33)

/* Status & error codes */
#define VURO_ABI_V2_OK                      0
#define VURO_ABI_V2_ERR_NULL_PTR           (-1)
#define VURO_ABI_V2_ERR_INVALID_ARG        (-2)
#define VURO_ABI_V2_ERR_OS_MMAP            (-3)
#define VURO_ABI_V2_ERR_BAD_MAGIC          (-4)
#define VURO_ABI_V2_ERR_CAP_DENIED         (-5)
#define VURO_ABI_V2_ERR_RING_FULL          (-6)
#define VURO_ABI_V2_ERR_RING_EMPTY         (-7)
#define VURO_ABI_V2_ERR_RING_CLOSED        (-8)
#define VURO_ABI_V2_ERR_SLAB_EXHAUSTED     (-9)
#define VURO_ABI_V2_ERR_STALE_ABA_GEN      (-10)
#define VURO_ABI_V2_ERR_CRC_MISMATCH       (-11)
#define VURO_ABI_V2_ERR_PAYLOAD_TOO_BIG    (-12)
#define VURO_ABI_V2_ERR_LEASE_BUSY         (-13)
#define VURO_ABI_V2_ERR_DETACHED           (-14)
#define VURO_ABI_V2_ERR_OUT_OF_BOUNDS      (-15)
#define VURO_ABI_V2_ERR_STALE_EPOCH        (-16)
#define VURO_ABI_V2_ERR_IMMUTABLE          (-17)
#define VURO_ABI_V2_ERR_NOT_RESIZABLE      (-18)
#define VURO_ABI_V2_ERR_WASM_PAGE_LIMIT    (-19)
#define VURO_ABI_V2_ERR_SAB_MUT_PROHIBITED (-20)
#define VURO_ABI_V2_ERR_SAB_REQUIRES_ATOMIC (-21)
#define VURO_ABI_V2_ERR_UNALIGNED          (-22)

/* 192-byte (3 x 64B cache lines) shared-memory ring header */
typedef struct vuro_shm_ring_hdr {
    alignas(64) uint64_t magic;
    uint16_t abi_version;
    uint16_t mode;
    uint32_t capabilities;
    uint32_t init_flags;
    uint32_t ring_capacity;
    uint32_t slab_slot_size;
    uint32_t slab_slot_count;
    uint64_t desc_offset;
    uint64_t slab_ctrl_offset;
    uint64_t slab_data_offset;
    uint64_t total_shm_bytes;

    alignas(64) vuro_atomic_u64_t head_seq;
    vuro_atomic_u64_t cached_tail;
    vuro_atomic_u64_t prod_epoch;
    vuro_atomic_u64_t prod_enqueued;
    vuro_atomic_u64_t prod_backpressure;
    vuro_atomic_u64_t slab_alloc_cursor;
    vuro_atomic_u64_t aba_epoch;
    uint64_t prod_reserved;

    alignas(64) vuro_atomic_u64_t tail_seq;
    vuro_atomic_u64_t cached_head;
    vuro_atomic_u64_t cons_epoch;
    vuro_atomic_u64_t cons_dequeued;
    vuro_atomic_u64_t cons_crc_failures;
    vuro_atomic_u64_t channel_state;
    vuro_atomic_u64_t cons_slab_freed;
    uint64_t cons_reserved;
} vuro_shm_ring_hdr_t;

/* 64-byte (1 cache line) ring frame descriptor */
typedef struct vuro_frame_desc {
    alignas(64) vuro_atomic_u64_t seq;
    uint32_t msg_type;
    uint32_t flags;
    uint32_t payload_len;
    uint32_t payload_crc32;
    uint32_t slab_slot_idx;
    uint32_t slab_gen;
    uint64_t lease_offset;
    uint8_t inline_data[VURO_FRAME_INLINE_CAP];
} vuro_frame_desc_t;

/* 64-byte (1 cache line) cross-process ExternalBufferLeaseV2 control block */
typedef struct vuro_buffer_lease_v2 {
    alignas(64) uint32_t magic;
    vuro_atomic_u32_t state;
    vuro_atomic_u64_t epoch;
    vuro_atomic_u64_t aba_gen;
    vuro_atomic_u64_t lease_counts;
    vuro_atomic_u64_t byte_len;
    uint64_t max_byte_len;
    uint64_t data_offset;
    uint32_t capabilities;
    uint32_t flags;
} vuro_buffer_lease_v2_t;

typedef struct vuro_lease_token_v2 {
    uint64_t epoch;
    uint64_t aba_gen;
    uint32_t is_write;
    uint32_t reserved;
} vuro_lease_token_v2_t;

#if !defined(__cplusplus)
_Static_assert(sizeof(vuro_shm_ring_hdr_t) == 192, "vuro_shm_ring_hdr_t must be 192 bytes");
_Static_assert(_Alignof(vuro_shm_ring_hdr_t) == 64, "vuro_shm_ring_hdr_t must be 64-byte aligned");
_Static_assert(offsetof(vuro_shm_ring_hdr_t, head_seq) == 64, "producer line must sit at byte 64");
_Static_assert(offsetof(vuro_shm_ring_hdr_t, tail_seq) == 128, "consumer line must sit at byte 128");
_Static_assert(sizeof(vuro_frame_desc_t) == 64, "vuro_frame_desc_t must be 64 bytes");
_Static_assert(_Alignof(vuro_frame_desc_t) == 64, "vuro_frame_desc_t must be 64-byte aligned");
_Static_assert(offsetof(vuro_frame_desc_t, inline_data) == 40, "inline_data must sit at byte 40");
_Static_assert(sizeof(vuro_buffer_lease_v2_t) == 64, "vuro_buffer_lease_v2_t must be 64 bytes");
_Static_assert(_Alignof(vuro_buffer_lease_v2_t) == 64, "vuro_buffer_lease_v2_t must be 64-byte aligned");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, epoch) == 8, "epoch must sit at byte 8");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, aba_gen) == 16, "aba_gen must sit at byte 16");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, lease_counts) == 24, "lease_counts must sit at byte 24");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, byte_len) == 32, "byte_len must sit at byte 32");
_Static_assert(sizeof(vuro_lease_token_v2_t) == 24, "vuro_lease_token_v2_t must be 24 bytes");
#endif

typedef struct VuroShmHandle VuroShmHandle;

size_t vuro_abi_v2_sizeof_ring_hdr(void);
size_t vuro_abi_v2_sizeof_frame_desc(void);
size_t vuro_abi_v2_sizeof_lease_v2(void);
uint32_t vuro_abi_v2_crc32_ieee(const uint8_t *data, size_t len);
size_t vuro_abi_v2_ring_required_bytes(uint32_t ring_capacity, uint32_t slab_slot_count, uint32_t slab_slot_size);

VuroShmHandle *vuro_shm_create_anon(size_t byte_len);
VuroShmHandle *vuro_shm_open_file(const char *path, size_t byte_len, bool create_and_truncate, bool unlink_on_close);
void vuro_shm_destroy(VuroShmHandle *shm);
uint8_t *vuro_shm_base_ptr(const VuroShmHandle *shm);
size_t vuro_shm_byte_len(const VuroShmHandle *shm);

int32_t vuro_ring_init_in_shm(VuroShmHandle *shm, size_t ring_offset, uint16_t mode, uint32_t ring_capacity,
                             uint32_t slab_slot_count, uint32_t slab_slot_size, uint32_t init_flags, uint32_t capabilities);
int32_t vuro_ring_try_send(const VuroShmHandle *shm, size_t ring_offset, uint32_t caller_caps,
                          uint32_t msg_type, const uint8_t *payload, uint32_t payload_len);
int32_t vuro_ring_try_recv(const VuroShmHandle *shm, size_t ring_offset, uint32_t caller_caps,
                          uint32_t *out_msg_type, uint8_t *out_buf, uint32_t out_buf_cap, uint32_t *out_payload_len);

int32_t vuro_lease_v2_init_in_shm(VuroShmHandle *shm, size_t ctrl_offset, size_t data_offset,
                                 uint64_t initial_len, uint64_t max_len, uint32_t flags, uint32_t capabilities);
int32_t vuro_lease_v2_acquire_read(const VuroShmHandle *shm, size_t ctrl_offset, uint32_t caller_caps,
                                  const uint8_t **out_ptr, uint64_t *out_len, vuro_lease_token_v2_t *out_token);
int32_t vuro_lease_v2_acquire_write(const VuroShmHandle *shm, size_t ctrl_offset, uint32_t caller_caps,
                                   uint8_t **out_ptr, uint64_t *out_len, vuro_lease_token_v2_t *out_token);
int32_t vuro_lease_v2_release(const VuroShmHandle *shm, size_t ctrl_offset, vuro_lease_token_v2_t token);
int32_t vuro_lease_v2_resize(const VuroShmHandle *shm, size_t ctrl_offset, uint32_t caller_caps, uint64_t new_len);
int32_t vuro_lease_v2_wasm_grow(const VuroShmHandle *shm, size_t ctrl_offset, uint32_t caller_caps,
                               uint32_t delta_pages, uint32_t *out_old_pages);
int32_t vuro_lease_v2_detach(const VuroShmHandle *shm, size_t ctrl_offset, uint32_t caller_caps);
int32_t vuro_lease_v2_sab_atomic_load_u32(const VuroShmHandle *shm, size_t ctrl_offset, uint32_t caller_caps,
                                         uint64_t byte_offset, uint32_t *out_val);
int32_t vuro_lease_v2_sab_atomic_store_u32(const VuroShmHandle *shm, size_t ctrl_offset, uint32_t caller_caps,
                                          uint64_t byte_offset, uint32_t val);
int32_t vuro_lease_v2_sab_atomic_add_u32(const VuroShmHandle *shm, size_t ctrl_offset, uint32_t caller_caps,
                                        uint64_t byte_offset, uint32_t delta, uint32_t *out_old);

#ifdef __cplusplus
}
#endif
#endif /* VURO_HOST_ABI_V2_H */
