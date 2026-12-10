/*
 * VURO Runtime Hardening Substrate C11 ABI Header (libvuro_hardening.a)
 *
 * Exports opaque sandbox quotas, lock-free stack guards, external/Wasm/Shared
 * buffer leases, total UB-free numeric helpers, iterative RFC 8259 JSON
 * validation, 12-width TypedArray validation, and seeded SipHash-1-3 hashing.
 */

#ifndef VURO_HARDENING_H
#define VURO_HARDENING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Status & Error Codes
 * ========================================================================= */

#define VURO_HARDENING_OK               0
#define VURO_HARDENING_SOFT_LIMIT       1

#define VURO_ERR_NULL_PTR              (-1)
#define VURO_ERR_INVALID_ARG           (-2)
#define VURO_ERR_OVERFLOW              (-3)
#define VURO_ERR_DIV_BY_ZERO           (-4)
#define VURO_ERR_QUOTA_EXCEEDED        (-5)
#define VURO_ERR_INJECTED_OOM          (-6)
#define VURO_ERR_LEASE_BUSY            (-7)
#define VURO_ERR_DETACHED              (-8)
#define VURO_ERR_OUT_OF_BOUNDS         (-9)
#define VURO_ERR_UNALIGNED             (-10)
#define VURO_ERR_SHARED_REQUIRES_ATOMIC (-11)
#define VURO_ERR_IMMUTABLE             (-12)
#define VURO_ERR_WASM_PAGE_LIMIT       (-13)
#define VURO_ERR_JSON_INVALID          (-14)
#define VURO_ERR_JSON_MAX_DEPTH        (-15)
#define VURO_ERR_JSON_LONE_SURROGATE   (-16)
#define VURO_ERR_JSON_INVALID_UTF8     (-17)
#define VURO_ERR_JSON_TRAILING_BYTES   (-18)

/* Interrupt flags & effect levels for VuroStackGuard */
#define VURO_INTERRUPT_TERMINATE  (1u << 0)
#define VURO_INTERRUPT_API        (1u << 1)
#define VURO_INTERRUPT_WATCHDOG   (1u << 2)

typedef enum VuroInterruptLevel {
    VURO_EFFECT_TERMINATE_ONLY = 0,
    VURO_EFFECT_NO_HEAP_WRITES = 1,
    VURO_EFFECT_ANY            = 2
} VuroInterruptLevel;

typedef enum VuroPollAction {
    VURO_POLL_CONTINUE         = 0,
    VURO_POLL_STACK_OVERFLOW   = 1,
    VURO_POLL_TERMINATE        = 2,
    VURO_POLL_WATCHDOG_TIMEOUT = 3,
    VURO_POLL_API_INTERRUPT    = 4
} VuroPollAction;

/* Buffer lease states & atomic orderings */
typedef enum VuroBufferState {
    VURO_BUF_ATTACHED      = 0,
    VURO_BUF_PINNED        = 1,
    VURO_BUF_DETACHED      = 2,
    VURO_BUF_OUT_OF_BOUNDS = 3,
    VURO_BUF_SHARED        = 4,
    VURO_BUF_IMMUTABLE     = 5
} VuroBufferState;

typedef enum VuroAtomicOrder {
    VURO_ATOMIC_ACQUIRE = 0,
    VURO_ATOMIC_RELEASE = 1,
    VURO_ATOMIC_ACQ_REL = 2,
    VURO_ATOMIC_SEQ_CST = 3
} VuroAtomicOrder;

/* 12-width TypedArray element kinds */
typedef enum VuroTypedArrayKind {
    VURO_TA_U8         = 0,
    VURO_TA_U8_CLAMPED = 1,
    VURO_TA_I8         = 2,
    VURO_TA_U16        = 3,
    VURO_TA_I16        = 4,
    VURO_TA_U32        = 5,
    VURO_TA_I32        = 6,
    VURO_TA_F16        = 7,
    VURO_TA_F32        = 8,
    VURO_TA_F64        = 9,
    VURO_TA_I64        = 10,
    VURO_TA_U64        = 11
} VuroTypedArrayKind;

/* Non-zero hash sentinel matching SeededHasher::K_ZERO_HASH */
#define VURO_K_ZERO_HASH 27ULL

/* =========================================================================
 * Opaque Handle Types
 * ========================================================================= */

typedef struct VuroHardeningQuota VuroHardeningQuota;
typedef struct VuroStackGuard VuroStackGuard;
typedef struct VuroBufferLease VuroBufferLease;

/* =========================================================================
 * Per-Sandbox Quota API
 * ========================================================================= */

VuroHardeningQuota *vuro_quota_create(size_t soft_limit, size_t hard_limit);
void vuro_quota_destroy(VuroHardeningQuota *q);
int32_t vuro_quota_reserve(VuroHardeningQuota *q, size_t bytes);
size_t vuro_quota_release(VuroHardeningQuota *q, size_t bytes);
size_t vuro_quota_used_bytes(const VuroHardeningQuota *q);
void vuro_quota_arm_oom_countdown(VuroHardeningQuota *q, uint64_t n);

/* =========================================================================
 * Lock-Free Stack Guard API
 * ========================================================================= */

VuroStackGuard *vuro_stack_guard_create(uintptr_t real_limit);
void vuro_stack_guard_destroy(VuroStackGuard *g);
void vuro_stack_guard_request_interrupt(VuroStackGuard *g, uint32_t flag);
void vuro_stack_guard_clear_interrupt(VuroStackGuard *g, uint32_t flag);
int32_t vuro_stack_guard_poll(const VuroStackGuard *g, uint8_t effect_level, uintptr_t stack_ptr);
uintptr_t vuro_stack_guard_active_limit(const VuroStackGuard *g);

/* =========================================================================
 * External / Wasm / Shared Buffer Lease API
 * ========================================================================= */

VuroBufferLease *vuro_buffer_create_attached(size_t len);
VuroBufferLease *vuro_buffer_create_resizable(size_t initial_len, size_t max_len);
VuroBufferLease *vuro_buffer_create_wasm(uint32_t initial_pages, uint32_t max_pages);
VuroBufferLease *vuro_buffer_create_shared(size_t len);
void vuro_buffer_destroy(VuroBufferLease *b);
int32_t vuro_buffer_acquire_lease(VuroBufferLease *b, uint64_t *out_epoch);
int32_t vuro_buffer_release_lease(VuroBufferLease *b, uint64_t epoch);
int32_t vuro_buffer_detach(VuroBufferLease *b);
int32_t vuro_buffer_resize(VuroBufferLease *b, size_t new_len);
int32_t vuro_buffer_wasm_grow(VuroBufferLease *b, uint32_t delta_pages, uint32_t *out_old_pages);
uint64_t vuro_buffer_epoch(const VuroBufferLease *b);
size_t vuro_buffer_byte_len(const VuroBufferLease *b);
uint8_t vuro_buffer_state(const VuroBufferLease *b);
int32_t vuro_buffer_atomic_load_u8(const VuroBufferLease *b, size_t offset, uint8_t order, uint8_t *out_val);
int32_t vuro_buffer_atomic_store_u8(const VuroBufferLease *b, size_t offset, uint8_t val, uint8_t order);

/* =========================================================================
 * Total Numerics, Strict JSON, TypedArray Validation & Seeded Hash API
 * ========================================================================= */

int32_t vuro_double_to_i32(double x);
uint32_t vuro_double_to_u32(double x);
uint8_t vuro_to_uint8_clamp(double x);
uint16_t vuro_f64_to_f16(double x);
double vuro_f16_to_f64(uint16_t bits);
int32_t vuro_checked_div_i64(int64_t a, int64_t b, int64_t *out_quot);
int32_t vuro_checked_rem_i64(int64_t a, int64_t b, int64_t *out_rem);

/* Passing max_depth == 0 selects DEFAULT_MAX_DEPTH (128). */
int32_t vuro_json_validate_strict(const uint8_t *ptr, size_t len, size_t max_depth);

int32_t vuro_validate_typed_array(
    uint8_t kind,
    uint64_t byte_offset,
    uint64_t length,
    uint64_t buf_len,
    uint64_t *out_byte_len
);

uint64_t vuro_seeded_hash64(const uint8_t *ptr, size_t len, uint64_t k0, uint64_t k1);
uint64_t vuro_process_hash64(const uint8_t *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* VURO_HARDENING_H */
