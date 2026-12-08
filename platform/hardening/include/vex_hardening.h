/*
 * VEX Runtime Hardening Substrate C11 ABI Header (libvex_hardening.a)
 *
 * Exports opaque sandbox quotas, lock-free stack guards, external/Wasm/Shared
 * buffer leases, total UB-free numeric helpers, iterative RFC 8259 JSON
 * validation, 12-width TypedArray validation, and seeded SipHash-1-3 hashing.
 */

#ifndef VEX_HARDENING_H
#define VEX_HARDENING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Status & Error Codes
 * ========================================================================= */

#define VEX_HARDENING_OK               0
#define VEX_HARDENING_SOFT_LIMIT       1

#define VEX_ERR_NULL_PTR              (-1)
#define VEX_ERR_INVALID_ARG           (-2)
#define VEX_ERR_OVERFLOW              (-3)
#define VEX_ERR_DIV_BY_ZERO           (-4)
#define VEX_ERR_QUOTA_EXCEEDED        (-5)
#define VEX_ERR_INJECTED_OOM          (-6)
#define VEX_ERR_LEASE_BUSY            (-7)
#define VEX_ERR_DETACHED              (-8)
#define VEX_ERR_OUT_OF_BOUNDS         (-9)
#define VEX_ERR_UNALIGNED             (-10)
#define VEX_ERR_SHARED_REQUIRES_ATOMIC (-11)
#define VEX_ERR_IMMUTABLE             (-12)
#define VEX_ERR_WASM_PAGE_LIMIT       (-13)
#define VEX_ERR_JSON_INVALID          (-14)
#define VEX_ERR_JSON_MAX_DEPTH        (-15)
#define VEX_ERR_JSON_LONE_SURROGATE   (-16)
#define VEX_ERR_JSON_INVALID_UTF8     (-17)
#define VEX_ERR_JSON_TRAILING_BYTES   (-18)

/* Interrupt flags & effect levels for VexStackGuard */
#define VEX_INTERRUPT_TERMINATE  (1u << 0)
#define VEX_INTERRUPT_API        (1u << 1)
#define VEX_INTERRUPT_WATCHDOG   (1u << 2)

typedef enum VexInterruptLevel {
    VEX_EFFECT_TERMINATE_ONLY = 0,
    VEX_EFFECT_NO_HEAP_WRITES = 1,
    VEX_EFFECT_ANY            = 2
} VexInterruptLevel;

typedef enum VexPollAction {
    VEX_POLL_CONTINUE         = 0,
    VEX_POLL_STACK_OVERFLOW   = 1,
    VEX_POLL_TERMINATE        = 2,
    VEX_POLL_WATCHDOG_TIMEOUT = 3,
    VEX_POLL_API_INTERRUPT    = 4
} VexPollAction;

/* Buffer lease states & atomic orderings */
typedef enum VexBufferState {
    VEX_BUF_ATTACHED      = 0,
    VEX_BUF_PINNED        = 1,
    VEX_BUF_DETACHED      = 2,
    VEX_BUF_OUT_OF_BOUNDS = 3,
    VEX_BUF_SHARED        = 4,
    VEX_BUF_IMMUTABLE     = 5
} VexBufferState;

typedef enum VexAtomicOrder {
    VEX_ATOMIC_ACQUIRE = 0,
    VEX_ATOMIC_RELEASE = 1,
    VEX_ATOMIC_ACQ_REL = 2,
    VEX_ATOMIC_SEQ_CST = 3
} VexAtomicOrder;

/* 12-width TypedArray element kinds */
typedef enum VexTypedArrayKind {
    VEX_TA_U8         = 0,
    VEX_TA_U8_CLAMPED = 1,
    VEX_TA_I8         = 2,
    VEX_TA_U16        = 3,
    VEX_TA_I16        = 4,
    VEX_TA_U32        = 5,
    VEX_TA_I32        = 6,
    VEX_TA_F16        = 7,
    VEX_TA_F32        = 8,
    VEX_TA_F64        = 9,
    VEX_TA_I64        = 10,
    VEX_TA_U64        = 11
} VexTypedArrayKind;

/* Non-zero hash sentinel matching SeededHasher::K_ZERO_HASH */
#define VEX_K_ZERO_HASH 27ULL

/* =========================================================================
 * Opaque Handle Types
 * ========================================================================= */

typedef struct VexHardeningQuota VexHardeningQuota;
typedef struct VexStackGuard VexStackGuard;
typedef struct VexBufferLease VexBufferLease;

/* =========================================================================
 * Per-Sandbox Quota API
 * ========================================================================= */

VexHardeningQuota *vex_quota_create(size_t soft_limit, size_t hard_limit);
void vex_quota_destroy(VexHardeningQuota *q);
int32_t vex_quota_reserve(VexHardeningQuota *q, size_t bytes);
size_t vex_quota_release(VexHardeningQuota *q, size_t bytes);
size_t vex_quota_used_bytes(const VexHardeningQuota *q);
void vex_quota_arm_oom_countdown(VexHardeningQuota *q, uint64_t n);

/* =========================================================================
 * Lock-Free Stack Guard API
 * ========================================================================= */

VexStackGuard *vex_stack_guard_create(uintptr_t real_limit);
void vex_stack_guard_destroy(VexStackGuard *g);
void vex_stack_guard_request_interrupt(VexStackGuard *g, uint32_t flag);
void vex_stack_guard_clear_interrupt(VexStackGuard *g, uint32_t flag);
int32_t vex_stack_guard_poll(const VexStackGuard *g, uint8_t effect_level, uintptr_t stack_ptr);
uintptr_t vex_stack_guard_active_limit(const VexStackGuard *g);

/* =========================================================================
 * External / Wasm / Shared Buffer Lease API
 * ========================================================================= */

VexBufferLease *vex_buffer_create_attached(size_t len);
VexBufferLease *vex_buffer_create_resizable(size_t initial_len, size_t max_len);
VexBufferLease *vex_buffer_create_wasm(uint32_t initial_pages, uint32_t max_pages);
VexBufferLease *vex_buffer_create_shared(size_t len);
void vex_buffer_destroy(VexBufferLease *b);
int32_t vex_buffer_acquire_lease(VexBufferLease *b, uint64_t *out_epoch);
int32_t vex_buffer_release_lease(VexBufferLease *b, uint64_t epoch);
int32_t vex_buffer_detach(VexBufferLease *b);
int32_t vex_buffer_resize(VexBufferLease *b, size_t new_len);
int32_t vex_buffer_wasm_grow(VexBufferLease *b, uint32_t delta_pages, uint32_t *out_old_pages);
uint64_t vex_buffer_epoch(const VexBufferLease *b);
size_t vex_buffer_byte_len(const VexBufferLease *b);
uint8_t vex_buffer_state(const VexBufferLease *b);
int32_t vex_buffer_atomic_load_u8(const VexBufferLease *b, size_t offset, uint8_t order, uint8_t *out_val);
int32_t vex_buffer_atomic_store_u8(const VexBufferLease *b, size_t offset, uint8_t val, uint8_t order);

/* =========================================================================
 * Total Numerics, Strict JSON, TypedArray Validation & Seeded Hash API
 * ========================================================================= */

int32_t vex_double_to_i32(double x);
uint32_t vex_double_to_u32(double x);
uint8_t vex_to_uint8_clamp(double x);
uint16_t vex_f64_to_f16(double x);
double vex_f16_to_f64(uint16_t bits);
int32_t vex_checked_div_i64(int64_t a, int64_t b, int64_t *out_quot);
int32_t vex_checked_rem_i64(int64_t a, int64_t b, int64_t *out_rem);

/* Passing max_depth == 0 selects DEFAULT_MAX_DEPTH (128). */
int32_t vex_json_validate_strict(const uint8_t *ptr, size_t len, size_t max_depth);

int32_t vex_validate_typed_array(
    uint8_t kind,
    uint64_t byte_offset,
    uint64_t length,
    uint64_t buf_len,
    uint64_t *out_byte_len
);

uint64_t vex_seeded_hash64(const uint8_t *ptr, size_t len, uint64_t k0, uint64_t k1);
uint64_t vex_process_hash64(const uint8_t *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* VEX_HARDENING_H */
