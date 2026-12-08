/*
 * SPDX-License-Identifier: Apache-2.0
 * VEX N-API v2 Async Worker & ExternalBufferLeaseV2 Zero-Copy TypedArray Bridge
 * Compiles cleanly under `cc -std=c11 -Wall -Wextra -Wpedantic -Werror` both standalone
 * and with `-DVEX_ENABLE_NAPI` against Node-API v8+ `<node_api.h>`.
 */
#ifndef VEX_NAPI_V2_ASYNC_H
#define VEX_NAPI_V2_ASYNC_H

#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define VEX_NAPI_INLINE static inline __attribute__((unused))
#else
#define VEX_NAPI_INLINE static inline
#endif

#if !defined(__cplusplus) && !defined(__STDC_NO_ATOMICS__)
#include <stdatomic.h>
#define VEX_NAPI_ATOMIC_LOAD(ptr) atomic_load_explicit((ptr), memory_order_acquire)
#define VEX_NAPI_ATOMIC_STORE(ptr, val) atomic_store_explicit((ptr), (val), memory_order_release)
#define VEX_NAPI_ATOMIC_FETCH_ADD(ptr, d) atomic_fetch_add_explicit((ptr), (d), memory_order_acq_rel)
#define VEX_NAPI_ATOMIC_CAS(ptr, exp_ptr, des) \
    atomic_compare_exchange_weak_explicit((ptr), (exp_ptr), (des), memory_order_acq_rel, memory_order_acquire)
#else
#error "vex_napi_v2_async.h requires ISO C11 <stdatomic.h>"
#endif

#ifndef VEX_HOST_ABI_V2_H
typedef _Atomic(uint32_t) vex_atomic_u32_t;
typedef _Atomic(uint64_t) vex_atomic_u64_t;

#define VEX_LEASE_V2_MAGIC             0x564C5332u
#define VEX_CAP_BUF_READ               (1u << 3)
#define VEX_CAP_BUF_WRITE              (1u << 4)
#define VEX_CAP_BUF_DETACH             (1u << 5)
#define VEX_CAP_BUF_RESIZE             (1u << 6)
#define VEX_CAP_BUF_ALL                0x000003F8u

#define VEX_BUF_V2_ATTACHED            0u
#define VEX_BUF_V2_PINNED              1u
#define VEX_BUF_V2_DETACHED            2u
#define VEX_BUF_V2_OUT_OF_BOUNDS       3u
#define VEX_BUF_V2_SHARED              4u
#define VEX_BUF_V2_IMMUTABLE           5u

#define VEX_LEASE_FLAG_SHARED_ARRAY    (1u << 2)
#define VEX_LEASE_READERS_MASK         0x00000000FFFFFFFFULL
#define VEX_LEASE_WRITER_BIT           (1ULL << 32)
#define VEX_LEASE_TRANSITION_BIT       (1ULL << 33)

typedef struct vex_buffer_lease_v2 {
    alignas(64) uint32_t magic;
    vex_atomic_u32_t state;
    vex_atomic_u64_t epoch;
    vex_atomic_u64_t aba_gen;
    vex_atomic_u64_t lease_counts;
    vex_atomic_u64_t byte_len;
    uint64_t max_byte_len;
    uint64_t data_offset;
    uint32_t capabilities;
    uint32_t flags;
} vex_buffer_lease_v2_t;

typedef struct vex_lease_token_v2 { uint64_t epoch; uint64_t aba_gen; uint32_t is_write; uint32_t reserved; } vex_lease_token_v2_t;

_Static_assert(sizeof(vex_buffer_lease_v2_t) == 64, "vex_buffer_lease_v2_t must be 64 bytes");
_Static_assert(_Alignof(vex_buffer_lease_v2_t) == 64, "vex_buffer_lease_v2_t must be 64-byte aligned");
_Static_assert(sizeof(vex_lease_token_v2_t) == 24, "vex_lease_token_v2_t must be 24 bytes");
#endif /* VEX_HOST_ABI_V2_H */

#define VEX_NAPI_V2_MAX_VIEWS          8u
#define VEX_NAPI_V2_OK                 0
#define VEX_NAPI_V2_ERR_NULL           (-1)
#define VEX_NAPI_V2_ERR_BAD_MAGIC      (-4)
#define VEX_NAPI_V2_ERR_CAP_DENIED     (-5)
#define VEX_NAPI_V2_ERR_LEASE_BUSY     (-13)
#define VEX_NAPI_V2_ERR_DETACHED       (-14)
#define VEX_NAPI_V2_ERR_OOB            (-15)
#define VEX_NAPI_V2_ERR_STALE_EPOCH    (-16)
#define VEX_NAPI_V2_ERR_IMMUTABLE      (-17)
#define VEX_NAPI_V2_ERR_SAB_MUT        (-20)
#define VEX_NAPI_V2_ERR_ALIAS          (-22)
#define VEX_NAPI_V2_ERR_NAPI_CALL      (-30)

#ifdef VEX_ENABLE_NAPI
#include <node_api.h>
#else
typedef enum { napi_ok = 0, napi_invalid_arg = 1, napi_generic_failure = 9 } napi_status;
typedef enum {
    napi_int8_array = 0, napi_uint8_array = 1, napi_uint8_clamped_array = 2,
    napi_int16_array = 3, napi_uint16_array = 4, napi_int32_array = 5, napi_uint32_array = 6,
    napi_float32_array = 7, napi_float64_array = 8, napi_bigint64_array = 9, napi_biguint64_array = 10
} napi_typedarray_type;

typedef struct vex_mock_napi_val {
    uint32_t tag; napi_typedarray_type ta_type; double num; void *data;
    size_t elem_len; size_t byte_offset; char msg[96];
} vex_mock_napi_val_t;

struct vex_mock_napi_env;
typedef struct vex_mock_napi_work {
    void (*execute)(struct vex_mock_napi_env *env, void *data);
    void (*complete)(struct vex_mock_napi_env *env, napi_status status, void *data);
    void *data; bool queued; bool deleted;
} vex_mock_napi_work_t;

typedef struct vex_mock_napi_deferred {
    vex_mock_napi_val_t promise_val; bool settled; bool resolved; double resolved_num; char rejected_msg[96];
} vex_mock_napi_deferred_t;

typedef struct vex_mock_napi_env {
    vex_mock_napi_val_t pool[32]; size_t pool_used; vex_mock_napi_work_t *pending_work[16]; size_t pending_count;
} *napi_env;

typedef vex_mock_napi_val_t *napi_value;
typedef vex_mock_napi_deferred_t *napi_deferred;
typedef vex_mock_napi_work_t *napi_async_work;
typedef void *napi_callback_info;
typedef void (*napi_async_execute_callback)(napi_env env, void *data);
typedef void (*napi_async_complete_callback)(napi_env env, napi_status status, void *data);
#define NAPI_AUTO_LENGTH ((size_t)-1)

VEX_NAPI_INLINE napi_value vex_mock_alloc_val(napi_env env, uint32_t tag) {
    if (env == NULL || env->pool_used >= 32u) { return NULL; }
    napi_value v = &env->pool[env->pool_used++]; memset(v, 0, sizeof(*v)); v->tag = tag; return v;
}
VEX_NAPI_INLINE napi_status napi_get_undefined(napi_env env, napi_value *res) {
    if (!env || !res) return napi_invalid_arg;
    *res = vex_mock_alloc_val(env, 0u); return *res ? napi_ok : napi_generic_failure;
}
VEX_NAPI_INLINE napi_status napi_create_double(napi_env env, double val, napi_value *res) {
    if (!env || !res) return napi_invalid_arg;
    napi_value v = vex_mock_alloc_val(env, 1u); if (!v) return napi_generic_failure;
    v->num = val; *res = v; return napi_ok;
}
VEX_NAPI_INLINE napi_status napi_create_string_utf8(napi_env env, const char *s, size_t len, napi_value *res) {
    if (!env || !s || !res) return napi_invalid_arg;
    napi_value v = vex_mock_alloc_val(env, 2u); if (!v) return napi_generic_failure;
    size_t n = (len == NAPI_AUTO_LENGTH) ? strlen(s) : len;
    if (n >= sizeof(v->msg)) n = sizeof(v->msg) - 1u;
    memcpy(v->msg, s, n); v->msg[n] = '\0'; *res = v; return napi_ok;
}
VEX_NAPI_INLINE napi_status napi_create_error(napi_env env, napi_value code, napi_value msg, napi_value *res) {
    (void)code; if (!env || !msg || !res) return napi_invalid_arg;
    napi_value v = vex_mock_alloc_val(env, 5u); if (!v) return napi_generic_failure;
    memcpy(v->msg, msg->msg, sizeof(v->msg)); *res = v; return napi_ok;
}
VEX_NAPI_INLINE napi_status napi_throw_error(napi_env env, const char *c, const char *m) { (void)env; (void)c; (void)m; return napi_ok; }
VEX_NAPI_INLINE napi_status napi_create_promise(napi_env env, napi_deferred *def, napi_value *prom) {
    if (!env || !def || !prom) return napi_invalid_arg;
    napi_deferred d = (napi_deferred)calloc(1u, sizeof(*d)); if (!d) return napi_generic_failure;
    d->promise_val.tag = 4u; *def = d; *prom = &d->promise_val; return napi_ok;
}
VEX_NAPI_INLINE napi_status napi_resolve_deferred(napi_env env, napi_deferred d, napi_value res) {
    (void)env; if (!d || !res) return napi_invalid_arg;
    d->settled = true; d->resolved = true; d->resolved_num = res->num; return napi_ok;
}
VEX_NAPI_INLINE napi_status napi_reject_deferred(napi_env env, napi_deferred d, napi_value rej) {
    (void)env; if (!d || !rej) return napi_invalid_arg;
    d->settled = true; d->resolved = false; memcpy(d->rejected_msg, rej->msg, sizeof(d->rejected_msg)); return napi_ok;
}
VEX_NAPI_INLINE napi_status napi_create_async_work(
    napi_env env, napi_value r, napi_value rn, napi_async_execute_callback ex,
    napi_async_complete_callback cb, void *data, napi_async_work *res
) {
    (void)env; (void)r; (void)rn; if (!ex || !cb || !res) return napi_invalid_arg;
    napi_async_work w = (napi_async_work)calloc(1u, sizeof(*w)); if (!w) return napi_generic_failure;
    w->execute = ex; w->complete = cb; w->data = data; *res = w; return napi_ok;
}
VEX_NAPI_INLINE napi_status napi_queue_async_work(napi_env env, napi_async_work w) {
    if (!env || !w || env->pending_count >= 16u) return napi_invalid_arg;
    w->queued = true; env->pending_work[env->pending_count++] = w; return napi_ok;
}
VEX_NAPI_INLINE napi_status napi_delete_async_work(napi_env env, napi_async_work w) {
    (void)env; if (!w) return napi_invalid_arg;
    w->deleted = true; free(w); return napi_ok;
}
VEX_NAPI_INLINE napi_status napi_get_typedarray_info(
    napi_env env, napi_value ta, napi_typedarray_type *t, size_t *len, void **data, napi_value *ab, size_t *off
) {
    (void)env; if (!ta || ta->tag != 3u) return napi_invalid_arg;
    if (t) *t = ta->ta_type; if (len) *len = ta->elem_len; if (data) *data = ta->data;
    if (ab) *ab = NULL; if (off) *off = ta->byte_offset; return napi_ok;
}
VEX_NAPI_INLINE napi_value vex_napi_mock_make_typedarray(napi_env env, napi_typedarray_type t, void *ptr, size_t len, size_t off) {
    napi_value v = vex_mock_alloc_val(env, 3u); if (!v) return NULL;
    v->ta_type = t; v->data = ptr; v->elem_len = len; v->byte_offset = off; return v;
}
VEX_NAPI_INLINE void vex_napi_mock_pump_async_work(napi_env env) {
    size_t n = env->pending_count; env->pending_count = 0u;
    for (size_t i = 0u; i < n; ++i) {
        napi_async_work w = env->pending_work[i]; w->execute(env, w->data); w->complete(env, napi_ok, w->data);
    }
}
#endif /* VEX_ENABLE_NAPI */

VEX_NAPI_INLINE uint32_t vex_napi_typedarray_shift(napi_typedarray_type t) {
    switch (t) {
        case napi_int8_array: case napi_uint8_array: case napi_uint8_clamped_array: return 0u;
        case napi_int16_array: case napi_uint16_array: return 1u;
        case napi_int32_array: case napi_uint32_array: case napi_float32_array: return 2u;
        case napi_float64_array: case napi_bigint64_array: case napi_biguint64_array: return 3u;
        default: return 0u;
    }
}

typedef struct vex_napi_v2_leased_view {
    vex_buffer_lease_v2_t *lease_ctrl; vex_lease_token_v2_t token; uint8_t *ptr;
    size_t elem_len; size_t byte_len; uint32_t elem_shift; bool is_mutable; bool pinned;
} vex_napi_v2_leased_view_t;

VEX_NAPI_INLINE void vex_napi_v2_lease_init(vex_buffer_lease_v2_t *ctrl, uint64_t byte_len, uint32_t caps, uint32_t flags) {
    memset(ctrl, 0, sizeof(*ctrl));
    VEX_NAPI_ATOMIC_STORE(&ctrl->state, (flags & VEX_LEASE_FLAG_SHARED_ARRAY) != 0u ? VEX_BUF_V2_SHARED : VEX_BUF_V2_ATTACHED);
    VEX_NAPI_ATOMIC_STORE(&ctrl->epoch, 1ULL);
    VEX_NAPI_ATOMIC_STORE(&ctrl->aba_gen, 1ULL);
    VEX_NAPI_ATOMIC_STORE(&ctrl->lease_counts, 0ULL);
    VEX_NAPI_ATOMIC_STORE(&ctrl->byte_len, byte_len);
    ctrl->max_byte_len = byte_len; ctrl->capabilities = caps; ctrl->flags = flags; ctrl->magic = VEX_LEASE_V2_MAGIC;
}

VEX_NAPI_INLINE int32_t vex_napi_v2_pin_typedarray(
    napi_env env, napi_value js_ta, vex_buffer_lease_v2_t *ctrl, bool is_mutable, vex_napi_v2_leased_view_t *out_view
) {
    if (!env || !js_ta || !ctrl || !out_view) return VEX_NAPI_V2_ERR_NULL;
    memset(out_view, 0, sizeof(*out_view));
    if (ctrl->magic != VEX_LEASE_V2_MAGIC) return VEX_NAPI_V2_ERR_BAD_MAGIC;
    uint32_t req = is_mutable ? (VEX_CAP_BUF_READ | VEX_CAP_BUF_WRITE) : VEX_CAP_BUF_READ;
    if ((ctrl->capabilities & req) != req) return VEX_NAPI_V2_ERR_CAP_DENIED;

    napi_typedarray_type ta_type = napi_uint8_array;
    size_t elem_len = 0u, byte_offset = 0u; void *raw_data = NULL;
    if (napi_get_typedarray_info(env, js_ta, &ta_type, &elem_len, &raw_data, NULL, &byte_offset) != napi_ok) return VEX_NAPI_V2_ERR_NAPI_CALL;

    uint32_t shift = vex_napi_typedarray_shift(ta_type);
    size_t align = (size_t)1u << shift;
    uint64_t total_bytes = VEX_NAPI_ATOMIC_LOAD(&ctrl->byte_len);
    if ((byte_offset & (align - 1u)) != 0u || (uint64_t)byte_offset > total_bytes || (uint64_t)elem_len > ((total_bytes - (uint64_t)byte_offset) >> shift)) {
        return VEX_NAPI_V2_ERR_OOB;
    }
    uint32_t st = VEX_NAPI_ATOMIC_LOAD(&ctrl->state);
    if (st == VEX_BUF_V2_DETACHED) return VEX_NAPI_V2_ERR_DETACHED;
    if (st == VEX_BUF_V2_OUT_OF_BOUNDS) return VEX_NAPI_V2_ERR_OOB;
    if (is_mutable && st == VEX_BUF_V2_IMMUTABLE) return VEX_NAPI_V2_ERR_IMMUTABLE;
    if (st == VEX_BUF_V2_SHARED || (ctrl->flags & VEX_LEASE_FLAG_SHARED_ARRAY) != 0u) return VEX_NAPI_V2_ERR_SAB_MUT;

    if (is_mutable) {
        uint64_t exp = 0ULL;
        if (!VEX_NAPI_ATOMIC_CAS(&ctrl->lease_counts, &exp, VEX_LEASE_WRITER_BIT)) return VEX_NAPI_V2_ERR_LEASE_BUSY;
    } else {
        uint64_t cur = VEX_NAPI_ATOMIC_LOAD(&ctrl->lease_counts);
        for (;;) {
            if ((cur & (VEX_LEASE_WRITER_BIT | VEX_LEASE_TRANSITION_BIT)) != 0ULL) return VEX_NAPI_V2_ERR_LEASE_BUSY;
            if (VEX_NAPI_ATOMIC_CAS(&ctrl->lease_counts, &cur, cur + 1ULL)) break;
        }
    }
    if (VEX_NAPI_ATOMIC_LOAD(&ctrl->state) == VEX_BUF_V2_ATTACHED) VEX_NAPI_ATOMIC_STORE(&ctrl->state, VEX_BUF_V2_PINNED);
    out_view->lease_ctrl = ctrl;
    out_view->token.epoch = VEX_NAPI_ATOMIC_LOAD(&ctrl->epoch);
    out_view->token.aba_gen = VEX_NAPI_ATOMIC_LOAD(&ctrl->aba_gen);
    out_view->token.is_write = is_mutable ? 1u : 0u;
    out_view->ptr = (uint8_t *)raw_data; out_view->elem_len = elem_len; out_view->byte_len = elem_len << shift;
    out_view->elem_shift = shift; out_view->is_mutable = is_mutable; out_view->pinned = true;
    return VEX_NAPI_V2_OK;
}

VEX_NAPI_INLINE int32_t vex_napi_v2_verify_worker_fence(const vex_napi_v2_leased_view_t *view) {
    if (!view || !view->pinned || !view->lease_ctrl) return VEX_NAPI_V2_ERR_NULL;
    const vex_buffer_lease_v2_t *c = view->lease_ctrl;
    if (c->magic != VEX_LEASE_V2_MAGIC) return VEX_NAPI_V2_ERR_BAD_MAGIC;
    if (VEX_NAPI_ATOMIC_LOAD(&c->state) == VEX_BUF_V2_DETACHED) return VEX_NAPI_V2_ERR_DETACHED;
    if (VEX_NAPI_ATOMIC_LOAD(&c->epoch) != view->token.epoch || VEX_NAPI_ATOMIC_LOAD(&c->aba_gen) != view->token.aba_gen) {
        return VEX_NAPI_V2_ERR_STALE_EPOCH;
    }
    return VEX_NAPI_V2_OK;
}

VEX_NAPI_INLINE int32_t vex_napi_v2_unpin_view(vex_napi_v2_leased_view_t *view) {
    if (!view || !view->pinned || !view->lease_ctrl) return VEX_NAPI_V2_OK;
    vex_buffer_lease_v2_t *c = view->lease_ctrl;
    view->pinned = false;
    if (view->token.is_write != 0u) {
        uint64_t exp = VEX_LEASE_WRITER_BIT;
        if (!VEX_NAPI_ATOMIC_CAS(&c->lease_counts, &exp, 0ULL)) return VEX_NAPI_V2_ERR_STALE_EPOCH;
        if (VEX_NAPI_ATOMIC_LOAD(&c->state) == VEX_BUF_V2_PINNED) VEX_NAPI_ATOMIC_STORE(&c->state, VEX_BUF_V2_ATTACHED);
    } else {
        uint64_t prev = VEX_NAPI_ATOMIC_FETCH_ADD(&c->lease_counts, UINT64_MAX);
        if ((prev & VEX_LEASE_READERS_MASK) == 1ULL && VEX_NAPI_ATOMIC_LOAD(&c->state) == VEX_BUF_V2_PINNED) {
            VEX_NAPI_ATOMIC_STORE(&c->state, VEX_BUF_V2_ATTACHED);
        }
    }
    return VEX_NAPI_V2_OK;
}

VEX_NAPI_INLINE int32_t vex_napi_v2_check_noalias(const vex_napi_v2_leased_view_t *views, size_t count) {
    for (size_t i = 0u; i < count; ++i) {
        if (!views[i].ptr || views[i].byte_len == 0u) continue;
        uintptr_t a0 = (uintptr_t)views[i].ptr, a1 = a0 + views[i].byte_len;
        for (size_t j = i + 1u; j < count; ++j) {
            if (!views[j].ptr || views[j].byte_len == 0u || (!views[i].is_mutable && !views[j].is_mutable)) continue;
            uintptr_t b0 = (uintptr_t)views[j].ptr, b1 = b0 + views[j].byte_len;
            if (a0 < b1 && b0 < a1) return VEX_NAPI_V2_ERR_ALIAS;
        }
    }
    return VEX_NAPI_V2_OK;
}

struct vex_napi_v2_task;
typedef int32_t (*vex_napi_v2_kernel_fn)(struct vex_napi_v2_task *task);

typedef struct vex_napi_v2_task {
    alignas(64) vex_buffer_lease_v2_t inline_leases[VEX_NAPI_V2_MAX_VIEWS];
    napi_deferred deferred; napi_async_work work; vex_napi_v2_kernel_fn kernel; void *user_ctx;
    vex_napi_v2_leased_view_t views[VEX_NAPI_V2_MAX_VIEWS]; size_t view_count;
    double scalar_args[8]; double result_f64; int32_t status_code;
} vex_napi_v2_task_t;

VEX_NAPI_INLINE vex_napi_v2_task_t *vex_napi_v2_alloc_task(vex_napi_v2_kernel_fn kernel) {
    size_t padded = ((sizeof(vex_napi_v2_task_t) + 63u) / 64u) * 64u;
    vex_napi_v2_task_t *t = (vex_napi_v2_task_t *)aligned_alloc(64u, padded);
    if (t) { memset(t, 0, padded); t->kernel = kernel; }
    return t;
}

VEX_NAPI_INLINE void vex_napi_v2_async_execute(napi_env env, void *data) {
    (void)env; vex_napi_v2_task_t *task = (vex_napi_v2_task_t *)data;
    for (size_t i = 0u; i < task->view_count; ++i) {
        int32_t fst = vex_napi_v2_verify_worker_fence(&task->views[i]);
        if (fst != VEX_NAPI_V2_OK) { task->status_code = fst; return; }
    }
    task->status_code = task->kernel(task);
}

VEX_NAPI_INLINE void vex_napi_v2_async_complete(napi_env env, napi_status status, void *data) {
    vex_napi_v2_task_t *task = (vex_napi_v2_task_t *)data;
    for (size_t i = 0u; i < task->view_count; ++i) (void)vex_napi_v2_unpin_view(&task->views[i]);
    if (status == napi_ok && task->status_code == VEX_NAPI_V2_OK) {
        napi_value out = NULL;
        if (napi_create_double(env, task->result_f64, &out) == napi_ok) (void)napi_resolve_deferred(env, task->deferred, out);
    } else {
        napi_value msg = NULL, err = NULL;
        const char *txt = (task->status_code == VEX_NAPI_V2_ERR_ALIAS) ? "VEX_NAPI_V2_ERR_ALIAS" : "VEX_NAPI_V2_ERR";
        if (napi_create_string_utf8(env, txt, NAPI_AUTO_LENGTH, &msg) == napi_ok && napi_create_error(env, NULL, msg, &err) == napi_ok) {
            (void)napi_reject_deferred(env, task->deferred, err);
        }
    }
    if (task->work) (void)napi_delete_async_work(env, task->work);
    free(task);
}

VEX_NAPI_INLINE int32_t vex_napi_v2_spawn_async(napi_env env, const char *name, vex_napi_v2_task_t *task, napi_value *out_promise) {
    if (!env || !name || !task || !out_promise) return VEX_NAPI_V2_ERR_NULL;
    int32_t alias_st = vex_napi_v2_check_noalias(task->views, task->view_count);
    if (alias_st != VEX_NAPI_V2_OK) {
        for (size_t i = 0u; i < task->view_count; ++i) (void)vex_napi_v2_unpin_view(&task->views[i]);
        return alias_st;
    }
    napi_value res_name = NULL;
    if (napi_create_string_utf8(env, name, NAPI_AUTO_LENGTH, &res_name) != napi_ok ||
        napi_create_promise(env, &task->deferred, out_promise) != napi_ok ||
        napi_create_async_work(env, NULL, res_name, vex_napi_v2_async_execute, vex_napi_v2_async_complete, task, &task->work) != napi_ok ||
        napi_queue_async_work(env, task->work) != napi_ok) {
        for (size_t i = 0u; i < task->view_count; ++i) (void)vex_napi_v2_unpin_view(&task->views[i]);
        return VEX_NAPI_V2_ERR_NAPI_CALL;
    }
    return VEX_NAPI_V2_OK;
}

#endif /* VEX_NAPI_V2_ASYNC_H */
