/*
 * VURO Zero-Copy Node-API v8 Hot-Plug Addon (vuro_addon.node)
 *
 * Bridges Node.js (v22+) and Bun (v1.3+) directly onto VURO SIMD kernels and
 * `libvuro_hardening.a` with zero copies, detached ArrayBuffer guards,
 * SharedArrayBuffer atomic-only enforcement, 12-width TypedArray validation,
 * alias-disjointness proofs, and VuroStackGuard cooperative watchdogs.
 */

#include "vuro_node_api.h"
#include "vuro_hardening.h"
#include "kernels.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static const uint8_t k_empty_sentinel = 0;

static const char *vuro_error_name(int32_t code) {
    switch (code) {
        case VURO_HARDENING_OK:               return "OK";
        case VURO_HARDENING_SOFT_LIMIT:       return "SOFT_LIMIT";
        case VURO_ERR_NULL_PTR:               return "NULL_PTR";
        case VURO_ERR_INVALID_ARG:            return "INVALID_ARG";
        case VURO_ERR_OVERFLOW:               return "OVERFLOW";
        case VURO_ERR_DIV_BY_ZERO:            return "DIV_BY_ZERO";
        case VURO_ERR_QUOTA_EXCEEDED:         return "QUOTA_EXCEEDED";
        case VURO_ERR_INJECTED_OOM:           return "INJECTED_OOM";
        case VURO_ERR_LEASE_BUSY:             return "LEASE_BUSY";
        case VURO_ERR_DETACHED:               return "DETACHED";
        case VURO_ERR_OUT_OF_BOUNDS:          return "OUT_OF_BOUNDS";
        case VURO_ERR_UNALIGNED:              return "UNALIGNED";
        case VURO_ERR_SHARED_REQUIRES_ATOMIC: return "SHARED_REQUIRES_ATOMIC";
        case VURO_ERR_IMMUTABLE:              return "IMMUTABLE";
        case VURO_ERR_WASM_PAGE_LIMIT:        return "WASM_PAGE_LIMIT";
        case VURO_ERR_JSON_INVALID:           return "JSON_INVALID";
        case VURO_ERR_JSON_MAX_DEPTH:         return "JSON_MAX_DEPTH";
        case VURO_ERR_JSON_LONE_SURROGATE:    return "JSON_LONE_SURROGATE";
        case VURO_ERR_JSON_INVALID_UTF8:      return "JSON_INVALID_UTF8";
        case VURO_ERR_JSON_TRAILING_BYTES:    return "JSON_TRAILING_BYTES";
        default:                             return "UNKNOWN_ERROR";
    }
}

static bool map_napi_ta_to_vuro_kind(napi_typedarray_type t, uint8_t *kind, uint8_t *width) {
    switch (t) {
        case napi_int8_array:          *kind = VURO_TA_I8;         *width = 1; return true;
        case napi_uint8_array:         *kind = VURO_TA_U8;         *width = 1; return true;
        case napi_uint8_clamped_array: *kind = VURO_TA_U8_CLAMPED; *width = 1; return true;
        case napi_int16_array:         *kind = VURO_TA_I16;        *width = 2; return true;
        case napi_uint16_array:        *kind = VURO_TA_U16;        *width = 2; return true;
        case napi_int32_array:         *kind = VURO_TA_I32;        *width = 4; return true;
        case napi_uint32_array:        *kind = VURO_TA_U32;        *width = 4; return true;
        case napi_float32_array:       *kind = VURO_TA_F32;        *width = 4; return true;
        case napi_float64_array:       *kind = VURO_TA_F64;        *width = 8; return true;
        case napi_bigint64_array:      *kind = VURO_TA_I64;        *width = 8; return true;
        case napi_biguint64_array:     *kind = VURO_TA_U64;        *width = 8; return true;
        default: return false;
    }
}

static void set_b(napi_env e, napi_value o, const char *k, bool v) { napi_value n; if (napi_get_boolean(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }
static void set_i(napi_env e, napi_value o, const char *k, int32_t v) { napi_value n; if (napi_create_int32(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }
static void set_u(napi_env e, napi_value o, const char *k, uint32_t v) { napi_value n; if (napi_create_uint32(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }
static void set_d(napi_env e, napi_value o, const char *k, double v) { napi_value n; if (napi_create_double(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }
static void set_bu64(napi_env e, napi_value o, const char *k, uint64_t v) { napi_value n; if (napi_create_bigint_uint64(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }
static void set_bi64(napi_env e, napi_value o, const char *k, int64_t v) { napi_value n; if (napi_create_bigint_int64(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }
static void set_s(napi_env e, napi_value o, const char *k, const char *s) { napi_value n; if (napi_create_string_utf8(e, s, NAPI_AUTO_LENGTH, &n) == napi_ok) napi_set_named_property(e, o, k, n); }

static bool opt_prop(napi_env env, napi_value obj, const char *key, napi_value *out) {
    bool has = false;
    return napi_has_named_property(env, obj, key, &has) == napi_ok && has &&
           napi_get_named_property(env, obj, key, out) == napi_ok && *out != NULL;
}

static bool is_shared_arraybuffer(napi_env env, napi_value val) {
    napi_value global = NULL, ctor = NULL;
    napi_valuetype ct = napi_undefined;
    bool res = false;
    if (val == NULL || napi_get_global(env, &global) != napi_ok) return false;
    if (napi_get_named_property(env, global, "SharedArrayBuffer", &ctor) != napi_ok) return false;
    if (napi_typeof(env, ctor, &ct) != napi_ok || ct != napi_function) return false;
    return napi_instanceof(env, val, ctor, &res) == napi_ok && res;
}

static bool get_u64_or_num(napi_env env, napi_value val, uint64_t *out) {
    napi_valuetype vt = napi_undefined;
    if (napi_typeof(env, val, &vt) != napi_ok) return false;
    if (vt == napi_bigint) { bool ok = false; return napi_get_value_bigint_uint64(env, val, out, &ok) == napi_ok; }
    if (vt == napi_number) {
        double d = 0.0;
        if (napi_get_value_double(env, val, &d) != napi_ok || !isfinite(d) || d < 0.0 || d > 9007199254740991.0) return false;
        *out = (uint64_t)d;
        return true;
    }
    return false;
}

static bool get_i64_or_num(napi_env env, napi_value val, int64_t *out) {
    napi_valuetype vt = napi_undefined;
    if (napi_typeof(env, val, &vt) != napi_ok) return false;
    if (vt == napi_bigint) { bool ok = false; return napi_get_value_bigint_int64(env, val, out, &ok) == napi_ok; }
    if (vt == napi_number) {
        double d = 0.0;
        if (napi_get_value_double(env, val, &d) != napi_ok || !isfinite(d) || d < -9007199254740991.0 || d > 9007199254740991.0) return false;
        *out = (int64_t)d;
        return true;
    }
    return false;
}

/* Reconciles JSC FastTypedArray nursery promotion & subarray offset discrepancies. */
static void reconcile_ta_backing(
    napi_env env, napi_value ta_val, void *ab_data, size_t ab_len,
    napi_typedarray_type *ta_type, size_t *length, void **data, napi_value *ab, size_t *byte_offset
) {
    if (*length > 0 && ab_data != NULL &&
        ((uintptr_t)(*data) < (uintptr_t)ab_data || (uintptr_t)(*data) >= (uintptr_t)ab_data + ab_len)) {
        napi_get_typedarray_info(env, ta_val, ta_type, length, data, ab, byte_offset);
    }
    if (*length > 0 && ab_data != NULL && *data != NULL &&
        (uintptr_t)(*data) >= (uintptr_t)ab_data && (uintptr_t)(*data) <= (uintptr_t)ab_data + ab_len) {
        *byte_offset = (size_t)((uintptr_t)(*data) - (uintptr_t)ab_data);
    }
}

typedef struct VuroExtractedView {
    void *data;
    size_t length;
    size_t byte_offset;
    size_t byte_length;
    size_t buffer_byte_length;
    uint8_t vuro_kind;
    uint8_t elem_width;
} VuroExtractedView;

static bool extract_validated_typed_array(
    napi_env env, napi_value val, bool require_f64, bool require_u8_or_buf,
    const char *arg_name, VuroExtractedView *out
) {
    bool is_ta = false, is_buf = false;
    napi_is_typedarray(env, val, &is_ta);
    napi_is_buffer(env, val, &is_buf);
    if (!is_ta && !is_buf) {
        char msg[128];
        snprintf(msg, sizeof(msg), "%s must be a TypedArray or Buffer", arg_name);
        napi_throw_type_error(env, "ERR_VURO_INVALID_ARG", msg);
        return false;
    }

    napi_typedarray_type ta_type = napi_uint8_array;
    size_t length = 0, byte_offset = 0;
    void *data = NULL;
    napi_value ab = NULL;
    if (napi_get_typedarray_info(env, val, &ta_type, &length, &data, &ab, &byte_offset) != napi_ok) {
        napi_value raw_ab = NULL;
        bool detached = false;
        if (napi_get_named_property(env, val, "buffer", &raw_ab) == napi_ok && raw_ab != NULL) {
            if (is_shared_arraybuffer(env, raw_ab)) {
                napi_throw_type_error(env, "ERR_VURO_SHARED_REQUIRES_ATOMIC", "SharedArrayBuffer requires atomic-only access");
                return false;
            }
            if (napi_is_detached_arraybuffer(env, raw_ab, &detached) == napi_ok && detached) {
                napi_throw_type_error(env, "ERR_VURO_DETACHED_BUFFER", "Detached ArrayBuffer rejected before dereference");
                return false;
            }
        }
        napi_throw_type_error(env, "ERR_VURO_INVALID_ARG", "Failed to inspect TypedArray backing store");
        return false;
    }
    if (ab == NULL) napi_get_named_property(env, val, "buffer", &ab);

    if (ab != NULL) {
        if (is_shared_arraybuffer(env, ab)) {
            napi_throw_type_error(env, "ERR_VURO_SHARED_REQUIRES_ATOMIC", "SharedArrayBuffer requires atomic-only access");
            return false;
        }
        bool is_ab = false, is_detached = false;
        napi_is_arraybuffer(env, ab, &is_ab);
        if (!is_ab) {
            napi_throw_type_error(env, "ERR_VURO_SHARED_REQUIRES_ATOMIC", "Backing buffer is not an unshared ArrayBuffer");
            return false;
        }
        if (napi_is_detached_arraybuffer(env, ab, &is_detached) == napi_ok && is_detached) {
            napi_throw_type_error(env, "ERR_VURO_DETACHED_BUFFER", "Detached ArrayBuffer rejected before dereference");
            return false;
        }
    }

    if (require_f64 && ta_type != napi_float64_array) {
        napi_throw_type_error(env, "ERR_VURO_TYPE_MISMATCH", "Expected Float64Array");
        return false;
    }
    if (require_u8_or_buf && ta_type != napi_uint8_array && !is_buf) {
        napi_throw_type_error(env, "ERR_VURO_TYPE_MISMATCH", "Expected Uint8Array or Buffer");
        return false;
    }

    uint8_t vuro_kind = VURO_TA_U8, elem_width = 1;
    if (!map_napi_ta_to_vuro_kind(ta_type, &vuro_kind, &elem_width)) {
        napi_throw_type_error(env, "ERR_VURO_UNSUPPORTED_TYPEDARRAY", "Unsupported TypedArray kind");
        return false;
    }

    void *ab_data = NULL;
    size_t ab_byte_len = 0;
    if (ab != NULL) {
        if (napi_get_arraybuffer_info(env, ab, &ab_data, &ab_byte_len) != napi_ok) {
            napi_throw_type_error(env, "ERR_VURO_DETACHED_BUFFER", "Unable to inspect ArrayBuffer info");
            return false;
        }
        reconcile_ta_backing(env, val, ab_data, ab_byte_len, &ta_type, &length, &data, &ab, &byte_offset);
    } else {
        ab_byte_len = byte_offset + length * (size_t)elem_width;
    }

    uint64_t validated_byte_len = 0;
    int32_t vrc = vuro_validate_typed_array(
        vuro_kind, (uint64_t)byte_offset, (uint64_t)length, (uint64_t)ab_byte_len, &validated_byte_len);
    if (vrc != VURO_HARDENING_OK) {
        char msg[160];
        snprintf(msg, sizeof(msg), "%s failed TypedArray validation (%s)", arg_name, vuro_error_name(vrc));
        napi_throw_range_error(env, "ERR_VURO_TYPEDARRAY_BOUNDS", msg);
        return false;
    }

    void *live_data = (ab_data != NULL) ? (void *)((uint8_t *)ab_data + byte_offset) : data;
    if (validated_byte_len > 0 && live_data == NULL) {
        napi_throw_range_error(env, "ERR_VURO_NULL_BACKING", "Non-empty TypedArray has null backing pointer");
        return false;
    }

    out->data = (validated_byte_len == 0) ? (void *)&k_empty_sentinel : live_data;
    out->length = length;
    out->byte_offset = byte_offset;
    out->byte_length = (size_t)validated_byte_len;
    out->buffer_byte_length = ab_byte_len;
    out->vuro_kind = vuro_kind;
    out->elem_width = elem_width;
    return true;
}

/* =========================================================================
 * 1. stepBodiesZeroCopy(x, y, vx, vy, mass, dt, steps [, options]) -> f64
 * ========================================================================= */

static napi_value napi_step_bodies_zero_copy(napi_env env, napi_callback_info info) {
    size_t argc = 8;
    napi_value argv[8] = {0};
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 7) {
        napi_throw_type_error(env, "ERR_VURO_ARGC", "Expected (x, y, vx, vy, mass, dt, steps[, options])");
        return NULL;
    }

    static const char *names[5] = {"x", "y", "vx", "vy", "mass"};
    VuroExtractedView views[5];
    for (int i = 0; i < 5; ++i) {
        if (!extract_validated_typed_array(env, argv[i], true, false, names[i], &views[i])) return NULL;
    }
    const size_t n = views[0].length;
    for (int i = 1; i < 5; ++i) {
        if (views[i].length != n) {
            napi_throw_range_error(env, "ERR_VURO_LENGTH_MISMATCH", "SoA Float64Arrays must have identical length");
            return NULL;
        }
    }

    /* Enforce memory disjointness so `restrict` + L1d tiling are UB-free. */
    if (n > 0) {
        const size_t byte_len = views[0].byte_length;
        for (int i = 0; i < 4; ++i) {
            const uintptr_t a0 = (uintptr_t)views[i].data, a1 = a0 + byte_len;
            for (int j = i + 1; j < 5; ++j) {
                const uintptr_t b0 = (uintptr_t)views[j].data, b1 = b0 + byte_len;
                if (a0 < b1 && b0 < a1) {
                    napi_throw_range_error(env, "ERR_VURO_ALIASED_BUFFERS", "SoA Float64Array buffers must be memory-disjoint");
                    return NULL;
                }
            }
        }
    }

    double dt = 0.0, steps_d = 0.0;
    if (napi_get_value_double(env, argv[5], &dt) != napi_ok || !isfinite(dt)) {
        napi_throw_type_error(env, "ERR_VURO_INVALID_DT", "dt must be a finite number");
        return NULL;
    }
    if (napi_get_value_double(env, argv[6], &steps_d) != napi_ok ||
        !isfinite(steps_d) || steps_d < 0.0 || steps_d > 4294967295.0 || floor(steps_d) != steps_d) {
        napi_throw_range_error(env, "ERR_VURO_INVALID_STEPS", "steps must be a non-negative uint32 integer");
        return NULL;
    }

    bool trigger_wd = false, trigger_term = false;
    if (argc >= 8) {
        napi_valuetype ovt = napi_undefined;
        napi_value pv = NULL;
        if (napi_typeof(env, argv[7], &ovt) == napi_ok && ovt == napi_object) {
            if (opt_prop(env, argv[7], "triggerWatchdog", &pv)) napi_get_value_bool(env, pv, &trigger_wd);
            if (opt_prop(env, argv[7], "triggerTerminate", &pv)) napi_get_value_bool(env, pv, &trigger_term);
        }
    }

    VuroStackGuard *guard = vuro_stack_guard_create((uintptr_t)0x1000u);
    if (guard == NULL) { napi_throw_error(env, "ERR_VURO_OOM", "Failed to allocate VuroStackGuard"); return NULL; }
    if (trigger_wd) vuro_stack_guard_request_interrupt(guard, VURO_INTERRUPT_WATCHDOG);
    if (trigger_term) vuro_stack_guard_request_interrupt(guard, VURO_INTERRUPT_TERMINATE);

    double ke = 0.0;
    int32_t rc = vuro_kernel_step_bodies(
        (double *)views[0].data, (double *)views[1].data, (double *)views[2].data,
        (double *)views[3].data, (const double *)views[4].data, n, dt, (uint32_t)steps_d, guard, &ke);
    vuro_stack_guard_destroy(guard);

    if (rc != (int32_t)VURO_POLL_CONTINUE) {
        if (rc == (int32_t)VURO_POLL_TERMINATE) napi_throw_error(env, "ERR_VURO_TERMINATED", "VuroStackGuard: TERMINATE");
        else if (rc == (int32_t)VURO_POLL_WATCHDOG_TIMEOUT) napi_throw_error(env, "ERR_VURO_WATCHDOG_TIMEOUT", "VuroStackGuard: WATCHDOG_TIMEOUT");
        else napi_throw_range_error(env, "ERR_VURO_STACK_OVERFLOW", "VuroStackGuard: STACK_OVERFLOW");
        return NULL;
    }

    napi_value result = NULL;
    napi_create_double(env, ke, &result);
    return result;
}

/* =========================================================================
 * 2. scanAndHashZeroCopy(buf [, seedLo, seedHi])
 * ========================================================================= */

static napi_value napi_scan_and_hash_zero_copy(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3] = {0};
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        napi_throw_type_error(env, "ERR_VURO_ARGC", "Expected (buf[, seedLo, seedHi])");
        return NULL;
    }

    VuroExtractedView view;
    if (!extract_validated_typed_array(env, argv[0], false, true, "buf", &view)) return NULL;

    uint64_t seed_lo = 0, seed_hi = 0;
    for (size_t idx = 1; idx < argc; ++idx) {
        napi_valuetype vt = napi_undefined;
        if (napi_typeof(env, argv[idx], &vt) == napi_ok && vt != napi_undefined) {
            uint64_t *dst = (idx == 1) ? &seed_lo : &seed_hi;
            if (!get_u64_or_num(env, argv[idx], dst)) {
                napi_throw_type_error(env, "ERR_VURO_INVALID_SEED", "Seed must be a BigInt or non-negative integer");
                return NULL;
            }
        }
    }

    VuroScanHashResult res;
    vuro_kernel_scan_and_hash((const uint8_t *)view.data, view.byte_length, seed_lo, seed_hi, &res);

    char hex[17];
    snprintf(hex, sizeof(hex), "%016llx", (unsigned long long)res.hash);
    napi_value out = NULL;
    napi_create_object(env, &out);
    set_b(env, out, "validUtf8", res.valid_utf8);
    set_d(env, out, "lines", (double)res.lines);
    set_d(env, out, "codepoints", (double)res.codepoints);
    set_d(env, out, "bytes", (double)res.bytes);
    set_bu64(env, out, "hash", res.hash);
    set_s(env, out, "hashHex", hex);
    set_d(env, out, "firstInvalidOffset", (double)res.first_invalid_offset);
    return out;
}

/* =========================================================================
 * 3. validateJsonHardenedZeroCopy & validateJsonBatchZeroCopy
 * ========================================================================= */

static bool parse_opt_max_depth(napi_env env, size_t argc, napi_value *argv, uint32_t *out_depth) {
    *out_depth = 0;
    if (argc < 2) return true;
    napi_valuetype vt = napi_undefined;
    if (napi_typeof(env, argv[1], &vt) != napi_ok || vt == napi_undefined) return true;
    double d = 0.0;
    if (napi_get_value_double(env, argv[1], &d) != napi_ok ||
        !isfinite(d) || d < 0.0 || d > 4294967295.0 || floor(d) != d) {
        napi_throw_range_error(env, "ERR_VURO_INVALID_DEPTH", "maxDepth must be a non-negative uint32");
        return false;
    }
    *out_depth = (uint32_t)d;
    return true;
}

static napi_value napi_validate_json_hardened_zero_copy(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {0};
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        napi_throw_type_error(env, "ERR_VURO_ARGC", "Expected (buf[, maxDepth])");
        return NULL;
    }
    VuroExtractedView view;
    uint32_t max_depth = 0;
    if (!extract_validated_typed_array(env, argv[0], false, true, "buf", &view)) return NULL;
    if (!parse_opt_max_depth(env, argc, argv, &max_depth)) return NULL;

    const int32_t rc = vuro_json_validate_strict((const uint8_t *)view.data, view.byte_length, (size_t)max_depth);
    napi_value out = NULL;
    napi_create_object(env, &out);
    set_b(env, out, "valid", rc == VURO_HARDENING_OK);
    set_i(env, out, "code", rc);
    set_s(env, out, "errorName", vuro_error_name(rc));
    set_d(env, out, "bytes", (double)view.byte_length);
    return out;
}

static napi_value napi_validate_json_batch_zero_copy(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {0};
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        napi_throw_type_error(env, "ERR_VURO_ARGC", "Expected (buffers[, maxDepth])");
        return NULL;
    }
    bool is_arr = false;
    uint32_t max_depth = 0, count = 0, valid_cnt = 0, invalid_cnt = 0;
    int32_t first_err = VURO_HARDENING_OK;
    uint64_t total_bytes = 0;
    if (napi_is_array(env, argv[0], &is_arr) != napi_ok || !is_arr) {
        napi_throw_type_error(env, "ERR_VURO_INVALID_ARG", "buffers must be an Array");
        return NULL;
    }
    if (!parse_opt_max_depth(env, argc, argv, &max_depth)) return NULL;

    napi_get_array_length(env, argv[0], &count);
    for (uint32_t i = 0; i < count; ++i) {
        napi_value elem = NULL;
        VuroExtractedView view;
        if (napi_get_element(env, argv[0], i, &elem) != napi_ok) return NULL;
        if (!extract_validated_typed_array(env, elem, false, true, "buffers[i]", &view)) return NULL;
        total_bytes += (uint64_t)view.byte_length;
        int32_t rc = vuro_json_validate_strict((const uint8_t *)view.data, view.byte_length, (size_t)max_depth);
        if (rc == VURO_HARDENING_OK) valid_cnt += 1;
        else { invalid_cnt += 1; if (first_err == VURO_HARDENING_OK) first_err = rc; }
    }

    napi_value out = NULL;
    napi_create_object(env, &out);
    set_u(env, out, "total", count);
    set_u(env, out, "validCount", valid_cnt);
    set_u(env, out, "invalidCount", invalid_cnt);
    set_i(env, out, "firstErrorCode", first_err);
    set_s(env, out, "firstErrorName", vuro_error_name(first_err));
    set_d(env, out, "totalBytes", (double)total_bytes);
    return out;
}

/* =========================================================================
 * 4. inspectBufferGuard(typedArray, options) -> G05/G06/G07/G08/G13 live proof
 * ========================================================================= */

static napi_value napi_inspect_buffer_guard(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {0};
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        napi_throw_type_error(env, "ERR_VURO_ARGC", "Expected (typedArray[, options])");
        return NULL;
    }

    napi_value out = NULL;
    napi_create_object(env, &out);

    /* A. Live V8/JSC TypedArray / ArrayBuffer / SharedArrayBuffer inspection */
    bool is_ta = false, is_ab = false, is_sab = is_shared_arraybuffer(env, argv[0]), is_detached = false;
    uint8_t vuro_kind = VURO_TA_U8, elem_width = 1;
    size_t length = 0, byte_offset = 0, ab_byte_len = 0;
    uint64_t validated_bytes = 0;
    int32_t ta_rc = VURO_ERR_INVALID_ARG;

    napi_is_typedarray(env, argv[0], &is_ta);
    napi_is_arraybuffer(env, argv[0], &is_ab);
    if (is_ta) {
        napi_typedarray_type ta_type = napi_uint8_array;
        void *data = NULL, *ab_ptr = NULL;
        napi_value ab = NULL;
        napi_status st = napi_get_typedarray_info(env, argv[0], &ta_type, &length, &data, &ab, &byte_offset);
        if (st != napi_ok || ab == NULL) napi_get_named_property(env, argv[0], "buffer", &ab);
        if (ab != NULL) {
            is_sab = is_shared_arraybuffer(env, ab);
            napi_is_arraybuffer(env, ab, &is_ab);
            if (is_ab) {
                napi_is_detached_arraybuffer(env, ab, &is_detached);
                if (!is_detached && napi_get_arraybuffer_info(env, ab, &ab_ptr, &ab_byte_len) == napi_ok) {
                    reconcile_ta_backing(env, argv[0], ab_ptr, ab_byte_len, &ta_type, &length, &data, &ab, &byte_offset);
                }
            }
        }
        if (st == napi_ok && map_napi_ta_to_vuro_kind(ta_type, &vuro_kind, &elem_width)) {
            ta_rc = is_detached ? VURO_ERR_DETACHED : is_sab ? VURO_ERR_SHARED_REQUIRES_ATOMIC
                : vuro_validate_typed_array(vuro_kind, (uint64_t)byte_offset, (uint64_t)length, (uint64_t)ab_byte_len, &validated_bytes);
        } else if (is_detached) {
            ta_rc = VURO_ERR_DETACHED;
        }
    } else if (is_ab) {
        napi_is_detached_arraybuffer(env, argv[0], &is_detached);
        if (!is_detached) {
            void *ab_ptr = NULL;
            napi_get_arraybuffer_info(env, argv[0], &ab_ptr, &ab_byte_len);
            length = ab_byte_len;
            ta_rc = vuro_validate_typed_array(VURO_TA_U8, 0, (uint64_t)ab_byte_len, (uint64_t)ab_byte_len, &validated_bytes);
        } else {
            ta_rc = VURO_ERR_DETACHED;
        }
    } else if (is_sab) {
        ta_rc = VURO_ERR_SHARED_REQUIRES_ATOMIC;
    }

    napi_value live_obj = NULL;
    napi_create_object(env, &live_obj);
    set_b(env, live_obj, "isTypedArray", is_ta);
    set_b(env, live_obj, "isArrayBuffer", is_ab);
    set_b(env, live_obj, "isShared", is_sab);
    set_b(env, live_obj, "isDetached", is_detached);
    set_u(env, live_obj, "vuroKind", vuro_kind);
    set_u(env, live_obj, "elementWidth", elem_width);
    set_d(env, live_obj, "length", (double)length);
    set_d(env, live_obj, "byteOffset", (double)byte_offset);
    set_d(env, live_obj, "validatedByteLength", (double)validated_bytes);
    set_d(env, live_obj, "bufferByteLength", (double)ab_byte_len);
    set_b(env, live_obj, "onHeapSmall", ab_byte_len <= 64);
    set_i(env, live_obj, "validationCode", ta_rc);
    set_s(env, live_obj, "validationName", vuro_error_name(ta_rc));
    napi_set_named_property(env, out, "liveBuffer", live_obj);

    /* Parse optional probe options */
    uint32_t shared_offset = 4, shared_val = 0x5Au;
    double d_val = 2147483648.0, clamp_val = 2.5, f16_val = 65504.0;
    int64_t div_a = INT64_MIN, div_b = -1;
    if (argc >= 2) {
        napi_valuetype ovt = napi_undefined;
        napi_value pv = NULL, num_opt = NULL;
        if (napi_typeof(env, argv[1], &ovt) == napi_ok && ovt == napi_object) {
            if (opt_prop(env, argv[1], "sharedOffset", &pv)) napi_get_value_uint32(env, pv, &shared_offset);
            if (opt_prop(env, argv[1], "sharedValue", &pv)) napi_get_value_uint32(env, pv, &shared_val);
            if (opt_prop(env, argv[1], "numerics", &num_opt) &&
                napi_typeof(env, num_opt, &ovt) == napi_ok && ovt == napi_object) {
                if (opt_prop(env, num_opt, "doubleVal", &pv)) napi_get_value_double(env, pv, &d_val);
                if (opt_prop(env, num_opt, "clampVal", &pv)) napi_get_value_double(env, pv, &clamp_val);
                if (opt_prop(env, num_opt, "f16Val", &pv)) napi_get_value_double(env, pv, &f16_val);
                if (opt_prop(env, num_opt, "divA", &pv)) get_i64_or_num(env, pv, &div_a);
                if (opt_prop(env, num_opt, "divB", &pv)) get_i64_or_num(env, pv, &div_b);
            }
        }
    }

    /* B. VuroBufferLease state machine (attached pin/detach LeaseBusy, shared atomic, wasm grow) */
    VuroBufferLease *att = vuro_buffer_create_attached(ab_byte_len > 0 ? ab_byte_len : 64);
    uint64_t ep0 = 0;
    int32_t rc_acq = vuro_buffer_acquire_lease(att, &ep0);
    uint8_t st_pin = vuro_buffer_state(att);
    int32_t rc_busy = vuro_buffer_detach(att);
    int32_t rc_rel = vuro_buffer_release_lease(att, ep0);
    int32_t rc_det = vuro_buffer_detach(att);
    uint64_t ep_det = vuro_buffer_epoch(att);
    uint8_t st_det = vuro_buffer_state(att);
    int32_t rc_after = vuro_buffer_acquire_lease(att, &ep0);
    vuro_buffer_destroy(att);

    VuroBufferLease *sh = vuro_buffer_create_shared((size_t)shared_offset + 16u);
    int32_t rc_sh_det = vuro_buffer_detach(sh);
    int32_t rc_sh_bad = vuro_buffer_atomic_store_u8(sh, shared_offset, (uint8_t)shared_val, (uint8_t)VURO_ATOMIC_ACQUIRE);
    int32_t rc_sh_st = vuro_buffer_atomic_store_u8(sh, shared_offset, (uint8_t)shared_val, (uint8_t)VURO_ATOMIC_RELEASE);
    uint8_t loaded_u8 = 0;
    int32_t rc_sh_ld = vuro_buffer_atomic_load_u8(sh, shared_offset, (uint8_t)VURO_ATOMIC_ACQUIRE, &loaded_u8);
    vuro_buffer_destroy(sh);

    VuroBufferLease *wm = vuro_buffer_create_wasm(1, 3);
    uint64_t wep = 0; uint32_t old_pages = 0;
    vuro_buffer_acquire_lease(wm, &wep);
    int32_t rc_w_busy = vuro_buffer_wasm_grow(wm, 1, &old_pages);
    vuro_buffer_release_lease(wm, wep);
    int32_t rc_w_ok = vuro_buffer_wasm_grow(wm, 2, &old_pages);
    size_t w_bytes = vuro_buffer_byte_len(wm);
    uint64_t w_ep = vuro_buffer_epoch(wm);
    int32_t rc_w_lim = vuro_buffer_wasm_grow(wm, 1, &old_pages);
    vuro_buffer_destroy(wm);

    napi_value lease_obj = NULL;
    napi_create_object(env, &lease_obj);
    set_i(env, lease_obj, "acquireCode", rc_acq);
    set_u(env, lease_obj, "statePinned", st_pin);
    set_i(env, lease_obj, "detachWhileLeasedCode", rc_busy);
    set_s(env, lease_obj, "detachWhileLeasedName", vuro_error_name(rc_busy));
    set_i(env, lease_obj, "releaseCode", rc_rel);
    set_i(env, lease_obj, "detachAfterReleaseCode", rc_det);
    set_d(env, lease_obj, "detachedEpoch", (double)ep_det);
    set_u(env, lease_obj, "stateDetached", st_det);
    set_i(env, lease_obj, "acquireAfterDetachCode", rc_after);
    set_i(env, lease_obj, "sharedDetachCode", rc_sh_det);
    set_i(env, lease_obj, "sharedBadOrderCode", rc_sh_bad);
    set_i(env, lease_obj, "sharedAtomicStoreCode", rc_sh_st);
    set_i(env, lease_obj, "sharedAtomicLoadCode", rc_sh_ld);
    set_u(env, lease_obj, "sharedAtomicLoaded", loaded_u8);
    set_i(env, lease_obj, "wasmGrowBusyCode", rc_w_busy);
    set_i(env, lease_obj, "wasmGrowOkCode", rc_w_ok);
    set_u(env, lease_obj, "wasmOldPages", old_pages);
    set_d(env, lease_obj, "wasmBytesAfterGrow", (double)w_bytes);
    set_d(env, lease_obj, "wasmEpochAfterGrow", (double)w_ep);
    set_i(env, lease_obj, "wasmGrowLimitCode", rc_w_lim);
    napi_set_named_property(env, out, "leaseProof", lease_obj);

    /* C. All 12 TypedArray widths (G07) */
    static const uint64_t widths[12] = {1, 1, 1, 2, 2, 4, 4, 2, 4, 8, 8, 8};
    bool all12_ok = true;
    uint64_t blen = 0;
    for (uint8_t k = 0; k < 12; ++k) {
        uint64_t w = widths[k];
        if (vuro_validate_typed_array(k, w * 2u, 4u, w * 6u, &blen) != VURO_HARDENING_OK || blen != w * 4u) all12_ok = false;
        if (w > 1 && vuro_validate_typed_array(k, 1u, 1u, 1024u, &blen) != VURO_ERR_UNALIGNED) all12_ok = false;
        if (vuro_validate_typed_array(k, w * 2u, 5u, w * 6u, &blen) != VURO_ERR_OUT_OF_BOUNDS) all12_ok = false;
    }
    napi_value ta12_obj = NULL;
    napi_create_object(env, &ta12_obj);
    set_b(env, ta12_obj, "all12WidthsVerified", all12_ok);
    set_i(env, ta12_obj, "unalignedCode", vuro_validate_typed_array(VURO_TA_F64, 4u, 2u, 64u, &blen));
    set_i(env, ta12_obj, "oobCode", vuro_validate_typed_array(VURO_TA_F16, 16u, 10u, 32u, &blen));
    set_i(env, ta12_obj, "overflowCode", vuro_validate_typed_array(VURO_TA_F64, 0u, UINT64_MAX / 4u, UINT64_MAX, &blen));
    napi_set_named_property(env, out, "typedArray12", ta12_obj);

    /* D. VuroStackGuard effect lattice (G03/G06) */
    VuroStackGuard *sg = vuro_stack_guard_create((uintptr_t)0x1000u);
    int32_t sg_cont = vuro_stack_guard_poll(sg, (uint8_t)VURO_EFFECT_ANY, (uintptr_t)0x2000u);
    int32_t sg_ovf = vuro_stack_guard_poll(sg, (uint8_t)VURO_EFFECT_TERMINATE_ONLY, (uintptr_t)0x1000u);
    vuro_stack_guard_request_interrupt(sg, VURO_INTERRUPT_WATCHDOG);
    int32_t sg_mask = vuro_stack_guard_poll(sg, (uint8_t)VURO_EFFECT_TERMINATE_ONLY, (uintptr_t)0x2000u);
    int32_t sg_hit = vuro_stack_guard_poll(sg, (uint8_t)VURO_EFFECT_NO_HEAP_WRITES, (uintptr_t)0x2000u);
    vuro_stack_guard_request_interrupt(sg, VURO_INTERRUPT_TERMINATE);
    int32_t sg_term = vuro_stack_guard_poll(sg, (uint8_t)VURO_EFFECT_TERMINATE_ONLY, (uintptr_t)0x2000u);
    vuro_stack_guard_clear_interrupt(sg, VURO_INTERRUPT_TERMINATE | VURO_INTERRUPT_WATCHDOG);
    bool sg_rest = (vuro_stack_guard_active_limit(sg) == (uintptr_t)0x1000u);
    vuro_stack_guard_destroy(sg);

    napi_value sg_obj = NULL;
    napi_create_object(env, &sg_obj);
    set_i(env, sg_obj, "continueAction", sg_cont);
    set_i(env, sg_obj, "stackOverflowAction", sg_ovf);
    set_i(env, sg_obj, "watchdogMaskedAtTerminateOnly", sg_mask);
    set_i(env, sg_obj, "watchdogHitAction", sg_hit);
    set_i(env, sg_obj, "terminateAction", sg_term);
    set_b(env, sg_obj, "restoredLimitMatches", sg_rest);
    napi_set_named_property(env, out, "stackGuard", sg_obj);

    /* E. Total UB-free numerics probe (G08) */
    int64_t quot = 0, rem = 0;
    int32_t rc_div = vuro_checked_div_i64(div_a, div_b, &quot);
    int32_t rc_rem = vuro_checked_rem_i64(div_a, div_b, &rem);
    uint16_t f16_bits = vuro_f64_to_f16(f16_val);

    napi_value num_obj = NULL;
    napi_create_object(env, &num_obj);
    set_i(env, num_obj, "doubleToI32", vuro_double_to_i32(d_val));
    set_u(env, num_obj, "doubleToU32", vuro_double_to_u32(d_val));
    set_u(env, num_obj, "toUint8Clamp", vuro_to_uint8_clamp(clamp_val));
    set_u(env, num_obj, "f64ToF16Bits", f16_bits);
    set_d(env, num_obj, "f16ToF64", vuro_f16_to_f64(f16_bits));
    set_i(env, num_obj, "checkedDivCode", rc_div);
    set_s(env, num_obj, "checkedDivName", vuro_error_name(rc_div));
    set_bi64(env, num_obj, "checkedDivQuot", quot);
    set_i(env, num_obj, "checkedRemCode", rc_rem);
    set_bi64(env, num_obj, "checkedRemVal", rem);
    napi_set_named_property(env, out, "numerics", num_obj);

    return out;
}

/* =========================================================================
 * 5. addonInfo() & Module Registration
 * ========================================================================= */

static napi_value napi_addon_info(napi_env env, napi_callback_info info) {
    (void)info;
    uint32_t host_ver = 0;
    napi_get_version(env, &host_ver);
    napi_value out = NULL;
    napi_create_object(env, &out);
    set_s(env, out, "name", "vuro_addon");
    set_u(env, out, "abiVersion", NAPI_VERSION);
    set_u(env, out, "hostNapiVersion", host_ver);
    set_s(env, out, "simdIsa", vuro_kernel_simd_isa());
#if defined(__aarch64__) || defined(__arm64__)
    set_s(env, out, "arch", "arm64");
#elif defined(__x86_64__)
    set_s(env, out, "arch", "x86_64");
#else
    set_s(env, out, "arch", "unknown");
#endif
#if defined(__APPLE__)
    set_s(env, out, "platform", "darwin");
#elif defined(__linux__)
    set_s(env, out, "platform", "linux");
#else
    set_s(env, out, "platform", "other");
#endif
    set_b(env, out, "hardeningLinked", true);
    set_bu64(env, out, "zeroHashSentinel", VURO_K_ZERO_HASH);
    return out;
}

static void export_fn(napi_env env, napi_value exports, const char *name, napi_callback cb) {
    napi_value fn = NULL;
    if (napi_create_function(env, name, NAPI_AUTO_LENGTH, cb, NULL, &fn) == napi_ok) {
        napi_set_named_property(env, exports, name, fn);
    }
}

VURO_NAPI_MODULE_INIT() {
    export_fn(env, exports, "stepBodiesZeroCopy", napi_step_bodies_zero_copy);
    export_fn(env, exports, "scanAndHashZeroCopy", napi_scan_and_hash_zero_copy);
    export_fn(env, exports, "validateJsonHardenedZeroCopy", napi_validate_json_hardened_zero_copy);
    export_fn(env, exports, "validateJsonBatchZeroCopy", napi_validate_json_batch_zero_copy);
    export_fn(env, exports, "inspectBufferGuard", napi_inspect_buffer_guard);
    export_fn(env, exports, "addonInfo", napi_addon_info);
    return exports;
}
