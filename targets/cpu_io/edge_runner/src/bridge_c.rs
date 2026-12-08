//! C11 bridge & host-shim templates linking `.vx`-compiled object files with
//! `libvex_hardening.a` and the self-contained `vex_node_api.h` (pure `.vx` kernels).

/// Shared C11 ABI types + host shims (`vex_vx_seeded_hash64`, `vex_vx_json_validate_strict`
/// wrapping `libvex_hardening.a` + iterative duplicate-key rejection).
pub const SHARED_HOST_SHIMS_C: &str = r#"
#include "vex_hardening.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define VEX_ERR_JSON_DUPLICATE_KEY (-19)
#define VEX_ERR_TERMINATE_CODE     (-2)

typedef struct { uint8_t *ptr; uint64_t len; } vex_slice_u8_t;
typedef struct { uint8_t *ptr; uint64_t len; uint64_t cap; uint8_t detached; _Atomic int32_t rc; } vex_buf_u8_t;

static const uint8_t k_vex_empty_byte = 0u;

uint64_t vex_vx_seeded_hash64(vex_slice_u8_t view, uint64_t k0, uint64_t k1) {
    const uint8_t *p = (view.len == 0u || view.ptr == NULL) ? &k_vex_empty_byte : view.ptr;
    return vex_seeded_hash64(p, (size_t)view.len, k0, k1);
}

static inline uint32_t vex_hex4_at(const uint8_t *p) {
    uint32_t v = 0u;
    for (int k = 0; k < 4; ++k) {
        uint8_t c = p[k];
        uint32_t d = (c >= '0' && c <= '9') ? (uint32_t)(c - '0')
                   : (c >= 'a' && c <= 'f') ? (uint32_t)(c - 'a' + 10)
                                            : (uint32_t)(c - 'A' + 10);
        v = (v << 4) | d;
    }
    return v;
}

static size_t vex_unescape_json_key(const uint8_t *src, size_t len, uint8_t *dst) {
    size_t out = 0u;
    for (size_t i = 0u; i < len; ) {
        uint8_t b = src[i++];
        if (b != '\\') { dst[out++] = b; continue; }
        uint8_t e = src[i++];
        switch (e) {
            case '"': dst[out++] = '"'; break;
            case '\\': dst[out++] = '\\'; break;
            case '/': dst[out++] = '/'; break;
            case 'b': dst[out++] = '\b'; break;
            case 'f': dst[out++] = '\f'; break;
            case 'n': dst[out++] = '\n'; break;
            case 'r': dst[out++] = '\r'; break;
            case 't': dst[out++] = '\t'; break;
            case 'u': {
                uint32_t cp = vex_hex4_at(src + i);
                i += 4u;
                if (cp >= 0xD800u && cp <= 0xDBFFu && i + 6u <= len) {
                    uint32_t lo = vex_hex4_at(src + i + 2u);
                    i += 6u;
                    cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                }
                if (cp < 0x80u) { dst[out++] = (uint8_t)cp; }
                else if (cp < 0x800u) {
                    dst[out++] = (uint8_t)(0xC0u | (cp >> 6));
                    dst[out++] = (uint8_t)(0x80u | (cp & 0x3Fu));
                } else if (cp < 0x10000u) {
                    dst[out++] = (uint8_t)(0xE0u | (cp >> 12));
                    dst[out++] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
                    dst[out++] = (uint8_t)(0x80u | (cp & 0x3Fu));
                } else {
                    dst[out++] = (uint8_t)(0xF0u | (cp >> 18));
                    dst[out++] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu));
                    dst[out++] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
                    dst[out++] = (uint8_t)(0x80u | (cp & 0x3Fu));
                }
                break;
            }
            default: dst[out++] = e; break;
        }
    }
    return out;
}

typedef struct {
    size_t off;
    size_t len;
    uint64_t hash;
    uint8_t has_esc;
} VexKeyRef;

static inline uint64_t vex_fnv1a(const uint8_t *p, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0u; i < n; ++i) { h = (h ^ (uint64_t)p[i]) * 1099511628211ULL; }
    return h;
}

static bool vex_keys_equal(const uint8_t *buf, const VexKeyRef *a, const VexKeyRef *b) {
    if (a->hash != b->hash) return false;
    if (!a->has_esc && !b->has_esc) {
        return a->len == b->len && (a->len == 0u || memcmp(buf + a->off, buf + b->off, a->len) == 0);
    }
    uint8_t sa[128], sb[128];
    uint8_t *pa = a->len <= sizeof(sa) ? sa : (uint8_t *)malloc(a->len + 1u);
    uint8_t *pb = b->len <= sizeof(sb) ? sb : (uint8_t *)malloc(b->len + 1u);
    if (!pa || !pb) {
        if (pa != sa) free(pa);
        if (pb != sb) free(pb);
        return false;
    }
    size_t la = vex_unescape_json_key(buf + a->off, a->len, pa);
    size_t lb = vex_unescape_json_key(buf + b->off, b->len, pb);
    bool eq = (la == lb) && (la == 0u || memcmp(pa, pb, la) == 0);
    if (pa != sa) free(pa);
    if (pb != sb) free(pb);
    return eq;
}

/* Iterative duplicate-key check on already RFC 8259 validated JSON (depth <= max_depth). */
static int32_t vex_json_check_duplicate_keys(const uint8_t *p, size_t len, size_t max_depth) {
    size_t cap_d = max_depth < 64u ? 64u : max_depth;
    uint8_t cstack_buf[68];
    size_t fbase_buf[68];
    uint8_t *cstack = cap_d <= 64u ? cstack_buf : (uint8_t *)malloc(cap_d + 4u);
    size_t *fbase = cap_d <= 64u ? fbase_buf : (size_t *)malloc((cap_d + 4u) * sizeof(size_t));
    VexKeyRef kstack_buf[256];
    VexKeyRef *keys = kstack_buf;
    size_t kcap = 256u, nkeys = 0u, depth = 0u, pos = 0u;
    int expect = 0; /* 0=val, 1=key, 2=after */
    int32_t rc = VEX_HARDENING_OK;

    if (!cstack || !fbase) {
        if (cstack && cstack != cstack_buf) free(cstack);
        if (fbase && fbase != fbase_buf) free(fbase);
        return VEX_ERR_INVALID_ARG;
    }

    for (;;) {
        while (pos < len && (p[pos] == ' ' || p[pos] == '\t' || p[pos] == '\n' || p[pos] == '\r')) pos++;
        if (expect == 0) {
            if (pos >= len) break;
            uint8_t b = p[pos];
            if (b == '{') {
                cstack[depth] = 1u;
                fbase[depth] = nkeys;
                depth++;
                pos++;
                while (pos < len && (p[pos] == ' ' || p[pos] == '\t' || p[pos] == '\n' || p[pos] == '\r')) pos++;
                if (pos < len && p[pos] == '}') { pos++; depth--; nkeys = fbase[depth]; expect = 2; }
                else { expect = 1; }
            } else if (b == '[') {
                cstack[depth] = 2u;
                fbase[depth] = nkeys;
                depth++;
                pos++;
                while (pos < len && (p[pos] == ' ' || p[pos] == '\t' || p[pos] == '\n' || p[pos] == '\r')) pos++;
                if (pos < len && p[pos] == ']') { pos++; depth--; expect = 2; }
                else { expect = 0; }
            } else if (b == '"') {
                pos++;
                while (pos < len) {
                    uint8_t c = p[pos++];
                    if (c == '"') break;
                    if (c == '\\' && pos < len) pos++;
                }
                expect = 2;
            } else {
                while (pos < len && p[pos] != ',' && p[pos] != ']' && p[pos] != '}' &&
                       p[pos] != ' ' && p[pos] != '\t' && p[pos] != '\n' && p[pos] != '\r') pos++;
                expect = 2;
            }
        } else if (expect == 1) {
            size_t kstart = ++pos;
            uint8_t has_esc = 0u;
            uint64_t h = 14695981039346656037ULL;
            while (pos < len) {
                uint8_t c = p[pos];
                if (c == '"') break;
                if (c == '\\') { has_esc = 1u; pos += 2u; continue; }
                h = (h ^ (uint64_t)c) * 1099511628211ULL;
                pos++;
            }
            size_t klen = pos - kstart;
            if (pos < len) pos++; /* closing quote */
            if (has_esc) {
                uint8_t tmp[128];
                uint8_t *ub = klen <= sizeof(tmp) ? tmp : (uint8_t *)malloc(klen + 1u);
                if (ub) {
                    size_t ul = vex_unescape_json_key(p + kstart, klen, ub);
                    h = vex_fnv1a(ub, ul);
                    if (ub != tmp) free(ub);
                }
            }
            VexKeyRef cur = { kstart, klen, h, has_esc };
            size_t base = fbase[depth - 1u];
            for (size_t k = base; k < nkeys; ++k) {
                if (vex_keys_equal(p, &keys[k], &cur)) { rc = VEX_ERR_JSON_DUPLICATE_KEY; goto done; }
            }
            if (nkeys >= kcap) {
                size_t ncap = kcap * 2u;
                VexKeyRef *nk = (VexKeyRef *)malloc(ncap * sizeof(VexKeyRef));
                if (!nk) { rc = VEX_ERR_INVALID_ARG; goto done; }
                memcpy(nk, keys, nkeys * sizeof(VexKeyRef));
                if (keys != kstack_buf) free(keys);
                keys = nk;
                kcap = ncap;
            }
            keys[nkeys++] = cur;
            while (pos < len && (p[pos] == ' ' || p[pos] == '\t' || p[pos] == '\n' || p[pos] == '\r')) pos++;
            if (pos < len && p[pos] == ':') pos++;
            expect = 0;
        } else {
            if (depth == 0u) break;
            uint8_t b = p[pos];
            if (cstack[depth - 1u] == 1u) {
                if (b == ',') { pos++; expect = 1; }
                else { pos++; depth--; nkeys = fbase[depth]; }
            } else {
                if (b == ',') { pos++; expect = 0; }
                else { pos++; depth--; }
            }
        }
    }

done:
    if (keys != kstack_buf) free(keys);
    if (cstack != cstack_buf) free(cstack);
    if (fbase != fbase_buf) free(fbase);
    return rc;
}

int32_t vex_vx_json_validate_strict(vex_slice_u8_t view, uint64_t max_depth) {
    const uint8_t *p = (view.len == 0u || view.ptr == NULL) ? &k_vex_empty_byte : view.ptr;
    int32_t rc = vex_json_validate_strict(p, (size_t)view.len, (size_t)max_depth);
    if (rc != VEX_HARDENING_OK) return rc;
    return vex_json_check_duplicate_keys(p, (size_t)view.len, (size_t)max_depth);
}
"#;

/// Complete Node-API v8 bridge `.c` file built atop `.vx`-compiled C11 objects + `libvex_hardening.a`.
/// Uses ONLY self-contained `vex_node_api.h` (zero external Node headers or hand-written C kernels).
pub fn render_napi_vx_bridge_c() -> String {
    format!(
        r#"/*
 * VEX Dogfood Phase 1 Node-API v8 Bridge (vex_addon_vx.node)
 * Compiled directly atop .vx -> VexHIR v1.2 -> C11 objects + libvex_hardening.a.
 * ZERO hand-written compute kernels and ZERO external Node-API headers.
 */
#include "vex_node_api.h"
{shims}
#include <math.h>
#include <stdio.h>

#define VEX_TILE_BODIES 256u

/* Exact ABI structs emitted by vex-c11 for w4_bodies.vx and w5_scan_hash.vx */
typedef struct {{
    size_t len; size_t cap; _Atomic int32_t rc;
    _Alignas(64) double *x;
    _Alignas(64) double *y;
    _Alignas(64) double *vx;
    _Alignas(64) double *vy;
    _Alignas(64) double *mass;
    _Alignas(64) double *dt_inv_m;
}} vex_soa_Body_t;

typedef struct {{
    uint64_t valid_utf8;
    uint64_t lines;
    uint64_t codepoints;
    uint64_t bytes;
    uint64_t hash;
    uint64_t first_invalid_offset;
}} vex_struct_ScanSummary_t;

extern int32_t vex_export_step_bodies_vx(vex_soa_Body_t *bodies, double dt, int64_t steps, double *vex_out);
extern int32_t vex_export_scan_and_hash_vx(vex_buf_u8_t buf, uint64_t seed_lo, uint64_t seed_hi, vex_struct_ScanSummary_t *vex_out);
extern int32_t vex_export_parse_json_secure_vx(vex_buf_u8_t payload, uint64_t max_depth, uint64_t seed_lo, uint64_t seed_hi, uint64_t *vex_out);

static const char *vex_err_name(int32_t code) {{
    switch (code) {{
        case VEX_HARDENING_OK:            return "OK";
        case VEX_ERR_JSON_INVALID:        return "JSON_INVALID";
        case VEX_ERR_JSON_MAX_DEPTH:      return "JSON_MAX_DEPTH";
        case VEX_ERR_JSON_LONE_SURROGATE: return "JSON_LONE_SURROGATE";
        case VEX_ERR_JSON_INVALID_UTF8:   return "JSON_INVALID_UTF8";
        case VEX_ERR_JSON_TRAILING_BYTES: return "JSON_TRAILING_BYTES";
        case VEX_ERR_JSON_DUPLICATE_KEY:  return "JSON_DUPLICATE_KEY";
        default:                          return "VEX_ERROR";
    }}
}}

static void set_b(napi_env e, napi_value o, const char *k, bool v) {{ napi_value n; if (napi_get_boolean(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }}
static void set_i(napi_env e, napi_value o, const char *k, int32_t v) {{ napi_value n; if (napi_create_int32(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }}
static void set_u(napi_env e, napi_value o, const char *k, uint32_t v) {{ napi_value n; if (napi_create_uint32(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }}
static void set_d(napi_env e, napi_value o, const char *k, double v) {{ napi_value n; if (napi_create_double(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }}
static void set_bu64(napi_env e, napi_value o, const char *k, uint64_t v) {{ napi_value n; if (napi_create_bigint_uint64(e, v, &n) == napi_ok) napi_set_named_property(e, o, k, n); }}
static void set_s(napi_env e, napi_value o, const char *k, const char *s) {{ napi_value n; if (napi_create_string_utf8(e, s, NAPI_AUTO_LENGTH, &n) == napi_ok) napi_set_named_property(e, o, k, n); }}

static bool opt_prop(napi_env env, napi_value obj, const char *key, napi_value *out) {{
    bool has = false;
    return napi_has_named_property(env, obj, key, &has) == napi_ok && has &&
           napi_get_named_property(env, obj, key, out) == napi_ok && *out != NULL;
}}

static bool is_shared_ab(napi_env env, napi_value val) {{
    napi_value g = NULL, ctor = NULL; napi_valuetype ct = napi_undefined; bool res = false;
    if (val == NULL || napi_get_global(env, &g) != napi_ok) return false;
    if (napi_get_named_property(env, g, "SharedArrayBuffer", &ctor) != napi_ok) return false;
    if (napi_typeof(env, ctor, &ct) != napi_ok || ct != napi_function) return false;
    return napi_instanceof(env, val, ctor, &res) == napi_ok && res;
}}

static bool get_u64_arg(napi_env env, napi_value val, uint64_t *out) {{
    napi_valuetype vt = napi_undefined;
    if (napi_typeof(env, val, &vt) != napi_ok) return false;
    if (vt == napi_bigint) {{ bool ok = false; return napi_get_value_bigint_uint64(env, val, out, &ok) == napi_ok; }}
    if (vt == napi_number) {{
        double d = 0.0;
        if (napi_get_value_double(env, val, &d) != napi_ok || !isfinite(d) || d < 0.0 || d > 9007199254740991.0) return false;
        *out = (uint64_t)d; return true;
    }}
    return false;
}}

typedef struct {{ void *data; size_t length; size_t byte_length; }} VexView;

static bool extract_view(napi_env env, napi_value val, bool req_f64, bool req_u8, const char *name, VexView *out) {{
    bool is_ta = false, is_buf = false;
    napi_is_typedarray(env, val, &is_ta);
    napi_is_buffer(env, val, &is_buf);
    if (!is_ta && !is_buf) {{
        char msg[128]; snprintf(msg, sizeof(msg), "%s must be a TypedArray or Buffer", name);
        napi_throw_type_error(env, "ERR_VEX_INVALID_ARG", msg); return false;
    }}
    napi_typedarray_type tat = napi_uint8_array;
    size_t len = 0u, boff = 0u; void *data = NULL; napi_value ab = NULL;
    if (napi_get_typedarray_info(env, val, &tat, &len, &data, &ab, &boff) != napi_ok) {{
        napi_value rab = NULL; bool det = false;
        if (napi_get_named_property(env, val, "buffer", &rab) == napi_ok && rab != NULL) {{
            if (is_shared_ab(env, rab)) {{ napi_throw_type_error(env, "ERR_VEX_SHARED_REQUIRES_ATOMIC", "SharedArrayBuffer requires atomic access"); return false; }}
            if (napi_is_detached_arraybuffer(env, rab, &det) == napi_ok && det) {{ napi_throw_type_error(env, "ERR_VEX_DETACHED_BUFFER", "Detached ArrayBuffer rejected"); return false; }}
        }}
        napi_throw_type_error(env, "ERR_VEX_INVALID_ARG", "Failed to inspect TypedArray"); return false;
    }}
    if (ab == NULL) napi_get_named_property(env, val, "buffer", &ab);
    if (ab != NULL) {{
        if (is_shared_ab(env, ab)) {{ napi_throw_type_error(env, "ERR_VEX_SHARED_REQUIRES_ATOMIC", "SharedArrayBuffer requires atomic access"); return false; }}
        bool is_ab = false, det = false;
        napi_is_arraybuffer(env, ab, &is_ab);
        if (!is_ab) {{ napi_throw_type_error(env, "ERR_VEX_SHARED_REQUIRES_ATOMIC", "Backing buffer is not an unshared ArrayBuffer"); return false; }}
        if (napi_is_detached_arraybuffer(env, ab, &det) == napi_ok && det) {{ napi_throw_type_error(env, "ERR_VEX_DETACHED_BUFFER", "Detached ArrayBuffer rejected"); return false; }}
    }}
    if (req_f64 && tat != napi_float64_array) {{ napi_throw_type_error(env, "ERR_VEX_TYPE_MISMATCH", "Expected Float64Array"); return false; }}
    if (req_u8 && tat != napi_uint8_array && !is_buf) {{ napi_throw_type_error(env, "ERR_VEX_TYPE_MISMATCH", "Expected Uint8Array or Buffer"); return false; }}
    uint8_t kind = req_f64 ? (uint8_t)VEX_TA_F64 : (uint8_t)VEX_TA_U8;
    size_t width = req_f64 ? 8u : 1u;
    void *ab_ptr = NULL; size_t ab_len = 0u;
    if (ab != NULL) {{
        if (napi_get_arraybuffer_info(env, ab, &ab_ptr, &ab_len) != napi_ok) {{ napi_throw_type_error(env, "ERR_VEX_DETACHED_BUFFER", "Cannot inspect ArrayBuffer"); return false; }}
        if (len > 0u && ab_ptr != NULL && ((uintptr_t)data < (uintptr_t)ab_ptr || (uintptr_t)data >= (uintptr_t)ab_ptr + ab_len)) {{
            napi_get_typedarray_info(env, val, &tat, &len, &data, &ab, &boff);
        }}
        if (len > 0u && ab_ptr != NULL && data != NULL && (uintptr_t)data >= (uintptr_t)ab_ptr && (uintptr_t)data <= (uintptr_t)ab_ptr + ab_len) {{
            boff = (size_t)((uintptr_t)data - (uintptr_t)ab_ptr);
        }}
    }} else {{ ab_len = boff + len * width; }}
    uint64_t vbytes = 0u;
    if (vex_validate_typed_array(kind, (uint64_t)boff, (uint64_t)len, (uint64_t)ab_len, &vbytes) != VEX_HARDENING_OK) {{
        napi_throw_range_error(env, "ERR_VEX_TYPEDARRAY_BOUNDS", "TypedArray bounds/alignment check failed"); return false;
    }}
    void *live = (ab_ptr != NULL) ? (void *)((uint8_t *)ab_ptr + boff) : data;
    if (vbytes > 0u && live == NULL) {{ napi_throw_range_error(env, "ERR_VEX_NULL_BACKING", "Null TypedArray backing store"); return false; }}
    out->data = (vbytes == 0u) ? (void *)&k_vex_empty_byte : live;
    out->length = len;
    out->byte_length = (size_t)vbytes;
    return true;
}}

/* 1. stepBodies(x, y, vx, vy, mass, dt, steps [, opts]) -> f64 (calls w4_bodies.vx) */
static napi_value napi_step_bodies(napi_env env, napi_callback_info info) {{
    size_t argc = 8u; napi_value argv[8] = {{0}};
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 7u) {{
        napi_throw_type_error(env, "ERR_VEX_ARGC", "Expected (x, y, vx, vy, mass, dt, steps[, opts])"); return NULL;
    }}
    static const char *names[5] = {{"x", "y", "vx", "vy", "mass"}};
    VexView views[5];
    for (int i = 0; i < 5; ++i) {{ if (!extract_view(env, argv[i], true, false, names[i], &views[i])) return NULL; }}
    size_t n = views[0].length;
    for (int i = 1; i < 5; ++i) {{
        if (views[i].length != n) {{ napi_throw_range_error(env, "ERR_VEX_LENGTH_MISMATCH", "SoA lengths must match"); return NULL; }}
    }}
    /* O(k^2) noalias overlap check across all 5 SoA Float64Arrays */
    if (n > 0u) {{
        size_t bl = views[0].byte_length;
        for (int i = 0; i < 4; ++i) {{
            uintptr_t a0 = (uintptr_t)views[i].data, a1 = a0 + bl;
            for (int j = i + 1; j < 5; ++j) {{
                uintptr_t b0 = (uintptr_t)views[j].data, b1 = b0 + bl;
                if (a0 < b1 && b0 < a1) {{ napi_throw_range_error(env, "ERR_VEX_ALIASED_BUFFERS", "SoA buffers must not overlap"); return NULL; }}
            }}
        }}
    }}
    double dt = 0.0, steps_d = 0.0;
    if (napi_get_value_double(env, argv[5], &dt) != napi_ok || !isfinite(dt)) {{ napi_throw_type_error(env, "ERR_VEX_INVALID_DT", "dt must be finite"); return NULL; }}
    if (napi_get_value_double(env, argv[6], &steps_d) != napi_ok || !isfinite(steps_d) || steps_d < 0.0 || steps_d > 4294967295.0 || floor(steps_d) != steps_d) {{
        napi_throw_range_error(env, "ERR_VEX_INVALID_STEPS", "steps must be non-negative uint32"); return NULL;
    }}
    bool trig_wd = false, trig_term = false;
    if (argc >= 8u) {{
        napi_valuetype ovt = napi_undefined; napi_value pv = NULL;
        if (napi_typeof(env, argv[7], &ovt) == napi_ok && ovt == napi_object) {{
            if (opt_prop(env, argv[7], "triggerWatchdog", &pv)) napi_get_value_bool(env, pv, &trig_wd);
            if (opt_prop(env, argv[7], "triggerTerminate", &pv)) napi_get_value_bool(env, pv, &trig_term);
        }}
    }}
    VexStackGuard *guard = vex_stack_guard_create((uintptr_t)0x1000u);
    if (!guard) {{ napi_throw_error(env, "ERR_VEX_OOM", "Failed to create VexStackGuard"); return NULL; }}
    if (trig_wd) vex_stack_guard_request_interrupt(guard, VEX_INTERRUPT_WATCHDOG);
    if (trig_term) vex_stack_guard_request_interrupt(guard, VEX_INTERRUPT_TERMINATE);

    double *x = (double *)views[0].data, *y = (double *)views[1].data;
    double *vx = (double *)views[2].data, *vy = (double *)views[3].data, *m = (double *)views[4].data;
    double dt_inv_tile[VEX_TILE_BODIES];
    uintptr_t sp = (uintptr_t)&dt_inv_tile[0];
    double total_ke = 0.0;
    int32_t poll_rc = VEX_POLL_CONTINUE;

    for (size_t base = 0u; base < n; base += VEX_TILE_BODIES) {{
        poll_rc = vex_stack_guard_poll(guard, (uint8_t)VEX_EFFECT_NO_HEAP_WRITES, sp);
        if (poll_rc != VEX_POLL_CONTINUE) break;
        size_t rem = n - base;
        size_t tlen = rem < VEX_TILE_BODIES ? rem : VEX_TILE_BODIES;
        vex_soa_Body_t tile;
        tile.len = tlen; tile.cap = tlen; atomic_init(&tile.rc, 0);
        tile.x = x + base; tile.y = y + base; tile.vx = vx + base; tile.vy = vy + base;
        tile.mass = m + base; tile.dt_inv_m = dt_inv_tile;
        double tile_ke = 0.0;
        int32_t vrc = vex_export_step_bodies_vx(&tile, dt, (int64_t)steps_d, &tile_ke);
        if (vrc != 0) {{ vex_stack_guard_destroy(guard); napi_throw_error(env, "ERR_VEX_KERNEL", "w4_bodies.vx failed"); return NULL; }}
        total_ke += tile_ke;
    }}
    vex_stack_guard_destroy(guard);

    if (poll_rc != VEX_POLL_CONTINUE) {{
        if (poll_rc == VEX_POLL_TERMINATE) napi_throw_error(env, "ERR_VEX_TERMINATED", "VexStackGuard: TERMINATE");
        else if (poll_rc == VEX_POLL_WATCHDOG_TIMEOUT) napi_throw_error(env, "ERR_VEX_WATCHDOG_TIMEOUT", "VexStackGuard: WATCHDOG_TIMEOUT");
        else napi_throw_range_error(env, "ERR_VEX_STACK_OVERFLOW", "VexStackGuard: STACK_OVERFLOW");
        return NULL;
    }}
    napi_value out = NULL; napi_create_double(env, total_ke, &out); return out;
}}

/* 2. scanAndHash(buf [, seedLo, seedHi]) (calls w5_scan_hash.vx) */
static napi_value napi_scan_and_hash(napi_env env, napi_callback_info info) {{
    size_t argc = 3u; napi_value argv[3] = {{0}};
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1u) {{
        napi_throw_type_error(env, "ERR_VEX_ARGC", "Expected (buf[, seedLo, seedHi])"); return NULL;
    }}
    VexView view;
    if (!extract_view(env, argv[0], false, true, "buf", &view)) return NULL;
    uint64_t s0 = 0u, s1 = 0u;
    for (size_t i = 1u; i < argc; ++i) {{
        napi_valuetype vt = napi_undefined;
        if (napi_typeof(env, argv[i], &vt) == napi_ok && vt != napi_undefined) {{
            if (!get_u64_arg(env, argv[i], i == 1u ? &s0 : &s1)) {{ napi_throw_type_error(env, "ERR_VEX_INVALID_SEED", "Invalid seed"); return NULL; }}
        }}
    }}
    vex_buf_u8_t vbuf;
    vbuf.ptr = (uint8_t *)view.data; vbuf.len = (uint64_t)view.byte_length; vbuf.cap = vbuf.len; vbuf.detached = 0u;
    atomic_init(&vbuf.rc, 0);
    vex_struct_ScanSummary_t res = {{0}};
    int32_t rc = vex_export_scan_and_hash_vx(vbuf, s0, s1, &res);
    if (rc != 0) {{ napi_throw_error(env, "ERR_VEX_SCAN", "w5_scan_hash.vx failed"); return NULL; }}

    char hex[17]; snprintf(hex, sizeof(hex), "%016llx", (unsigned long long)res.hash);
    napi_value out = NULL; napi_create_object(env, &out);
    set_b(env, out, "validUtf8", res.valid_utf8 != 0u);
    set_d(env, out, "lines", (double)res.lines);
    set_d(env, out, "codepoints", (double)res.codepoints);
    set_d(env, out, "bytes", (double)res.bytes);
    set_bu64(env, out, "hash", res.hash);
    set_s(env, out, "hashHex", hex);
    set_d(env, out, "firstInvalidOffset", (double)res.first_invalid_offset);
    return out;
}}

/* 3. parseJsonSecure(buf [, maxDepth, seedLo, seedHi]) (calls w3_json_edge.vx) */
static napi_value napi_parse_json_secure(napi_env env, napi_callback_info info) {{
    size_t argc = 4u; napi_value argv[4] = {{0}};
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1u) {{
        napi_throw_type_error(env, "ERR_VEX_ARGC", "Expected (buf[, maxDepth, seedLo, seedHi])"); return NULL;
    }}
    VexView view;
    if (!extract_view(env, argv[0], false, true, "buf", &view)) return NULL;
    uint64_t max_depth = 64u, s0 = 0u, s1 = 0u;
    if (argc >= 2u) {{
        napi_valuetype vt = napi_undefined;
        if (napi_typeof(env, argv[1], &vt) == napi_ok && vt != napi_undefined) {{
            if (!get_u64_arg(env, argv[1], &max_depth)) {{ napi_throw_range_error(env, "ERR_VEX_INVALID_DEPTH", "maxDepth must be non-negative integer"); return NULL; }}
        }}
    }}
    for (size_t i = 2u; i < argc; ++i) {{
        napi_valuetype vt = napi_undefined;
        if (napi_typeof(env, argv[i], &vt) == napi_ok && vt != napi_undefined) {{
            if (!get_u64_arg(env, argv[i], i == 2u ? &s0 : &s1)) {{ napi_throw_type_error(env, "ERR_VEX_INVALID_SEED", "Invalid seed"); return NULL; }}
        }}
    }}
    vex_buf_u8_t vbuf;
    vbuf.ptr = (uint8_t *)view.data; vbuf.len = (uint64_t)view.byte_length; vbuf.cap = vbuf.len; vbuf.detached = 0u;
    atomic_init(&vbuf.rc, 0);
    uint64_t digest = 0u;
    int32_t rc = vex_export_parse_json_secure_vx(vbuf, max_depth, s0, s1, &digest);
    char hex[17]; snprintf(hex, sizeof(hex), "%016llx", (unsigned long long)digest);
    napi_value out = NULL; napi_create_object(env, &out);
    set_b(env, out, "valid", rc == 0);
    set_i(env, out, "code", rc);
    set_s(env, out, "errorName", vex_err_name(rc));
    set_bu64(env, out, "digest", digest);
    set_s(env, out, "digestHex", hex);
    set_d(env, out, "bytes", (double)view.byte_length);
    return out;
}}

/* 4. addonInfo() */
static napi_value napi_addon_info(napi_env env, napi_callback_info info) {{
    (void)info; uint32_t host_ver = 0u; napi_get_version(env, &host_ver);
    napi_value out = NULL; napi_create_object(env, &out);
    set_s(env, out, "name", "vex_addon_vx");
    set_u(env, out, "abiVersion", NAPI_VERSION);
    set_u(env, out, "hostNapiVersion", host_ver);
    set_b(env, out, "compiledFromVx", true);
    set_b(env, out, "retiredHandwrittenKernelsC", true);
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
    set_bu64(env, out, "zeroHashSentinel", VEX_K_ZERO_HASH);
    return out;
}}

static void reg_fn(napi_env env, napi_value exp, const char *name, napi_callback cb) {{
    napi_value fn = NULL;
    if (napi_create_function(env, name, NAPI_AUTO_LENGTH, cb, NULL, &fn) == napi_ok) {{
        napi_set_named_property(env, exp, name, fn);
    }}
}}

VEX_NAPI_MODULE_INIT() {{
    reg_fn(env, exports, "stepBodies", napi_step_bodies);
    reg_fn(env, exports, "scanAndHash", napi_scan_and_hash);
    reg_fn(env, exports, "parseJsonSecure", napi_parse_json_secure);
    reg_fn(env, exports, "addonInfo", napi_addon_info);
    return exports;
}}
"#,
        shims = SHARED_HOST_SHIMS_C
    )
}

/// Tiny C11 FaaS host shim linked alongside a `.vx`-compiled `TargetKind::Faas` object
/// to form a `dlopen`-loadable Edge Sandbox handler `.so`/`.dylib`.
pub fn render_faas_edge_shim_c(faas_export_fn: &str) -> String {
    format!(
        r#"/*
 * VEX Edge Sandbox FaaS Host Shim (links with .vx -> C11 TargetKind::Faas + libvex_hardening.a)
 */
{shims}

extern int32_t vex_export_{fn_name}(vex_buf_u8_t payload, uint64_t max_depth, uint64_t seed_lo, uint64_t seed_hi, uint64_t *vex_out);

#if defined(__GNUC__) || defined(__clang__)
__attribute__((visibility("default")))
#endif
int32_t vex_edge_invoke_guarded(
    const uint8_t *payload,
    size_t len,
    uint64_t max_depth,
    uint64_t seed_lo,
    uint64_t seed_hi,
    const VexStackGuard *guard,
    int32_t spin_dos,
    uint64_t *out_digest
) {{
    volatile uint64_t stack_anchor = 0u;
    uintptr_t sp = (uintptr_t)&stack_anchor;
    if (guard != NULL) {{
        int32_t act = vex_stack_guard_poll(guard, (uint8_t)VEX_EFFECT_NO_HEAP_WRITES, sp);
        if (act != (int32_t)VEX_POLL_CONTINUE) {{ return VEX_ERR_TERMINATE_CODE; }}
    }}
    if (spin_dos != 0) {{
        uint64_t acc = seed_lo ^ 0x9e3779b97f4a7c15ULL;
        for (uint64_t iter = 0u; ; ++iter) {{
            acc = (acc * 6364136223846793005ULL) + 1442695040888963407ULL;
            if ((iter & 1023u) == 0u && guard != NULL) {{
                int32_t act = vex_stack_guard_poll(guard, (uint8_t)VEX_EFFECT_NO_HEAP_WRITES, sp);
                if (act != (int32_t)VEX_POLL_CONTINUE) {{
                    stack_anchor = acc;
                    return VEX_ERR_TERMINATE_CODE;
                }}
            }}
        }}
    }}
    vex_buf_u8_t vbuf;
    vbuf.ptr = (len == 0u || payload == NULL) ? (uint8_t *)&k_vex_empty_byte : (uint8_t *)payload;
    vbuf.len = (uint64_t)len;
    vbuf.cap = (uint64_t)len;
    vbuf.detached = 0u;
    atomic_init(&vbuf.rc, 0);
    uint64_t digest = 0u;
    int32_t rc = vex_export_{fn_name}(vbuf, max_depth, seed_lo, seed_hi, &digest);
    if (rc == 0 && out_digest != NULL) {{ *out_digest = digest; }}
    return rc;
}}
"#,
        shims = SHARED_HOST_SHIMS_C,
        fn_name = faas_export_fn
    )
}
