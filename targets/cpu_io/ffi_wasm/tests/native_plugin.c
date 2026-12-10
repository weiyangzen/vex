/*
 * VURO Zero-Copy Native C11 Plugin & C->VURO Staticlib Roundtrip Harness
 *
 * Compiled in two modes:
 *   1. Shared library (-shared -fPIC) loaded directly by Rust tests across
 *      the C-ABI boundary to prove zero-copy pointer identity (in_ptr == out_ptr)
 *      and nanosecond call overhead over 1M-element 64B-aligned columns.
 *   2. Executable (-DVURO_NATIVE_PLUGIN_MAIN) linked directly against
 *      libvuro_ffi_wasm.a to verify C -> VURO exported C-ABI symbols.
 */

#include "vuro_ffi.h"

#include <stddef.h>
#include <stdint.h>

static VuroErrorC make_ok(void) {
    VuroErrorC e = { VURO_FFI_OK, VURO_DOMAIN_NONE, NULL, 0u };
    return e;
}

static VuroErrorC make_err(int32_t code, const char *msg, uint64_t len) {
    VuroErrorC e = { code, VURO_DOMAIN_FFI, (const uint8_t *)msg, len };
    return e;
}

VuroErrorC plugin_c_abi_layout_report(uint64_t *out_sizes, uint64_t *out_aligns) {
    if (!out_sizes || !out_aligns) {
        return make_err(VURO_FFI_ERR_NULL_PTR, "null out buf", 12u);
    }
    out_sizes[0] = (uint64_t)sizeof(VuroSliceF64);
    out_sizes[1] = (uint64_t)sizeof(VuroSliceU8);
    out_sizes[2] = (uint64_t)sizeof(VuroTableView);
    out_sizes[3] = (uint64_t)sizeof(VuroHandleC);
    out_sizes[4] = (uint64_t)sizeof(VuroErrorC);

    out_aligns[0] = (uint64_t)VURO_FFI_ALIGNOF(VuroSliceF64);
    out_aligns[1] = (uint64_t)VURO_FFI_ALIGNOF(VuroSliceU8);
    out_aligns[2] = (uint64_t)VURO_FFI_ALIGNOF(VuroTableView);
    out_aligns[3] = (uint64_t)VURO_FFI_ALIGNOF(VuroHandleC);
    out_aligns[4] = (uint64_t)VURO_FFI_ALIGNOF(VuroErrorC);
    return make_ok();
}

/** Mutates a 64B-aligned f64 column in place (0 copies, 0 allocations) and returns its address. */
VuroErrorC plugin_scale_f64_inplace(
    VuroSliceF64 *col,
    double scale,
    double bias,
    double *out_sum,
    uintptr_t *out_ptr_addr) {
    if (!col || (!col->ptr && col->len > 0u)) {
        return make_err(VURO_FFI_ERR_NULL_PTR, "null col", 8u);
    }
    if ((col->flags & VURO_SLICE_FLAG_MUTABLE) == 0u) {
        return make_err(VURO_FFI_ERR_READONLY, "readonly", 8u);
    }
    if ((col->flags & VURO_SLICE_FLAG_ALIGNED_64) != 0u &&
        (((uintptr_t)col->ptr) % VURO_FFI_CACHE_LINE_ALIGN) != 0u) {
        return make_err(VURO_FFI_ERR_MISALIGNED, "misaligned 64B", 14u);
    }
    double *p = col->ptr;
    uint64_t n = col->len;
    double acc = 0.0;
    for (uint64_t i = 0u; i < n; ++i) {
        double v = p[i] * scale + bias;
        p[i] = v;
        acc += v;
    }
    if (out_sum) { *out_sum = acc; }
    if (out_ptr_addr) { *out_ptr_addr = (uintptr_t)p; }
    return make_ok();
}

/** In-place masked AXPY directly over SoaTable columns exposed via VuroTableView (0 copies). */
VuroErrorC plugin_table_axpy_masked(
    VuroTableView *tbl,
    uint32_t dst_col,
    uint32_t src_col,
    double alpha,
    double *out_sum,
    uintptr_t *out_dst_addr,
    uintptr_t *out_src_addr) {
    if (!tbl || dst_col >= tbl->col_count || src_col >= tbl->col_count) {
        return make_err(VURO_FFI_ERR_BOUNDS, "bad col idx", 11u);
    }
    if (tbl->col_types[dst_col] != VURO_FFI_COL_F64 || tbl->col_types[src_col] != VURO_FFI_COL_F64) {
        return make_err(VURO_FFI_ERR_COL_TYPE, "col not f64", 11u);
    }
    double *dst = (double *)tbl->col_ptrs[dst_col];
    const double *src = (const double *)tbl->col_ptrs[src_col];
    if ((((uintptr_t)dst) % VURO_FFI_CACHE_LINE_ALIGN) != 0u ||
        (((uintptr_t)src) % VURO_FFI_CACHE_LINE_ALIGN) != 0u) {
        return make_err(VURO_FFI_ERR_MISALIGNED, "table col align", 15u);
    }
    double sum = 0.0;
    uint64_t n = tbl->row_count;
    for (uint64_t w = 0u; w < tbl->mask_word_count; ++w) {
        uint64_t bits = tbl->mask_words[w];
        uint64_t base = w << 6u;
        while (bits != 0u) {
            uint64_t tz = (uint64_t)__builtin_ctzll(bits);
            uint64_t idx = base + tz;
            if (idx < n) {
                double v = dst[idx] + alpha * src[idx];
                dst[idx] = v;
                sum += v;
            }
            bits &= (bits - 1u);
        }
    }
    if (out_sum) { *out_sum = sum; }
    if (out_dst_addr) { *out_dst_addr = (uintptr_t)dst; }
    if (out_src_addr) { *out_src_addr = (uintptr_t)src; }
    return make_ok();
}

/** Zero-copy UTF-8 VuroStr scan: counts ASCII bytes and computes FNV-1a-64 directly on input ptr. */
VuroErrorC plugin_utf8_scan_zero_copy(
    const VuroSliceU8 *s,
    uint64_t *out_ascii_count,
    uint64_t *out_fnv1a,
    uintptr_t *out_ptr_addr) {
    if (!s || (!s->ptr && s->len > 0u)) {
        return make_err(VURO_FFI_ERR_NULL_PTR, "null str", 8u);
    }
    uint64_t ascii = 0u;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (uint64_t i = 0u; i < s->len; ++i) {
        uint8_t b = s->ptr[i];
        ascii += (uint64_t)(b < 0x80u);
        h ^= (uint64_t)b;
        h *= 0x00000100000001b3ULL;
    }
    if (out_ascii_count) { *out_ascii_count = ascii; }
    if (out_fnv1a) { *out_fnv1a = h; }
    if (out_ptr_addr) { *out_ptr_addr = (uintptr_t)s->ptr; }
    return make_ok();
}

VuroHandleC plugin_handle_echo(VuroHandleC h) {
    VuroHandleC out;
    out.idx = h.idx;
    out.gen = h.gen;
    return out;
}

uint64_t plugin_noop_call(uint64_t x) {
    return x ^ 0x9E3779B97F4A7C15ULL;
}

#ifdef VURO_NATIVE_PLUGIN_MAIN
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    uint64_t rust_sz[5] = {0}, rust_al[5] = {0};
    uint64_t c_sz[5] = {0}, c_al[5] = {0};
    assert(vuro_ffi_abi_layout_check(rust_sz, rust_al).code == VURO_FFI_OK);
    assert(plugin_c_abi_layout_report(c_sz, c_al).code == VURO_FFI_OK);
    for (int i = 0; i < 5; ++i) {
        assert(rust_sz[i] == c_sz[i]);
        assert(rust_al[i] == c_al[i]);
    }

    VURO_FFI_ALIGNAS(64) double dst_buf[128];
    VURO_FFI_ALIGNAS(64) double src_buf[128];
    for (size_t i = 0; i < 128u; ++i) {
        dst_buf[i] = 1.0;
        src_buf[i] = (double)i;
    }
    VuroSliceF64 dst = { dst_buf, 128u, 128u, 64u, VURO_SLICE_FLAG_ALIGNED_64 | VURO_SLICE_FLAG_MUTABLE };
    VuroSliceF64 src = { src_buf, 128u, 128u, 64u, VURO_SLICE_FLAG_ALIGNED_64 };
    double sum = 0.0;
    uintptr_t out_addr = 0u;
    assert(vuro_ffi_f64_axpy_zero_copy(&dst, &src, 2.0, &sum, &out_addr).code == VURO_FFI_OK);
    assert(out_addr == (uintptr_t)dst_buf);
    assert(sum == 128.0 + 2.0 * (127.0 * 128.0 / 2.0));

    const char *utf8 = "VURO-C11-ZeroCopy-\xF0\x9F\x9A\x80";
    VuroSliceU8 sview = { (uint8_t *)utf8, (uint64_t)strlen(utf8), (uint64_t)strlen(utf8), 1u, VURO_SLICE_FLAG_UTF8 };
    uint64_t chars = 0u;
    uintptr_t str_addr = 0u;
    assert(vuro_ffi_str_validate_zero_copy(&sview, &chars, &str_addr).code == VURO_FFI_OK);
    assert(chars == 18u);
    assert(str_addr == (uintptr_t)utf8);

    uint64_t packed = 0u;
    VuroHandleC h = vuro_ffi_handle_pack_roundtrip(77u, 9u, &packed);
    assert(h.idx == 77u && h.gen == 9u && packed == (((uint64_t)9u << 32u) | 77u));
    assert(vuro_ffi_monotonic_now_ns() > 0u);

    printf("[OK] C11 native_plugin <-> libvuro_ffi_wasm.a staticlib roundtrip passed (0 copies)\n");
    return 0;
}
#endif
