/*
 * VURO Zero-Copy C-ABI & Wasm Interop Header (libvuro_ffi_wasm.a)
 * Strict C11 static_assert parity against Rust #[repr(C)] definitions in src/c_abi_bridge.rs.
 */
#ifndef VURO_FFI_H
#define VURO_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VURO_FFI_CACHE_LINE_ALIGN 64u
#define VURO_TABLE_VIEW_MAX_COLS  16u

#if defined(__cplusplus) && __cplusplus >= 201103L
#define VURO_FFI_ALIGNAS(n) alignas(n)
#define VURO_FFI_ALIGNOF(t) alignof(t)
#define VURO_FFI_STATIC_ASSERT(c, m) static_assert((c), m)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define VURO_FFI_ALIGNAS(n) _Alignas(n)
#define VURO_FFI_ALIGNOF(t) _Alignof(t)
#define VURO_FFI_STATIC_ASSERT(c, m) _Static_assert((c), m)
#else
#define VURO_FFI_ALIGNAS(n) __attribute__((aligned(n)))
#define VURO_FFI_ALIGNOF(t) __alignof__(t)
#define VURO_FFI_STATIC_ASSERT(c, m) typedef char vuro_sa_fail[(c) ? 1 : -1]
#endif

#define VURO_SLICE_FLAG_ALIGNED_64 (1u << 0)
#define VURO_SLICE_FLAG_MUTABLE    (1u << 1)
#define VURO_SLICE_FLAG_BORROWED   (1u << 2)
#define VURO_SLICE_FLAG_UTF8       (1u << 3)
#define VURO_SLICE_FLAG_IO_FIXED   (1u << 4)

#define VURO_FFI_COL_F32 0u
#define VURO_FFI_COL_F64 1u
#define VURO_FFI_COL_I32 2u
#define VURO_FFI_COL_I64 3u
#define VURO_FFI_COL_U32 4u
#define VURO_FFI_COL_U64 5u
#define VURO_FFI_COL_U8  6u
#define VURO_FFI_COL_BOOL 7u
#define VURO_FFI_COL_HANDLE 8u

#define VURO_FFI_OK                 0
#define VURO_FFI_ERR_NULL_PTR      -1
#define VURO_FFI_ERR_MISALIGNED    -2
#define VURO_FFI_ERR_BOUNDS        -3
#define VURO_FFI_ERR_INVALID_UTF8  -4
#define VURO_FFI_ERR_COL_TYPE      -5
#define VURO_FFI_ERR_READONLY      -6
#define VURO_FFI_ERR_IO            -7
#define VURO_FFI_ERR_CANONICAL_ABI -8
#define VURO_FFI_ERR_WASM_INVALID  -9

#define VURO_DOMAIN_NONE 0u
#define VURO_DOMAIN_FFI  1u
#define VURO_DOMAIN_MEM  2u
#define VURO_DOMAIN_IO   3u
#define VURO_DOMAIN_WASM 4u

typedef struct VuroSliceF64 {
    double *ptr;
    uint64_t len;
    uint64_t cap;
    uint32_t align_bytes;
    uint32_t flags;
} VuroSliceF64;

typedef struct VuroSliceU8 {
    uint8_t *ptr;
    uint64_t len;
    uint64_t cap;
    uint32_t align_bytes;
    uint32_t flags;
} VuroSliceU8;

typedef struct VuroStrC {
    const uint8_t *ptr;
    size_t len;
} VuroStrC;

typedef struct VuroHandleC {
    VURO_FFI_ALIGNAS(8) uint32_t idx;
    uint32_t gen;
} VuroHandleC;

typedef struct VuroErrorC {
    int32_t code;
    uint32_t domain;
    const uint8_t *msg_ptr;
    uint64_t msg_len;
} VuroErrorC;

typedef struct VuroTableView {
    uint64_t row_count;
    uint64_t row_cap;
    uint32_t col_count;
    uint32_t flags;
    uint64_t *mask_words;
    uint64_t mask_word_count;
    void *col_ptrs[VURO_TABLE_VIEW_MAX_COLS];
    uint32_t col_types[VURO_TABLE_VIEW_MAX_COLS];
} VuroTableView;

/* Compile-time C11 layout parity assertions (exact match with Rust #[repr(C)]) */
VURO_FFI_STATIC_ASSERT(sizeof(VuroHandleC) == 8u && VURO_FFI_ALIGNOF(VuroHandleC) == 8u, "VuroHandleC size/align");
VURO_FFI_STATIC_ASSERT(offsetof(VuroHandleC, idx) == 0u && offsetof(VuroHandleC, gen) == 4u, "VuroHandleC offsets");

#if UINTPTR_MAX == UINT64_MAX
VURO_FFI_STATIC_ASSERT(sizeof(VuroSliceF64) == 32u && VURO_FFI_ALIGNOF(VuroSliceF64) == 8u, "VuroSliceF64 layout");
VURO_FFI_STATIC_ASSERT(offsetof(VuroSliceF64, ptr) == 0u && offsetof(VuroSliceF64, len) == 8u &&
                      offsetof(VuroSliceF64, cap) == 16u && offsetof(VuroSliceF64, align_bytes) == 24u &&
                      offsetof(VuroSliceF64, flags) == 28u, "VuroSliceF64 offsets");
VURO_FFI_STATIC_ASSERT(sizeof(VuroSliceU8) == 32u && VURO_FFI_ALIGNOF(VuroSliceU8) == 8u, "VuroSliceU8 layout");
VURO_FFI_STATIC_ASSERT(offsetof(VuroSliceU8, ptr) == 0u && offsetof(VuroSliceU8, len) == 8u &&
                      offsetof(VuroSliceU8, cap) == 16u && offsetof(VuroSliceU8, align_bytes) == 24u &&
                      offsetof(VuroSliceU8, flags) == 28u, "VuroSliceU8 offsets");
VURO_FFI_STATIC_ASSERT(sizeof(VuroStrC) == 16u && VURO_FFI_ALIGNOF(VuroStrC) == 8u &&
                      offsetof(VuroStrC, ptr) == 0u && offsetof(VuroStrC, len) == 8u, "VuroStrC layout");
VURO_FFI_STATIC_ASSERT(sizeof(VuroErrorC) == 24u && VURO_FFI_ALIGNOF(VuroErrorC) == 8u &&
                      offsetof(VuroErrorC, code) == 0u && offsetof(VuroErrorC, domain) == 4u &&
                      offsetof(VuroErrorC, msg_ptr) == 8u && offsetof(VuroErrorC, msg_len) == 16u, "VuroErrorC layout");
VURO_FFI_STATIC_ASSERT(sizeof(VuroTableView) == 232u && VURO_FFI_ALIGNOF(VuroTableView) == 8u &&
                      offsetof(VuroTableView, row_count) == 0u && offsetof(VuroTableView, row_cap) == 8u &&
                      offsetof(VuroTableView, col_count) == 16u && offsetof(VuroTableView, flags) == 20u &&
                      offsetof(VuroTableView, mask_words) == 24u && offsetof(VuroTableView, mask_word_count) == 32u &&
                      offsetof(VuroTableView, col_ptrs) == 40u && offsetof(VuroTableView, col_types) == 168u, "VuroTableView layout");
#elif UINTPTR_MAX == UINT32_MAX
VURO_FFI_STATIC_ASSERT(sizeof(VuroSliceF64) == 32u && sizeof(VuroSliceU8) == 32u &&
                      sizeof(VuroStrC) == 8u && sizeof(VuroErrorC) == 24u, "wasm32 layout");
#endif

VuroErrorC vuro_ffi_abi_layout_check(uint64_t *out_sizes, uint64_t *out_aligns);
VuroErrorC vuro_ffi_slice_f64_validate(const VuroSliceF64 *slice);
VuroErrorC vuro_ffi_slice_u8_validate(const VuroSliceU8 *slice);
VuroErrorC vuro_ffi_table_view_validate(const VuroTableView *view);
VuroErrorC vuro_ffi_str_validate_zero_copy(const VuroSliceU8 *slice, uint64_t *out_char_count, uintptr_t *out_ptr_addr);
VuroErrorC vuro_ffi_table_column_f64(const VuroTableView *view, uint32_t col_idx, VuroSliceF64 *out_slice);
VuroErrorC vuro_ffi_f64_axpy_zero_copy(VuroSliceF64 *dst, const VuroSliceF64 *src, double alpha, double *out_sum, uintptr_t *out_dst_addr);
VuroErrorC vuro_ffi_table_masked_sum_f64(const VuroTableView *view, uint32_t col_idx, double *out_sum, uintptr_t *out_col_addr);
VuroHandleC vuro_ffi_handle_pack_roundtrip(uint32_t idx, uint32_t gen, uint64_t *out_packed);
VuroErrorC vuro_ffi_io_fixed_slice_roundtrip(VuroSliceU8 *buf, uint32_t *out_checksum);
uint64_t vuro_ffi_monotonic_now_ns(void);

#ifdef __cplusplus
}
#endif
#endif /* VURO_FFI_H */
