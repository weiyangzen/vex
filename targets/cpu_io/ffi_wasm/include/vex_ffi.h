/*
 * VEX Zero-Copy C-ABI & Wasm Interop Header (libvex_ffi_wasm.a)
 * Strict C11 static_assert parity against Rust #[repr(C)] definitions in src/c_abi_bridge.rs.
 */
#ifndef VEX_FFI_H
#define VEX_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VEX_FFI_CACHE_LINE_ALIGN 64u
#define VEX_TABLE_VIEW_MAX_COLS  16u

#if defined(__cplusplus) && __cplusplus >= 201103L
#define VEX_FFI_ALIGNAS(n) alignas(n)
#define VEX_FFI_ALIGNOF(t) alignof(t)
#define VEX_FFI_STATIC_ASSERT(c, m) static_assert((c), m)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define VEX_FFI_ALIGNAS(n) _Alignas(n)
#define VEX_FFI_ALIGNOF(t) _Alignof(t)
#define VEX_FFI_STATIC_ASSERT(c, m) _Static_assert((c), m)
#else
#define VEX_FFI_ALIGNAS(n) __attribute__((aligned(n)))
#define VEX_FFI_ALIGNOF(t) __alignof__(t)
#define VEX_FFI_STATIC_ASSERT(c, m) typedef char vex_sa_fail[(c) ? 1 : -1]
#endif

#define VEX_SLICE_FLAG_ALIGNED_64 (1u << 0)
#define VEX_SLICE_FLAG_MUTABLE    (1u << 1)
#define VEX_SLICE_FLAG_BORROWED   (1u << 2)
#define VEX_SLICE_FLAG_UTF8       (1u << 3)
#define VEX_SLICE_FLAG_IO_FIXED   (1u << 4)

#define VEX_FFI_COL_F32 0u
#define VEX_FFI_COL_F64 1u
#define VEX_FFI_COL_I32 2u
#define VEX_FFI_COL_I64 3u
#define VEX_FFI_COL_U32 4u
#define VEX_FFI_COL_U64 5u
#define VEX_FFI_COL_U8  6u
#define VEX_FFI_COL_BOOL 7u
#define VEX_FFI_COL_HANDLE 8u

#define VEX_FFI_OK                 0
#define VEX_FFI_ERR_NULL_PTR      -1
#define VEX_FFI_ERR_MISALIGNED    -2
#define VEX_FFI_ERR_BOUNDS        -3
#define VEX_FFI_ERR_INVALID_UTF8  -4
#define VEX_FFI_ERR_COL_TYPE      -5
#define VEX_FFI_ERR_READONLY      -6
#define VEX_FFI_ERR_IO            -7
#define VEX_FFI_ERR_CANONICAL_ABI -8
#define VEX_FFI_ERR_WASM_INVALID  -9

#define VEX_DOMAIN_NONE 0u
#define VEX_DOMAIN_FFI  1u
#define VEX_DOMAIN_MEM  2u
#define VEX_DOMAIN_IO   3u
#define VEX_DOMAIN_WASM 4u

typedef struct VexSliceF64 {
    double *ptr;
    uint64_t len;
    uint64_t cap;
    uint32_t align_bytes;
    uint32_t flags;
} VexSliceF64;

typedef struct VexSliceU8 {
    uint8_t *ptr;
    uint64_t len;
    uint64_t cap;
    uint32_t align_bytes;
    uint32_t flags;
} VexSliceU8;

typedef struct VexStrC {
    const uint8_t *ptr;
    size_t len;
} VexStrC;

typedef struct VexHandleC {
    VEX_FFI_ALIGNAS(8) uint32_t idx;
    uint32_t gen;
} VexHandleC;

typedef struct VexErrorC {
    int32_t code;
    uint32_t domain;
    const uint8_t *msg_ptr;
    uint64_t msg_len;
} VexErrorC;

typedef struct VexTableView {
    uint64_t row_count;
    uint64_t row_cap;
    uint32_t col_count;
    uint32_t flags;
    uint64_t *mask_words;
    uint64_t mask_word_count;
    void *col_ptrs[VEX_TABLE_VIEW_MAX_COLS];
    uint32_t col_types[VEX_TABLE_VIEW_MAX_COLS];
} VexTableView;

/* Compile-time C11 layout parity assertions (exact match with Rust #[repr(C)]) */
VEX_FFI_STATIC_ASSERT(sizeof(VexHandleC) == 8u && VEX_FFI_ALIGNOF(VexHandleC) == 8u, "VexHandleC size/align");
VEX_FFI_STATIC_ASSERT(offsetof(VexHandleC, idx) == 0u && offsetof(VexHandleC, gen) == 4u, "VexHandleC offsets");

#if UINTPTR_MAX == UINT64_MAX
VEX_FFI_STATIC_ASSERT(sizeof(VexSliceF64) == 32u && VEX_FFI_ALIGNOF(VexSliceF64) == 8u, "VexSliceF64 layout");
VEX_FFI_STATIC_ASSERT(offsetof(VexSliceF64, ptr) == 0u && offsetof(VexSliceF64, len) == 8u &&
                      offsetof(VexSliceF64, cap) == 16u && offsetof(VexSliceF64, align_bytes) == 24u &&
                      offsetof(VexSliceF64, flags) == 28u, "VexSliceF64 offsets");
VEX_FFI_STATIC_ASSERT(sizeof(VexSliceU8) == 32u && VEX_FFI_ALIGNOF(VexSliceU8) == 8u, "VexSliceU8 layout");
VEX_FFI_STATIC_ASSERT(offsetof(VexSliceU8, ptr) == 0u && offsetof(VexSliceU8, len) == 8u &&
                      offsetof(VexSliceU8, cap) == 16u && offsetof(VexSliceU8, align_bytes) == 24u &&
                      offsetof(VexSliceU8, flags) == 28u, "VexSliceU8 offsets");
VEX_FFI_STATIC_ASSERT(sizeof(VexStrC) == 16u && VEX_FFI_ALIGNOF(VexStrC) == 8u &&
                      offsetof(VexStrC, ptr) == 0u && offsetof(VexStrC, len) == 8u, "VexStrC layout");
VEX_FFI_STATIC_ASSERT(sizeof(VexErrorC) == 24u && VEX_FFI_ALIGNOF(VexErrorC) == 8u &&
                      offsetof(VexErrorC, code) == 0u && offsetof(VexErrorC, domain) == 4u &&
                      offsetof(VexErrorC, msg_ptr) == 8u && offsetof(VexErrorC, msg_len) == 16u, "VexErrorC layout");
VEX_FFI_STATIC_ASSERT(sizeof(VexTableView) == 232u && VEX_FFI_ALIGNOF(VexTableView) == 8u &&
                      offsetof(VexTableView, row_count) == 0u && offsetof(VexTableView, row_cap) == 8u &&
                      offsetof(VexTableView, col_count) == 16u && offsetof(VexTableView, flags) == 20u &&
                      offsetof(VexTableView, mask_words) == 24u && offsetof(VexTableView, mask_word_count) == 32u &&
                      offsetof(VexTableView, col_ptrs) == 40u && offsetof(VexTableView, col_types) == 168u, "VexTableView layout");
#elif UINTPTR_MAX == UINT32_MAX
VEX_FFI_STATIC_ASSERT(sizeof(VexSliceF64) == 32u && sizeof(VexSliceU8) == 32u &&
                      sizeof(VexStrC) == 8u && sizeof(VexErrorC) == 24u, "wasm32 layout");
#endif

VexErrorC vex_ffi_abi_layout_check(uint64_t *out_sizes, uint64_t *out_aligns);
VexErrorC vex_ffi_slice_f64_validate(const VexSliceF64 *slice);
VexErrorC vex_ffi_slice_u8_validate(const VexSliceU8 *slice);
VexErrorC vex_ffi_table_view_validate(const VexTableView *view);
VexErrorC vex_ffi_str_validate_zero_copy(const VexSliceU8 *slice, uint64_t *out_char_count, uintptr_t *out_ptr_addr);
VexErrorC vex_ffi_table_column_f64(const VexTableView *view, uint32_t col_idx, VexSliceF64 *out_slice);
VexErrorC vex_ffi_f64_axpy_zero_copy(VexSliceF64 *dst, const VexSliceF64 *src, double alpha, double *out_sum, uintptr_t *out_dst_addr);
VexErrorC vex_ffi_table_masked_sum_f64(const VexTableView *view, uint32_t col_idx, double *out_sum, uintptr_t *out_col_addr);
VexHandleC vex_ffi_handle_pack_roundtrip(uint32_t idx, uint32_t gen, uint64_t *out_packed);
VexErrorC vex_ffi_io_fixed_slice_roundtrip(VexSliceU8 *buf, uint32_t *out_checksum);
uint64_t vex_ffi_monotonic_now_ns(void);

#ifdef __cplusplus
}
#endif
#endif /* VEX_FFI_H */
