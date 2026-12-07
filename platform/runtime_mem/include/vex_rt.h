/*
 * VEX Zero-GC Memory Substrate C-ABI Header (libvex_runtime_mem.a)
 *
 * Exposes 64-byte aligned bump Arenas, columnar SoA slab allocators & tables,
 * generational Pools/Handles, Koka-style Perceus FBIP refcount/reuse tokens,
 * and native UTF-8 zero-copy string slices for direct MLIR/LLVM lowering.
 */

#ifndef VEX_RT_H
#define VEX_RT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 64-byte cache-line / AVX-512 alignment contract */
#define VEX_CACHE_LINE_ALIGN 64u

#if defined(__cplusplus) && __cplusplus >= 201103L
#define VEX_ALIGNAS(n) alignas(n)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define VEX_ALIGNAS(n) _Alignas(n)
#elif defined(__GNUC__) || defined(__clang__)
#define VEX_ALIGNAS(n) __attribute__((aligned(n)))
#elif defined(_MSC_VER)
#define VEX_ALIGNAS(n) __declspec(align(n))
#else
#define VEX_ALIGNAS(n)
#endif

/* =========================================================================
 * Core Value ABI Types
 * ========================================================================= */

/** Opaque lexical bump-pointer slab arena. */
typedef struct VexArena VexArena;

/** Snapshot mark enabling O(1) scoped lexical arena rewind. */
typedef struct VexArenaMark {
    size_t slab_idx;
    size_t offset;
    size_t total_allocated;
    uint64_t epoch;
} VexArenaMark;

/** 64-bit generational handle { idx: u32, gen: u32 } (8 bytes, 8-byte aligned). */
typedef struct VexHandle {
    VEX_ALIGNAS(8) uint32_t idx;
    uint32_t gen;
} VexHandle;

/** Native UTF-8 non-owning immutable string slice (16 bytes, 8-byte aligned). */
typedef struct VexStr {
    const uint8_t *ptr;
    size_t len;
} VexStr;

/** Opaque dynamic columnar SoA table with 64-byte aligned columns + active bitmask. */
typedef struct VexSoaTable VexSoaTable;

/** Opaque type-erased generational Pool. */
typedef struct VexRawPool VexRawPool;

/** Column type tags for vex_soa_table_create(). */
typedef enum VexColType {
    VEX_COL_F32 = 0,
    VEX_COL_F64 = 1,
    VEX_COL_I32 = 2,
    VEX_COL_I64 = 3,
    VEX_COL_U32 = 4,
    VEX_COL_U64 = 5,
    VEX_COL_U8 = 6,
    VEX_COL_BOOL = 7,
    VEX_COL_HANDLE = 8
} VexColType;

/* =========================================================================
 * Lexical Bump Arena API
 * ========================================================================= */

/** Creates a 64-byte aligned bump arena (initial_bytes == 0 defaults to 64 KiB). */
VexArena *vex_arena_create(size_t initial_bytes);

/** Allocates size bytes aligned to align (align == 0 defaults to 64 bytes). */
void *vex_arena_alloc(VexArena *arena, size_t size, size_t align);

/** Allocates size zero-initialized bytes aligned to align (align == 0 defaults to 64). */
void *vex_arena_alloc_zeroed(VexArena *arena, size_t size, size_t align);

/** Captures an O(1) rewind mark for a lexical scope. */
VexArenaMark vex_arena_mark(const VexArena *arena);

/** Rewinds arena back to mark in O(1); returns false if stale or invalid. */
bool vex_arena_rewind(VexArena *arena, VexArenaMark mark);

/** Resets arena in O(1) time while retaining allocated slabs for warm reuse. */
void vex_arena_reset(VexArena *arena);

/** Returns total payload bytes handed out since creation or last reset/rewind. */
size_t vex_arena_bytes_used(const VexArena *arena);

/** Destroys arena and frees all backing slabs (NULL-safe). */
void vex_arena_destroy(VexArena *arena);

/* =========================================================================
 * Columnar SoA Slab & Table API
 * ========================================================================= */

/** Allocates a 64-byte aligned zeroed column of count elements. */
float *vex_soa_alloc_col_f32(size_t count);
double *vex_soa_alloc_col_f64(size_t count);
int64_t *vex_soa_alloc_col_i64(size_t count);
int32_t *vex_soa_alloc_col_i32(size_t count);
uint64_t *vex_soa_alloc_col_u64(size_t count);
uint32_t *vex_soa_alloc_col_u32(size_t count);
uint8_t *vex_soa_alloc_col_u8(size_t count);

/** Returns the element count of a column allocated by vex_soa_alloc_col_*. */
size_t vex_soa_col_len(const void *col_ptr);

/** Frees a column allocated by vex_soa_alloc_col_* (NULL-safe). */
void vex_soa_free_col(void *col_ptr);

/** Dynamic multi-column 64-byte aligned SoA table with active bitmask. */
VexSoaTable *vex_soa_table_create(const uint32_t *col_types, size_t num_cols, size_t initial_cap);
void vex_soa_table_destroy(VexSoaTable *tbl);
bool vex_soa_table_resize(VexSoaTable *tbl, size_t new_len);
size_t vex_soa_table_len(const VexSoaTable *tbl);
size_t vex_soa_table_col_count(const VexSoaTable *tbl);
void *vex_soa_table_col_ptr(VexSoaTable *tbl, size_t col_idx);
uint64_t *vex_soa_table_mask_words(VexSoaTable *tbl, size_t *out_word_count);
size_t vex_soa_table_active_count(const VexSoaTable *tbl);

/* =========================================================================
 * Generational Pool / Handle API
 * ========================================================================= */

VexRawPool *vex_pool_create(size_t elem_size, size_t elem_align, size_t initial_cap);
void vex_pool_destroy(VexRawPool *pool);
VexHandle vex_pool_alloc(VexRawPool *pool, const void *src_val);
void *vex_pool_get(VexRawPool *pool, VexHandle h);
bool vex_pool_free(VexRawPool *pool, VexHandle h);
size_t vex_pool_len(const VexRawPool *pool);

/* =========================================================================
 * Perceus FBIP Refcount & Reuse Token API
 * ========================================================================= */

/** Allocates a Perceus block (rc = 0, payload 16-byte aligned right after header). */
void *vex_perceus_alloc(size_t payload_size, uint16_t tag, uint16_t scan_fsize);

/** Overwrites reuse_token in-place (0 allocator calls when size matches), or allocates if NULL. */
void *vex_perceus_alloc_at(void *reuse_token, size_t payload_size, uint16_t tag, uint16_t scan_fsize);

/** Increments refcount (non-atomic when rc >= 0; atomic when rc < 0). */
void vex_perceus_dup(void *payload);

/** Returns true iff payload is uniquely owned (rc == 0 fast check). */
bool vex_perceus_is_unique(const void *payload);

/** Promotes a thread-local block into the negative atomic range for cross-thread sharing. */
void vex_perceus_make_shared(void *payload);

/** Reads raw signed 32-bit refcount (0 = unique, >0 = local shared, <0 = atomic). */
int32_t vex_perceus_rc(const void *payload);

/** If unique, returns payload as a reuse token without freeing; else decrements rc and returns NULL. */
void *vex_perceus_drop_reuse(void *payload);

/** Decrements refcount and frees block immediately if last owner (returns true if freed). */
bool vex_perceus_drop(void *payload);

/** Releases an unused reuse token returned by vex_perceus_drop_reuse() (NULL-safe). */
void vex_perceus_free_token(void *reuse_token);

/* =========================================================================
 * Native UTF-8 VexStr API
 * ========================================================================= */

/** Validates UTF-8 and returns a zero-copy VexStr ({NULL, 0} on invalid UTF-8). */
VexStr vex_str_from_utf8(const uint8_t *ptr, size_t len);
bool vex_str_is_valid_utf8(const uint8_t *ptr, size_t len);
bool vex_str_eq(VexStr a, VexStr b);
size_t vex_str_char_count(VexStr s);
VexStr vex_str_arena_copy(VexArena *arena, VexStr s);

#ifdef __cplusplus
}
#endif

#endif /* VEX_RT_H */
