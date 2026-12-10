/*
 * VURO Zero-GC Memory Substrate C-ABI Header (libvuro_runtime_mem.a)
 *
 * Exposes 64-byte aligned bump Arenas, columnar SoA slab allocators & tables,
 * generational Pools/Handles, Koka-style Perceus FBIP refcount/reuse tokens,
 * and native UTF-8 zero-copy string slices for direct MLIR/LLVM lowering.
 */

#ifndef VURO_RT_H
#define VURO_RT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 64-byte cache-line / AVX-512 alignment contract */
#define VURO_CACHE_LINE_ALIGN 64u

#if defined(__cplusplus) && __cplusplus >= 201103L
#define VURO_ALIGNAS(n) alignas(n)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define VURO_ALIGNAS(n) _Alignas(n)
#elif defined(__GNUC__) || defined(__clang__)
#define VURO_ALIGNAS(n) __attribute__((aligned(n)))
#elif defined(_MSC_VER)
#define VURO_ALIGNAS(n) __declspec(align(n))
#else
#define VURO_ALIGNAS(n)
#endif

/* =========================================================================
 * Core Value ABI Types
 * ========================================================================= */

/** Opaque lexical bump-pointer slab arena. */
typedef struct VuroArena VuroArena;

/** Snapshot mark enabling O(1) scoped lexical arena rewind. */
typedef struct VuroArenaMark {
    size_t slab_idx;
    size_t offset;
    size_t total_allocated;
    uint64_t epoch;
} VuroArenaMark;

/** 64-bit generational handle { idx: u32, gen: u32 } (8 bytes, 8-byte aligned). */
typedef struct VuroHandle {
    VURO_ALIGNAS(8) uint32_t idx;
    uint32_t gen;
} VuroHandle;

/** Native UTF-8 non-owning immutable string slice (16 bytes, 8-byte aligned). */
typedef struct VuroStr {
    const uint8_t *ptr;
    size_t len;
} VuroStr;

/** Opaque dynamic columnar SoA table with 64-byte aligned columns + active bitmask. */
typedef struct VuroSoaTable VuroSoaTable;

/** Opaque type-erased generational Pool. */
typedef struct VuroRawPool VuroRawPool;

/** Column type tags for vuro_soa_table_create(). */
typedef enum VuroColType {
    VURO_COL_F32 = 0,
    VURO_COL_F64 = 1,
    VURO_COL_I32 = 2,
    VURO_COL_I64 = 3,
    VURO_COL_U32 = 4,
    VURO_COL_U64 = 5,
    VURO_COL_U8 = 6,
    VURO_COL_BOOL = 7,
    VURO_COL_HANDLE = 8
} VuroColType;

/* =========================================================================
 * Lexical Bump Arena API
 * ========================================================================= */

/** Creates a 64-byte aligned bump arena (initial_bytes == 0 defaults to 64 KiB). */
VuroArena *vuro_arena_create(size_t initial_bytes);

/** Allocates size bytes aligned to align (align == 0 defaults to 64 bytes). */
void *vuro_arena_alloc(VuroArena *arena, size_t size, size_t align);

/** Allocates size zero-initialized bytes aligned to align (align == 0 defaults to 64). */
void *vuro_arena_alloc_zeroed(VuroArena *arena, size_t size, size_t align);

/** Captures an O(1) rewind mark for a lexical scope. */
VuroArenaMark vuro_arena_mark(const VuroArena *arena);

/** Rewinds arena back to mark in O(1); returns false if stale or invalid. */
bool vuro_arena_rewind(VuroArena *arena, VuroArenaMark mark);

/** Resets arena in O(1) time while retaining allocated slabs for warm reuse. */
void vuro_arena_reset(VuroArena *arena);

/** Returns total payload bytes handed out since creation or last reset/rewind. */
size_t vuro_arena_bytes_used(const VuroArena *arena);

/** Destroys arena and frees all backing slabs (NULL-safe). */
void vuro_arena_destroy(VuroArena *arena);

/* =========================================================================
 * Columnar SoA Slab & Table API
 * ========================================================================= */

/** Allocates a 64-byte aligned zeroed column of count elements. */
float *vuro_soa_alloc_col_f32(size_t count);
double *vuro_soa_alloc_col_f64(size_t count);
int64_t *vuro_soa_alloc_col_i64(size_t count);
int32_t *vuro_soa_alloc_col_i32(size_t count);
uint64_t *vuro_soa_alloc_col_u64(size_t count);
uint32_t *vuro_soa_alloc_col_u32(size_t count);
uint8_t *vuro_soa_alloc_col_u8(size_t count);

/** Returns the element count of a column allocated by vuro_soa_alloc_col_*. */
size_t vuro_soa_col_len(const void *col_ptr);

/** Frees a column allocated by vuro_soa_alloc_col_* (NULL-safe). */
void vuro_soa_free_col(void *col_ptr);

/** Dynamic multi-column 64-byte aligned SoA table with active bitmask. */
VuroSoaTable *vuro_soa_table_create(const uint32_t *col_types, size_t num_cols, size_t initial_cap);
void vuro_soa_table_destroy(VuroSoaTable *tbl);
bool vuro_soa_table_resize(VuroSoaTable *tbl, size_t new_len);
size_t vuro_soa_table_len(const VuroSoaTable *tbl);
size_t vuro_soa_table_col_count(const VuroSoaTable *tbl);
void *vuro_soa_table_col_ptr(VuroSoaTable *tbl, size_t col_idx);
uint64_t *vuro_soa_table_mask_words(VuroSoaTable *tbl, size_t *out_word_count);
size_t vuro_soa_table_active_count(const VuroSoaTable *tbl);

/* =========================================================================
 * Generational Pool / Handle API
 * ========================================================================= */

VuroRawPool *vuro_pool_create(size_t elem_size, size_t elem_align, size_t initial_cap);
void vuro_pool_destroy(VuroRawPool *pool);
VuroHandle vuro_pool_alloc(VuroRawPool *pool, const void *src_val);
void *vuro_pool_get(VuroRawPool *pool, VuroHandle h);
bool vuro_pool_free(VuroRawPool *pool, VuroHandle h);
size_t vuro_pool_len(const VuroRawPool *pool);

/* =========================================================================
 * Perceus FBIP Refcount & Reuse Token API
 * ========================================================================= */

/** Allocates a Perceus block (rc = 0, payload 16-byte aligned right after header). */
void *vuro_perceus_alloc(size_t payload_size, uint16_t tag, uint16_t scan_fsize);

/** Overwrites reuse_token in-place (0 allocator calls when size matches), or allocates if NULL. */
void *vuro_perceus_alloc_at(void *reuse_token, size_t payload_size, uint16_t tag, uint16_t scan_fsize);

/** Increments refcount (non-atomic when rc >= 0; atomic when rc < 0). */
void vuro_perceus_dup(void *payload);

/** Returns true iff payload is uniquely owned (rc == 0 fast check). */
bool vuro_perceus_is_unique(const void *payload);

/** Promotes a thread-local block into the negative atomic range for cross-thread sharing. */
void vuro_perceus_make_shared(void *payload);

/** Reads raw signed 32-bit refcount (0 = unique, >0 = local shared, <0 = atomic). */
int32_t vuro_perceus_rc(const void *payload);

/** If unique, returns payload as a reuse token without freeing; else decrements rc and returns NULL. */
void *vuro_perceus_drop_reuse(void *payload);

/** Decrements refcount and frees block immediately if last owner (returns true if freed). */
bool vuro_perceus_drop(void *payload);

/** Releases an unused reuse token returned by vuro_perceus_drop_reuse() (NULL-safe). */
void vuro_perceus_free_token(void *reuse_token);

/* =========================================================================
 * Native UTF-8 VuroStr API
 * ========================================================================= */

/** Validates UTF-8 and returns a zero-copy VuroStr ({NULL, 0} on invalid UTF-8). */
VuroStr vuro_str_from_utf8(const uint8_t *ptr, size_t len);
bool vuro_str_is_valid_utf8(const uint8_t *ptr, size_t len);
bool vuro_str_eq(VuroStr a, VuroStr b);
size_t vuro_str_char_count(VuroStr s);
VuroStr vuro_str_arena_copy(VuroArena *arena, VuroStr s);

#ifdef __cplusplus
}
#endif

#endif /* VURO_RT_H */
