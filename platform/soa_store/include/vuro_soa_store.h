/*
 * Apache-2.0 — VURO Persistent mmap-Backed SoaStore Columnar Bridge ([PLT-016])
 * ISO C11 Host & Runtime Boundary Header (libvuro_soa_store.a)
 */
#ifndef VURO_SOA_STORE_H
#define VURO_SOA_STORE_H

#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VURO_SOA_CACHE_LINE             64u
#define VURO_SOA_PERCEUS_STICKY_BASE    (-2147483647 - 1) /* INT32_MIN (0x80000000) */
#define VURO_SOA_PERCEUS_PIN_MASK       0x3FFFFFFFu
#define VURO_SOA_RC_STICKY_THRESHOLD    (-0x40000000)

/* Column scalar / arena kinds */
#define VURO_SOA_COL_U64                0u
#define VURO_SOA_COL_I64                1u
#define VURO_SOA_COL_F32                2u
#define VURO_SOA_COL_U32                3u
#define VURO_SOA_COL_BLOB               4u

/* Status & error codes */
#define VURO_SOA_OK                      0
#define VURO_SOA_ERR_NULL_PTR           (-1)
#define VURO_SOA_ERR_INVALID_ARG        (-2)
#define VURO_SOA_ERR_IO_MMAP            (-3)
#define VURO_SOA_ERR_CORRUPT_CRC        (-4)
#define VURO_SOA_ERR_STORE_PINNED       (-5)
#define VURO_SOA_ERR_TYPE_MISMATCH      (-6)
#define VURO_SOA_ERR_OUT_OF_BOUNDS      (-7)

/** Opaque handle to a persistent `SoaStore<StandardDoc32>` instance. */
typedef struct VuroSoaHandle VuroSoaHandle;

/** 16-byte persistent descriptor into the 64-byte-aligned `blobs.vcol` arena. */
typedef struct VuroBlobRef {
    uint64_t offset;
    uint32_t len;
    uint32_t crc32c;
} VuroBlobRef;

/** Zero-copy 64-byte-aligned pinned slice leased via 30-bit Perceus sticky refcounting. */
typedef struct VuroPinnedSlice {
    const void *ptr;
    size_t len;
    size_t elem_size;
    int32_t perceus_rc;
    uint32_t active_pins;
    void *_guard;
} VuroPinnedSlice;

/** Ranked Reciprocal Rank Fusion (RRF) hybrid FTS (BM25) + SIMD i8 Vector result. */
typedef struct VuroHybridHit {
    uint32_t row_id;
    float rrf_score;
    float bm25_score;
    float vector_score;
    uint32_t fts_rank; /* 1-based rank, or 0 if not in FTS candidates */
    uint32_t vec_rank; /* 1-based rank, or 0 if not in vector candidates */
} VuroHybridHit;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(VuroBlobRef) == 16, "VuroBlobRef must be 16 bytes");
_Static_assert(alignof(VuroBlobRef) == 8, "VuroBlobRef must be 8-byte aligned");
_Static_assert(sizeof(VuroHybridHit) == 24, "VuroHybridHit must be 24 bytes");
#endif

/** Computes the Castagnoli CRC-32C checksum over `data[0..len]`. */
uint32_t vuro_soa_crc32c(const uint8_t *data, size_t len);

/** Computes the SIMD-accelerated `i8 -> i32` dot product over `dim` elements. */
int32_t vuro_soa_dot_i8_simd(const int8_t *a, const int8_t *b, size_t dim);

/** Opens or recovers a persistent 5-column + 32-dim `i8` vector `SoaStore` at `dir_path`. */
VuroSoaHandle *vuro_soa_open(const char *dir_path);

/** Closes and unmaps a `VuroSoaHandle`. */
void vuro_soa_close(VuroSoaHandle *handle);

/** Returns the committed row count of `handle`. */
size_t vuro_soa_row_count(const VuroSoaHandle *handle);

/** Returns the active 30-bit Perceus sticky read pin count across `handle`. */
uint32_t vuro_soa_active_pins(const VuroSoaHandle *handle);

/** Returns the Castagnoli CRC-32C state parity digest across all columns, blobs, and vectors. */
int32_t vuro_soa_state_crc32c(const VuroSoaHandle *handle, uint32_t *out_crc32c);

/** Appends a 5-column + 32-dim `i8` vector document through the CRC32C WAL. */
int32_t vuro_soa_append_doc32(
    const VuroSoaHandle *handle,
    uint64_t doc_id,
    int64_t timestamp,
    float weight,
    uint32_t flags,
    const uint8_t *body_utf8,
    size_t body_len,
    const int8_t *vec32_i8,
    float vec_scale,
    uint32_t *out_row_id
);

/** Truncates the store to `new_row_count` rows (returns `VURO_SOA_ERR_STORE_PINNED` if pinned). */
int32_t vuro_soa_truncate(const VuroSoaHandle *handle, size_t new_row_count);

/** Atomically checkpoints all `mmap` columns, FTS postings, and `checkpoint.meta`. */
int32_t vuro_soa_checkpoint(const VuroSoaHandle *handle, uint64_t *out_lsn);

/** Acquires a zero-copy 30-bit Perceus sticky read pin on column `col_idx` (`0..=4`). */
int32_t vuro_soa_pin_column(
    const VuroSoaHandle *handle,
    uint32_t col_idx,
    VuroPinnedSlice *out_slice
);

/** Acquires a zero-copy 30-bit Perceus sticky read pin on the 32-dim `i8` vector slab. */
int32_t vuro_soa_pin_vectors(const VuroSoaHandle *handle, VuroPinnedSlice *out_slice);

/** Acquires a zero-copy 30-bit Perceus sticky read pin on the `fts.vcol` `u32` posting block. */
int32_t vuro_soa_pin_fts_postings(const VuroSoaHandle *handle, VuroPinnedSlice *out_slice);

/** Acquires a zero-copy 30-bit Perceus sticky read pin on the `store.wal` frame bytes. */
int32_t vuro_soa_pin_wal(const VuroSoaHandle *handle, VuroPinnedSlice *out_slice);

/** Releases a zero-copy slice previously leased via `vuro_soa_pin_*`. */
int32_t vuro_soa_unpin_slice(VuroPinnedSlice *slice);

/** Executes a fused hybrid FTS (BM25 + trigram) + 32-dim SIMD `i8` Vector RRF query. */
int32_t vuro_soa_query_hybrid_rrf32(
    const VuroSoaHandle *handle,
    const char *query_utf8,
    const int8_t *query_vec32_i8,
    float query_vec_scale,
    size_t top_k,
    VuroHybridHit *out_hits,
    size_t *out_count
);

#ifdef __cplusplus
}
#endif

#endif /* VURO_SOA_STORE_H */
