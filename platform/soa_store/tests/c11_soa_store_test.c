/*
 * Strict ISO C11 integration & Perceus pin-safety test for `vex_soa_store.h` ([PLT-016]).
 */
#include "vex_soa_store.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    assert(argc >= 2 && "usage: c11_soa_store_test <store_dir>");
    const char *dir = argv[1];

    /* 1. Castagnoli CRC-32C & SIMD i8 dot-product verification */
    const uint8_t check_str[9] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };
    assert(vex_soa_crc32c(check_str, 9u) == 0xE3069283u);

    int8_t va[32];
    int8_t vb[32];
    int32_t expected_dot = 0;
    for (size_t i = 0; i < 32u; ++i) {
        va[i] = (int8_t)((int)i * 3 - 40);
        vb[i] = (int8_t)(50 - (int)i * 2);
        expected_dot += (int32_t)va[i] * (int32_t)vb[i];
    }
    assert(vex_soa_dot_i8_simd(va, vb, 32u) == expected_dot);

    /* 2. Open persistent SoaStore and append records */
    VexSoaHandle *store = vex_soa_open(dir);
    assert(store != NULL);
    assert(vex_soa_row_count(store) == 0u);

    for (uint32_t r = 0; r < 32u; ++r) {
        int8_t emb[32];
        for (size_t d = 0; d < 32u; ++d) {
            emb[d] = (r == 17u) ? (int8_t)110 : (int8_t)((r + d) % 15u);
        }
        const char *txt = (r == 17u)
            ? "c11 perceus sticky zero_copy target_record"
            : "c11 background columnar row";
        uint32_t row_id = 999u;
        int32_t rc = vex_soa_append_doc32(
            store,
            10000ULL + (uint64_t)r,
            1700000000LL + (int64_t)r,
            (float)r * 0.25f,
            r,
            (const uint8_t *)txt,
            strlen(txt),
            emb,
            1.0f,
            &row_id
        );
        assert(rc == VEX_SOA_OK && row_id == r);
    }
    assert(vex_soa_row_count(store) == 32u);

    /* 3. Zero-copy 30-bit Perceus sticky read pinning & mutation rejection */
    VexPinnedSlice col0 = { 0 };
    VexPinnedSlice vecs = { 0 };
    VexPinnedSlice wal  = { 0 };
    assert(vex_soa_pin_column(store, VEX_SOA_COL_U64, &col0) == VEX_SOA_OK);
    assert(vex_soa_pin_vectors(store, &vecs) == VEX_SOA_OK);
    assert(vex_soa_pin_wal(store, &wal) == VEX_SOA_OK);

    assert(((uintptr_t)col0.ptr % VEX_SOA_CACHE_LINE) == 0u);
    assert(((uintptr_t)vecs.ptr % VEX_SOA_CACHE_LINE) == 0u);
    assert(((uintptr_t)wal.ptr  % VEX_SOA_CACHE_LINE) == 0u);
    assert(col0.len == 32u && col0.elem_size == sizeof(uint64_t));
    assert(vecs.len == 32u * 32u && vecs.elem_size == 1u);
    assert(wal.len > 0u);
    assert(col0.perceus_rc < VEX_SOA_RC_STICKY_THRESHOLD);
    assert(vex_soa_active_pins(store) == 3u);

    const uint64_t *ids = (const uint64_t *)col0.ptr;
    assert(ids[0] == 10000ULL && ids[17] == 10017ULL && ids[31] == 10031ULL);

    /* Mutation / truncation / checkpoint while pinned MUST fail with VEX_SOA_ERR_STORE_PINNED */
    assert(vex_soa_truncate(store, 10u) == VEX_SOA_ERR_STORE_PINNED);
    uint64_t lsn = 0;
    assert(vex_soa_checkpoint(store, &lsn) == VEX_SOA_ERR_STORE_PINNED);

    assert(vex_soa_unpin_slice(&wal)  == VEX_SOA_OK);
    assert(vex_soa_unpin_slice(&vecs) == VEX_SOA_OK);
    assert(vex_soa_unpin_slice(&col0) == VEX_SOA_OK);
    assert(vex_soa_active_pins(store) == 0u);

    /* 4. Atomic checkpoint, FTS posting pin, persistence across close/reopen, and Hybrid RRF */
    uint32_t crc_before = 0;
    assert(vex_soa_state_crc32c(store, &crc_before) == VEX_SOA_OK);
    assert(vex_soa_checkpoint(store, &lsn) == VEX_SOA_OK && lsn >= 1ULL);

    VexPinnedSlice fts_post = { 0 };
    assert(vex_soa_pin_fts_postings(store, &fts_post) == VEX_SOA_OK);
    assert(((uintptr_t)fts_post.ptr % VEX_SOA_CACHE_LINE) == 0u && fts_post.len > 1u);
    assert(vex_soa_unpin_slice(&fts_post) == VEX_SOA_OK);
    vex_soa_close(store);

    VexSoaHandle *reopened = vex_soa_open(dir);
    assert(reopened != NULL && vex_soa_row_count(reopened) == 32u);
    uint32_t crc_after = 0;
    assert(vex_soa_state_crc32c(reopened, &crc_after) == VEX_SOA_OK);
    assert(crc_before == crc_after);

    int8_t qvec[32];
    for (size_t d = 0; d < 32u; ++d) {
        qvec[d] = 110;
    }
    VexHybridHit hits[5];
    size_t hit_count = 0;
    assert(vex_soa_query_hybrid_rrf32(
        reopened, "zero_cop", qvec, 1.0f, 5u, hits, &hit_count
    ) == VEX_SOA_OK);
    assert(hit_count >= 1u && hits[0].row_id == 17u);
    assert(hits[0].fts_rank == 1u && hits[0].vec_rank == 1u);

    vex_soa_close(reopened);
    printf("[OK] C11 vex_soa_store ABI test passed (state_crc32c=0x%08x)\n", crc_after);
    return 0;
}
