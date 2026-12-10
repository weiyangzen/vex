/*
 * Strict ISO C11 integration & Perceus pin-safety test for `vuro_soa_store.h` ([PLT-016]).
 */
#include "vuro_soa_store.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    assert(argc >= 2 && "usage: c11_soa_store_test <store_dir>");
    const char *dir = argv[1];

    /* 1. Castagnoli CRC-32C & SIMD i8 dot-product verification */
    const uint8_t check_str[9] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };
    assert(vuro_soa_crc32c(check_str, 9u) == 0xE3069283u);

    int8_t va[32];
    int8_t vb[32];
    int32_t expected_dot = 0;
    for (size_t i = 0; i < 32u; ++i) {
        va[i] = (int8_t)((int)i * 3 - 40);
        vb[i] = (int8_t)(50 - (int)i * 2);
        expected_dot += (int32_t)va[i] * (int32_t)vb[i];
    }
    assert(vuro_soa_dot_i8_simd(va, vb, 32u) == expected_dot);

    /* 2. Open persistent SoaStore and append records */
    VuroSoaHandle *store = vuro_soa_open(dir);
    assert(store != NULL);
    assert(vuro_soa_row_count(store) == 0u);

    for (uint32_t r = 0; r < 32u; ++r) {
        int8_t emb[32];
        for (size_t d = 0; d < 32u; ++d) {
            emb[d] = (r == 17u) ? (int8_t)110 : (int8_t)((r + d) % 15u);
        }
        const char *txt = (r == 17u)
            ? "c11 perceus sticky zero_copy target_record"
            : "c11 background columnar row";
        uint32_t row_id = 999u;
        int32_t rc = vuro_soa_append_doc32(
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
        assert(rc == VURO_SOA_OK && row_id == r);
    }
    assert(vuro_soa_row_count(store) == 32u);

    /* 3. Zero-copy 30-bit Perceus sticky read pinning & mutation rejection */
    VuroPinnedSlice col0 = { 0 };
    VuroPinnedSlice vecs = { 0 };
    VuroPinnedSlice wal  = { 0 };
    assert(vuro_soa_pin_column(store, VURO_SOA_COL_U64, &col0) == VURO_SOA_OK);
    assert(vuro_soa_pin_vectors(store, &vecs) == VURO_SOA_OK);
    assert(vuro_soa_pin_wal(store, &wal) == VURO_SOA_OK);

    assert(((uintptr_t)col0.ptr % VURO_SOA_CACHE_LINE) == 0u);
    assert(((uintptr_t)vecs.ptr % VURO_SOA_CACHE_LINE) == 0u);
    assert(((uintptr_t)wal.ptr  % VURO_SOA_CACHE_LINE) == 0u);
    assert(col0.len == 32u && col0.elem_size == sizeof(uint64_t));
    assert(vecs.len == 32u * 32u && vecs.elem_size == 1u);
    assert(wal.len > 0u);
    assert(col0.perceus_rc < VURO_SOA_RC_STICKY_THRESHOLD);
    assert(vuro_soa_active_pins(store) == 3u);

    const uint64_t *ids = (const uint64_t *)col0.ptr;
    assert(ids[0] == 10000ULL && ids[17] == 10017ULL && ids[31] == 10031ULL);

    /* Mutation / truncation / checkpoint while pinned MUST fail with VURO_SOA_ERR_STORE_PINNED */
    assert(vuro_soa_truncate(store, 10u) == VURO_SOA_ERR_STORE_PINNED);
    uint64_t lsn = 0;
    assert(vuro_soa_checkpoint(store, &lsn) == VURO_SOA_ERR_STORE_PINNED);

    assert(vuro_soa_unpin_slice(&wal)  == VURO_SOA_OK);
    assert(vuro_soa_unpin_slice(&vecs) == VURO_SOA_OK);
    assert(vuro_soa_unpin_slice(&col0) == VURO_SOA_OK);
    assert(vuro_soa_active_pins(store) == 0u);

    /* 4. Atomic checkpoint, FTS posting pin, persistence across close/reopen, and Hybrid RRF */
    uint32_t crc_before = 0;
    assert(vuro_soa_state_crc32c(store, &crc_before) == VURO_SOA_OK);
    assert(vuro_soa_checkpoint(store, &lsn) == VURO_SOA_OK && lsn >= 1ULL);

    VuroPinnedSlice fts_post = { 0 };
    assert(vuro_soa_pin_fts_postings(store, &fts_post) == VURO_SOA_OK);
    assert(((uintptr_t)fts_post.ptr % VURO_SOA_CACHE_LINE) == 0u && fts_post.len > 1u);
    assert(vuro_soa_unpin_slice(&fts_post) == VURO_SOA_OK);
    vuro_soa_close(store);

    VuroSoaHandle *reopened = vuro_soa_open(dir);
    assert(reopened != NULL && vuro_soa_row_count(reopened) == 32u);
    uint32_t crc_after = 0;
    assert(vuro_soa_state_crc32c(reopened, &crc_after) == VURO_SOA_OK);
    assert(crc_before == crc_after);

    int8_t qvec[32];
    for (size_t d = 0; d < 32u; ++d) {
        qvec[d] = 110;
    }
    VuroHybridHit hits[5];
    size_t hit_count = 0;
    assert(vuro_soa_query_hybrid_rrf32(
        reopened, "zero_cop", qvec, 1.0f, 5u, hits, &hit_count
    ) == VURO_SOA_OK);
    assert(hit_count >= 1u && hits[0].row_id == 17u);
    assert(hits[0].fts_rank == 1u && hits[0].vec_rank == 1u);

    vuro_soa_close(reopened);
    printf("[OK] C11 vuro_soa_store ABI test passed (state_crc32c=0x%08x)\n", crc_after);
    return 0;
}
