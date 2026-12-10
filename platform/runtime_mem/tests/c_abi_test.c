/*
 * Standalone C11 ABI link & execution verification test for libvuro_runtime_mem.a
 * Compiled directly against include/vuro_rt.h with clang.
 */

#include "vuro_rt.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(VuroHandle) == 8, "VuroHandle must be 8 bytes");
_Static_assert(_Alignof(VuroHandle) == 8, "VuroHandle must be 8-byte aligned");
_Static_assert(sizeof(VuroStr) == 16, "VuroStr must be 16 bytes");
_Static_assert(_Alignof(VuroStr) == 8, "VuroStr must be 8-byte aligned");

typedef struct TestNode {
    int64_t key;
    int64_t val;
} TestNode;

static void test_arena_c_abi(void) {
    VuroArena *arena = vuro_arena_create(256);
    assert(arena != NULL);

    void *p1 = vuro_arena_alloc(arena, 128, 0); /* 0 => default 64-byte align */
    assert(p1 != NULL);
    assert(((uintptr_t)p1 % VURO_CACHE_LINE_ALIGN) == 0);
    memset(p1, 0x5A, 128);

    VuroArenaMark mark = vuro_arena_mark(arena);
    void *p2 = vuro_arena_alloc_zeroed(arena, 512, 64);
    assert(p2 != NULL);
    assert(((uintptr_t)p2 % 64) == 0);
    for (size_t i = 0; i < 512; ++i) {
        assert(((const uint8_t *)p2)[i] == 0);
    }
    assert(vuro_arena_bytes_used(arena) >= 640);

    assert(vuro_arena_rewind(arena, mark));
    assert(vuro_arena_bytes_used(arena) == mark.total_allocated);

    vuro_arena_reset(arena);
    assert(vuro_arena_bytes_used(arena) == 0);
    assert(!vuro_arena_rewind(arena, mark)); /* stale mark rejected after reset */

    vuro_arena_destroy(arena);
    vuro_arena_destroy(NULL); /* NULL-safe */
}

static void test_soa_c_abi(void) {
    const size_t n = 1024;
    float *cf32 = vuro_soa_alloc_col_f32(n);
    double *cf64 = vuro_soa_alloc_col_f64(n);
    int64_t *ci64 = vuro_soa_alloc_col_i64(n);
    uint8_t *cu8 = vuro_soa_alloc_col_u8(n);

    assert(cf32 != NULL && ((uintptr_t)cf32 % 64) == 0);
    assert(cf64 != NULL && ((uintptr_t)cf64 % 64) == 0);
    assert(ci64 != NULL && ((uintptr_t)ci64 % 64) == 0);
    assert(cu8 != NULL && ((uintptr_t)cu8 % 64) == 0);

    assert(vuro_soa_col_len(cf32) == n);
    assert(vuro_soa_col_len(cf64) == n);
    assert(vuro_soa_col_len(ci64) == n);
    assert(vuro_soa_col_len(cu8) == n);

    for (size_t i = 0; i < n; ++i) {
        assert(cf32[i] == 0.0f);
        assert(cf64[i] == 0.0);
        cf32[i] = (float)i;
        cf64[i] = (double)i * 0.5;
        ci64[i] = (int64_t)i * -3;
        cu8[i] = (uint8_t)(i & 0xFF);
    }
    assert(cf32[500] == 500.0f);
    assert(fabs(cf64[500] - 250.0) < 1e-12);
    assert(ci64[500] == -1500);
    assert(cu8[500] == (uint8_t)(500 & 0xFF));

    vuro_soa_free_col(cf32);
    vuro_soa_free_col(cf64);
    vuro_soa_free_col(ci64);
    vuro_soa_free_col(cu8);
    vuro_soa_free_col(NULL);

    /* Dynamic SoaTable with active bitmask */
    uint32_t schema[2] = {VURO_COL_F64, VURO_COL_I64};
    VuroSoaTable *tbl = vuro_soa_table_create(schema, 2, 64);
    assert(tbl != NULL);
    assert(vuro_soa_table_col_count(tbl) == 2);
    assert(vuro_soa_table_resize(tbl, 130));
    assert(vuro_soa_table_len(tbl) == 130);
    assert(vuro_soa_table_active_count(tbl) == 130);

    double *col0 = (double *)vuro_soa_table_col_ptr(tbl, 0);
    int64_t *col1 = (int64_t *)vuro_soa_table_col_ptr(tbl, 1);
    assert(((uintptr_t)col0 % 64) == 0);
    assert(((uintptr_t)col1 % 64) == 0);
    col0[129] = 3.14;
    col1[129] = 77;

    size_t nwords = 0;
    uint64_t *words = vuro_soa_table_mask_words(tbl, &nwords);
    assert(words != NULL && nwords == 3 && ((uintptr_t)words % 64) == 0);
    words[0] = 0; /* deactivate first 64 rows */
    assert(vuro_soa_table_active_count(tbl) == 66);

    vuro_soa_table_destroy(tbl);
}

static void test_pool_c_abi(void) {
    VuroRawPool *pool = vuro_pool_create(sizeof(TestNode), _Alignof(TestNode), 16);
    assert(pool != NULL);

    TestNode a = {1, 100};
    TestNode b = {2, 200};
    VuroHandle ha = vuro_pool_alloc(pool, &a);
    VuroHandle hb = vuro_pool_alloc(pool, &b);
    assert(vuro_pool_len(pool) == 2);

    TestNode *pa = (TestNode *)vuro_pool_get(pool, ha);
    assert(pa != NULL && pa->key == 1 && pa->val == 100);

    assert(vuro_pool_free(pool, ha));
    assert(!vuro_pool_free(pool, ha));
    assert(vuro_pool_get(pool, ha) == NULL);

    /* Reuse slot ha.idx at gen + 1: stale ha must remain rejected (zero ABA). */
    TestNode c = {3, 300};
    VuroHandle hc = vuro_pool_alloc(pool, &c);
    assert(hc.idx == ha.idx);
    assert(hc.gen == ha.gen + 1);
    assert(vuro_pool_get(pool, ha) == NULL);

    TestNode *pc = (TestNode *)vuro_pool_get(pool, hc);
    assert(pc != NULL && pc->key == 3 && pc->val == 300);

    TestNode *pb = (TestNode *)vuro_pool_get(pool, hb);
    assert(pb != NULL && pb->key == 2 && pb->val == 200);

    vuro_pool_destroy(pool);
}

static void test_perceus_c_abi(void) {
    TestNode *n = (TestNode *)vuro_perceus_alloc(sizeof(TestNode), 7, 0);
    assert(n != NULL);
    assert(((uintptr_t)n % 16) == 0);
    n->key = 10;
    n->val = 20;

    assert(vuro_perceus_rc(n) == 0);
    assert(vuro_perceus_is_unique(n));

    /* Non-atomic dup -> shared -> drop_reuse returns NULL -> back to unique */
    vuro_perceus_dup(n);
    assert(vuro_perceus_rc(n) == 1);
    assert(!vuro_perceus_is_unique(n));
    assert(vuro_perceus_drop_reuse(n) == NULL);
    assert(vuro_perceus_rc(n) == 0);
    assert(vuro_perceus_is_unique(n));

    /* Unique drop_reuse returns exact same pointer for 0-alloc in-place overwrite */
    void *tok = vuro_perceus_drop_reuse(n);
    assert(tok == (void *)n);
    TestNode *reused = (TestNode *)vuro_perceus_alloc_at(tok, sizeof(TestNode), 8, 0);
    assert(reused == n);
    assert(vuro_perceus_rc(reused) == 0);
    reused->key = 99;
    reused->val = 199;

    /* Thread-shared atomic promotion */
    vuro_perceus_make_shared(reused);
    assert(vuro_perceus_rc(reused) == -1);
    vuro_perceus_dup(reused);
    assert(vuro_perceus_rc(reused) == -2);
    assert(!vuro_perceus_drop(reused));
    assert(vuro_perceus_rc(reused) == -1);
    assert(vuro_perceus_drop(reused));
}

static void test_utf8_c_abi(void) {
    const char *msg = "VURO\xF0\x9F\x9A\x80\xE9\x9B\xB6"; /* "VURO🚀零" */
    size_t blen = strlen(msg);
    assert(vuro_str_is_valid_utf8((const uint8_t *)msg, blen));

    VuroStr s = vuro_str_from_utf8((const uint8_t *)msg, blen);
    assert(s.ptr != NULL && s.len == blen);
    assert(vuro_str_char_count(s) == 5);

    /* Invalid UTF-8 rejected */
    const uint8_t bad[2] = {0xFF, 0xFE};
    assert(!vuro_str_is_valid_utf8(bad, 2));
    VuroStr bad_s = vuro_str_from_utf8(bad, 2);
    assert(bad_s.ptr == NULL && bad_s.len == 0);

    VuroArena *arena = vuro_arena_create(128);
    VuroStr copy = vuro_str_arena_copy(arena, s);
    assert(copy.ptr != s.ptr);
    assert(vuro_str_eq(s, copy));
    assert(vuro_str_char_count(copy) == 5);
    vuro_arena_destroy(arena);
}

int main(void) {
    test_arena_c_abi();
    test_soa_c_abi();
    test_pool_c_abi();
    test_perceus_c_abi();
    test_utf8_c_abi();
    printf("[OK] C11 ABI link & runtime verification passed (libvuro_runtime_mem.a + vuro_rt.h)\n");
    return 0;
}
