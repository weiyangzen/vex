/*
 * C11 ABI Smoke & Adversarial Verification Harness for libvuro_hardening.a
 * Compiled strictly with: cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror
 */

#include "vuro_hardening.h"

#include <assert.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_quota_c_abi(void) {
    VuroHardeningQuota *q = vuro_quota_create(64, 128);
    assert(q != NULL);
    assert(vuro_quota_used_bytes(q) == 0);
    assert(vuro_quota_reserve(q, 32) == VURO_HARDENING_OK);
    assert(vuro_quota_reserve(q, 48) == VURO_HARDENING_SOFT_LIMIT);
    assert(vuro_quota_used_bytes(q) == 80);
    assert(vuro_quota_reserve(q, 64) == VURO_ERR_QUOTA_EXCEEDED);
    assert(vuro_quota_used_bytes(q) == 80);

    /* Deterministic OOM countdown */
    vuro_quota_arm_oom_countdown(q, 2);
    assert(vuro_quota_reserve(q, 8) == VURO_HARDENING_SOFT_LIMIT);
    assert(vuro_quota_reserve(q, 8) == VURO_ERR_INJECTED_OOM);
    assert(vuro_quota_used_bytes(q) == 88);

    assert(vuro_quota_release(q, 88) == 0);
    vuro_quota_destroy(q);
}

static void test_stack_guard_c_abi(void) {
    VuroStackGuard *g = vuro_stack_guard_create(0x1000);
    assert(g != NULL);
    assert(vuro_stack_guard_active_limit(g) == (uintptr_t)0x1000);
    assert(vuro_stack_guard_poll(g, VURO_EFFECT_ANY, 0x2000) == VURO_POLL_CONTINUE);
    assert(vuro_stack_guard_poll(g, VURO_EFFECT_TERMINATE_ONLY, 0x1000) == VURO_POLL_STACK_OVERFLOW);

    vuro_stack_guard_request_interrupt(g, VURO_INTERRUPT_API);
    assert(vuro_stack_guard_active_limit(g) == UINTPTR_MAX);
    assert(vuro_stack_guard_poll(g, VURO_EFFECT_NO_HEAP_WRITES, 0x2000) == VURO_POLL_CONTINUE);
    assert(vuro_stack_guard_poll(g, VURO_EFFECT_ANY, 0x2000) == VURO_POLL_API_INTERRUPT);

    vuro_stack_guard_request_interrupt(g, VURO_INTERRUPT_TERMINATE);
    assert(vuro_stack_guard_poll(g, VURO_EFFECT_TERMINATE_ONLY, 0x2000) == VURO_POLL_TERMINATE);

    vuro_stack_guard_clear_interrupt(g, VURO_INTERRUPT_TERMINATE | VURO_INTERRUPT_API);
    assert(vuro_stack_guard_active_limit(g) == (uintptr_t)0x1000);
    vuro_stack_guard_destroy(g);
}

static void test_buffer_lease_c_abi(void) {
    VuroBufferLease *b = vuro_buffer_create_resizable(32, 128);
    assert(b != NULL);
    assert(vuro_buffer_state(b) == VURO_BUF_ATTACHED);
    assert(vuro_buffer_byte_len(b) == 32);

    uint64_t ep = 99;
    assert(vuro_buffer_acquire_lease(b, &ep) == VURO_HARDENING_OK);
    assert(ep == 0);
    assert(vuro_buffer_state(b) == VURO_BUF_PINNED);
    assert(vuro_buffer_detach(b) == VURO_ERR_LEASE_BUSY);
    assert(vuro_buffer_resize(b, 64) == VURO_ERR_LEASE_BUSY);

    assert(vuro_buffer_release_lease(b, ep) == VURO_HARDENING_OK);
    assert(vuro_buffer_resize(b, 64) == VURO_HARDENING_OK);
    assert(vuro_buffer_epoch(b) == 1);
    assert(vuro_buffer_byte_len(b) == 64);
    assert(vuro_buffer_detach(b) == VURO_HARDENING_OK);
    assert(vuro_buffer_state(b) == VURO_BUF_DETACHED);
    assert(vuro_buffer_epoch(b) == 2);
    vuro_buffer_destroy(b);

    /* Wasm 64 KiB page growth */
    VuroBufferLease *w = vuro_buffer_create_wasm(1, 2);
    assert(w != NULL);
    assert(vuro_buffer_byte_len(w) == 65536);
    uint32_t old_pages = 0;
    assert(vuro_buffer_wasm_grow(w, 1, &old_pages) == VURO_HARDENING_OK);
    assert(old_pages == 1);
    assert(vuro_buffer_byte_len(w) == 131072);
    assert(vuro_buffer_wasm_grow(w, 1, &old_pages) == VURO_ERR_WASM_PAGE_LIMIT);
    vuro_buffer_destroy(w);

    /* SharedArrayBuffer atomic byte load/store */
    VuroBufferLease *s = vuro_buffer_create_shared(8);
    assert(s != NULL);
    assert(vuro_buffer_state(s) == VURO_BUF_SHARED);
    assert(vuro_buffer_detach(s) == VURO_ERR_SHARED_REQUIRES_ATOMIC);
    assert(vuro_buffer_atomic_store_u8(s, 3, 0x5A, VURO_ATOMIC_RELEASE) == VURO_HARDENING_OK);
    uint8_t val = 0;
    assert(vuro_buffer_atomic_load_u8(s, 3, VURO_ATOMIC_ACQUIRE, &val) == VURO_HARDENING_OK);
    assert(val == 0x5A);
    vuro_buffer_destroy(s);
}

static void test_numerics_and_typed_array_c_abi(void) {
    assert(vuro_double_to_i32((double)NAN) == 0);
    assert(vuro_double_to_i32((double)INFINITY) == 0);
    assert(vuro_double_to_i32(-(double)INFINITY) == 0);
    assert(vuro_double_to_i32(1e20) == 1661992960);
    assert(vuro_double_to_u32(-1.9) == UINT32_MAX);

    assert(vuro_to_uint8_clamp((double)NAN) == 0);
    assert(vuro_to_uint8_clamp(0.5) == 0);
    assert(vuro_to_uint8_clamp(1.5) == 2);
    assert(vuro_to_uint8_clamp(2.5) == 2);
    assert(vuro_to_uint8_clamp(300.0) == 255);

    uint16_t h1 = vuro_f64_to_f16(1.5);
    assert(h1 == 0x3E00u);
    assert(vuro_f16_to_f64(h1) == 1.5);
    assert(vuro_f64_to_f16(65520.0) == 0x7C00u);

    int64_t quot = 0;
    assert(vuro_checked_div_i64(INT64_MIN, -1, &quot) == VURO_ERR_OVERFLOW);
    assert(vuro_checked_div_i64(10, 0, &quot) == VURO_ERR_DIV_BY_ZERO);
    assert(vuro_checked_div_i64(-20, 4, &quot) == VURO_HARDENING_OK);
    assert(quot == -5);

    /* Validate all 12 TypedArray kinds + unaligned + overflow checks */
    for (uint8_t k = 0; k < 12; ++k) {
        uint64_t blen = 0;
        assert(vuro_validate_typed_array(k, 8, 4, 64, &blen) == VURO_HARDENING_OK);
        assert(blen >= 4);
    }
    assert(vuro_validate_typed_array(VURO_TA_F64, 1, 1, 64, NULL) == VURO_ERR_UNALIGNED);
    assert(vuro_validate_typed_array(VURO_TA_F64, 0, UINT64_MAX / 4, UINT64_MAX, NULL) == VURO_ERR_OVERFLOW);
    assert(vuro_validate_typed_array(VURO_TA_U8, UINT64_MAX - 2, 8, UINT64_MAX, NULL) == VURO_ERR_OUT_OF_BOUNDS);
}

static void test_json_and_hash_c_abi(void) {
    const char *ok = "{\"emoji\":\"\\uD83D\\uDE00\",\"n\":42}";
    assert(vuro_json_validate_strict((const uint8_t *)ok, strlen(ok), 0) == VURO_HARDENING_OK);

    const char *lone = "\"\\uD800\"";
    assert(vuro_json_validate_strict((const uint8_t *)lone, strlen(lone), 0) == VURO_ERR_JSON_LONE_SURROGATE);

    const char *trailing = "{} 123";
    assert(vuro_json_validate_strict((const uint8_t *)trailing, strlen(trailing), 0) == VURO_ERR_JSON_TRAILING_BYTES);

    const char *lead_zero = "007";
    assert(vuro_json_validate_strict((const uint8_t *)lead_zero, strlen(lead_zero), 0) == VURO_ERR_JSON_INVALID);

    /* 10,000-deep DoS array must fail cleanly without stack overflow */
    size_t n = 10000;
    uint8_t *deep = (uint8_t *)malloc(n * 2);
    assert(deep != NULL);
    memset(deep, '[', n);
    memset(deep + n, ']', n);
    assert(vuro_json_validate_strict(deep, n * 2, 128) == VURO_ERR_JSON_MAX_DEPTH);
    free(deep);

    /* Seeded SipHash-1-3 determinism & non-zero guarantee */
    const uint8_t key[] = "vuro-hardening-c11";
    uint64_t h1 = vuro_seeded_hash64(key, sizeof(key) - 1, 0x1111ULL, 0x2222ULL);
    uint64_t h2 = vuro_seeded_hash64(key, sizeof(key) - 1, 0x1111ULL, 0x2222ULL);
    uint64_t h3 = vuro_seeded_hash64(key, sizeof(key) - 1, 0x3333ULL, 0x4444ULL);
    uint64_t hp = vuro_process_hash64(key, sizeof(key) - 1);
    assert(h1 != 0 && h1 == h2 && h1 != h3 && hp != 0);
}

int main(void) {
    test_quota_c_abi();
    test_stack_guard_c_abi();
    test_buffer_lease_c_abi();
    test_numerics_and_typed_array_c_abi();
    test_json_and_hash_c_abi();
    puts("[OK] vuro_hardening C11 ABI smoke & adversarial suite passed");
    return 0;
}
