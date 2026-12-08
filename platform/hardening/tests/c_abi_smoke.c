/*
 * C11 ABI Smoke & Adversarial Verification Harness for libvex_hardening.a
 * Compiled strictly with: cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror
 */

#include "vex_hardening.h"

#include <assert.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_quota_c_abi(void) {
    VexHardeningQuota *q = vex_quota_create(64, 128);
    assert(q != NULL);
    assert(vex_quota_used_bytes(q) == 0);
    assert(vex_quota_reserve(q, 32) == VEX_HARDENING_OK);
    assert(vex_quota_reserve(q, 48) == VEX_HARDENING_SOFT_LIMIT);
    assert(vex_quota_used_bytes(q) == 80);
    assert(vex_quota_reserve(q, 64) == VEX_ERR_QUOTA_EXCEEDED);
    assert(vex_quota_used_bytes(q) == 80);

    /* Deterministic OOM countdown */
    vex_quota_arm_oom_countdown(q, 2);
    assert(vex_quota_reserve(q, 8) == VEX_HARDENING_SOFT_LIMIT);
    assert(vex_quota_reserve(q, 8) == VEX_ERR_INJECTED_OOM);
    assert(vex_quota_used_bytes(q) == 88);

    assert(vex_quota_release(q, 88) == 0);
    vex_quota_destroy(q);
}

static void test_stack_guard_c_abi(void) {
    VexStackGuard *g = vex_stack_guard_create(0x1000);
    assert(g != NULL);
    assert(vex_stack_guard_active_limit(g) == (uintptr_t)0x1000);
    assert(vex_stack_guard_poll(g, VEX_EFFECT_ANY, 0x2000) == VEX_POLL_CONTINUE);
    assert(vex_stack_guard_poll(g, VEX_EFFECT_TERMINATE_ONLY, 0x1000) == VEX_POLL_STACK_OVERFLOW);

    vex_stack_guard_request_interrupt(g, VEX_INTERRUPT_API);
    assert(vex_stack_guard_active_limit(g) == UINTPTR_MAX);
    assert(vex_stack_guard_poll(g, VEX_EFFECT_NO_HEAP_WRITES, 0x2000) == VEX_POLL_CONTINUE);
    assert(vex_stack_guard_poll(g, VEX_EFFECT_ANY, 0x2000) == VEX_POLL_API_INTERRUPT);

    vex_stack_guard_request_interrupt(g, VEX_INTERRUPT_TERMINATE);
    assert(vex_stack_guard_poll(g, VEX_EFFECT_TERMINATE_ONLY, 0x2000) == VEX_POLL_TERMINATE);

    vex_stack_guard_clear_interrupt(g, VEX_INTERRUPT_TERMINATE | VEX_INTERRUPT_API);
    assert(vex_stack_guard_active_limit(g) == (uintptr_t)0x1000);
    vex_stack_guard_destroy(g);
}

static void test_buffer_lease_c_abi(void) {
    VexBufferLease *b = vex_buffer_create_resizable(32, 128);
    assert(b != NULL);
    assert(vex_buffer_state(b) == VEX_BUF_ATTACHED);
    assert(vex_buffer_byte_len(b) == 32);

    uint64_t ep = 99;
    assert(vex_buffer_acquire_lease(b, &ep) == VEX_HARDENING_OK);
    assert(ep == 0);
    assert(vex_buffer_state(b) == VEX_BUF_PINNED);
    assert(vex_buffer_detach(b) == VEX_ERR_LEASE_BUSY);
    assert(vex_buffer_resize(b, 64) == VEX_ERR_LEASE_BUSY);

    assert(vex_buffer_release_lease(b, ep) == VEX_HARDENING_OK);
    assert(vex_buffer_resize(b, 64) == VEX_HARDENING_OK);
    assert(vex_buffer_epoch(b) == 1);
    assert(vex_buffer_byte_len(b) == 64);
    assert(vex_buffer_detach(b) == VEX_HARDENING_OK);
    assert(vex_buffer_state(b) == VEX_BUF_DETACHED);
    assert(vex_buffer_epoch(b) == 2);
    vex_buffer_destroy(b);

    /* Wasm 64 KiB page growth */
    VexBufferLease *w = vex_buffer_create_wasm(1, 2);
    assert(w != NULL);
    assert(vex_buffer_byte_len(w) == 65536);
    uint32_t old_pages = 0;
    assert(vex_buffer_wasm_grow(w, 1, &old_pages) == VEX_HARDENING_OK);
    assert(old_pages == 1);
    assert(vex_buffer_byte_len(w) == 131072);
    assert(vex_buffer_wasm_grow(w, 1, &old_pages) == VEX_ERR_WASM_PAGE_LIMIT);
    vex_buffer_destroy(w);

    /* SharedArrayBuffer atomic byte load/store */
    VexBufferLease *s = vex_buffer_create_shared(8);
    assert(s != NULL);
    assert(vex_buffer_state(s) == VEX_BUF_SHARED);
    assert(vex_buffer_detach(s) == VEX_ERR_SHARED_REQUIRES_ATOMIC);
    assert(vex_buffer_atomic_store_u8(s, 3, 0x5A, VEX_ATOMIC_RELEASE) == VEX_HARDENING_OK);
    uint8_t val = 0;
    assert(vex_buffer_atomic_load_u8(s, 3, VEX_ATOMIC_ACQUIRE, &val) == VEX_HARDENING_OK);
    assert(val == 0x5A);
    vex_buffer_destroy(s);
}

static void test_numerics_and_typed_array_c_abi(void) {
    assert(vex_double_to_i32((double)NAN) == 0);
    assert(vex_double_to_i32((double)INFINITY) == 0);
    assert(vex_double_to_i32(-(double)INFINITY) == 0);
    assert(vex_double_to_i32(1e20) == 1661992960);
    assert(vex_double_to_u32(-1.9) == UINT32_MAX);

    assert(vex_to_uint8_clamp((double)NAN) == 0);
    assert(vex_to_uint8_clamp(0.5) == 0);
    assert(vex_to_uint8_clamp(1.5) == 2);
    assert(vex_to_uint8_clamp(2.5) == 2);
    assert(vex_to_uint8_clamp(300.0) == 255);

    uint16_t h1 = vex_f64_to_f16(1.5);
    assert(h1 == 0x3E00u);
    assert(vex_f16_to_f64(h1) == 1.5);
    assert(vex_f64_to_f16(65520.0) == 0x7C00u);

    int64_t quot = 0;
    assert(vex_checked_div_i64(INT64_MIN, -1, &quot) == VEX_ERR_OVERFLOW);
    assert(vex_checked_div_i64(10, 0, &quot) == VEX_ERR_DIV_BY_ZERO);
    assert(vex_checked_div_i64(-20, 4, &quot) == VEX_HARDENING_OK);
    assert(quot == -5);

    /* Validate all 12 TypedArray kinds + unaligned + overflow checks */
    for (uint8_t k = 0; k < 12; ++k) {
        uint64_t blen = 0;
        assert(vex_validate_typed_array(k, 8, 4, 64, &blen) == VEX_HARDENING_OK);
        assert(blen >= 4);
    }
    assert(vex_validate_typed_array(VEX_TA_F64, 1, 1, 64, NULL) == VEX_ERR_UNALIGNED);
    assert(vex_validate_typed_array(VEX_TA_F64, 0, UINT64_MAX / 4, UINT64_MAX, NULL) == VEX_ERR_OVERFLOW);
    assert(vex_validate_typed_array(VEX_TA_U8, UINT64_MAX - 2, 8, UINT64_MAX, NULL) == VEX_ERR_OUT_OF_BOUNDS);
}

static void test_json_and_hash_c_abi(void) {
    const char *ok = "{\"emoji\":\"\\uD83D\\uDE00\",\"n\":42}";
    assert(vex_json_validate_strict((const uint8_t *)ok, strlen(ok), 0) == VEX_HARDENING_OK);

    const char *lone = "\"\\uD800\"";
    assert(vex_json_validate_strict((const uint8_t *)lone, strlen(lone), 0) == VEX_ERR_JSON_LONE_SURROGATE);

    const char *trailing = "{} 123";
    assert(vex_json_validate_strict((const uint8_t *)trailing, strlen(trailing), 0) == VEX_ERR_JSON_TRAILING_BYTES);

    const char *lead_zero = "007";
    assert(vex_json_validate_strict((const uint8_t *)lead_zero, strlen(lead_zero), 0) == VEX_ERR_JSON_INVALID);

    /* 10,000-deep DoS array must fail cleanly without stack overflow */
    size_t n = 10000;
    uint8_t *deep = (uint8_t *)malloc(n * 2);
    assert(deep != NULL);
    memset(deep, '[', n);
    memset(deep + n, ']', n);
    assert(vex_json_validate_strict(deep, n * 2, 128) == VEX_ERR_JSON_MAX_DEPTH);
    free(deep);

    /* Seeded SipHash-1-3 determinism & non-zero guarantee */
    const uint8_t key[] = "vex-hardening-c11";
    uint64_t h1 = vex_seeded_hash64(key, sizeof(key) - 1, 0x1111ULL, 0x2222ULL);
    uint64_t h2 = vex_seeded_hash64(key, sizeof(key) - 1, 0x1111ULL, 0x2222ULL);
    uint64_t h3 = vex_seeded_hash64(key, sizeof(key) - 1, 0x3333ULL, 0x4444ULL);
    uint64_t hp = vex_process_hash64(key, sizeof(key) - 1);
    assert(h1 != 0 && h1 == h2 && h1 != h3 && hp != 0);
}

int main(void) {
    test_quota_c_abi();
    test_stack_guard_c_abi();
    test_buffer_lease_c_abi();
    test_numerics_and_typed_array_c_abi();
    test_json_and_hash_c_abi();
    puts("[OK] vex_hardening C11 ABI smoke & adversarial suite passed");
    return 0;
}
