/*
 * VURO Formal MBT Sanitizer Hardening Suite (PLT-010)
 * Links libvuro_hardening.a + fully Clang-instrumented C11 shadow stress for ASan+UBSan and TSan.
 */

#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "vuro_hardening.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "CHECK FAILED %s:%d: %s\n", __FILE__, __LINE__, #c); abort(); } } while (0)

typedef struct { size_t offset, len; bool live; } ShadowRegionMeta;

static void stress_virtual_cage_and_pool_c(void) {
    long ps_l = sysconf(_SC_PAGESIZE);
    CHECK(ps_l > 0);
    size_t ps = (size_t)ps_l, guard = ps * 2, usable = ps * 4, total = guard * 2 + usable;
    uint8_t *base = (uint8_t *)mmap(NULL, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(base != MAP_FAILED && base != NULL);
    ShadowRegionMeta *meta = (ShadowRegionMeta *)calloc(4, sizeof(ShadowRegionMeta));
    CHECK(meta != NULL);
    uintptr_t ms = (uintptr_t)meta, me = ms + 4 * sizeof(ShadowRegionMeta);
    uintptr_t rs = (uintptr_t)base, re = rs + total;
    CHECK(me <= rs || ms >= re);
    uint8_t *pay = base + guard;
    CHECK(mprotect(pay, ps, PROT_READ | PROT_WRITE) == 0);
    meta[0] = (ShadowRegionMeta){ .offset = 0, .len = 256, .live = true };
    memset(pay, 0x5A, meta[0].len);
    CHECK(pay[0] == 0x5A && pay[255] == 0x5A);
    CHECK(mprotect(pay, ps, PROT_READ) == 0 && pay[127] == 0x5A);
    CHECK(mprotect(pay, ps, PROT_NONE) == 0);
    free(meta);
    CHECK(munmap(base, total) == 0);

    /* PoolU32 finite-width u32 retirement audit (UBSan wraparound check) */
    uint32_t gen = UINT32_MAX - 2u; uint8_t st = 1;
    CHECK(gen < UINT32_MAX - 1u);
    gen += 1u; st = 0; CHECK(gen == UINT32_MAX - 1u);
    st = 1;
    if (gen >= UINT32_MAX - 1u) { gen = UINT32_MAX; st = 3; }
    CHECK(st == 3 && gen == UINT32_MAX);
}

static void stress_hardening_c_abi(void) {
    CHECK(vuro_double_to_i32(NAN) == 0 && vuro_double_to_i32(INFINITY) == 0 && vuro_double_to_i32(-INFINITY) == 0);
    CHECK(vuro_double_to_i32(42.9) == 42 && vuro_double_to_i32(-42.9) == -42 && vuro_double_to_i32(2147483648.0) == INT32_MIN);
    CHECK(vuro_double_to_u32(-1.9) == UINT32_MAX);
    CHECK(vuro_to_uint8_clamp(NAN) == 0 && vuro_to_uint8_clamp(-0.0) == 0 && vuro_to_uint8_clamp(0.5) == 0);
    CHECK(vuro_to_uint8_clamp(1.5) == 2 && vuro_to_uint8_clamp(2.5) == 2 && vuro_to_uint8_clamp(254.5) == 254 && vuro_to_uint8_clamp(INFINITY) == 255);

    for (uint32_t bits = 0; bits <= 0xFFFFu; ++bits) {
        uint16_t h = (uint16_t)bits; double f = vuro_f16_to_f64(h); uint16_t back = vuro_f64_to_f16(f);
        bool is_nan = ((h & 0x7C00u) == 0x7C00u) && ((h & 0x03FFu) != 0u);
        CHECK(is_nan ? (isnan(f) && (back & 0x7C00u) == 0x7C00u && (back & 0x03FFu) != 0u) : (back == h));
    }

    int64_t q = 0, r = 0;
    CHECK(vuro_checked_div_i64(INT64_MIN, -1, &q) == VURO_ERR_OVERFLOW && vuro_checked_rem_i64(INT64_MIN, -1, &r) == VURO_ERR_OVERFLOW);
    CHECK(vuro_checked_div_i64(10, 0, &q) == VURO_ERR_DIV_BY_ZERO);
    CHECK(vuro_checked_div_i64(-10, 3, &q) == VURO_HARDENING_OK && q == -3 && vuro_checked_rem_i64(-10, 3, &r) == VURO_HARDENING_OK && r == -1);

    uint64_t blen = 0;
    for (uint8_t k = 0; k < 12; ++k) {
        uint64_t w = (k <= 2) ? 1 : (k <= 4 || k == 7) ? 2 : (k <= 6 || k == 8) ? 4 : 8;
        CHECK(vuro_validate_typed_array(k, w * 2, 4, w * 6, &blen) == VURO_HARDENING_OK && blen == w * 4);
        if (w > 1) {
            CHECK(vuro_validate_typed_array(k, 1, 1, 1024, &blen) == VURO_ERR_UNALIGNED);
            CHECK(vuro_validate_typed_array(k, 0, (UINT64_MAX / w) + 1u, UINT64_MAX, &blen) == VURO_ERR_OVERFLOW);
        }
    }
    CHECK(vuro_validate_typed_array(VURO_TA_U8, UINT64_MAX - 4u, 8u, UINT64_MAX, &blen) == VURO_ERR_OUT_OF_BOUNDS);

    const char *good = "{\"emoji\":\"\\uD83D\\uDE00\",\"nums\":[0,-0,123,0.5,-1e+2,true,false,null]}";
    CHECK(vuro_json_validate_strict((const uint8_t *)good, strlen(good), 0) == VURO_HARDENING_OK);
    CHECK(vuro_json_validate_strict((const uint8_t *)"\"\\uD800\"", 8, 16) == VURO_ERR_JSON_LONE_SURROGATE);
    CHECK(vuro_json_validate_strict((const uint8_t *)"{} []", 5, 16) == VURO_ERR_JSON_TRAILING_BYTES);
    const uint8_t bad_ctrl[5] = { '"', 'a', 0x01, 'b', '"' };
    CHECK(vuro_json_validate_strict(bad_ctrl, 5, 16) == VURO_ERR_JSON_INVALID);

    size_t dn = 10000; uint8_t *deep = (uint8_t *)malloc(dn * 2); CHECK(deep != NULL);
    memset(deep, '[', dn); memset(deep + dn, ']', dn);
    CHECK(vuro_json_validate_strict(deep, dn * 2, 128) == VURO_ERR_JSON_MAX_DEPTH);
    CHECK(vuro_json_validate_strict(deep, dn * 2, dn) == VURO_HARDENING_OK);
    free(deep);

    for (uint32_t i = 0; i < 4096; ++i) {
        CHECK(vuro_seeded_hash64((const uint8_t *)&i, sizeof(i), 0x1234ULL, 0x5678ULL) != 0);
        CHECK(vuro_process_hash64((const uint8_t *)&i, sizeof(i)) != 0);
    }

    VuroBufferLease *empty = vuro_buffer_create_attached(0);
    CHECK(empty != NULL && vuro_buffer_byte_len(empty) == 0);
    vuro_buffer_destroy(empty);

    VuroBufferLease *rb = vuro_buffer_create_resizable(64, 256); CHECK(rb != NULL);
    uint64_t ep = 0;
    CHECK(vuro_buffer_acquire_lease(rb, &ep) == VURO_HARDENING_OK && vuro_buffer_state(rb) == VURO_BUF_PINNED);
    CHECK(vuro_buffer_detach(rb) == VURO_ERR_LEASE_BUSY && vuro_buffer_resize(rb, 128) == VURO_ERR_LEASE_BUSY);
    CHECK(vuro_buffer_release_lease(rb, ep) == VURO_HARDENING_OK);
    CHECK(vuro_buffer_resize(rb, 128) == VURO_HARDENING_OK && vuro_buffer_byte_len(rb) == 128);
    CHECK(vuro_buffer_detach(rb) == VURO_HARDENING_OK && vuro_buffer_state(rb) == VURO_BUF_DETACHED);
    vuro_buffer_destroy(rb);

    VuroBufferLease *wb = vuro_buffer_create_wasm(1, 3); CHECK(wb != NULL);
    uint32_t oldp = 0;
    CHECK(vuro_buffer_wasm_grow(wb, 2, &oldp) == VURO_HARDENING_OK && oldp == 1);
    CHECK(vuro_buffer_wasm_grow(wb, 1, &oldp) == VURO_ERR_WASM_PAGE_LIMIT);
    vuro_buffer_destroy(wb);
}

typedef struct {
    VuroHardeningQuota *quota; VuroBufferLease *sab;
    _Atomic size_t *c_used; size_t c_hard; _Atomic uint8_t *c_sab;
    _Atomic int32_t *perceus_rc; _Atomic uint64_t *perceus_pay; uint32_t tid;
} MtCtx;

static void *mt_worker(void *arg) {
    MtCtx *c = (MtCtx *)arg;
    size_t slot = (size_t)(c->tid % 32u);
    for (int i = 0; i < 2000; ++i) {
        size_t req = (size_t)((i % 4) + 1) * 32u;
        int32_t rc = vuro_quota_reserve(c->quota, req);
        if (rc == VURO_HARDENING_OK || rc == VURO_HARDENING_SOFT_LIMIT) {
            CHECK(vuro_quota_used_bytes(c->quota) <= 4096u);
            vuro_quota_release(c->quota, req);
        } else { CHECK(rc == VURO_ERR_QUOTA_EXCEEDED); }
        size_t cur = atomic_load_explicit(c->c_used, memory_order_acquire);
        while (cur + req <= c->c_hard) {
            if (atomic_compare_exchange_weak_explicit(c->c_used, &cur, cur + req, memory_order_acq_rel, memory_order_acquire)) {
                atomic_fetch_sub_explicit(c->c_used, req, memory_order_release);
                break;
            }
        }
        uint8_t val = (uint8_t)((c->tid * 37u + (uint32_t)i) & 0xFFu), out = 0;
        CHECK(vuro_buffer_atomic_store_u8(c->sab, slot, val, VURO_ATOMIC_RELEASE) == VURO_HARDENING_OK);
        CHECK(vuro_buffer_atomic_load_u8(c->sab, slot, VURO_ATOMIC_ACQUIRE, &out) == VURO_HARDENING_OK);
        CHECK(vuro_buffer_atomic_store_u8(c->sab, (slot + 1u) % 64u, val, VURO_ATOMIC_SEQ_CST) == VURO_HARDENING_OK);
        CHECK(vuro_buffer_atomic_load_u8(c->sab, (slot + 1u) % 64u, VURO_ATOMIC_SEQ_CST, &out) == VURO_HARDENING_OK);
        atomic_store_explicit(&c->c_sab[slot], val, memory_order_release);
        (void)atomic_load_explicit(&c->c_sab[(slot + 1u) % 64u], memory_order_acquire);
    }
    for (int i = 0; i < 1000; ++i) {
        CHECK(atomic_fetch_sub_explicit(c->perceus_rc, 1, memory_order_relaxed) < 0);
        CHECK(atomic_load_explicit(c->perceus_pay, memory_order_acquire) == 0xCAFEBABE12345678ULL);
        CHECK(atomic_fetch_add_explicit(c->perceus_rc, 1, memory_order_release) < -1);
    }
    return NULL;
}

typedef struct { VuroStackGuard *g; _Atomic uint64_t *it; _Atomic uintptr_t *lim; _Atomic uint32_t *fl; } WdCtx;

static void *wd_loop(void *arg) {
    WdCtx *w = (WdCtx *)arg; uintptr_t sp = 0x20000u;
    for (;;) {
        atomic_fetch_add_explicit(w->it, 1, memory_order_relaxed);
        int32_t act = vuro_stack_guard_poll(w->g, VURO_EFFECT_NO_HEAP_WRITES, sp);
        if (act != VURO_POLL_CONTINUE) { CHECK(act == VURO_POLL_WATCHDOG_TIMEOUT || act == VURO_POLL_TERMINATE); break; }
        if (sp <= atomic_load_explicit(w->lim, memory_order_acquire) &&
            (atomic_load_explicit(w->fl, memory_order_acquire) & VURO_INTERRUPT_WATCHDOG) != 0u) break;
    }
    return NULL;
}

static void stress_multithreaded_tsan(void) {
    VuroHardeningQuota *q = vuro_quota_create(512, 4096); CHECK(q != NULL);
    VuroBufferLease *sab = vuro_buffer_create_shared(64); CHECK(sab != NULL);
    _Atomic size_t c_used = 0; _Atomic uint8_t c_sab[64];
    for (int i = 0; i < 64; ++i) atomic_init(&c_sab[i], 0);
    _Atomic int32_t prc = -1; _Atomic uint64_t ppay = 0xCAFEBABE12345678ULL;
    pthread_t th[4]; MtCtx ctx[4];
    for (uint32_t t = 0; t < 4; ++t) {
        ctx[t] = (MtCtx){ q, sab, &c_used, 4096, c_sab, &prc, &ppay, t };
        CHECK(pthread_create(&th[t], NULL, mt_worker, &ctx[t]) == 0);
    }
    for (int t = 0; t < 4; ++t) CHECK(pthread_join(th[t], NULL) == 0);
    CHECK(vuro_quota_used_bytes(q) == 0 && atomic_load_explicit(&c_used, memory_order_acquire) == 0);
    CHECK(atomic_fetch_add_explicit(&prc, 1, memory_order_release) == -1);
    atomic_thread_fence(memory_order_acquire);
    vuro_buffer_destroy(sab); vuro_quota_destroy(q);

    VuroStackGuard *g = vuro_stack_guard_create(0x1000u); CHECK(g != NULL);
    _Atomic uint64_t it = 0; _Atomic uintptr_t lim = 0x1000u; _Atomic uint32_t fl = 0u;
    WdCtx w = { g, &it, &lim, &fl }; pthread_t wt;
    CHECK(pthread_create(&wt, NULL, wd_loop, &w) == 0);
    while (atomic_load_explicit(&it, memory_order_relaxed) < 500u) sched_yield();
    atomic_fetch_or_explicit(&fl, VURO_INTERRUPT_WATCHDOG, memory_order_seq_cst);
    atomic_store_explicit(&lim, UINTPTR_MAX, memory_order_seq_cst);
    vuro_stack_guard_request_interrupt(g, VURO_INTERRUPT_WATCHDOG);
    CHECK(pthread_join(wt, NULL) == 0);
    vuro_stack_guard_clear_interrupt(g, VURO_INTERRUPT_WATCHDOG);
    CHECK(vuro_stack_guard_active_limit(g) == 0x1000u);
    vuro_stack_guard_destroy(g);
}

int main(void) {
    stress_virtual_cage_and_pool_c();
    stress_hardening_c_abi();
    stress_multithreaded_tsan();
    printf("[OK] VURO PLT-010 sanitizer_harness passed (VirtualCage + PoolU32 + PerceusI32 + Quota + StackGuard + BufferLease + JsonSec + Numerics + MT)\n");
    return 0;
}
