/*
 * SPDX-License-Identifier: Apache-2.0
 * Strict ISO C11 verification of vuro_napi_v2_async.h (async work + ExternalBufferLeaseV2).
 */
#include "vuro_napi_v2_async.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

static int32_t dot_scale_kernel(vuro_napi_v2_task_t *task) {
    double *dst = (double *)(void *)task->views[0].ptr;
    const double *src = (const double *)(const void *)task->views[1].ptr;
    size_t n = task->views[0].elem_len;
    double scale = task->scalar_args[0];
    double acc = 0.0;
    for (size_t i = 0u; i < n; ++i) {
        dst[i] = dst[i] + src[i] * scale;
        acc += dst[i];
    }
    task->result_f64 = acc;
    return VURO_NAPI_V2_OK;
}

int main(void) {
    struct vuro_mock_napi_env env_storage;
    memset(&env_storage, 0, sizeof(env_storage));
    napi_env env = &env_storage;

    alignas(64) double buf_a[4] = { 1.0, 2.0, 3.0, 4.0 };
    alignas(64) double buf_b[4] = { 10.0, 20.0, 30.0, 40.0 };
    vuro_buffer_lease_v2_t lease_a, lease_b;
    vuro_napi_v2_lease_init(&lease_a, sizeof(buf_a), VURO_CAP_BUF_ALL, 0u);
    vuro_napi_v2_lease_init(&lease_b, sizeof(buf_b), VURO_CAP_BUF_READ, 0u);

    /* 1. Positive zero-copy TypedArray async Promise round-trip */
    napi_value ta_a = vuro_napi_mock_make_typedarray(env, napi_float64_array, buf_a, 4u, 0u);
    napi_value ta_b = vuro_napi_mock_make_typedarray(env, napi_float64_array, buf_b, 4u, 0u);
    vuro_napi_v2_task_t *task = vuro_napi_v2_alloc_task(dot_scale_kernel);
    assert(task != NULL);
    assert(vuro_napi_v2_pin_typedarray(env, ta_a, &lease_a, true, &task->views[0]) == VURO_NAPI_V2_OK);
    assert(vuro_napi_v2_pin_typedarray(env, ta_b, &lease_b, false, &task->views[1]) == VURO_NAPI_V2_OK);
    assert(VURO_NAPI_ATOMIC_LOAD(&lease_a.state) == VURO_BUF_V2_PINNED);
    assert(VURO_NAPI_ATOMIC_LOAD(&lease_b.state) == VURO_BUF_V2_PINNED);

    /* Contention check: second mutable pin on already write-pinned lease_a must fail with LEASE_BUSY */
    vuro_napi_v2_leased_view_t extra_view;
    assert(vuro_napi_v2_pin_typedarray(env, ta_a, &lease_a, true, &extra_view) == VURO_NAPI_V2_ERR_LEASE_BUSY);

    task->view_count = 2u;
    task->scalar_args[0] = 0.5;
    napi_value promise = NULL;
    assert(vuro_napi_v2_spawn_async(env, "vuro::dot_scale_async", task, &promise) == VURO_NAPI_V2_OK);
    napi_deferred def_ok = task->deferred;
    vuro_napi_mock_pump_async_work(env);
    assert(def_ok->settled && def_ok->resolved);
    /* (1+5) + (2+10) + (3+15) + (4+20) = 6 + 12 + 18 + 24 = 60.0 */
    assert(fabs(def_ok->resolved_num - 60.0) < 1e-9);
    assert(VURO_NAPI_ATOMIC_LOAD(&lease_a.state) == VURO_BUF_V2_ATTACHED);
    assert(VURO_NAPI_ATOMIC_LOAD(&lease_b.state) == VURO_BUF_V2_ATTACHED);
    free(def_ok);

    /* 2. Adversarial: overlapping mutable TypedArray views -> VURO_NAPI_V2_ERR_ALIAS (-22) */
    vuro_buffer_lease_v2_t lease_alias;
    vuro_napi_v2_lease_init(&lease_alias, sizeof(buf_a), VURO_CAP_BUF_ALL, 0u);
    napi_value ta_overlap = vuro_napi_mock_make_typedarray(env, napi_float64_array, buf_a + 1, 3u, 8u);
    vuro_napi_v2_task_t *alias_task = vuro_napi_v2_alloc_task(dot_scale_kernel);
    assert(vuro_napi_v2_pin_typedarray(env, ta_a, &lease_a, true, &alias_task->views[0]) == VURO_NAPI_V2_OK);
    assert(vuro_napi_v2_pin_typedarray(env, ta_overlap, &lease_alias, false, &alias_task->views[1]) == VURO_NAPI_V2_OK);
    alias_task->view_count = 2u;
    assert(vuro_napi_v2_spawn_async(env, "vuro::alias_check", alias_task, &promise) == VURO_NAPI_V2_ERR_ALIAS);
    assert(VURO_NAPI_ATOMIC_LOAD(&lease_a.state) == VURO_BUF_V2_ATTACHED);
    free(alias_task);

    /* 3. Adversarial: misaligned offset, out-of-bounds view, and SharedArrayBuffer non-atomic pin */
    napi_value ta_unaligned = vuro_napi_mock_make_typedarray(env, napi_float64_array, buf_a, 1u, 3u);
    assert(vuro_napi_v2_pin_typedarray(env, ta_unaligned, &lease_a, false, &extra_view) == VURO_NAPI_V2_ERR_OOB);
    napi_value ta_oob = vuro_napi_mock_make_typedarray(env, napi_float64_array, buf_a, 5u, 0u);
    assert(vuro_napi_v2_pin_typedarray(env, ta_oob, &lease_a, false, &extra_view) == VURO_NAPI_V2_ERR_OOB);

    vuro_buffer_lease_v2_t lease_sab;
    vuro_napi_v2_lease_init(&lease_sab, sizeof(buf_a), VURO_CAP_BUF_ALL, VURO_LEASE_FLAG_SHARED_ARRAY);
    assert(vuro_napi_v2_pin_typedarray(env, ta_a, &lease_sab, true, &extra_view) == VURO_NAPI_V2_ERR_SAB_MUT);

    /* 4. Adversarial: epoch invalidation before worker executes -> Promise rejected cleanly */
    env_storage.pool_used = 0u;
    ta_a = vuro_napi_mock_make_typedarray(env, napi_float64_array, buf_a, 4u, 0u);
    ta_b = vuro_napi_mock_make_typedarray(env, napi_float64_array, buf_b, 4u, 0u);
    vuro_napi_v2_task_t *stale_task = vuro_napi_v2_alloc_task(dot_scale_kernel);
    assert(vuro_napi_v2_pin_typedarray(env, ta_a, &lease_a, true, &stale_task->views[0]) == VURO_NAPI_V2_OK);
    assert(vuro_napi_v2_pin_typedarray(env, ta_b, &lease_b, false, &stale_task->views[1]) == VURO_NAPI_V2_OK);
    stale_task->view_count = 2u;
    assert(vuro_napi_v2_spawn_async(env, "vuro::stale_epoch", stale_task, &promise) == VURO_NAPI_V2_OK);
    napi_deferred def_err = stale_task->deferred;
    /* Simulate external epoch bump / resize tampering */
    VURO_NAPI_ATOMIC_FETCH_ADD(&lease_a.epoch, 1ULL);
    vuro_napi_mock_pump_async_work(env);
    assert(def_err->settled && !def_err->resolved);
    free(def_err);

    printf("C11_NAPI_V2_ASYNC_TEST_OK\n");
    return 0;
}
