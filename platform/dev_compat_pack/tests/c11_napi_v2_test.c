/*
 * SPDX-License-Identifier: Apache-2.0
 * Strict ISO C11 verification of vex_napi_v2_async.h (async work + ExternalBufferLeaseV2).
 */
#include "vex_napi_v2_async.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

static int32_t dot_scale_kernel(vex_napi_v2_task_t *task) {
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
    return VEX_NAPI_V2_OK;
}

int main(void) {
    struct vex_mock_napi_env env_storage;
    memset(&env_storage, 0, sizeof(env_storage));
    napi_env env = &env_storage;

    alignas(64) double buf_a[4] = { 1.0, 2.0, 3.0, 4.0 };
    alignas(64) double buf_b[4] = { 10.0, 20.0, 30.0, 40.0 };
    vex_buffer_lease_v2_t lease_a, lease_b;
    vex_napi_v2_lease_init(&lease_a, sizeof(buf_a), VEX_CAP_BUF_ALL, 0u);
    vex_napi_v2_lease_init(&lease_b, sizeof(buf_b), VEX_CAP_BUF_READ, 0u);

    /* 1. Positive zero-copy TypedArray async Promise round-trip */
    napi_value ta_a = vex_napi_mock_make_typedarray(env, napi_float64_array, buf_a, 4u, 0u);
    napi_value ta_b = vex_napi_mock_make_typedarray(env, napi_float64_array, buf_b, 4u, 0u);
    vex_napi_v2_task_t *task = vex_napi_v2_alloc_task(dot_scale_kernel);
    assert(task != NULL);
    assert(vex_napi_v2_pin_typedarray(env, ta_a, &lease_a, true, &task->views[0]) == VEX_NAPI_V2_OK);
    assert(vex_napi_v2_pin_typedarray(env, ta_b, &lease_b, false, &task->views[1]) == VEX_NAPI_V2_OK);
    assert(VEX_NAPI_ATOMIC_LOAD(&lease_a.state) == VEX_BUF_V2_PINNED);
    assert(VEX_NAPI_ATOMIC_LOAD(&lease_b.state) == VEX_BUF_V2_PINNED);

    /* Contention check: second mutable pin on already write-pinned lease_a must fail with LEASE_BUSY */
    vex_napi_v2_leased_view_t extra_view;
    assert(vex_napi_v2_pin_typedarray(env, ta_a, &lease_a, true, &extra_view) == VEX_NAPI_V2_ERR_LEASE_BUSY);

    task->view_count = 2u;
    task->scalar_args[0] = 0.5;
    napi_value promise = NULL;
    assert(vex_napi_v2_spawn_async(env, "vex::dot_scale_async", task, &promise) == VEX_NAPI_V2_OK);
    napi_deferred def_ok = task->deferred;
    vex_napi_mock_pump_async_work(env);
    assert(def_ok->settled && def_ok->resolved);
    /* (1+5) + (2+10) + (3+15) + (4+20) = 6 + 12 + 18 + 24 = 60.0 */
    assert(fabs(def_ok->resolved_num - 60.0) < 1e-9);
    assert(VEX_NAPI_ATOMIC_LOAD(&lease_a.state) == VEX_BUF_V2_ATTACHED);
    assert(VEX_NAPI_ATOMIC_LOAD(&lease_b.state) == VEX_BUF_V2_ATTACHED);
    free(def_ok);

    /* 2. Adversarial: overlapping mutable TypedArray views -> VEX_NAPI_V2_ERR_ALIAS (-22) */
    vex_buffer_lease_v2_t lease_alias;
    vex_napi_v2_lease_init(&lease_alias, sizeof(buf_a), VEX_CAP_BUF_ALL, 0u);
    napi_value ta_overlap = vex_napi_mock_make_typedarray(env, napi_float64_array, buf_a + 1, 3u, 8u);
    vex_napi_v2_task_t *alias_task = vex_napi_v2_alloc_task(dot_scale_kernel);
    assert(vex_napi_v2_pin_typedarray(env, ta_a, &lease_a, true, &alias_task->views[0]) == VEX_NAPI_V2_OK);
    assert(vex_napi_v2_pin_typedarray(env, ta_overlap, &lease_alias, false, &alias_task->views[1]) == VEX_NAPI_V2_OK);
    alias_task->view_count = 2u;
    assert(vex_napi_v2_spawn_async(env, "vex::alias_check", alias_task, &promise) == VEX_NAPI_V2_ERR_ALIAS);
    assert(VEX_NAPI_ATOMIC_LOAD(&lease_a.state) == VEX_BUF_V2_ATTACHED);
    free(alias_task);

    /* 3. Adversarial: misaligned offset, out-of-bounds view, and SharedArrayBuffer non-atomic pin */
    napi_value ta_unaligned = vex_napi_mock_make_typedarray(env, napi_float64_array, buf_a, 1u, 3u);
    assert(vex_napi_v2_pin_typedarray(env, ta_unaligned, &lease_a, false, &extra_view) == VEX_NAPI_V2_ERR_OOB);
    napi_value ta_oob = vex_napi_mock_make_typedarray(env, napi_float64_array, buf_a, 5u, 0u);
    assert(vex_napi_v2_pin_typedarray(env, ta_oob, &lease_a, false, &extra_view) == VEX_NAPI_V2_ERR_OOB);

    vex_buffer_lease_v2_t lease_sab;
    vex_napi_v2_lease_init(&lease_sab, sizeof(buf_a), VEX_CAP_BUF_ALL, VEX_LEASE_FLAG_SHARED_ARRAY);
    assert(vex_napi_v2_pin_typedarray(env, ta_a, &lease_sab, true, &extra_view) == VEX_NAPI_V2_ERR_SAB_MUT);

    /* 4. Adversarial: epoch invalidation before worker executes -> Promise rejected cleanly */
    env_storage.pool_used = 0u;
    ta_a = vex_napi_mock_make_typedarray(env, napi_float64_array, buf_a, 4u, 0u);
    ta_b = vex_napi_mock_make_typedarray(env, napi_float64_array, buf_b, 4u, 0u);
    vex_napi_v2_task_t *stale_task = vex_napi_v2_alloc_task(dot_scale_kernel);
    assert(vex_napi_v2_pin_typedarray(env, ta_a, &lease_a, true, &stale_task->views[0]) == VEX_NAPI_V2_OK);
    assert(vex_napi_v2_pin_typedarray(env, ta_b, &lease_b, false, &stale_task->views[1]) == VEX_NAPI_V2_OK);
    stale_task->view_count = 2u;
    assert(vex_napi_v2_spawn_async(env, "vex::stale_epoch", stale_task, &promise) == VEX_NAPI_V2_OK);
    napi_deferred def_err = stale_task->deferred;
    /* Simulate external epoch bump / resize tampering */
    VEX_NAPI_ATOMIC_FETCH_ADD(&lease_a.epoch, 1ULL);
    vex_napi_mock_pump_async_work(env);
    assert(def_err->settled && !def_err->resolved);
    free(def_err);

    printf("C11_NAPI_V2_ASYNC_TEST_OK\n");
    return 0;
}
