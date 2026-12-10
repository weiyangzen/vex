#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#include "vuro_par.h"

typedef struct {
    const double *src;
    double *dst;
    double scale;
} MapCtx;

static void map_kernel(size_t start, size_t end, size_t worker_id, void *raw_ctx) {
    (void)worker_id;
    MapCtx *ctx = (MapCtx *)raw_ctx;
    for (size_t i = start; i < end; ++i) {
        ctx->dst[i] = ctx->src[i] * ctx->scale + 1.0;
    }
}

static double sum_kernel(size_t start, size_t end, size_t worker_id, void *raw_ctx) {
    (void)worker_id;
    const double *arr = (const double *)raw_ctx;
    double acc = 0.0;
    for (size_t i = start; i < end; ++i) {
        acc += arr[i];
    }
    return acc;
}

static double max_combine(double a, double b, void *raw_ctx) {
    (void)raw_ctx;
    return a > b ? a : b;
}

static double max_kernel(size_t start, size_t end, size_t worker_id, void *raw_ctx) {
    (void)worker_id;
    const double *arr = (const double *)raw_ctx;
    double best = -INFINITY;
    for (size_t i = start; i < end; ++i) {
        if (arr[i] > best) {
            best = arr[i];
        }
    }
    return best;
}

int main(void) {
    const size_t threads = vuro_par_init(0);
    if (threads < 1 || vuro_par_threads() != threads) {
        fprintf(stderr, "FAIL: invalid thread count %zu\n", threads);
        return 1;
    }
    if (vuro_par_adaptive_threshold() != 4096) {
        fprintf(stderr, "FAIL: unexpected adaptive threshold\n");
        return 1;
    }

    const size_t n = 65536;
    double *src = (double *)malloc(n * sizeof(double));
    double *dst = (double *)malloc(n * sizeof(double));
    if (!src || !dst) {
        fprintf(stderr, "FAIL: OOM\n");
        return 1;
    }
    for (size_t i = 0; i < n; ++i) {
        src[i] = (double)(i + 1);
    }

    MapCtx mctx = { src, dst, 2.0 };
    vuro_par_for(n, 1024, map_kernel, &mctx);

    const double sum = vuro_par_reduce_f64(n, 1024, 0.0, sum_kernel, NULL, dst);
    const double expected_sum = (double)n * (double)(n + 1) + (double)n;
    if (fabs(sum - expected_sum) / expected_sum > 1e-12) {
        fprintf(stderr, "FAIL: sum mismatch got=%.6f expected=%.6f\n", sum, expected_sum);
        return 1;
    }

    const double mx = vuro_par_reduce_f64(n, 1024, -INFINITY, max_kernel, max_combine, dst);
    const double expected_max = 2.0 * (double)n + 1.0;
    if (fabs(mx - expected_max) > 1e-12) {
        fprintf(stderr, "FAIL: max mismatch got=%.6f expected=%.6f\n", mx, expected_max);
        return 1;
    }

    free(src);
    free(dst);
    printf("c_abi_test PASS (threads=%zu, sum=%.1f, max=%.1f)\n", threads, sum, mx);
    return 0;
}
