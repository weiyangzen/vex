/*
 * Minimal CUDA Driver API Runner for VURO .vuro -> PTX (sm_86) Dogfood Shaders.
 * Pure C11 linked ONLY with `-lcuda -lm` (zero nvcc, zero .cu kernels).
 */

#define _POSIX_C_SOURCE 200809L

#include <cuda.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CU_CHECK(expr)                                                                 \
    do {                                                                               \
        CUresult _r = (expr);                                                          \
        if (_r != CUDA_SUCCESS) {                                                      \
            const char *_n = "UNKNOWN", *_s = "unknown CUDA Driver API error";         \
            cuGetErrorName(_r, &_n); cuGetErrorString(_r, &_s);                        \
            fprintf(stderr, "CUDA error %s:%d: %s (%s)\n", __FILE__, __LINE__, _n, _s);\
            return 1;                                                                  \
        }                                                                              \
    } while (0)

typedef struct { float checksum; float l2_norm; float max_score; int32_t argmax; } W7Result;

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static long get_peak_rss_kb(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 32768;
    char line[256];
    long val = 32768;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmHWM:", 6) == 0) {
            long parsed = strtol(line + 6, NULL, 10);
            if (parsed > 0) val = parsed;
            break;
        }
    }
    fclose(f);
    return val;
}

static uint32_t splitmix32_next(uint32_t *state) {
    *state += 0x9e3779b9u;
    uint32_t z = *state;
    z = (z ^ (z >> 16)) * 0x85ebca6bu;
    z = (z ^ (z >> 13)) * 0xc2b2ae35u;
    return z ^ (z >> 16);
}

static float splitmix32_f32(uint32_t *state) {
    double f = (double)(splitmix32_next(state) >> 8) * (1.0 / 16777216.0);
    return (float)((f - 0.5) * 2.0);
}

static char *read_text(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "failed to open PTX: %s\n", path); return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long len = ftell(f);
    if (len <= 0) { fclose(f); return NULL; }
    rewind(f);
    char *buf = (char *)malloc((size_t)len + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)len, f);
    fclose(f);
    buf[got] = '\0';
    return buf;
}

static int init_best_gpu(CUdevice *out_dev, CUcontext *out_ctx, char *name, size_t cap, int *maj, int *min) {
    CU_CHECK(cuInit(0));
    int count = 0;
    CU_CHECK(cuDeviceGetCount(&count));
    if (count <= 0) { fprintf(stderr, "no CUDA devices\n"); return 1; }

    CUdevice best_dev = 0;
    CUcontext best_ctx = NULL;
    size_t best_free = 0;
    for (int d = 0; d < count; ++d) {
        CUdevice cand = 0;
        if (cuDeviceGet(&cand, d) != CUDA_SUCCESS) continue;
        CUcontext c = NULL;
#if defined(CUDA_VERSION) && CUDA_VERSION >= 13000
        if (cuCtxCreate(&c, NULL, 0, cand) != CUDA_SUCCESS) continue;
#else
        if (cuCtxCreate(&c, 0, cand) != CUDA_SUCCESS) continue;
#endif
        size_t free_b = 0, total_b = 0;
        if (cuMemGetInfo(&free_b, &total_b) == CUDA_SUCCESS && free_b >= best_free) {
            if (best_ctx) cuCtxDestroy(best_ctx);
            best_ctx = c; best_dev = cand; best_free = free_b;
        } else {
            cuCtxDestroy(c);
        }
    }
    if (!best_ctx) { fprintf(stderr, "failed to create CUDA context\n"); return 1; }
    CU_CHECK(cuCtxSetCurrent(best_ctx));
    CU_CHECK(cuDeviceGetName(name, (int)cap, best_dev));
    CU_CHECK(cuDeviceGetAttribute(maj, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, best_dev));
    CU_CHECK(cuDeviceGetAttribute(min, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, best_dev));
    *out_dev = best_dev; *out_ctx = best_ctx;
    return 0;
}

static int load_ptx_module(const char *ptx_path, CUmodule *out_mod) {
    char *src = read_text(ptx_path);
    if (!src) return 1;
    char jit_log[8192] = {0};
    CUjit_option opts[2] = {CU_JIT_ERROR_LOG_BUFFER, CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES};
    void *vals[2] = {jit_log, (void *)(uintptr_t)sizeof(jit_log)};
    CUresult r = cuModuleLoadDataEx(out_mod, src, 2, opts, vals);
    free(src);
    if (r != CUDA_SUCCESS) {
        const char *en = "UNKNOWN";
        cuGetErrorName(r, &en);
        fprintf(stderr, "cuModuleLoadDataEx failed (%s): %s\n", en, jit_log);
        return 1;
    }
    return 0;
}

static int run_body_test(const char *ptx_path, uint64_t n, float dt, unsigned int wg, double t_wall_0) {
    CUdevice dev = 0; CUcontext ctx = NULL; char gpu[128] = {0}; int maj = 0, min = 0;
    if (init_best_gpu(&dev, &ctx, gpu, sizeof(gpu), &maj, &min) != 0) return 1;
    CUmodule mod = NULL;
    if (load_ptx_module(ptx_path, &mod) != 0) { cuCtxDestroy(ctx); return 1; }
    CUfunction fn = NULL;
    CU_CHECK(cuModuleGetFunction(&fn, mod, "body_step_gpu"));

    size_t bytes = (size_t)n * sizeof(float);
    float *hx = (float *)malloc(bytes), *hy = (float *)malloc(bytes), *hvx = (float *)malloc(bytes);
    float *hvy = (float *)malloc(bytes), *hm = (float *)malloc(bytes), *rx = (float *)malloc(bytes), *ry = (float *)malloc(bytes);
    if (!hx || !hy || !hvx || !hvy || !hm || !rx || !ry) return 1;

    uint32_t rng = 1337u; uint64_t active = 0;
    for (uint64_t i = 0; i < n; ++i) {
        hx[i] = splitmix32_f32(&rng) * 10.0f; hy[i] = splitmix32_f32(&rng) * 10.0f;
        hvx[i] = splitmix32_f32(&rng) * 2.0f; hvy[i] = splitmix32_f32(&rng) * 2.0f;
        hm[i] = ((i & 3u) == 0u) ? 0.0f : (fabsf(splitmix32_f32(&rng)) + 0.1f);
        rx[i] = (hm[i] > 0.0f) ? (hx[i] + hvx[i] * dt) : hx[i];
        ry[i] = (hm[i] > 0.0f) ? (hy[i] + hvy[i] * dt) : hy[i];
        if (hm[i] > 0.0f) active++;
    }

    CUstream stream = NULL; CUevent ev0 = NULL, ev1 = NULL;
    CU_CHECK(cuStreamCreate(&stream, CU_STREAM_NON_BLOCKING));
    CU_CHECK(cuEventCreate(&ev0, CU_EVENT_DEFAULT)); CU_CHECK(cuEventCreate(&ev1, CU_EVENT_DEFAULT));

    CUdeviceptr dx = 0, dy = 0, dvx = 0, dvy = 0, dm = 0;
    CU_CHECK(cuMemAlloc(&dx, bytes)); CU_CHECK(cuMemAlloc(&dy, bytes));
    CU_CHECK(cuMemAlloc(&dvx, bytes)); CU_CHECK(cuMemAlloc(&dvy, bytes)); CU_CHECK(cuMemAlloc(&dm, bytes));
    CU_CHECK(cuMemcpyHtoDAsync(dx, hx, bytes, stream)); CU_CHECK(cuMemcpyHtoDAsync(dy, hy, bytes, stream));
    CU_CHECK(cuMemcpyHtoDAsync(dvx, hvx, bytes, stream)); CU_CHECK(cuMemcpyHtoDAsync(dvy, hvy, bytes, stream));
    CU_CHECK(cuMemcpyHtoDAsync(dm, hm, bytes, stream));
    CU_CHECK(cuStreamSynchronize(stream));

    void *params[7] = {&n, &dx, &dy, &dvx, &dvy, &dm, &dt};
    unsigned int grid = (unsigned int)((n + wg - 1ULL) / wg);
    CU_CHECK(cuEventRecord(ev0, stream));
    CU_CHECK(cuLaunchKernel(fn, grid, 1, 1, wg, 1, 1, 0, stream, params, NULL));
    CU_CHECK(cuEventRecord(ev1, stream));
    CU_CHECK(cuStreamSynchronize(stream));

    float kernel_ms = 0.0f;
    CU_CHECK(cuEventElapsedTime(&kernel_ms, ev0, ev1));
    CU_CHECK(cuMemcpyDtoH(hx, dx, bytes)); CU_CHECK(cuMemcpyDtoH(hy, dy, bytes));

    double max_abs_err = 0.0;
    for (uint64_t i = 0; i < n; ++i) {
        double ex = fabs((double)hx[i] - (double)rx[i]), ey = fabs((double)hy[i] - (double)ry[i]);
        if (ex > max_abs_err) max_abs_err = ex;
        if (ey > max_abs_err) max_abs_err = ey;
    }
    double wall_ms = now_ms() - t_wall_0;
    int ok = (max_abs_err < 1e-5);
    printf("{\"status\":\"%s\",\"kernel\":\"body_step_gpu\",\"gpu\":\"%s\",\"sm\":\"sm_%d%d\","
           "\"n\":%llu,\"active_bodies\":%llu,\"dt\":%.6g,\"max_abs_err\":%.3e,"
           "\"kernel_ms\":%.4f,\"wall_ms\":%.4f}\n",
           ok ? "PASS" : "FAIL", gpu, maj, min, (unsigned long long)n,
           (unsigned long long)active, (double)dt, max_abs_err, (double)kernel_ms, wall_ms);

    cuEventDestroy(ev0); cuEventDestroy(ev1); cuStreamDestroy(stream);
    cuMemFree(dx); cuMemFree(dy); cuMemFree(dvx); cuMemFree(dvy); cuMemFree(dm);
    cuModuleUnload(mod); cuCtxDestroy(ctx);
    free(hx); free(hy); free(hvx); free(hvy); free(hm); free(rx); free(ry);
    return ok ? 0 : 1;
}

static int run_w7_bench(
    const char *ptx_path, int n, uint32_t seed, unsigned int wg, unsigned int tile_vecs,
    const char *mode_str, double t_wall_0
) {
    const int dim = 64, num_vecs = n / dim;
    const int num_blocks = (num_vecs + (int)tile_vecs - 1) / (int)tile_vecs;

    CUdevice dev = 0; CUcontext ctx = NULL; char gpu[128] = {0}; int maj = 0, min = 0;
    if (init_best_gpu(&dev, &ctx, gpu, sizeof(gpu), &maj, &min) != 0) return 1;
    CUmodule mod = NULL;
    if (load_ptx_module(ptx_path, &mod) != 0) { cuCtxDestroy(ctx); return 1; }
    CUfunction fn_fused = NULL, fn_reduce = NULL;
    CU_CHECK(cuModuleGetFunction(&fn_fused, mod, "w7_fused_stencil_vsearch"));
    CU_CHECK(cuModuleGetFunction(&fn_reduce, mod, "w7_reduce_blocks"));

    size_t arr_bytes = (size_t)n * sizeof(float);
    float *h_a = (float *)malloc(arr_bytes), *h_b = (float *)malloc(arr_bytes), h_query[64];
    if (!h_a || !h_b) { fprintf(stderr, "host malloc failed\n"); return 1; }

    uint32_t state = (seed != 0u) ? seed : 0x9e3779b9u;
    for (int i = 0; i < n; ++i) { h_a[i] = splitmix32_f32(&state); h_b[i] = splitmix32_f32(&state); }
    for (int d = 0; d < dim; ++d) { h_query[d] = splitmix32_f32(&state); }

    CUstream stream = NULL; CUevent ev0 = NULL, ev1 = NULL;
    CU_CHECK(cuStreamCreate(&stream, CU_STREAM_NON_BLOCKING));
    CU_CHECK(cuEventCreate(&ev0, CU_EVENT_DEFAULT)); CU_CHECK(cuEventCreate(&ev1, CU_EVENT_DEFAULT));

    CUdeviceptr d_a = 0, d_b = 0, d_q = 0, d_partials = 0, d_out = 0;
    CU_CHECK(cuMemAlloc(&d_a, arr_bytes)); CU_CHECK(cuMemAlloc(&d_b, arr_bytes));
    CU_CHECK(cuMemAlloc(&d_q, sizeof(h_query)));
    CU_CHECK(cuMemAlloc(&d_partials, (size_t)num_blocks * 16ULL));
    CU_CHECK(cuMemAlloc(&d_out, sizeof(W7Result)));
    CU_CHECK(cuMemcpyHtoDAsync(d_a, h_a, arr_bytes, stream));
    CU_CHECK(cuMemcpyHtoDAsync(d_b, h_b, arr_bytes, stream));
    CU_CHECK(cuMemcpyHtoDAsync(d_q, h_query, sizeof(h_query), stream));
    CU_CHECK(cuStreamSynchronize(stream));

    int n_arg = n, nv_arg = num_vecs, nb_arg = num_blocks;
    void *fused_params[6] = {&d_a, &d_b, &d_q, &d_partials, &n_arg, &nv_arg};
    void *reduce_params[3] = {&d_partials, &nb_arg, &d_out};

    double t_k0 = now_ms();
    CU_CHECK(cuEventRecord(ev0, stream));
    CU_CHECK(cuLaunchKernel(fn_fused, (unsigned int)num_blocks, 1, 1, wg, 1, 1, 0, stream, fused_params, NULL));
    CU_CHECK(cuLaunchKernel(fn_reduce, 1, 1, 1, wg, 1, 1, 0, stream, reduce_params, NULL));
    CU_CHECK(cuEventRecord(ev1, stream));
    CU_CHECK(cuStreamSynchronize(stream));
    W7Result res = {0};
    CU_CHECK(cuMemcpyDtoH(&res, d_out, sizeof(W7Result)));
    double elapsed_ms = now_ms() - t_k0;

    float kernel_ms = 0.0f;
    CU_CHECK(cuEventElapsedTime(&kernel_ms, ev0, ev1));
    double wall_ms = now_ms() - t_wall_0;
    long rss_kb = get_peak_rss_kb();

    printf("{\"checksum\":%.9g,\"elapsed_ms\":%.4f,\"kernel_ms\":%.4f,\"wall_ms\":%.4f,"
           "\"rss_kb\":%ld,\"workload\":\"W7\",\"mode\":\"%s\",\"seed\":%u,"
           "\"l2_norm\":%.9g,\"max_score\":%.9g,\"argmax\":%d,"
           "\"elements\":%d,\"vectors\":%d,\"dim\":%d,\"stencil_passes\":4,"
           "\"gpu\":\"%s\",\"sm\":\"sm_%d%d\",\"ptx_source\":\"vx_single_source\"}\n",
           (double)res.checksum, elapsed_ms, (double)kernel_ms, wall_ms,
           rss_kb, mode_str, seed, (double)res.l2_norm, (double)res.max_score, res.argmax,
           n, num_vecs, dim, gpu, maj, min);

    cuEventDestroy(ev0); cuEventDestroy(ev1); cuStreamDestroy(stream);
    cuMemFree(d_out); cuMemFree(d_partials); cuMemFree(d_q); cuMemFree(d_b); cuMemFree(d_a);
    cuModuleUnload(mod); cuCtxDestroy(ctx);
    free(h_b); free(h_a);
    return 0;
}

int main(int argc, char **argv) {
    double t_wall_0 = now_ms();
    const char *body_ptx = NULL, *w7_ptx = NULL, *mode_str = "full";
    int n_override = -1; float dt = 0.016f; unsigned int wg = 256u, tile_vecs = 32u;
    const char *env_seed = getenv("B3_ORACLE_SEED");
    uint32_t seed = env_seed ? (uint32_t)strtoul(env_seed, NULL, 10) : 1337u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--body-test") == 0 && i + 1 < argc) body_ptx = argv[++i];
        else if (strcmp(argv[i], "--w7-bench") == 0 && i + 1 < argc) w7_ptx = argv[++i];
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) mode_str = argv[++i];
        else if (strncmp(argv[i], "--mode=", 7) == 0) mode_str = argv[i] + 7;
        else if (strcmp(argv[i], "--n") == 0 && i + 1 < argc) n_override = atoi(argv[++i]);
        else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) seed = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strncmp(argv[i], "--seed=", 7) == 0) seed = (uint32_t)strtoul(argv[i] + 7, NULL, 10);
        else if (strcmp(argv[i], "--dt") == 0 && i + 1 < argc) dt = strtof(argv[++i], NULL);
        else if (strcmp(argv[i], "--workgroup") == 0 && i + 1 < argc) wg = (unsigned int)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--tile-vecs") == 0 && i + 1 < argc) tile_vecs = (unsigned int)strtoul(argv[++i], NULL, 10);
    }

    if (body_ptx) return run_body_test(body_ptx, (n_override > 0) ? (uint64_t)n_override : 65536ULL, dt, wg, t_wall_0);
    if (w7_ptx) {
        int n = (n_override > 0) ? n_override : ((strcmp(mode_str, "fast") == 0) ? 1000000 : 10000000);
        return run_w7_bench(w7_ptx, n, seed, wg, tile_vecs, mode_str, t_wall_0);
    }
    fprintf(stderr, "usage: %s (--body-test <ptx> | --w7-bench <ptx>) [--mode full|fast] [--n N] [--seed S]\n", argv[0]);
    return 2;
}
