/*
 * VURO W7 Heterogeneous GPU Offload Native Benchmark (CUDA sm_86 Ampere — RTX 3090).
 *
 * Exact mathematical parity with `benchmarks/v8/W7_gpu_compute.mjs`:
 *   - Deterministic SplitMix32 f32 input generation (a[N], b[N], query[64]) BEFORE t0
 *   - Timed GPU compute region (t0 .. t1):
 *       Stage 1: Dense f32 SAXPY (0.625f * a[i] + b[i])
 *       Stage 2: 4 passes of 1D 3-point f32 stencil (0.25*s[i-1] + 0.5*s[i] + 0.25*s[i+1])
 *                with exact boundary preservation at i=0 and i=N-1
 *       Stage 3: Batched 64-dim dense vector dot-product search (N/64 vectors)
 *                with warp-shuffle L2 norm & argmax reduction + host readback
 *   - Zero intermediate global DRAM materialization via shared-memory halo-tiled fusion
 *     (TILE_VECS=32, TILE_ELEMS=2048, HALO=4, 128-bit float4 coalesced loads).
 */

#include <cuda_runtime.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define W7_DIM 64
#define W7_STENCIL_PASSES 4
#define W7_ALPHA 0.625f

#define TILE_VECS 32
#define TILE_ELEMS (TILE_VECS * W7_DIM) /* 2048 */
#define HALO W7_STENCIL_PASSES          /* 4 */
#define SMEM_LEN (TILE_ELEMS + 2 * HALO) /* 2056 = 514 * 4 (16-byte aligned!) */
#define BLOCK_THREADS 256

#define CUDA_CHECK(expr)                                                           \
    do {                                                                           \
        cudaError_t _e = (expr);                                                   \
        if (_e != cudaSuccess) {                                                   \
            fprintf(stderr, "CUDA error at %s:%d: %s\n",                           \
                    __FILE__, __LINE__, cudaGetErrorString(_e));                   \
            exit(1);                                                               \
        }                                                                          \
    } while (0)

struct alignas(16) BlockPartial {
    double sum_sq;
    float max_score;
    int argmax;
};

struct alignas(16) W7FinalResult {
    float checksum;
    float l2_norm;
    float max_score;
    int argmax;
};

__constant__ float c_query[W7_DIM];

__device__ __host__ __forceinline__ uint32_t splitmix32_hash(uint32_t state) {
    uint32_t z = state;
    z = (z ^ (z >> 16)) * 0x85ebca6bu;
    z = (z ^ (z >> 13)) * 0xc2b2ae35u;
    return z ^ (z >> 16);
}

__device__ __host__ __forceinline__ float splitmix32_sample(uint32_t state0, uint32_t step) {
    uint32_t st = state0 + step * 0x9e3779b9u;
    uint32_t u = splitmix32_hash(st);
    float f = (float)(u >> 8) * (1.0f / 16777216.0f);
    return (f - 0.5f) * 2.0f;
}

/*
 * Deterministic GPU input initializer executed BEFORE t0 (mirrors V8's pre-t0
 * Float32Array initialization loop in W7_gpu_compute.mjs). Bit-identical to common.mjs.
 */
__global__ void __launch_bounds__(256)
w7_init_inputs_kernel(float *__restrict__ a, float *__restrict__ b, int n, uint32_t state0) {
    int idx = (int)(blockIdx.x * blockDim.x + threadIdx.x);
    int stride = (int)(gridDim.x * blockDim.x);
    for (int i = idx; i < n; i += stride) {
        uint32_t k = (uint32_t)i * 2u;
        a[i] = splitmix32_sample(state0, k + 1u);
        b[i] = splitmix32_sample(state0, k + 2u);
    }
}

/*
 * Fused Halo-Tiled W7 Kernel: SAXPY + 4x 1D 3-Point Stencil + 64-Dim Vector Search.
 *
 * Eliminates 400 MB of intermediate DRAM reads/writes (`tmp`, `out`) by performing all
 * 4 stencil passes inside 16.4 KB of on-chip Ampere shared memory per block.
 */
__global__ void __launch_bounds__(BLOCK_THREADS)
w7_fused_saxpy_stencil4_vecsearch_kernel(
    const float *__restrict__ d_a,
    const float *__restrict__ d_b,
    BlockPartial *__restrict__ d_partials,
    int n,
    int num_vecs
) {
    __shared__ float smem0[SMEM_LEN];
    __shared__ float smem1[SMEM_LEN];
    __shared__ double s_sum[32];
    __shared__ float s_max[32];
    __shared__ int s_arg[32];

    const int tid = (int)threadIdx.x;
    const int tile_vec_start = (int)blockIdx.x * TILE_VECS;
    const int tile_elem_start = tile_vec_start * W7_DIM;
    const bool interior = (tile_elem_start >= HALO) && (tile_elem_start + TILE_ELEMS + HALO <= n);

    /* Stage 1: SAXPY load directly into smem0 */
    if (interior) {
        const float4 *a4 = reinterpret_cast<const float4 *>(d_a + (tile_elem_start - HALO));
        const float4 *b4 = reinterpret_cast<const float4 *>(d_b + (tile_elem_start - HALO));
        float4 *s4 = reinterpret_cast<float4 *>(smem0);
        constexpr int VEC4_COUNT = SMEM_LEN / 4; /* 514 */
        for (int j = tid; j < VEC4_COUNT; j += BLOCK_THREADS) {
            float4 va = __ldg(a4 + j);
            float4 vb = __ldg(b4 + j);
            float4 vr;
            vr.x = __fadd_rn(__fmul_rn(W7_ALPHA, va.x), vb.x);
            vr.y = __fadd_rn(__fmul_rn(W7_ALPHA, va.y), vb.y);
            vr.z = __fadd_rn(__fmul_rn(W7_ALPHA, va.z), vb.z);
            vr.w = __fadd_rn(__fmul_rn(W7_ALPHA, va.w), vb.w);
            s4[j] = vr;
        }
    } else {
        for (int s = tid; s < SMEM_LEN; s += BLOCK_THREADS) {
            int g = tile_elem_start + s - HALO;
            if (g >= 0 && g < n) {
                smem0[s] = __fadd_rn(__fmul_rn(W7_ALPHA, d_a[g]), d_b[g]);
            } else {
                smem0[s] = 0.0f;
            }
        }
    }
    __syncthreads();

    /* Stage 2: 4 passes of exact 1D 3-point f32 stencil in shared memory */
    float *src = smem0;
    float *dst = smem1;
    if (interior) {
        #pragma unroll
        for (int pass = 0; pass < W7_STENCIL_PASSES; ++pass) {
            const int lo = pass + 1;
            const int hi = SMEM_LEN - 1 - pass;
            for (int s = lo + tid; s < hi; s += BLOCK_THREADS) {
                float p0 = __fmul_rn(0.25f, src[s - 1]);
                float p1 = __fmul_rn(0.5f, src[s]);
                float p2 = __fmul_rn(0.25f, src[s + 1]);
                dst[s] = __fadd_rn(__fadd_rn(p0, p1), p2);
            }
            __syncthreads();
            float *tmp = src;
            src = dst;
            dst = tmp;
        }
    } else {
        #pragma unroll
        for (int pass = 0; pass < W7_STENCIL_PASSES; ++pass) {
            const int lo = pass + 1;
            const int hi = SMEM_LEN - 1 - pass;
            for (int s = lo + tid; s < hi; s += BLOCK_THREADS) {
                int g = tile_elem_start + s - HALO;
                if (g == 0 || g == n - 1) {
                    dst[s] = src[s];
                } else if (g > 0 && g < n - 1) {
                    float p0 = __fmul_rn(0.25f, src[s - 1]);
                    float p1 = __fmul_rn(0.5f, src[s]);
                    float p2 = __fmul_rn(0.25f, src[s + 1]);
                    dst[s] = __fadd_rn(__fadd_rn(p0, p1), p2);
                }
            }
            __syncthreads();
            float *tmp = src;
            src = dst;
            dst = tmp;
        }
    }
    /* After 4 (even) passes, src == smem0 holds the final stenciled tile at [HALO..HALO+TILE_ELEMS). */

    /* Stage 3: 32 vectors x 64 dims -> 8 threads per vector with warp-shuffle reduction */
    const int v_local = tid >> 3; /* 0..31 */
    const int lane8 = tid & 7;    /* 0..7 */
    const int v_global = tile_vec_start + v_local;

    float partial = 0.0f;
    if (v_global < num_vecs) {
        const float *vec = &src[HALO + v_local * W7_DIM + lane8 * 8];
        const int qoff = lane8 * 8;
        #pragma unroll
        for (int k = 0; k < 8; ++k) {
            partial = __fadd_rn(partial, __fmul_rn(vec[k], c_query[qoff + k]));
        }
    }
    partial = __fadd_rn(partial, __shfl_down_sync(0xffffffffu, partial, 4, 8));
    partial = __fadd_rn(partial, __shfl_down_sync(0xffffffffu, partial, 2, 8));
    partial = __fadd_rn(partial, __shfl_down_sync(0xffffffffu, partial, 1, 8));

    if (lane8 == 0) {
        if (v_global < num_vecs) {
            double d = (double)partial;
            s_sum[v_local] = d * d;
            s_max[v_local] = partial;
            s_arg[v_local] = v_global;
        } else {
            s_sum[v_local] = 0.0;
            s_max[v_local] = -INFINITY;
            s_arg[v_local] = -1;
        }
    }
    __syncthreads();

    /* Warp 0 reduces all 32 vector scores in this tile into a single BlockPartial */
    if (tid < 32) {
        double sum_val = s_sum[tid];
        float max_val = s_max[tid];
        int arg_val = s_arg[tid];
        #pragma unroll
        for (int off = 16; off > 0; off >>= 1) {
            sum_val += __shfl_down_sync(0xffffffffu, sum_val, off);
            float o_max = __shfl_down_sync(0xffffffffu, max_val, off);
            int o_arg = __shfl_down_sync(0xffffffffu, arg_val, off);
            if (o_max > max_val || (o_max == max_val && o_arg >= 0 && (arg_val < 0 || o_arg < arg_val))) {
                max_val = o_max;
                arg_val = o_arg;
            }
        }
        if (tid == 0) {
            d_partials[blockIdx.x].sum_sq = sum_val;
            d_partials[blockIdx.x].max_score = max_val;
            d_partials[blockIdx.x].argmax = arg_val;
        }
    }
}

/* Single-block final reduction across all tile partials (<= 4,883 entries -> ~3 us) */
__global__ void __launch_bounds__(256)
w7_final_reduce_kernel(
    const BlockPartial *__restrict__ d_partials,
    int num_blocks,
    W7FinalResult *__restrict__ d_out
) {
    __shared__ double w_sum[8];
    __shared__ float w_max[8];
    __shared__ int w_arg[8];

    const int tid = (int)threadIdx.x;
    double sum_val = 0.0;
    float max_val = -INFINITY;
    int arg_val = -1;

    for (int i = tid; i < num_blocks; i += 256) {
        BlockPartial bp = d_partials[i];
        sum_val += bp.sum_sq;
        if (bp.max_score > max_val ||
            (bp.max_score == max_val && bp.argmax >= 0 && (arg_val < 0 || bp.argmax < arg_val))) {
            max_val = bp.max_score;
            arg_val = bp.argmax;
        }
    }

    #pragma unroll
    for (int off = 16; off > 0; off >>= 1) {
        sum_val += __shfl_down_sync(0xffffffffu, sum_val, off);
        float o_max = __shfl_down_sync(0xffffffffu, max_val, off);
        int o_arg = __shfl_down_sync(0xffffffffu, arg_val, off);
        if (o_max > max_val || (o_max == max_val && o_arg >= 0 && (arg_val < 0 || o_arg < arg_val))) {
            max_val = o_max;
            arg_val = o_arg;
        }
    }

    int warp = tid >> 5;
    int lane = tid & 31;
    if (lane == 0) {
        w_sum[warp] = sum_val;
        w_max[warp] = max_val;
        w_arg[warp] = arg_val;
    }
    __syncthreads();

    if (tid < 8) {
        double s = w_sum[tid];
        float m = w_max[tid];
        int a = w_arg[tid];
        #pragma unroll
        for (int off = 4; off > 0; off >>= 1) {
            s += __shfl_down_sync(0xffu, s, off);
            float om = __shfl_down_sync(0xffu, m, off);
            int oa = __shfl_down_sync(0xffu, a, off);
            if (om > m || (om == m && oa >= 0 && (a < 0 || oa < a))) {
                m = om;
                a = oa;
            }
        }
        if (tid == 0) {
            float l2 = (float)sqrt(s);
            float chk = __fadd_rn(l2, m);
            d_out->checksum = chk;
            d_out->l2_norm = l2;
            d_out->max_score = m;
            d_out->argmax = a;
        }
    }
}

static double host_now_ms(void) {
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

int main(int argc, char **argv) {
    int is_full = 0;
    int profile_mode = 0;
    const char *env_seed = getenv("B3_ORACLE_SEED");
    uint32_t seed = env_seed ? (uint32_t)strtoul(env_seed, NULL, 10) : 1337u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            is_full = (strcmp(m, "full") == 0);
        } else if (strncmp(argv[i], "--mode=", 7) == 0) {
            is_full = (strcmp(argv[i] + 7, "full") == 0);
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            seed = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strncmp(argv[i], "--seed=", 7) == 0) {
            seed = (uint32_t)strtoul(argv[i] + 7, NULL, 10);
        } else if (strcmp(argv[i], "--profile") == 0) {
            profile_mode = 1;
        }
    }

    const int n = is_full ? 10000000 : 1000000;
    const int num_vecs = n / W7_DIM;
    const int num_blocks = (num_vecs + TILE_VECS - 1) / TILE_VECS;
    const uint32_t state0 = (seed != 0u) ? seed : 0x9e3779b9u;

    int dev_count = 0;
    CUDA_CHECK(cudaGetDeviceCount(&dev_count));
    int chosen_dev = -1;
    size_t best_free = 0;
    for (int d = 0; d < dev_count; ++d) {
        if (cudaSetDevice(d) != cudaSuccess) {
            cudaGetLastError();
            continue;
        }
        size_t free_b = 0, total_b = 0;
        if (cudaMemGetInfo(&free_b, &total_b) != cudaSuccess) {
            cudaGetLastError();
            continue;
        }
        if (free_b > best_free) {
            best_free = free_b;
            chosen_dev = d;
        }
        if (dev_count == 1 || free_b >= (size_t)1024 * 1024 * 1024) {
            break;
        }
    }
    if (chosen_dev < 0) {
        fprintf(stderr, "no CUDA device with sufficient free memory\n");
        return 1;
    }
    CUDA_CHECK(cudaSetDevice(chosen_dev));
    cudaDeviceProp prop;
    CUDA_CHECK(cudaGetDeviceProperties(&prop, chosen_dev));

    cudaStream_t stream;
    CUDA_CHECK(cudaStreamCreateWithFlags(&stream, cudaStreamNonBlocking));

    float *d_a = NULL;
    float *d_b = NULL;
    BlockPartial *d_partials = NULL;
    W7FinalResult *h_pinned_res = NULL;
    W7FinalResult *d_res = NULL;

    size_t arr_bytes = (size_t)n * sizeof(float);
    CUDA_CHECK(cudaMalloc(&d_a, arr_bytes));
    CUDA_CHECK(cudaMalloc(&d_b, arr_bytes));
    CUDA_CHECK(cudaMalloc(&d_partials, (size_t)num_blocks * sizeof(BlockPartial)));
    CUDA_CHECK(cudaHostAlloc(&h_pinned_res, sizeof(W7FinalResult), cudaHostAllocMapped));
    CUDA_CHECK(cudaHostGetDevicePointer(&d_res, h_pinned_res, 0));

    /* Force eager SASS module load (CUDA 12/13 lazy-loading) before t0 without computing on inputs */
    cudaFuncAttributes attr_fused, attr_red;
    CUDA_CHECK(cudaFuncGetAttributes(&attr_fused, w7_fused_saxpy_stencil4_vecsearch_kernel));
    CUDA_CHECK(cudaFuncGetAttributes(&attr_red, w7_final_reduce_kernel));

    /* Pre-t0 deterministic input initialization matching W7_gpu_compute.mjs */
    float h_query[W7_DIM];
    uint32_t q_base = (uint32_t)n * 2u;
    for (int d = 0; d < W7_DIM; ++d) {
        h_query[d] = splitmix32_sample(state0, q_base + (uint32_t)d + 1u);
    }
    CUDA_CHECK(cudaMemcpyToSymbolAsync(c_query, h_query, sizeof(h_query), 0, cudaMemcpyHostToDevice, stream));

    int init_blocks = (n + 255) / 256;
    if (init_blocks > 4096) init_blocks = 4096;
    w7_init_inputs_kernel<<<init_blocks, 256, 0, stream>>>(d_a, d_b, n, state0);
    CUDA_CHECK(cudaGetLastError());
    CUDA_CHECK(cudaStreamSynchronize(stream));

    /* Timed GPU compute region: Stage 1 (SAXPY) + Stage 2 (4x Stencil) + Stage 3 (Vec Search + Sync) */
    cudaEvent_t ev_start = NULL, ev_stop = NULL;
    if (profile_mode) {
        CUDA_CHECK(cudaEventCreate(&ev_start));
        CUDA_CHECK(cudaEventCreate(&ev_stop));
        CUDA_CHECK(cudaEventRecord(ev_start, stream));
    }

    double t0 = host_now_ms();
    w7_fused_saxpy_stencil4_vecsearch_kernel<<<num_blocks, BLOCK_THREADS, 0, stream>>>(
        d_a, d_b, d_partials, n, num_vecs
    );
    w7_final_reduce_kernel<<<1, 256, 0, stream>>>(d_partials, num_blocks, d_res);
    if (profile_mode) {
        CUDA_CHECK(cudaEventRecord(ev_stop, stream));
    }
    CUDA_CHECK(cudaStreamSynchronize(stream));
    double elapsed_ms = host_now_ms() - t0;

    W7FinalResult res = *h_pinned_res;

    if (profile_mode) {
        float gpu_ms = 0.0f;
        CUDA_CHECK(cudaEventElapsedTime(&gpu_ms, ev_start, ev_stop));
        int max_blocks_per_sm = 0;
        CUDA_CHECK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(
            &max_blocks_per_sm,
            w7_fused_saxpy_stencil4_vecsearch_kernel,
            BLOCK_THREADS,
            0
        ));
        double active_warps = (double)(max_blocks_per_sm * (BLOCK_THREADS / 32));
        double max_warps = (double)(prop.maxThreadsPerMultiProcessor / 32);
        double occupancy_pct = 100.0 * active_warps / max_warps;
        double dram_bytes = 2.0 * (double)arr_bytes;
        double logical_bytes = 12.0 * (double)arr_bytes; /* unfused: SAXPY(3) + 4xStencil(8) + Search(1) */
        double dram_gb_s = (dram_bytes / 1e9) / ((double)gpu_ms * 1e-3);
        double eff_gb_s = (logical_bytes / 1e9) / ((double)gpu_ms * 1e-3);
        fprintf(stderr,
                "[W7 GPU Telemetry] device=%s sm=%d.%d SMs=%d blocks=%d block_threads=%d "
                "active_blocks_per_sm=%d theoretical_occupancy=%.1f%% gpu_event_ms=%.4f "
                "host_sync_ms=%.4f dram_bw=%.1f GB/s effective_fused_bw=%.1f GB/s\n",
                prop.name, prop.major, prop.minor, prop.multiProcessorCount,
                num_blocks, BLOCK_THREADS, max_blocks_per_sm, occupancy_pct,
                gpu_ms, elapsed_ms, dram_gb_s, eff_gb_s);
        CUDA_CHECK(cudaEventDestroy(ev_start));
        CUDA_CHECK(cudaEventDestroy(ev_stop));
    }

    long rss_kb = get_peak_rss_kb();
    printf("{\"checksum\":%.9g,\"elapsed_ms\":%.4f,\"rss_kb\":%ld,\"workload\":\"W7\","
           "\"mode\":\"%s\",\"seed\":%u,\"l2_norm\":%.9g,\"max_score\":%.9g,"
           "\"argmax\":%d,\"elements\":%d,\"vectors\":%d,\"dim\":%d,"
           "\"stencil_passes\":%d,\"gpu\":\"%s\",\"sm\":\"sm_%d%d\"}\n",
           (double)res.checksum, elapsed_ms, rss_kb,
           is_full ? "full" : "fast", seed,
           (double)res.l2_norm, (double)res.max_score,
           res.argmax, n, num_vecs, W7_DIM, W7_STENCIL_PASSES,
           prop.name, prop.major, prop.minor);

    CUDA_CHECK(cudaFreeHost(h_pinned_res));
    CUDA_CHECK(cudaFree(d_partials));
    CUDA_CHECK(cudaFree(d_b));
    CUDA_CHECK(cudaFree(d_a));
    CUDA_CHECK(cudaStreamDestroy(stream));
    return 0;
}
