/*
 * Minimal W4 ECS/SoA Physics Benchmark Harness calling MLIR-compiled VURO `bench__w4__step_bodies`.
 * Uses `libvuro_runtime_mem.a` (64-byte aligned `VuroSoaTable`) and `libvuro_pal.a` (`vuro_pal_now_ns`).
 */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vuro_rt.h"

/* Exported by libvuro_pal.a */
extern uint64_t vuro_pal_now_ns(void);

/* Exported by MLIR-compiled platform/mlir_backend/examples/w4_kernel.vuro */
extern double bench__w4__step_bodies(VuroSoaTable *bodies, double dt);

typedef struct SplitMix32 {
    uint32_t state;
} SplitMix32;

static inline uint32_t rng_next_u32(SplitMix32 *r) {
    r->state += 0x9e3779b9u;
    uint32_t z = r->state;
    z = (z ^ (z >> 16)) * 0x85ebca6bu;
    z = (z ^ (z >> 13)) * 0xc2b2ae35u;
    return z ^ (z >> 16);
}

static inline double rng_next_float(SplitMix32 *r) {
    return (double)(rng_next_u32(r) >> 8) * (1.0 / 16777216.0);
}

static void populate_bodies(VuroSoaTable *tbl, size_t n, uint32_t seed) {
    uint8_t *active = (uint8_t *)vuro_soa_table_col_ptr(tbl, 0);
    double *mass = (double *)vuro_soa_table_col_ptr(tbl, 1);
    double *px = (double *)vuro_soa_table_col_ptr(tbl, 2);
    double *py = (double *)vuro_soa_table_col_ptr(tbl, 3);
    double *pz = (double *)vuro_soa_table_col_ptr(tbl, 4);
    double *vx = (double *)vuro_soa_table_col_ptr(tbl, 5);
    double *vy = (double *)vuro_soa_table_col_ptr(tbl, 6);
    double *vz = (double *)vuro_soa_table_col_ptr(tbl, 7);

    SplitMix32 rng = { seed ? seed : 0x9e3779b9u };
    for (size_t i = 0; i < n; i++) {
        active[i] = (uint8_t)((rng_next_u32(&rng) & 3u) != 0u ? 1u : 0u);
        mass[i] = 0.5 + rng_next_float(&rng) * 9.5;
        px[i] = (rng_next_float(&rng) - 0.5) * 200.0;
        py[i] = (rng_next_float(&rng) - 0.5) * 200.0;
        pz[i] = (rng_next_float(&rng) - 0.5) * 200.0;
        vx[i] = (rng_next_float(&rng) - 0.5) * 20.0;
        vy[i] = (rng_next_float(&rng) - 0.5) * 20.0;
        vz[i] = (rng_next_float(&rng) - 0.5) * 20.0;
    }
}

int main(int argc, char **argv) {
    size_t n = 1000000;
    uint32_t seed = 1337u;
    int runs = 3;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--fast") == 0) {
            n = 200000;
        } else if (strcmp(argv[i], "--full") == 0) {
            n = 1000000;
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            seed = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--runs") == 0 && i + 1 < argc) {
            runs = atoi(argv[++i]);
            if (runs < 1) runs = 1;
        }
    }

    const uint32_t schema[8] = {
        VURO_COL_BOOL, VURO_COL_F64, VURO_COL_F64, VURO_COL_F64,
        VURO_COL_F64,  VURO_COL_F64, VURO_COL_F64, VURO_COL_F64,
    };
    VuroSoaTable *tbl = vuro_soa_table_create(schema, 8, n);
    if (!tbl || !vuro_soa_table_resize(tbl, n)) {
        fprintf(stderr, "failed to allocate VuroSoaTable of %zu bodies\n", n);
        return 1;
    }

    const double dt = 0.015625; /* 1/64 exact IEEE-754 */
    double checksum = 0.0;
    double best_ms = 1e30;

    for (int r = 0; r < runs; r++) {
        populate_bodies(tbl, n, seed);
        uint64_t t0 = vuro_pal_now_ns();
        checksum = bench__w4__step_bodies(tbl, dt);
        uint64_t t1 = vuro_pal_now_ns();
        double ms = (double)(t1 - t0) * 1e-6;
        if (ms < best_ms) best_ms = ms;
    }

    double v8_ref_ms = (n == 1000000) ? 156.92 : 33.13;
    double speedup = v8_ref_ms / best_ms;
    printf(
        "{\"workload\":\"W4_VURO_MLIR\",\"entities\":%zu,\"seed\":%u,\"steps\":20,"
        "\"checksum\":%.15f,\"elapsed_ms\":%.4f,\"v8_ref_ms\":%.2f,\"speedup_vs_v8\":%.2f}\n",
        n, seed, checksum, best_ms, v8_ref_ms, speedup
    );

    vuro_soa_table_destroy(tbl);
    return 0;
}
