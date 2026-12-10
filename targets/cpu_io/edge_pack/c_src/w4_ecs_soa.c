/* W4: ECS/SoA Physics Oracle Driver linking MLIR-20 `bench__w4__step_bodies` from w4_kernel.vuro. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include "vuro_rt.h"

extern uint64_t vuro_pal_now_ns(void);
extern double bench__w4__step_bodies(VuroSoaTable *bodies, double dt);

typedef struct { uint32_t state; } SplitMix32;
static inline uint32_t rng_u32(SplitMix32 *r) {
    r->state += 0x9e3779b9u;
    uint32_t z = r->state;
    z = (z ^ (z >> 16)) * 0x85ebca6bu;
    z = (z ^ (z >> 13)) * 0xc2b2ae35u;
    return z ^ (z >> 16);
}
static inline double rng_f64(SplitMix32 *r) { return (double)(rng_u32(r) >> 8) * (1.0 / 16777216.0); }

static uint64_t peak_rss_kb(void) {
#if defined(__linux__)
    FILE *f = fopen("/proc/self/status", "r");
    if (f) {
        char line[256]; uint64_t hwm = 0;
        while (fgets(line, sizeof(line), f))
            if (strncmp(line, "VmHWM:", 6) == 0) { hwm = strtoull(line + 6, NULL, 10); break; }
        fclose(f);
        if (hwm > 0) return hwm;
    }
#endif
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0 && ru.ru_maxrss > 0) {
#if defined(__APPLE__)
        uint64_t kb = ((uint64_t)ru.ru_maxrss + 512u) / 1024u; return kb ? kb : 4u;
#else
        return (uint64_t)ru.ru_maxrss;
#endif
    }
    return 4u;
}

static size_t populate_bodies(VuroSoaTable *tbl, size_t n, uint32_t seed) {
    uint8_t *active = (uint8_t *)vuro_soa_table_col_ptr(tbl, 0);
    double *mass = (double *)vuro_soa_table_col_ptr(tbl, 1), *px = (double *)vuro_soa_table_col_ptr(tbl, 2);
    double *py = (double *)vuro_soa_table_col_ptr(tbl, 3), *pz = (double *)vuro_soa_table_col_ptr(tbl, 4);
    double *vx = (double *)vuro_soa_table_col_ptr(tbl, 5), *vy = (double *)vuro_soa_table_col_ptr(tbl, 6);
    double *vz = (double *)vuro_soa_table_col_ptr(tbl, 7);

    SplitMix32 rng = { seed ? seed : 0x9e3779b9u };
    size_t act_cnt = 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t a = (uint8_t)((rng_u32(&rng) & 3u) != 0u);
        active[i] = a; act_cnt += a;
        mass[i] = 0.5 + rng_f64(&rng) * 9.5;
        px[i] = (rng_f64(&rng) - 0.5) * 200.0; py[i] = (rng_f64(&rng) - 0.5) * 200.0; pz[i] = (rng_f64(&rng) - 0.5) * 200.0;
        vx[i] = (rng_f64(&rng) - 0.5) * 20.0;  vy[i] = (rng_f64(&rng) - 0.5) * 20.0;  vz[i] = (rng_f64(&rng) - 0.5) * 20.0;
    }
    return act_cnt;
}

int main(int argc, char **argv) {
    const char *mode = "fast"; uint32_t seed = 1337u;
    const char *es = getenv("B3_ORACLE_SEED");
    if (es) { long v = strtol(es, NULL, 10); if (v) seed = (uint32_t)v; }
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--mode") == 0 && i + 1 < argc) mode = argv[++i];
        else if (strncmp(a, "--mode=", 7) == 0) mode = a + 7;
        else if (strcmp(a, "--seed") == 0 && i + 1 < argc) seed = (uint32_t)strtol(argv[++i], NULL, 10);
        else if (strncmp(a, "--seed=", 7) == 0) seed = (uint32_t)strtol(a + 7, NULL, 10);
    }
    if (strcmp(mode, "fast") != 0 && strcmp(mode, "full") != 0) {
        fprintf(stderr, "Invalid --mode '%s'; expected 'fast' or 'full'\n", mode);
        return 1;
    }

    const size_t n = (strcmp(mode, "full") == 0) ? 1000000u : 200000u;
    const uint32_t schema[8] = {
        VURO_COL_BOOL, VURO_COL_F64, VURO_COL_F64, VURO_COL_F64,
        VURO_COL_F64,  VURO_COL_F64, VURO_COL_F64, VURO_COL_F64,
    };
    VuroSoaTable *tbl = vuro_soa_table_create(schema, 8u, n);
    if (!tbl || !vuro_soa_table_resize(tbl, n)) { fprintf(stderr, "VuroSoaTable alloc failed\n"); return 1; }

    size_t active_count = populate_bodies(tbl, n, seed);
    uint64_t t0 = vuro_pal_now_ns();
    double checksum = bench__w4__step_bodies(tbl, 0.015625);
    double elapsed_ms = (double)(vuro_pal_now_ns() - t0) * 1e-6;
    if (elapsed_ms < 0.0001) elapsed_ms = 0.0001;

    printf(
        "{\"checksum\":%.17g,\"elapsed_ms\":%.4f,\"rss_kb\":%llu,\"workload\":\"W4\","
        "\"mode\":\"%s\",\"seed\":%u,\"entities\":%zu,\"active_count\":%zu,\"steps\":20}\n",
        checksum, elapsed_ms, (unsigned long long)peak_rss_kb(), mode, seed, n, active_count
    );
    vuro_soa_table_destroy(tbl);
    return 0;
}
