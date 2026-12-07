/*
 * VEX M:N Lock-Free Work-Stealing Runtime C-ABI Header (libvex_multicore.a)
 *
 * Direct link target for MLIR `scf.parallel` and `effect(pure)` auto-parallelized
 * binaries executing across all hardware threads with zero GC and zero mutexes.
 */

#ifndef VEX_PAR_H
#define VEX_PAR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Body callback invoked for each disjoint half-open slice [start, end). */
typedef void (*VexParForFn)(size_t start, size_t end, size_t worker_id, void *ctx);

/** Map callback producing a partial f64 reduction over [start, end). */
typedef double (*VexParMapF64Fn)(size_t start, size_t end, size_t worker_id, void *ctx);

/** Associative combine callback folding two f64 partials (NULL defaults to a + b). */
typedef double (*VexParCombineF64Fn)(double a, double b, void *ctx);

/**
 * Initializes the global persistent M:N work-stealing pool.
 * Pass num_threads == 0 to auto-detect all available hardware threads.
 * Returns the active thread count of the pool.
 */
size_t vex_par_init(size_t num_threads);

/** Returns the active worker thread count of the global VEX pool. */
size_t vex_par_threads(void);

/** Returns the default adaptive inline-vs-parallel crossover threshold (4096). */
size_t vex_par_adaptive_threshold(void);

/**
 * Executes body(start, end, worker_id, ctx) across disjoint ranges covering [0, len).
 * Pass chunk == 0 for cache-aware adaptive chunk sizing.
 * Ranges with len < vex_par_adaptive_threshold() execute inline on the caller thread.
 */
void vex_par_for(size_t len, size_t chunk, VexParForFn body, void *ctx);

/**
 * Executes a deterministic lock-free parallel f64 map-reduce over [0, len).
 * If combine_fn is NULL, floating-point addition (a + b) is used.
 */
double vex_par_reduce_f64(
    size_t len,
    size_t chunk,
    double identity,
    VexParMapF64Fn map_fn,
    VexParCombineF64Fn combine_fn,
    void *ctx
);

#ifdef __cplusplus
}
#endif

#endif /* VEX_PAR_H */
