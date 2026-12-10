/*
 * VURO M:N Lock-Free Work-Stealing Runtime C-ABI Header (libvuro_multicore.a)
 *
 * Direct link target for MLIR `scf.parallel` and `effect(pure)` auto-parallelized
 * binaries executing across all hardware threads with zero GC and zero mutexes.
 */

#ifndef VURO_PAR_H
#define VURO_PAR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Body callback invoked for each disjoint half-open slice [start, end). */
typedef void (*VuroParForFn)(size_t start, size_t end, size_t worker_id, void *ctx);

/** Map callback producing a partial f64 reduction over [start, end). */
typedef double (*VuroParMapF64Fn)(size_t start, size_t end, size_t worker_id, void *ctx);

/** Associative combine callback folding two f64 partials (NULL defaults to a + b). */
typedef double (*VuroParCombineF64Fn)(double a, double b, void *ctx);

/**
 * Initializes the global persistent M:N work-stealing pool.
 * Pass num_threads == 0 to auto-detect all available hardware threads.
 * Returns the active thread count of the pool.
 */
size_t vuro_par_init(size_t num_threads);

/** Returns the active worker thread count of the global VURO pool. */
size_t vuro_par_threads(void);

/** Returns the default adaptive inline-vs-parallel crossover threshold (4096). */
size_t vuro_par_adaptive_threshold(void);

/**
 * Executes body(start, end, worker_id, ctx) across disjoint ranges covering [0, len).
 * Pass chunk == 0 for cache-aware adaptive chunk sizing.
 * Ranges with len < vuro_par_adaptive_threshold() execute inline on the caller thread.
 */
void vuro_par_for(size_t len, size_t chunk, VuroParForFn body, void *ctx);

/**
 * Executes a deterministic lock-free parallel f64 map-reduce over [0, len).
 * If combine_fn is NULL, floating-point addition (a + b) is used.
 */
double vuro_par_reduce_f64(
    size_t len,
    size_t chunk,
    double identity,
    VuroParMapF64Fn map_fn,
    VuroParCombineF64Fn combine_fn,
    void *ctx
);

#ifdef __cplusplus
}
#endif

#endif /* VURO_PAR_H */
