/*
 * VURO Zero-Copy Native Compute & Scan Kernels Header
 */

#ifndef VURO_NAPI_KERNELS_H
#define VURO_NAPI_KERNELS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vuro_hardening.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Exact binary IEEE-754 physics constants (bit-identical in JS and C). */
#define VURO_PHYS_DRAG      0.99609375   /* 255 / 256 */
#define VURO_PHYS_GRAVITY  (-9.8125)     /* -157 / 16 */
#define VURO_PHYS_GM       (-16.0)       /* central gravitational coupling */
#define VURO_PHYS_SPRING   (-0.0625)     /* -1 / 16 harmonic confinement */
#define VURO_PHYS_SOFTEN    1.0          /* Plummer softening epsilon^2 */

typedef struct VuroScanHashResult {
    bool valid_utf8;
    uint64_t lines;
    uint64_t codepoints;
    uint64_t bytes;
    uint64_t hash;
    size_t first_invalid_offset;
} VuroScanHashResult;

/*
 * Zero-copy in-place SoA body integration over disjoint Float64Array buffers.
 * Polls `guard` cooperatively at every L1d tile boundary.
 * Returns VURO_POLL_CONTINUE (0) on completion, or a non-zero VuroPollAction
 * if interrupted (watchdog timeout, terminate, or stack overflow).
 */
int32_t vuro_kernel_step_bodies(
    double *restrict x,
    double *restrict y,
    double *restrict vx,
    double *restrict vy,
    const double *restrict mass,
    size_t n,
    double dt,
    uint32_t steps,
    const VuroStackGuard *guard,
    double *out_ke
);

/*
 * Zero-copy strict RFC 3629 UTF-8 validation + newline/codepoint counting
 * + seeded SipHash-1-3 (via libvuro_hardening.a `vuro_seeded_hash64`).
 */
void vuro_kernel_scan_and_hash(
    const uint8_t *data,
    size_t len,
    uint64_t seed_lo,
    uint64_t seed_hi,
    VuroScanHashResult *out
);

/* Returns compile-time SIMD ISA tag string for diagnostics. */
const char *vuro_kernel_simd_isa(void);

#ifdef __cplusplus
}
#endif

#endif /* VURO_NAPI_KERNELS_H */
