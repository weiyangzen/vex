/*
 * VEX Zero-Copy Native Compute & Scan Kernels Header
 */

#ifndef VEX_NAPI_KERNELS_H
#define VEX_NAPI_KERNELS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vex_hardening.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Exact binary IEEE-754 physics constants (bit-identical in JS and C). */
#define VEX_PHYS_DRAG      0.99609375   /* 255 / 256 */
#define VEX_PHYS_GRAVITY  (-9.8125)     /* -157 / 16 */
#define VEX_PHYS_GM       (-16.0)       /* central gravitational coupling */
#define VEX_PHYS_SPRING   (-0.0625)     /* -1 / 16 harmonic confinement */
#define VEX_PHYS_SOFTEN    1.0          /* Plummer softening epsilon^2 */

typedef struct VexScanHashResult {
    bool valid_utf8;
    uint64_t lines;
    uint64_t codepoints;
    uint64_t bytes;
    uint64_t hash;
    size_t first_invalid_offset;
} VexScanHashResult;

/*
 * Zero-copy in-place SoA body integration over disjoint Float64Array buffers.
 * Polls `guard` cooperatively at every L1d tile boundary.
 * Returns VEX_POLL_CONTINUE (0) on completion, or a non-zero VexPollAction
 * if interrupted (watchdog timeout, terminate, or stack overflow).
 */
int32_t vex_kernel_step_bodies(
    double *restrict x,
    double *restrict y,
    double *restrict vx,
    double *restrict vy,
    const double *restrict mass,
    size_t n,
    double dt,
    uint32_t steps,
    const VexStackGuard *guard,
    double *out_ke
);

/*
 * Zero-copy strict RFC 3629 UTF-8 validation + newline/codepoint counting
 * + seeded SipHash-1-3 (via libvex_hardening.a `vex_seeded_hash64`).
 */
void vex_kernel_scan_and_hash(
    const uint8_t *data,
    size_t len,
    uint64_t seed_lo,
    uint64_t seed_hi,
    VexScanHashResult *out
);

/* Returns compile-time SIMD ISA tag string for diagnostics. */
const char *vex_kernel_simd_isa(void);

#ifdef __cplusplus
}
#endif

#endif /* VEX_NAPI_KERNELS_H */
