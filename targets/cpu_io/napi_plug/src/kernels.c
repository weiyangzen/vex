/*
 * VURO Zero-Copy Native Compute & Scan Kernels
 *
 * Compiled with `-O3 -ffp-contract=off -fno-math-errno` (+ `-march=native` on
 * Linux x86_64) for strict IEEE-754 bit-exact parity with JS alongside full
 * AVX-512 / AVX2 / NEON SIMD vectorization and L1d cache tiling.
 */

#include "kernels.h"

#include <math.h>
#include <string.h>

#if defined(__AVX512F__) && defined(__AVX512BW__) && defined(__AVX512VL__)
#include <immintrin.h>
#define VURO_HAVE_AVX512 1
#elif defined(__AVX2__)
#include <immintrin.h>
#define VURO_HAVE_AVX2 1
#elif defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#define VURO_HAVE_NEON 1
#endif

#define VURO_TILE_BODIES 256u

const char *vuro_kernel_simd_isa(void) {
#if defined(VURO_HAVE_AVX512)
    return "avx512f+bw+vl";
#elif defined(VURO_HAVE_AVX2)
    return "avx2";
#elif defined(VURO_HAVE_NEON)
    return "aarch64-neon";
#else
    return "scalar-swar64";
#endif
}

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
) {
    const double drag = VURO_PHYS_DRAG;
    const double gy_dt = VURO_PHYS_GRAVITY * dt;
    const double gm = VURO_PHYS_GM;
    const double k_spring = VURO_PHYS_SPRING;
    const double soften = VURO_PHYS_SOFTEN;

    double dt_inv_m[VURO_TILE_BODIES];

    const uintptr_t sp_approx = (uintptr_t)&dt_inv_m[0];

    for (size_t base = 0; base < n; base += VURO_TILE_BODIES) {
        if (guard != NULL) {
            int32_t action = vuro_stack_guard_poll(
                guard, (uint8_t)VURO_EFFECT_NO_HEAP_WRITES, sp_approx);
            if (action != (int32_t)VURO_POLL_CONTINUE) {
                return action;
            }
        }

        const size_t rem = n - base;
        const size_t len = rem < VURO_TILE_BODIES ? rem : VURO_TILE_BODIES;

        double *restrict tx = x + base;
        double *restrict ty = y + base;
        double *restrict tvx = vx + base;
        double *restrict tvy = vy + base;
        const double *restrict tm = mass + base;

        if (steps > 0) {
            for (size_t j = 0; j < len; ++j) {
                dt_inv_m[j] = dt / tm[j];
            }
            for (uint32_t s = 0; s < steps; ++s) {
                for (size_t j = 0; j < len; ++j) {
                    const double xi = tx[j];
                    const double yi = ty[j];
                    const double r2 = (xi * xi + yi * yi) + soften;
                    const double inv_r = 1.0 / sqrt(r2);
                    const double inv_r3 = (inv_r * inv_r) * inv_r;
                    const double coeff = (gm * inv_r3 + k_spring) * dt_inv_m[j];
                    const double vxi = (tvx[j] + xi * coeff) * drag;
                    const double vyi = (tvy[j] + (yi * coeff + gy_dt)) * drag;
                    tvx[j] = vxi;
                    tvy[j] = vyi;
                    tx[j] = xi + vxi * dt;
                    ty[j] = yi + vyi * dt;
                }
            }
        }
    }

    /* Deterministic sequential IEEE-754 kinetic energy reduction for bit-exact parity. */
    double ke = 0.0;
    for (size_t i = 0; i < n; ++i) {
        const double vxi = vx[i];
        const double vyi = vy[i];
        ke += 0.5 * mass[i] * (vxi * vxi + vyi * vyi);
    }

    if (out_ke != NULL) {
        *out_ke = ke;
    }
    return (int32_t)VURO_POLL_CONTINUE;
}

/*
 * Fast SIMD/SWAR ASCII bulk skip + strict RFC 3629 UTF-8 multi-byte decoder.
 * Fuses UTF-8 validation, '\n' line counting, and codepoint counting in a
 * single zero-copy memory pass.
 */
void vuro_kernel_scan_and_hash(
    const uint8_t *data,
    size_t len,
    uint64_t seed_lo,
    uint64_t seed_hi,
    VuroScanHashResult *out
) {
    uint64_t lines = 0;
    uint64_t codepoints = 0;
    bool valid = true;
    size_t first_invalid = len;
    size_t i = 0;

#if defined(VURO_HAVE_AVX512)
    const __m512i v_nl_512 = _mm512_set1_epi8('\n');
#elif defined(VURO_HAVE_AVX2)
    const __m256i v_nl_256 = _mm256_set1_epi8('\n');
#elif defined(VURO_HAVE_NEON)
    const uint8x16_t v_nl_128 = vdupq_n_u8('\n');
    const uint8x16_t v_hi_128 = vdupq_n_u8(0x80u);
    const uint8x16_t v_one_128 = vdupq_n_u8(1u);
#endif

    while (i < len) {
#if defined(VURO_HAVE_AVX512)
        /* Fast 64-byte all-ASCII AVX-512 path. */
        while (i + 64 <= len) {
            __m512i chunk = _mm512_loadu_si512((const void *)(data + i));
            if (_mm512_movepi8_mask(chunk) != 0ULL) {
                break;
            }
            uint64_t nl_mask = (uint64_t)_mm512_cmpeq_epi8_mask(chunk, v_nl_512);
            lines += (uint64_t)__builtin_popcountll(nl_mask);
            codepoints += 64;
            i += 64;
        }
#elif defined(VURO_HAVE_AVX2)
        /* Fast 32-byte all-ASCII AVX2 path. */
        while (i + 32 <= len) {
            __m256i chunk = _mm256_loadu_si256((const __m256i *)(const void *)(data + i));
            if (_mm256_movemask_epi8(chunk) != 0) {
                break;
            }
            uint32_t nl_mask = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_nl_256));
            lines += (uint64_t)__builtin_popcount(nl_mask);
            codepoints += 32;
            i += 32;
        }
#elif defined(VURO_HAVE_NEON)
        /* Fast 16-byte all-ASCII NEON path. */
        while (i + 16 <= len) {
            uint8x16_t chunk = vld1q_u8(data + i);
            uint8x16_t hi = vandq_u8(chunk, v_hi_128);
            if (vmaxvq_u8(hi) != 0) {
                break;
            }
            uint8x16_t eq = vceqq_u8(chunk, v_nl_128);
            uint8x16_t ones = vandq_u8(eq, v_one_128);
            lines += (uint64_t)vaddvq_u8(ones);
            codepoints += 16;
            i += 16;
        }
#else
        /* Portable 8-byte SWAR all-ASCII path. */
        while (i + 8 <= len) {
            uint64_t w = 0;
            memcpy(&w, data + i, 8);
            if ((w & 0x8080808080808080ULL) != 0ULL) {
                break;
            }
            uint64_t x = w ^ 0x0A0A0A0A0A0A0A0AULL;
            uint64_t has_zero = (x - 0x0101010101010101ULL) & (~x) & 0x8080808080808080ULL;
            lines += (uint64_t)__builtin_popcountll(has_zero);
            codepoints += 8;
            i += 8;
        }
#endif

        if (i >= len) {
            break;
        }

        uint8_t b0 = data[i];
        if (b0 < 0x80u) {
            lines += (uint64_t)(b0 == '\n');
            codepoints += 1;
            i += 1;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 < len && (data[i + 1] & 0xC0u) == 0x80u) {
                codepoints += 1;
                i += 2;
            } else {
                if (valid) {
                    valid = false;
                    first_invalid = i;
                }
                i += 1;
            }
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2 < len) {
                uint8_t b1 = data[i + 1];
                uint8_t b2 = data[i + 2];
                bool b1_ok =
                    (b0 == 0xE0u) ? (b1 >= 0xA0u && b1 <= 0xBFu) :
                    (b0 == 0xEDu) ? (b1 >= 0x80u && b1 <= 0x9Fu) :
                                    ((b1 & 0xC0u) == 0x80u);
                if (b1_ok && (b2 & 0xC0u) == 0x80u) {
                    codepoints += 1;
                    i += 3;
                    continue;
                }
            }
            if (valid) {
                valid = false;
                first_invalid = i;
            }
            i += 1;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3 < len) {
                uint8_t b1 = data[i + 1];
                uint8_t b2 = data[i + 2];
                uint8_t b3 = data[i + 3];
                bool b1_ok =
                    (b0 == 0xF0u) ? (b1 >= 0x90u && b1 <= 0xBFu) :
                    (b0 == 0xF4u) ? (b1 >= 0x80u && b1 <= 0x8Fu) :
                                    ((b1 & 0xC0u) == 0x80u);
                if (b1_ok && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
                    codepoints += 1;
                    i += 4;
                    continue;
                }
            }
            if (valid) {
                valid = false;
                first_invalid = i;
            }
            i += 1;
        } else {
            if (valid) {
                valid = false;
                first_invalid = i;
            }
            i += 1;
        }
    }

    out->valid_utf8 = valid;
    out->lines = lines;
    out->codepoints = codepoints;
    out->bytes = (uint64_t)len;
    out->hash = vuro_seeded_hash64(data, len, seed_lo, seed_hi);
    out->first_invalid_offset = first_invalid;
}
