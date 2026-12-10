/*
 * Native C11 + MLIR-20 + libvuro_hardening.a 3-way semantic differential driver (PLT-010).
 * Emits deterministic JSON matching Lean 4 VuroCoreSem and Node v22 V8+Wasm vector schema.
 */

#include <inttypes.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "vuro_hardening.h"

/* Lowered MLIR-20 LLVM-ABI entry points from vuro_core_sem.mlir (1D memref ABI). */
extern uint64_t vuro_mlir_masked_shift_u64(uint64_t y, uint64_t width);
extern int64_t vuro_mlir_checked_div_i64(
    int64_t a, int64_t b,
    int32_t *st_alloc, int32_t *st_align, int64_t st_off, int64_t st_size, int64_t st_stride);
extern int64_t vuro_mlir_step_reduce_soa(
    int64_t dt,
    int64_t *m_alloc, int64_t *m_align, int64_t m_off, int64_t m_size, int64_t m_stride,
    int64_t *v_alloc, int64_t *v_align, int64_t v_off, int64_t v_size, int64_t v_stride,
    uint8_t *a_alloc, uint8_t *a_align, int64_t a_off, int64_t a_size, int64_t a_stride,
    int64_t n);

static double u64_to_f64(uint64_t bits) {
    double d;
    memcpy(&d, &bits, sizeof(d));
    return d;
}

static uint64_t f64_to_u64(double d) {
    uint64_t bits;
    memcpy(&bits, &d, sizeof(bits));
    return bits;
}

int main(void) {
    static const uint64_t d2i_bits[14] = {
        0x0000000000000000ULL, /* +0.0 */
        0x8000000000000000ULL, /* -0.0 */
        0x7FF8000000000000ULL, /* qNaN */
        0x7FF0000000000000ULL, /* +Inf */
        0xFFF0000000000000ULL, /* -Inf */
        0x3FEFF7CED916872BULL, /* 0.999 */
        0xBFEFF7CED916872BULL, /* -0.999 */
        0x4045733333333333ULL, /* 42.9 */
        0xC045733333333333ULL, /* -42.9 */
        0x41E0000000000000ULL, /* 2147483648.0 */
        0x41F0000000100000ULL, /* 4294967297.0 */
        0xC1F0000000100000ULL, /* -4294967297.0 */
        0x4415AF1D78B58C40ULL, /* 1e20 */
        0xC415AF1D78B58C40ULL  /* -1e20 */
    };

    static const uint64_t clamp_bits[11] = {
        0x7FF8000000000000ULL, /* qNaN */
        0x8000000000000000ULL, /* -0.0 */
        0x0000000000000000ULL, /* +0.0 */
        0xFFF0000000000000ULL, /* -Inf */
        0x7FF0000000000000ULL, /* +Inf */
        0x3FE0000000000000ULL, /* 0.5 -> 0 */
        0x3FF8000000000000ULL, /* 1.5 -> 2 */
        0x4004000000000000ULL, /* 2.5 -> 2 */
        0x400C000000000000ULL, /* 3.5 -> 4 */
        0x406FD00000000000ULL, /* 254.5 -> 254 */
        0x406FF00000000000ULL  /* 255.5 -> 255 */
    };

    static const int64_t div_pairs[5][2] = {
        { 42LL, 7LL },
        { -10LL, 3LL },
        { INT64_MIN, 2LL },
        { 123LL, 0LL },
        { INT64_MIN, -1LL }
    };

    static const uint64_t shift_pairs[6][2] = {
        { 0ULL, 32ULL }, { 31ULL, 32ULL }, { 32ULL, 32ULL },
        { 100ULL, 32ULL }, { 63ULL, 64ULL }, { 129ULL, 64ULL }
    };

    static const uint64_t fsem_bits[5] = {
        0x0000000000000000ULL,
        0x8000000000000000ULL,
        0x7FF8000000000000ULL,
        0x3FF8000000000000ULL,
        0xFFF0000000000000ULL
    };

    static const int64_t soa_cases[4][7] = {
        { 3, 3, 10, 5, 20, 7, 30 },
        { -4, 100, -500, -99, 12, 1000, 777 },
        { 0, 1, -100, 2, 50, 3, 200 },
        { 17, 99999, -42, -7, 0, 123456, 88888 }
    };

    printf("{\"backend\":\"vuro_mlir20_native_elf\",\"doubleToInt32\":[");
    for (int i = 0; i < 14; ++i) {
        int32_t v = vuro_double_to_i32(u64_to_f64(d2i_bits[i]));
        printf("%s%" PRId32, i ? "," : "", v);
    }
    printf("],\"toUint8Clamp\":[");
    for (int i = 0; i < 11; ++i) {
        uint8_t v = vuro_to_uint8_clamp(u64_to_f64(clamp_bits[i]));
        printf("%s%u", i ? "," : "", (unsigned)v);
    }
    printf("],\"checkedDivI64\":[");
    for (int i = 0; i < 5; ++i) {
        int32_t mlir_st = -1;
        int64_t mlir_q = vuro_mlir_checked_div_i64(
            div_pairs[i][0], div_pairs[i][1], &mlir_st, &mlir_st, 0, 1, 1);
        int64_t cabi_q = 0;
        int32_t cabi_rc = vuro_checked_div_i64(div_pairs[i][0], div_pairs[i][1], &cabi_q);
        /* Cross-check MLIR-20 lowered division against libvuro_hardening.a C-ABI! */
        if ((mlir_st == 0 && (cabi_rc != VURO_HARDENING_OK || mlir_q != cabi_q)) ||
            (mlir_st == 1 && cabi_rc != VURO_ERR_DIV_BY_ZERO) ||
            (mlir_st == 2 && cabi_rc != VURO_ERR_OVERFLOW)) {
            fprintf(stderr, "MLIR vs C-ABI checkedDivI64 mismatch at index %d\n", i);
            return 2;
        }
        if (mlir_st == 0) {
            printf("%s{\"status\":\"ok\",\"q\":%" PRId64 "}", i ? "," : "", mlir_q);
        } else if (mlir_st == 1) {
            printf("%s{\"status\":\"div0\",\"q\":0}", i ? "," : "");
        } else {
            printf("%s{\"status\":\"ovf\",\"q\":0}", i ? "," : "");
        }
    }
    printf("],\"maskedShift\":[");
    for (int i = 0; i < 6; ++i) {
        uint64_t amt = vuro_mlir_masked_shift_u64(shift_pairs[i][0], shift_pairs[i][1]);
        printf("%s%" PRIu64, i ? "," : "", amt);
    }
    printf("],\"floatSem\":[");
    for (int i = 0; i < 5; ++i) {
        double x = u64_to_f64(fsem_bits[i]);
        bool nan_b = isnan(x);
        bool eq_b = (x == x);
        double plus0 = x + 0.0;
        uint64_t p0_bits = nan_b ? 0x7FF8000000000000ULL : f64_to_u64(plus0);
        printf("%s{\"is_nan\":%s,\"eq_self\":%s,\"plus0_bits\":%" PRIu64 "}",
               i ? "," : "", nan_b ? "true" : "false", eq_b ? "true" : "false", p0_bits);
    }
    printf("],\"aosSoa\":[");
    for (int i = 0; i < 4; ++i) {
        int64_t m[3] = { soa_cases[i][1], soa_cases[i][3], soa_cases[i][5] };
        int64_t v[3] = { soa_cases[i][2], soa_cases[i][4], soa_cases[i][6] };
        uint8_t act[3] = { 1, 0, 1 };
        int64_t sum = vuro_mlir_step_reduce_soa(
            soa_cases[i][0],
            m, m, 0, 3, 1,
            v, v, 0, 3, 1,
            act, act, 0, 3, 1,
            3);
        printf("%s%" PRId64, i ? "," : "", sum);
    }
    printf("]}\n");
    return 0;
}
