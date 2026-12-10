/*
 * SPDX-License-Identifier: Apache-2.0
 * Strict ISO C11 smoke & adversarial test for libvuro_v13_bytes.a
 */
#include "vuro_v13_bytes.h"

#include <stdio.h>
#include <string.h>

#define ASSERT_TRUE(cond, code) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "c_abi_smoke FAIL at line %d (code=%d)\n", __LINE__, (code)); \
            return (code); \
        } \
    } while (0)

int main(void) {
    size_t off = 0u;
    ASSERT_TRUE(vuro_bytes_find_crlf(NULL, 4u, &off) == VURO_BYTES_ERR_NULL, 1);

    const char *hdr =
        "Host: open-core.vurolang.com\r\n"
        "X-Folded: alpha\r\n"
        " beta\r\n"
        "\r\n"
        "payload";
    size_t h_cnt = 0u, body_off = 0u;
    uint64_t h_sum = 0u;
    ASSERT_TRUE(vuro_bytes_find_crlf((const uint8_t *)hdr, strlen(hdr), &off) == VURO_BYTES_OK, 2);
    ASSERT_TRUE(off == 28u, 3);
    ASSERT_TRUE(
        vuro_bytes_scan_headers((const uint8_t *)hdr, strlen(hdr), 16u, 998u, &h_cnt, &body_off, &h_sum)
            == VURO_BYTES_OK,
        4
    );
    ASSERT_TRUE(h_cnt == 2u && body_off == 56u && h_sum != 0u, 5);

    /* Smuggled space before colon must fail with VURO_BYTES_ERR_SYNTAX */
    const char *bad_hdr = "Host : invalid\r\n\r\n";
    ASSERT_TRUE(
        vuro_bytes_scan_headers((const uint8_t *)bad_hdr, strlen(bad_hdr), 16u, 998u, &h_cnt, &body_off, &h_sum)
            == VURO_BYTES_ERR_SYNTAX,
        6
    );

    /* Nested MIME multipart + nesting DoS limit enforcement */
    const char *mime =
        "--outer\r\n"
        "Content-Type: multipart/alternative; boundary=\"inner\"\r\n"
        "\r\n"
        "--inner\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "hello\r\n"
        "--inner--\r\n"
        "--outer--\r\n";
    size_t parts = 0u, max_depth = 0u;
    uint64_t digest = 0u;
    ASSERT_TRUE(
        vuro_bytes_scan_mime(
            (const uint8_t *)mime, strlen(mime),
            (const uint8_t *)"outer", 5u,
            32u, 4u, &parts, &max_depth, &digest
        ) == VURO_BYTES_OK,
        7
    );
    ASSERT_TRUE(parts == 2u && max_depth == 1u && digest != 0u, 8);
    ASSERT_TRUE(
        vuro_bytes_scan_mime(
            (const uint8_t *)mime, strlen(mime),
            (const uint8_t *)"outer", 5u,
            32u, 0u, &parts, &max_depth, &digest
        ) == VURO_BYTES_ERR_LIMIT,
        9
    );

    /* RFC 2047 adjacent B + Q words */
    const char *ew = "=?UTF-8?B?VlVSTw==?= \t =?UTF-8?Q?_v1=2E3?=";
    uint8_t decoded[64];
    size_t written = 0u, words = 0u;
    ASSERT_TRUE(
        vuro_bytes_decode_rfc2047((const uint8_t *)ew, strlen(ew), decoded, sizeof(decoded), &written, &words)
            == VURO_BYTES_OK,
        10
    );
    ASSERT_TRUE(written == 9u && words == 2u && memcmp(decoded, "VURO v1.3", 9u) == 0, 11);

    /* UTF-8 validation: valid 4-byte emoji vs lone UTF-16 surrogate U+D800 (0xED 0xA0 0x80) */
    const uint8_t ok_utf8[] = { 'V', 'U', 'R', 'O', ' ', 0xF0, 0x9F, 0x9A, 0x80 };
    size_t cps = 0u, err_off = 0u;
    ASSERT_TRUE(vuro_bytes_validate_utf8(ok_utf8, sizeof(ok_utf8), &cps, &err_off) == VURO_BYTES_OK, 12);
    ASSERT_TRUE(cps == 6u && err_off == sizeof(ok_utf8), 13);

    const uint8_t surrogate[] = { 'a', 'b', 0xED, 0xA0, 0x80, 'c' };
    ASSERT_TRUE(vuro_bytes_validate_utf8(surrogate, sizeof(surrogate), &cps, &err_off) == VURO_BYTES_ERR_UTF8, 14);
    ASSERT_TRUE(err_off == 2u, 15);

    printf("[OK] vuro_v13_bytes C11 ABI smoke passed (headers=%zu, mime_parts=%zu, rfc2047=%zuB)\n",
           h_cnt, parts, written);
    return 0;
}
