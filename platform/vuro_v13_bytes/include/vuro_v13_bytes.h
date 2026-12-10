/*
 * SPDX-License-Identifier: Apache-2.0
 * VURO v1.3 Zero-Copy Streaming Byte & SIMD Protocol Scanners — ISO C11 ABI Header
 */
#ifndef VURO_V13_BYTES_H
#define VURO_V13_BYTES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VURO_BYTES_OK             0
#define VURO_BYTES_NOT_FOUND      1
#define VURO_BYTES_ERR_NULL      (-1)
#define VURO_BYTES_ERR_SYNTAX    (-2)
#define VURO_BYTES_ERR_LIMIT     (-3)
#define VURO_BYTES_ERR_UTF8      (-4)
#define VURO_BYTES_ERR_BUF_SMALL (-5)

int32_t vuro_bytes_find_crlf(
    const uint8_t *ptr,
    size_t len,
    size_t *out_offset
);

int32_t vuro_bytes_find_delimiter(
    const uint8_t *ptr,
    size_t len,
    const uint8_t *delim_ptr,
    size_t delim_len,
    size_t *out_offset
);

int32_t vuro_bytes_scan_headers(
    const uint8_t *ptr,
    size_t len,
    size_t max_headers,
    size_t max_line_len,
    size_t *out_header_count,
    size_t *out_body_offset,
    uint64_t *out_checksum
);

int32_t vuro_bytes_scan_mime(
    const uint8_t *ptr,
    size_t len,
    const uint8_t *bnd_ptr,
    size_t bnd_len,
    size_t max_parts,
    size_t max_nesting,
    size_t *out_part_count,
    size_t *out_max_depth,
    uint64_t *out_digest
);

int32_t vuro_bytes_decode_rfc2047(
    const uint8_t *ptr,
    size_t len,
    uint8_t *dst_ptr,
    size_t dst_cap,
    size_t *out_written,
    size_t *out_words
);

int32_t vuro_bytes_validate_utf8(
    const uint8_t *ptr,
    size_t len,
    size_t *out_codepoints,
    size_t *out_err_offset
);

#ifdef __cplusplus
}
#endif

#endif /* VURO_V13_BYTES_H */
