/* SPDX-License-Identifier: Apache-2.0 */
/* Strict ISO C11 wire & FFI conformance test for VURO v1.3 open seams (top#M-010).
 * Links directly against libvuro_host_abi_v2.a (PLT-015) and libvuro_open_idls.a (PLT-018).
 */
#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vuro_host_abi_v2.h"
#include "vuro_open_idls.h"

_Static_assert(sizeof(vuro_shm_ring_hdr_t) == 192, "ring hdr must be 192 bytes");
_Static_assert(_Alignof(vuro_shm_ring_hdr_t) == 64, "ring hdr must be 64-byte aligned");
_Static_assert(offsetof(vuro_shm_ring_hdr_t, desc_offset) == 32, "desc_offset must sit at 32");
_Static_assert(offsetof(vuro_shm_ring_hdr_t, head_seq) == 64, "head_seq must sit at 64");
_Static_assert(offsetof(vuro_shm_ring_hdr_t, tail_seq) == 128, "tail_seq must sit at 128");
_Static_assert(sizeof(vuro_frame_desc_t) == 64, "frame desc must be 64 bytes");
_Static_assert(_Alignof(vuro_frame_desc_t) == 64, "frame desc must be 64-byte aligned");
_Static_assert(offsetof(vuro_frame_desc_t, inline_data) == 40, "inline_data must sit at 40");
_Static_assert(sizeof(vuro_buffer_lease_v2_t) == 64, "lease v2 must be 64 bytes");
_Static_assert(_Alignof(vuro_buffer_lease_v2_t) == 64, "lease v2 must be 64-byte aligned");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, state) == 4, "state must sit at 4");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, epoch) == 8, "epoch must sit at 8");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, aba_gen) == 16, "aba_gen must sit at 16");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, lease_counts) == 24, "lease_counts must sit at 24");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, byte_len) == 32, "byte_len must sit at 32");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, max_byte_len) == 40, "max_byte_len must sit at 40");
_Static_assert(offsetof(vuro_buffer_lease_v2_t, data_offset) == 48, "data_offset must sit at 48");
_Static_assert(sizeof(vuro_lease_token_v2_t) == 24, "lease token v2 must be 24 bytes");

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));     \
            return 1;                                                             \
        }                                                                         \
    } while (0)

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_hex_field(const char *hex, size_t hex_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if ((hex_len % 2u) != 0u || (hex_len / 2u) > out_cap) {
        return -1;
    }
    for (size_t i = 0; i < hex_len / 2u; ++i) {
        int hi = hex_nibble(hex[2u * i]);
        int lo = hex_nibble(hex[2u * i + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = hex_len / 2u;
    return 0;
}

static int find_json_str(const char *block, const char *block_end, const char *key,
                         const char **out_start, size_t *out_len) {
    char needle[96];
    int n = snprintf(needle, sizeof(needle), "\"%s\": \"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) return -1;
    const char *p = strstr(block, needle);
    if (p == NULL || p >= block_end) return -1;
    p += (size_t)n;
    const char *q = p;
    while (q < block_end && *q != '"') {
        if (*q == '\\') return -1;
        ++q;
    }
    if (q >= block_end) return -1;
    *out_start = p;
    *out_len = (size_t)(q - p);
    return 0;
}

static char *read_entire_file(const char *path, size_t *out_size) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz <= 0 || sz > (1L << 20)) { fclose(fp); return NULL; }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (buf == NULL) { fclose(fp); return NULL; }
    if (fread(buf, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    buf[sz] = '\0';
    fclose(fp);
    *out_size = (size_t)sz;
    return buf;
}

static int verify_host_abi_v2(void) {
    CHECK(vuro_abi_v2_sizeof_ring_hdr() == 192u, "FFI ring hdr sizeof != 192");
    CHECK(vuro_abi_v2_sizeof_frame_desc() == 64u, "FFI frame desc sizeof != 64");
    CHECK(vuro_abi_v2_sizeof_lease_v2() == 64u, "FFI lease v2 sizeof != 64");
    const uint8_t crc_input[9] = { '1','2','3','4','5','6','7','8','9' };
    CHECK(vuro_abi_v2_crc32_ieee(crc_input, sizeof(crc_input)) == 0xcbf43926u, "CRC32 IEEE mismatch");

    size_t ring_bytes = vuro_abi_v2_ring_required_bytes(16u, 32u, 256u);
    CHECK(ring_bytes >= 192u + 16u * 64u + 32u * 256u, "ring_required_bytes unexpectedly small");
    size_t total_shm = ring_bytes + 4096u;
    VuroShmHandle *shm = vuro_shm_create_anon(total_shm);
    CHECK(shm != NULL, "vuro_shm_create_anon failed");
    CHECK(vuro_shm_byte_len(shm) >= total_shm, "shm mapped length too small");

    int32_t rc = vuro_ring_init_in_shm(
        shm, 0u, VURO_RING_MODE_SPSC, 16u, 32u, 256u,
        VURO_RING_FLAG_CRC32 | VURO_RING_FLAG_ZERO_COPY_SLAB, VURO_CAP_RING_DEFAULT);
    CHECK(rc == VURO_ABI_V2_OK, "vuro_ring_init_in_shm failed");

    const vuro_shm_ring_hdr_t *hdr = (const vuro_shm_ring_hdr_t *)(const void *)vuro_shm_base_ptr(shm);
    CHECK(hdr->magic == VURO_SHM_RING_MAGIC, "ring header magic != VURORING");

    const uint8_t inline_tx[] = "vuro-c11-inline-16";
    uint8_t slab_tx[140];
    for (size_t i = 0; i < sizeof(slab_tx); ++i) {
        slab_tx[i] = (uint8_t)(0x30u + (i & 0x3fu));
    }
    CHECK(vuro_ring_try_send(shm, 0u, 0u, 1u, inline_tx, (uint32_t)sizeof(inline_tx)) == VURO_ABI_V2_ERR_CAP_DENIED,
          "zero-cap send must fail");
    CHECK(vuro_ring_try_send(shm, 0u, VURO_CAP_RING_SEND, 11u, inline_tx, (uint32_t)sizeof(inline_tx)) == VURO_ABI_V2_OK,
          "inline ring send failed");
    CHECK(vuro_ring_try_send(shm, 0u, VURO_CAP_RING_SEND | VURO_CAP_SLAB_ALLOC, 22u, slab_tx, (uint32_t)sizeof(slab_tx)) == VURO_ABI_V2_OK,
          "slab ring send failed");

    uint8_t rx_buf[256];
    uint32_t rx_type = 0u, rx_len = 0u;
    CHECK(vuro_ring_try_recv(shm, 0u, VURO_CAP_RING_RECV, &rx_type, rx_buf, sizeof(rx_buf), &rx_len) == VURO_ABI_V2_OK,
          "inline ring recv failed");
    CHECK(rx_type == 11u && rx_len == sizeof(inline_tx) && memcmp(rx_buf, inline_tx, sizeof(inline_tx)) == 0,
          "inline payload mismatch");
    CHECK(vuro_ring_try_recv(shm, 0u, VURO_CAP_RING_RECV, &rx_type, rx_buf, sizeof(rx_buf), &rx_len) == VURO_ABI_V2_OK,
          "slab ring recv failed");
    CHECK(rx_type == 22u && rx_len == sizeof(slab_tx) && memcmp(rx_buf, slab_tx, sizeof(slab_tx)) == 0,
          "slab payload mismatch");
    CHECK(vuro_ring_try_recv(shm, 0u, VURO_CAP_RING_RECV, &rx_type, rx_buf, sizeof(rx_buf), &rx_len) == VURO_ABI_V2_ERR_RING_EMPTY,
          "drained ring must return RING_EMPTY");

    size_t ctrl_off = (ring_bytes + 63u) & ~(size_t)63u;
    size_t data_off = ctrl_off + 64u;
    CHECK(vuro_lease_v2_init_in_shm(
              shm, ctrl_off, data_off, 64u, 256u,
              VURO_LEASE_FLAG_RESIZABLE | VURO_LEASE_FLAG_ZERO_ON_GROW, VURO_CAP_BUF_ALL) == VURO_ABI_V2_OK,
          "vuro_lease_v2_init_in_shm failed");

    const vuro_buffer_lease_v2_t *lease =
        (const vuro_buffer_lease_v2_t *)(const void *)(vuro_shm_base_ptr(shm) + ctrl_off);
    CHECK(lease->magic == VURO_LEASE_V2_MAGIC, "lease magic != VLS2");
    uint64_t epoch0 = atomic_load_explicit(&lease->epoch, memory_order_acquire);
    uint64_t aba0 = atomic_load_explicit(&lease->aba_gen, memory_order_acquire);

    uint8_t *wptr = NULL;
    const uint8_t *rptr = NULL;
    uint64_t blen = 0u;
    vuro_lease_token_v2_t wtok, rtok;
    CHECK(vuro_lease_v2_acquire_write(shm, ctrl_off, VURO_CAP_BUF_WRITE, &wptr, &blen, &wtok) == VURO_ABI_V2_OK,
          "acquire_write failed");
    CHECK(wptr != NULL && blen == 64u, "unexpected write slice");
    CHECK(vuro_lease_v2_acquire_read(shm, ctrl_off, VURO_CAP_BUF_READ, &rptr, &blen, &rtok) == VURO_ABI_V2_ERR_LEASE_BUSY,
          "concurrent read during write must return LEASE_BUSY");
    memcpy(wptr, "VURO-VLS2", 9u);
    CHECK(vuro_lease_v2_release(shm, ctrl_off, wtok) == VURO_ABI_V2_OK, "release write failed");

    CHECK(vuro_lease_v2_acquire_read(shm, ctrl_off, VURO_CAP_BUF_READ, &rptr, &blen, &rtok) == VURO_ABI_V2_OK,
          "acquire_read failed");
    CHECK(rptr != NULL && blen == 64u && memcmp(rptr, "VURO-VLS2", 9u) == 0, "read payload mismatch");
    CHECK(vuro_lease_v2_detach(shm, ctrl_off, VURO_CAP_BUF_DETACH) == VURO_ABI_V2_ERR_LEASE_BUSY,
          "detach while read-pinned must return LEASE_BUSY");
    CHECK(vuro_lease_v2_release(shm, ctrl_off, rtok) == VURO_ABI_V2_OK, "release read failed");

    CHECK(vuro_lease_v2_resize(shm, ctrl_off, VURO_CAP_BUF_RESIZE, 128u) == VURO_ABI_V2_OK, "resize failed");
    CHECK(atomic_load_explicit(&lease->epoch, memory_order_acquire) == epoch0 + 1u, "resize must bump epoch");
    CHECK(vuro_lease_v2_release(shm, ctrl_off, rtok) == VURO_ABI_V2_ERR_STALE_EPOCH,
          "releasing pre-resize token must return STALE_EPOCH");

    CHECK(vuro_lease_v2_detach(shm, ctrl_off, VURO_CAP_BUF_DETACH) == VURO_ABI_V2_OK, "detach failed");
    CHECK(atomic_load_explicit(&lease->state, memory_order_acquire) == VURO_BUF_V2_DETACHED, "state != DETACHED");
    CHECK(atomic_load_explicit(&lease->epoch, memory_order_acquire) == epoch0 + 2u, "detach must bump epoch");
    CHECK(atomic_load_explicit(&lease->aba_gen, memory_order_acquire) == aba0 + 1u, "detach must bump aba_gen");
    CHECK(vuro_lease_v2_release(shm, ctrl_off, rtok) == VURO_ABI_V2_ERR_STALE_ABA_GEN,
          "releasing pre-detach token must return STALE_ABA_GEN");
    CHECK(vuro_lease_v2_acquire_read(shm, ctrl_off, VURO_CAP_BUF_READ, &rptr, &blen, &rtok) == VURO_ABI_V2_ERR_DETACHED,
          "acquire_read post-detach must return DETACHED");
    CHECK(vuro_lease_v2_acquire_write(shm, ctrl_off, VURO_CAP_BUF_WRITE, &wptr, &blen, &wtok) == VURO_ABI_V2_ERR_DETACHED,
          "acquire_write post-detach must return DETACHED");
    CHECK(vuro_lease_v2_resize(shm, ctrl_off, VURO_CAP_BUF_RESIZE, 64u) == VURO_ABI_V2_ERR_DETACHED,
          "resize post-detach must return DETACHED");

    vuro_shm_destroy(shm);
    return 0;
}

static int verify_signed_vector(const char *json, size_t json_len, const char *vec_id,
                                const char *pk_key, const char *domain_tag, size_t domain_len,
                                bool check_manifest_sha) {
    char anchor[96];
    int n = snprintf(anchor, sizeof(anchor), "\"id\": \"%s\"", vec_id);
    CHECK(n > 0 && (size_t)n < sizeof(anchor), "anchor snprintf overflow");
    const char *start = strstr(json, anchor);
    CHECK(start != NULL, "vector id missing from golden_vectors_v1_3.json");
    const char *next = strstr(start + n, "\"id\": \"");
    const char *end = (next != NULL) ? next : (json + json_len);

    const char *seed_s = NULL, *pk_s = NULL, *pre_s = NULL, *sig_s = NULL;
    size_t seed_sl = 0u, pk_sl = 0u, pre_sl = 0u, sig_sl = 0u;
    CHECK(find_json_str(start, end, "seed_hex", &seed_s, &seed_sl) == 0, "missing seed_hex");
    CHECK(find_json_str(start, end, pk_key, &pk_s, &pk_sl) == 0, "missing pubkey hex");
    CHECK(find_json_str(start, end, "preimage_hex", &pre_s, &pre_sl) == 0, "missing preimage_hex");
    CHECK(find_json_str(start, end, "ed25519_signature_hex", &sig_s, &sig_sl) == 0, "missing ed25519_signature_hex");

    uint8_t seed[32], pk[32], derived_pk[32], sig[64], derived_sig[64], pre[2048];
    size_t seed_l = 0u, pk_l = 0u, sig_l = 0u, pre_l = 0u;
    CHECK(decode_hex_field(seed_s, seed_sl, seed, sizeof(seed), &seed_l) == 0 && seed_l == 32u, "bad seed_hex");
    CHECK(decode_hex_field(pk_s, pk_sl, pk, sizeof(pk), &pk_l) == 0 && pk_l == 32u, "bad pubkey hex");
    CHECK(decode_hex_field(sig_s, sig_sl, sig, sizeof(sig), &sig_l) == 0 && sig_l == 64u, "bad sig hex");
    CHECK(decode_hex_field(pre_s, pre_sl, pre, sizeof(pre), &pre_l) == 0 && pre_l > domain_len, "bad preimage hex");
    CHECK(memcmp(pre, domain_tag, domain_len) == 0, "preimage domain tag prefix mismatch");

    CHECK(vuro_idl_ed25519_public_key(seed, derived_pk) == VURO_IDL_OK, "ed25519_public_key failed");
    CHECK(memcmp(derived_pk, pk, 32u) == 0, "C11 derived Ed25519 pubkey != Rust golden pubkey");
    CHECK(vuro_idl_ed25519_sign(seed, pre, pre_l, derived_sig) == VURO_IDL_OK, "ed25519_sign failed");
    CHECK(memcmp(derived_sig, sig, 64u) == 0, "C11 Ed25519 signature != Rust golden signature");
    CHECK(vuro_idl_ed25519_verify(pk, pre, pre_l, sig) == VURO_IDL_OK, "vuro_idl_ed25519_verify rejected valid vector");

    if (check_manifest_sha) {
        const char *sha_s = NULL;
        size_t sha_sl = 0u, sha_l = 0u;
        uint8_t expected_sha[32], actual_sha[32];
        CHECK(find_json_str(start, end, "manifest_sha256_hex", &sha_s, &sha_sl) == 0, "missing manifest_sha256_hex");
        CHECK(decode_hex_field(sha_s, sha_sl, expected_sha, 32u, &sha_l) == 0 && sha_l == 32u, "bad manifest_sha256");
        CHECK(vuro_idl_sha256(pre, pre_l, actual_sha) == VURO_IDL_OK, "vuro_idl_sha256 failed");
        CHECK(memcmp(actual_sha, expected_sha, 32u) == 0, "manifest_sha256 mismatch");
    } else {
        const char *pay_s = NULL, *sha_s = NULL;
        size_t pay_sl = 0u, sha_sl = 0u, sha_l = 0u;
        uint8_t expected_sha[32], actual_sha[32];
        CHECK(find_json_str(start, end, "payload_ascii", &pay_s, &pay_sl) == 0, "missing payload_ascii");
        CHECK(find_json_str(start, end, "payload_sha256_hex", &sha_s, &sha_sl) == 0, "missing payload_sha256_hex");
        CHECK(decode_hex_field(sha_s, sha_sl, expected_sha, 32u, &sha_l) == 0 && sha_l == 32u, "bad payload_sha256");
        CHECK(vuro_idl_sha256((const uint8_t *)pay_s, pay_sl, actual_sha) == VURO_IDL_OK, "vuro_idl_sha256 failed");
        CHECK(memcmp(actual_sha, expected_sha, 32u) == 0, "payload_sha256 mismatch");
    }

    sig[0] ^= 0x01u;
    CHECK(vuro_idl_ed25519_verify(pk, pre, pre_l, sig) != VURO_IDL_OK, "sig[0] 1-bit flip accepted");
    sig[0] ^= 0x01u;
    sig[63] ^= 0x80u;
    CHECK(vuro_idl_ed25519_verify(pk, pre, pre_l, sig) != VURO_IDL_OK, "sig[63] 1-bit flip accepted");
    sig[63] ^= 0x80u;
    pre[0] ^= 0x01u;
    CHECK(vuro_idl_ed25519_verify(pk, pre, pre_l, sig) != VURO_IDL_OK, "pre[0] 1-bit flip accepted");
    pre[0] ^= 0x01u;
    pre[pre_l - 1u] ^= 0x01u;
    CHECK(vuro_idl_ed25519_verify(pk, pre, pre_l, sig) != VURO_IDL_OK, "pre[last] 1-bit flip accepted");
    pre[pre_l - 1u] ^= 0x01u;
    pk[0] ^= 0x01u;
    CHECK(vuro_idl_ed25519_verify(pk, pre, pre_l, sig) != VURO_IDL_OK, "pk[0] 1-bit flip accepted");
    return 0;
}

int main(int argc, char **argv) {
    CHECK(argc == 2, "usage: c11_conformance <golden_vectors_v1_3.json>");
    CHECK(verify_host_abi_v2() == 0, "host_abi_v2 conformance checks failed");
    CHECK(vuro_idl_spec_count() == 3u, "vuro_idl_spec_count != 3");
    CHECK(vuro_idl_ed25519_verify(NULL, NULL, 0u, NULL) == VURO_IDL_ERR_NULL_PTR, "null-ptr guard failed");

    size_t json_len = 0u;
    char *json = read_entire_file(argv[1], &json_len);
    CHECK(json != NULL, "failed to read golden vectors JSON");

    static const char hitl_tag[21] = "vuro.hitl.receipt.v2";
    static const char cap_tag[21] = "vuro.cap.manifest.v2";
    int rc = 0;
    rc |= verify_signed_vector(json, json_len, "hitl-v2-vec-01", "signer_pubkey_hex", hitl_tag, sizeof(hitl_tag), false);
    rc |= verify_signed_vector(json, json_len, "hitl-v2-vec-02", "signer_pubkey_hex", hitl_tag, sizeof(hitl_tag), false);
    rc |= verify_signed_vector(json, json_len, "manifest-v2-vec-01", "issuer_pubkey_hex", cap_tag, sizeof(cap_tag), true);
    free(json);
    CHECK(rc == 0, "Ed25519 v2 golden-vector conformance failed");

    printf("[OK] C11 conformance passed: 192B VURORING, 64B frame, 64B VLS2 lease, CRC32=0xcbf43926, 2 HITL v2 + 1 Manifest v2 Ed25519 vectors + 1-bit tamper rejections\n");
    return 0;
}
