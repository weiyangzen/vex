/*
 * Strict ISO C11 ABI & Adversarial Smoke Test for `vuro-async-net-tls` (`PLT-019`).
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vuro_async_net_tls.h"

#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(VuroReactorCompletionC) == 24u, "VuroReactorCompletionC must be 24 bytes");

static void die(const char *msg) {
    fprintf(stderr, "C11_ABI_FAIL: %s\n", msg);
}

int main(void) {
    /* 1. Multi-op reactor creation, backend probe, NOP + Timer polling */
    VuroNetReactor *r = vuro_net_reactor_create(512u);
    if (!r) {
        die("vuro_net_reactor_create returned NULL");
        return 1;
    }
    uint8_t backend = vuro_net_reactor_backend_kind(r);
    if (backend < VURO_REACTOR_BACKEND_KQUEUE || backend > VURO_REACTOR_BACKEND_IOCP) {
        die("invalid backend kind");
        vuro_net_reactor_destroy(r);
        return 1;
    }
    if (vuro_net_reactor_submit_nop(r, 0xCAFE1234ULL) != 0) {
        die("submit_nop failed");
        vuro_net_reactor_destroy(r);
        return 1;
    }
    if (vuro_net_reactor_arm_timer_ms(r, 77ULL, 5ULL, 0xBEEF5678ULL) != 0) {
        die("arm_timer_ms failed");
        vuro_net_reactor_destroy(r);
        return 1;
    }

    int saw_nop = 0;
    int saw_timer = 0;
    VuroReactorCompletionC cq[16];
    for (int attempt = 0; attempt < 40 && (!saw_nop || !saw_timer); ++attempt) {
        int32_t n = vuro_net_reactor_poll(r, 15, cq, 16u);
        if (n < 0) {
            die("vuro_net_reactor_poll failed");
            vuro_net_reactor_destroy(r);
            return 1;
        }
        for (int32_t i = 0; i < n; ++i) {
            if (cq[i].op_kind == VURO_REACTOR_OP_NOP && cq[i].user_data == 0xCAFE1234ULL) {
                saw_nop = 1;
            }
            if (cq[i].op_kind == VURO_REACTOR_OP_TIMER && cq[i].user_data == 0xBEEF5678ULL) {
                saw_timer = 1;
            }
        }
    }
    vuro_net_reactor_destroy(r);
    if (!saw_nop || !saw_timer) {
        die("did not reap both NOP and TIMER completions");
        return 1;
    }

    /* 2. SSRF egress filter checks */
    if (vuro_ssrf_check_addr_str("127.0.0.1:80") <= 0 ||
        vuro_ssrf_check_addr_str("169.254.169.254:80") <= 0 ||
        vuro_ssrf_check_addr_str("[::ffff:169.254.169.254]:80") <= 0 ||
        vuro_ssrf_check_addr_str("100.64.1.1:443") <= 0 ||
        vuro_ssrf_check_addr_str("93.184.216.34:443") != 0) {
        die("SSRF C11 validation mismatch");
        return 1;
    }

    /* 3. TLS 1.3 ChaCha20-Poly1305 AEAD seal/open & tamper rejection */
    uint8_t secret[32];
    uint8_t key[32];
    uint8_t iv[12];
    for (size_t i = 0; i < 32u; ++i) {
        secret[i] = (uint8_t)(0x31u + i);
    }
    if (vuro_tls13_derive_traffic_keys(secret, key, iv) != 0) {
        die("vuro_tls13_derive_traffic_keys failed");
        return 1;
    }
    const char *msg = "C11-TLS13-AEAD-AUTHENTICATED-FRAME";
    size_t msg_len = strlen(msg);
    uint8_t wire[128];
    int32_t wlen = vuro_tls13_seal_record(
        key, iv, 7ULL, VURO_TLS13_CONTENT_APPLICATION_DATA,
        (const uint8_t *)msg, msg_len, wire, sizeof(wire)
    );
    if (wlen != (int32_t)(5u + msg_len + 1u + 16u)) {
        die("unexpected TLS 1.3 sealed record length");
        return 1;
    }
    uint8_t out_ct = 0u;
    uint8_t out_pt[128];
    int32_t plen = vuro_tls13_open_record(
        key, iv, 7ULL, wire, (size_t)wlen, &out_ct, out_pt, sizeof(out_pt)
    );
    if (plen != (int32_t)msg_len ||
        out_ct != VURO_TLS13_CONTENT_APPLICATION_DATA ||
        memcmp(out_pt, msg, msg_len) != 0) {
        die("TLS 1.3 open_record roundtrip failed");
        return 1;
    }
    wire[12] ^= 0x80u;
    if (vuro_tls13_open_record(key, iv, 7ULL, wire, (size_t)wlen, &out_ct, out_pt, sizeof(out_pt)) >= 0) {
        die("tampered TLS 1.3 record was NOT rejected");
        return 1;
    }

    /* 4. DST 100-peer deterministic replay trace equality */
    uint8_t trace_a[32];
    uint8_t trace_b[32];
    if (vuro_dst_run_oracle(0x51500019ULL, 100u, 2u, trace_a) != 0 ||
        vuro_dst_run_oracle(0x51500019ULL, 100u, 2u, trace_b) != 0) {
        die("vuro_dst_run_oracle failed");
        return 1;
    }
    if (memcmp(trace_a, trace_b, 32u) != 0) {
        die("DST 100-peer trace digest non-deterministic");
        return 1;
    }

    printf("C11_ASYNC_NET_TLS_ABI_OK backend=%u sealed_bytes=%d\n", (unsigned)backend, (int)wlen);
    return 0;
}
