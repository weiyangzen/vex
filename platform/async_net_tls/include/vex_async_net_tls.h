/*
 * VEX Production Multi-Op Async Network & TLS 1.3 Reactor C11 ABI (`PLT-019`).
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef VEX_ASYNC_NET_TLS_H
#define VEX_ASYNC_NET_TLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VEX_REACTOR_BACKEND_KQUEUE   1u
#define VEX_REACTOR_BACKEND_IO_URING 2u
#define VEX_REACTOR_BACKEND_EPOLL    3u
#define VEX_REACTOR_BACKEND_IOCP     4u

#define VEX_REACTOR_OP_NOP        1u
#define VEX_REACTOR_OP_POLL_READ  2u
#define VEX_REACTOR_OP_POLL_WRITE 3u
#define VEX_REACTOR_OP_TIMER      4u
#define VEX_REACTOR_OP_ACCEPT     5u
#define VEX_REACTOR_OP_CONNECT    6u
#define VEX_REACTOR_OP_RECV       7u
#define VEX_REACTOR_OP_SEND       8u
#define VEX_REACTOR_OP_CANCEL     9u
#define VEX_REACTOR_OP_CLOSE      10u

#define VEX_TLS13_CONTENT_ALERT            21u
#define VEX_TLS13_CONTENT_HANDSHAKE        22u
#define VEX_TLS13_CONTENT_APPLICATION_DATA 23u

typedef struct VexNetReactor VexNetReactor;

typedef struct VexReactorCompletionC {
    uint64_t user_data;
    int32_t  result;
    uint32_t token_idx;
    uint32_t token_gen;
    uint16_t flags;
    uint8_t  op_kind;
    uint8_t  reserved;
} VexReactorCompletionC;

/* Lifecycle & Multi-Op Event Polling */
VexNetReactor *vex_net_reactor_create(uint32_t max_sockets);
void vex_net_reactor_destroy(VexNetReactor *reactor);
uint8_t vex_net_reactor_backend_kind(const VexNetReactor *reactor);
int32_t vex_net_reactor_submit_nop(VexNetReactor *reactor, uint64_t user_data);
int32_t vex_net_reactor_arm_timer_ms(
    VexNetReactor *reactor,
    uint64_t timer_id,
    uint64_t duration_ms,
    uint64_t user_data
);
int32_t vex_net_reactor_poll(
    VexNetReactor *reactor,
    int64_t timeout_ms,
    VexReactorCompletionC *out_completions,
    size_t max_completions
);

/* SSRF-Safe Egress Validation: returns 0 if allowed, >0 EgressDenyReason if blocked, <0 on invalid arg */
int32_t vex_ssrf_check_addr_str(const char *addr_port_utf8);

/* RFC 8446 TLS 1.3 ChaCha20-Poly1305 Record Layer & HKDF-SHA256 Traffic Key Derivation */
int32_t vex_tls13_derive_traffic_keys(
    const uint8_t traffic_secret[32],
    uint8_t out_key[32],
    uint8_t out_iv[12]
);

int32_t vex_tls13_seal_record(
    const uint8_t key[32],
    const uint8_t iv[12],
    uint64_t seq,
    uint8_t inner_content_type,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_wire,
    size_t out_wire_cap
);

int32_t vex_tls13_open_record(
    const uint8_t key[32],
    const uint8_t iv[12],
    uint64_t seq,
    const uint8_t *wire,
    size_t wire_len,
    uint8_t *out_content_type,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap
);

/* Deterministic Simulation Testing (DST) Virtual Network Oracle */
int32_t vex_dst_run_oracle(
    uint64_t seed,
    uint32_t peer_count,
    uint32_t messages_per_peer,
    uint8_t out_trace_sha256[32]
);

#ifdef __cplusplus
}
#endif

#endif /* VEX_ASYNC_NET_TLS_H */
