/*
 * VURO Embedder Runtime C11 ABI Specification (v1.3.1, `top#M-011`).
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef VURO_EMBEDDER_ABI_V1_3_1_H
#define VURO_EMBEDDER_ABI_V1_3_1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Version & Typed Status Codes */
#define VURO_EMBEDDER_ABI_VERSION          0x00010301u

#define VURO_OK                            0
#define VURO_ERR_NULL_PTR                  (-1)
#define VURO_ERR_INVALID_ARG               (-2)
#define VURO_ERR_BUFFER_TOO_SMALL          (-3)
#define VURO_ERR_UNSUPPORTED_PLATFORM      (-4)
#define VURO_ERR_SANDBOX_UNAVAILABLE       (-5)
#define VURO_ERR_INVALID_POLICY            (-6)
#define VURO_ERR_INVALID_FD                (-7)
#define VURO_ERR_SPAWN_FAILED              (-8)
#define VURO_ERR_OS_FAILURE                (-9)
#define VURO_ERR_SSRF_BLOCKED              (-10)
#define VURO_ERR_DNS_FAILED                (-11)
#define VURO_ERR_CONNECT_FAILED            (-12)
#define VURO_ERR_IO_FAILED                 (-13)
#define VURO_ERR_TLS_VERSION_REJECTED      (-14)
#define VURO_ERR_TLS_DECODE                (-15)
#define VURO_ERR_TLS_HOSTNAME_MISMATCH     (-16)
#define VURO_ERR_TLS_CERT_EXPIRED          (-17)
#define VURO_ERR_TLS_CERT_NOT_YET_VALID    (-18)
#define VURO_ERR_TLS_CA_CONSTRAINT         (-19)
#define VURO_ERR_TLS_UNTRUSTED_ROOT        (-20)
#define VURO_ERR_TLS_BAD_SIGNATURE         (-21)
#define VURO_ERR_TLS_UNSUPPORTED_SIG_ALG   (-22)
#define VURO_ERR_CAPACITY_EXCEEDED         (-23)
#define VURO_ERR_INTERNAL_PANIC            (-99)

uint32_t vuro_embedder_abi_version(void);
const char *vuro_embedder_strerror(int32_t status);

/* Kernel Sandbox Isolation & Persistent Worker API */
#define VURO_SANDBOX_BACKEND_MACOS_SEATBELT         0u
#define VURO_SANDBOX_BACKEND_LINUX_SECCOMP_LANDLOCK 1u
#define VURO_SANDBOX_BACKEND_WINDOWS_APPCONTAINER   2u

#define VURO_SANDBOX_REQ_STRICT              (1u << 0)
#define VURO_SANDBOX_REQ_PROBE_EXEC          (1u << 1)

#define VURO_WORKER_FLAG_REQUIRE_ISOLATION   (1u << 0)
#define VURO_WORKER_FLAG_ALLOW_NETWORK       (1u << 1)
#define VURO_WORKER_FLAG_ALLOW_CHILD_EXEC    (1u << 2)
#define VURO_WORKER_FLAG_REDIRECT_STDIO_NULL (1u << 3)
#define VURO_WORKER_FLAG_EXPOSE_SHM_ENV      (1u << 4)
#define VURO_WORKER_FLAG_CLOSE_EXTRA_FDS     (1u << 5)

#define VURO_WORKER_STATE_RUNNING            0u
#define VURO_WORKER_STATE_EXITED             1u
#define VURO_WORKER_STATE_SIGNALED           2u

#define VURO_WIN_CAP_INTERNET_CLIENT         (1u << 0)
#define VURO_WIN_CAP_PRIVATE_NETWORK         (1u << 1)

typedef struct VuroWorkerHandle VuroWorkerHandle;

typedef struct VuroWorkerSpawnSpec {
    uint32_t struct_size;
    uint32_t flags;
    const char *program_path;
    const char *const *argv;
    size_t argc;
    const char *const *read_paths;
    size_t read_path_count;
    const char *const *write_paths;
    size_t write_path_count;
    const char *const *env_allowlist;
    size_t env_allowlist_count;
    const char *working_dir;
    uint64_t max_memory_bytes;
    uint64_t max_cpu_seconds;
    uint32_t max_open_files;
    uint32_t reserved;
} VuroWorkerSpawnSpec;

typedef struct VuroWorkerStatus {
    uint32_t struct_size;
    uint32_t state;
    uint32_t backend;
    int32_t exit_code;
    int32_t term_signal;
    int32_t pid;
    uint64_t elapsed_ms;
} VuroWorkerStatus;

typedef struct VuroWinAppContainerProfileSpec {
    uint32_t struct_size;
    uint32_t flags;
    const char *package_moniker;
    const char *display_name;
    const char *description;
    uint32_t capability_mask;
    uint32_t reserved;
    uint64_t memory_limit_bytes;
    uint64_t cpu_limit_seconds;
} VuroWinAppContainerProfileSpec;

typedef struct VuroWinAppContainerCheckResult {
    uint32_t struct_size;
    uint8_t live_api_executed;
    uint8_t manifest_valid;
    uint8_t reserved[2];
    char derived_sid_utf8[96];
    char status_note_utf8[96];
} VuroWinAppContainerCheckResult;

/* Fails closed with VURO_ERR_SANDBOX_UNAVAILABLE when kernel isolation is absent. */
int32_t vuro_sandbox_require_kernel_isolation(uint32_t flags, uint32_t *out_backend);

/* Non-blocking persistent sandboxed launch. Pass inherited_shm_fd = -1 if unused,
 * else an open fd >= 3 (FD_CLOEXEC cleared solely on that fd in the child, set on
 * unrelated fds >= 3, and VURO_SHM_FD exported). Pass inherited_win_handle = 0 on POSIX. */
int32_t vuro_worker_spawn_persistent(
    const VuroWorkerSpawnSpec *spec,
    int32_t inherited_shm_fd,
    uint64_t inherited_win_handle,
    VuroWorkerHandle **out_handle
);
int32_t vuro_worker_poll(VuroWorkerHandle *handle, VuroWorkerStatus *out_status);
int32_t vuro_worker_terminate_async(VuroWorkerHandle *handle, uint32_t grace_ms);
void vuro_worker_handle_destroy(VuroWorkerHandle *handle);

/* Validates moniker/manifest metadata and derives the deterministic S-1-15-2-* SID.
 * Returns VURO_ERR_UNSUPPORTED_PLATFORM on non-Windows hosts (live_api_executed = 0). */
int32_t vuro_sandbox_win_appcontainer_check(
    const VuroWinAppContainerProfileSpec *spec,
    VuroWinAppContainerCheckResult *out_result
);

/* Atomic DNS-Pinned TCP Connect & SSRF Enforcement API */
#define VURO_NET_FLAG_ALLOW_LOOPBACK_TEST    (1u << 0)

typedef struct VuroPinnedConn VuroPinnedConn;

int32_t vuro_net_ssrf_check_ip(const char *host, uint32_t flags, uint32_t *out_deny_reason);
int32_t vuro_net_tcp_connect_pinned(
    const char *host,
    uint16_t port,
    uint32_t flags,
    uint32_t timeout_ms,
    VuroPinnedConn **out_conn,
    uint8_t out_ip[16],
    uint8_t *out_ip_family
);
int32_t vuro_net_conn_write(VuroPinnedConn *conn, const uint8_t *buf, size_t len, size_t *out_written);
int32_t vuro_net_conn_read(VuroPinnedConn *conn, uint8_t *buf, size_t cap, size_t *out_read);
int32_t vuro_net_conn_peer_ip(const VuroPinnedConn *conn, uint8_t out_ip[16], uint8_t *out_ip_family, uint16_t *out_port);
void vuro_net_conn_close(VuroPinnedConn *conn);

/* TLS 1.3 Configuration, RFC 8446 ClientHello Builder & X.509 DER Verifier */
#define VURO_TLS_VERSION_1_2                 0x0303u
#define VURO_TLS_VERSION_1_3                 0x0304u

#define VURO_TLS_SAN_NONE                    0u
#define VURO_TLS_SAN_DNS_EXACT               1u
#define VURO_TLS_SAN_DNS_WILDCARD            2u
#define VURO_TLS_SAN_IP                      3u

typedef struct VuroTlsConfig VuroTlsConfig;

typedef struct VuroTlsVerifyReport {
    uint32_t struct_size;
    uint32_t verified_depth;
    uint32_t matched_san_kind;
    uint32_t reserved;
    uint64_t leaf_not_before;
    uint64_t leaf_not_after;
    uint8_t leaf_spki_sha256[32];
    uint8_t root_spki_sha256[32];
} VuroTlsVerifyReport;

VuroTlsConfig *vuro_tls_config_new(void);
void vuro_tls_config_free(VuroTlsConfig *cfg);
int32_t vuro_tls_config_set_sni(VuroTlsConfig *cfg, const char *sni_utf8);
int32_t vuro_tls_config_set_alpn(VuroTlsConfig *cfg, const char *const *protos, size_t proto_count);
int32_t vuro_tls_config_add_root_ca_der(VuroTlsConfig *cfg, const uint8_t *der, size_t der_len);
int32_t vuro_tls_config_set_min_version(VuroTlsConfig *cfg, uint16_t min_version);
int32_t vuro_tls_verify_peer_chain_der(
    const VuroTlsConfig *cfg,
    const uint8_t *const *chain_der,
    const size_t *chain_lens,
    size_t chain_count,
    uint64_t now_unix_secs,
    VuroTlsVerifyReport *out_report
);
int32_t vuro_tls_client_hello_build(
    const VuroTlsConfig *cfg,
    const uint8_t client_random[32],
    const uint8_t client_x25519_pub[32],
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);
int32_t vuro_tls_system_root_count(uint32_t *out_count);

#ifdef __cplusplus
}
#endif

#endif /* VURO_EMBEDDER_ABI_V1_3_1_H */
