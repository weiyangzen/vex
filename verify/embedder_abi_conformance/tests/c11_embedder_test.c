/*
 * Strict ISO C11 conformance test for VURO Embedder Runtime C11 ABI v1.3.1 (`top#M-011`).
 * SPDX-License-Identifier: Apache-2.0
 */
#define _XOPEN_SOURCE 700
#include "vuro_embedder_abi_v1_3_1.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); exit(1); } } while (0)
static int g_passed = 0;
#define PASS_STEP(name) do { g_passed++; fprintf(stderr, "[C11 OK %d] %s\n", g_passed, (name)); } while (0)
#define LOOPBACK_V4_HOST 0x7f000001u

static void sleep_ms(long ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    (void)nanosleep(&ts, NULL);
}

static int run_worker_mode(const char *mode, const char *forbid_path, int tcp_port) {
    const char *fd_env = getenv("VURO_SHM_FD");
    int shm_fd = fd_env ? atoi(fd_env) : -1;
    if (shm_fd < 3) return 10;
    void *map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (map == MAP_FAILED) return 11;
    volatile unsigned char *buf = (volatile unsigned char *)map;
    char seed[10] = {0};
    for (size_t i = 0; i < 9; i++) seed[i] = (char)buf[i];
    if (strcmp(seed, "SEED_V131") != 0) return 12;

    const char *reply = "ERR:UNKNOWN";
    if (strcmp(mode, "coop") == 0) {
        const char *leak_env = getenv("VURO_SENTINEL_FD");
        errno = 0;
        int fd_closed = leak_env && fcntl(atoi(leak_env), F_GETFD) == -1 && errno == EBADF;
        errno = 0;
        int wfd = open(forbid_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        int wr_denied = (wfd == -1 && (errno == EPERM || errno == EACCES || errno == EROFS));
        if (wfd >= 0) close(wfd);
        errno = 0;
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        int net_denied = (sock < 0 && (errno == EPERM || errno == EACCES));
        if (sock >= 0) {
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_port = htons((uint16_t)tcp_port);
            sin.sin_addr.s_addr = htonl(LOOPBACK_V4_HOST);
            errno = 0;
            net_denied = (connect(sock, (struct sockaddr *)&sin, sizeof(sin)) == -1 && (errno == EPERM || errno == EACCES));
            close(sock);
        }
        reply = (fd_closed && wr_denied && net_denied) ? "PASS:SHM_RW:FD_CLOSED:WR_DENIED:NET_DENIED"
              : !fd_closed ? "FAIL:FD_LEAKED" : !wr_denied ? "FAIL:WR_ALLOWED" : "FAIL:NET_ALLOWED";
    } else if (strcmp(mode, "stubborn") == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_IGN;
        (void)sigaction(SIGTERM, &sa, NULL);
        reply = "READY:STUBBORN";
    }
    for (size_t i = 0; i <= strlen(reply); i++) buf[64 + i] = (unsigned char)reply[i];
    atomic_thread_fence(memory_order_release);
    buf[63] = 0xA5u;
    for (int i = 0; i < 600; i++) sleep_ms(25);
    munmap(map, 4096);
    return 0;
}

static int open_loopback_listener(uint16_t *out_port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    CHECK(fd >= 0, "listener socket");
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(LOOPBACK_V4_HOST);
    CHECK(bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(fd, 4) == 0, "bind/listen");
    socklen_t slen = sizeof(sin);
    CHECK(getsockname(fd, (struct sockaddr *)&sin, &slen) == 0, "getsockname");
    *out_port = ntohs(sin.sin_port);
    return fd;
}

static void *echo_server_thread(void *arg) {
    int cfd = accept(*(int *)arg, NULL, NULL);
    if (cfd >= 0) {
        unsigned char buf[128];
        ssize_t n = read(cfd, buf, sizeof(buf)), off = 0;
        while (n > 0 && off < n) {
            ssize_t w = write(cfd, buf + off, (size_t)(n - off));
            if (w <= 0) break;
            off += w;
        }
        close(cfd);
    }
    return NULL;
}

static int create_shm_region(char tag, unsigned char **out_map) {
    char name[32];
    int n = snprintf(name, sizeof(name), "/vuro_m11_%ld_%c", (long)getpid(), tag);
    CHECK(n > 0 && (size_t)n < sizeof(name), "shm name");
    int fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0 && shm_unlink(name) == 0 && ftruncate(fd, 4096) == 0, "shm setup");
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(p != MAP_FAILED, "shm mmap");
    memset(p, 0, 4096);
    memcpy(p, "SEED_V131", 9);
    *out_map = (unsigned char *)p;
    return fd;
}

static void wait_shm_ready(volatile unsigned char *shm, char out_reply[64]) {
    for (int i = 0; i < 400; i++) {
        if (shm[63] == 0xA5u) {
            atomic_thread_fence(memory_order_acquire);
            for (size_t k = 0; k < 63; k++) {
                out_reply[k] = (char)shm[64 + k];
                if (out_reply[k] == '\0') return;
            }
            out_reply[63] = '\0';
            return;
        }
        sleep_ms(10);
    }
    CHECK(false, "timed out waiting for worker shm marker");
}

static uint8_t *load_file(const char *dir, const char *name, size_t *out_len) {
    char path[PATH_MAX];
    CHECK(snprintf(path, sizeof(path), "%s/%s", dir, name) < (int)sizeof(path), "path");
    FILE *fp = fopen(path, "rb");
    CHECK(fp != NULL && fseek(fp, 0, SEEK_END) == 0, "fopen/fseek");
    long sz = ftell(fp);
    CHECK(sz > 0 && sz <= 65536, "size");
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    CHECK(buf != NULL && fread(buf, 1, (size_t)sz, fp) == (size_t)sz, "fread");
    fclose(fp);
    *out_len = (size_t)sz;
    return buf;
}

static uint16_t be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }

static void test_worker_lifecycle(const char *self_path, const char *fixtures_dir, const char *extra_read_dir) {
    uint32_t backend = 99u;
    CHECK(vuro_sandbox_require_kernel_isolation(0, NULL) == VURO_ERR_NULL_PTR, "null backend");
    CHECK(vuro_sandbox_require_kernel_isolation(VURO_SANDBOX_REQ_STRICT | VURO_SANDBOX_REQ_PROBE_EXEC, &backend) == VURO_OK, "live probe");
#ifdef __APPLE__
    CHECK(backend == VURO_SANDBOX_BACKEND_MACOS_SEATBELT, "Seatbelt backend");
#endif
    PASS_STEP("vuro_sandbox_require_kernel_isolation");

    uint16_t listen_port = 0;
    int lfd = open_loopback_listener(&listen_port), decoy[2], raw_st = 0;
    CHECK(pipe(decoy) == 0, "decoy pipe");
    char leak_str[16], port_str[16], forbid_path[PATH_MAX], reply[64];
    snprintf(leak_str, sizeof(leak_str), "%d", decoy[0]);
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)listen_port);
    snprintf(forbid_path, sizeof(forbid_path), "%s/../seatbelt_denied_write.tmp", fixtures_dir);
    (void)unlink(forbid_path);
    CHECK(setenv("VURO_SENTINEL_FD", leak_str, 1) == 0, "setenv");

    unsigned char *shm = NULL, *shm2 = NULL;
    int shm_fd = create_shm_region('c', &shm);
    CHECK(fcntl(shm_fd, F_SETFD, FD_CLOEXEC) == 0, "parent cloexec");
    const char *argv_coop[4] = {"--worker", "coop", forbid_path, port_str};
    const char *env_allow[1] = {"VURO_SENTINEL_FD"};
    const char *read_dirs[1] = {extra_read_dir};
    VuroWorkerSpawnSpec spec;
    memset(&spec, 0, sizeof(spec));
    spec.struct_size = (uint32_t)sizeof(spec);
    spec.flags = VURO_WORKER_FLAG_REQUIRE_ISOLATION | VURO_WORKER_FLAG_REDIRECT_STDIO_NULL |
                 VURO_WORKER_FLAG_EXPOSE_SHM_ENV | VURO_WORKER_FLAG_CLOSE_EXTRA_FDS;
    spec.program_path = self_path;
    spec.argv = argv_coop;
    spec.argc = 4;
    spec.env_allowlist = env_allow;
    spec.env_allowlist_count = 1;
    if (extra_read_dir) { spec.read_paths = read_dirs; spec.read_path_count = 1; }

    VuroWorkerHandle *h = NULL, *h2 = NULL;
    CHECK(vuro_worker_spawn_persistent(&spec, shm_fd, 0, &h) == VURO_OK && h != NULL, "spawn coop");
    CHECK((fcntl(shm_fd, F_GETFD) & FD_CLOEXEC) != 0, "parent cloexec preserved");
    wait_shm_ready(shm, reply);
    CHECK(strcmp(reply, "PASS:SHM_RW:FD_CLOSED:WR_DENIED:NET_DENIED") == 0, reply);
    struct stat st_f;
    CHECK(stat(forbid_path, &st_f) == -1 && errno == ENOENT, "forbidden write absent");
    VuroWorkerStatus wst = { (uint32_t)sizeof(VuroWorkerStatus), 0, 0, 0, 0, 0, 0 };
    CHECK(vuro_worker_poll(h, &wst) == VURO_OK && wst.state == VURO_WORKER_STATE_RUNNING && wst.pid > 0, "running");
    int32_t pid1 = wst.pid;
    CHECK(vuro_worker_terminate_async(h, 500) == VURO_OK, "term coop");
    CHECK(vuro_worker_poll(h, &wst) == VURO_OK && wst.state == VURO_WORKER_STATE_SIGNALED && wst.term_signal == SIGTERM, "SIGTERM");
    errno = 0;
    CHECK(waitpid(pid1, &raw_st, WNOHANG) == -1 && errno == ECHILD, "zero zombie coop");
    CHECK(vuro_worker_terminate_async(h, 100) == VURO_OK, "idempotent term");
    vuro_worker_handle_destroy(h);
    vuro_worker_handle_destroy(NULL);
    munmap(shm, 4096);
    close(shm_fd);
    PASS_STEP("persistent Seatbelt worker shm fd inherit + fd isolation + write/net deny + SIGTERM reap");

    int shm_fd2 = create_shm_region('s', &shm2);
    const char *argv_stub[4] = {"--worker", "stubborn", forbid_path, port_str};
    spec.argv = argv_stub;
    spec.env_allowlist = NULL;
    spec.env_allowlist_count = 0;
    CHECK(vuro_worker_spawn_persistent(&spec, shm_fd2, 0, &h2) == VURO_OK, "spawn stubborn");
    wait_shm_ready(shm2, reply);
    CHECK(strcmp(reply, "READY:STUBBORN") == 0, "stubborn ready");
    CHECK(vuro_worker_poll(h2, &wst) == VURO_OK && wst.state == VURO_WORKER_STATE_RUNNING, "stubborn running");
    int32_t pid2 = wst.pid;
    CHECK(vuro_worker_terminate_async(h2, 80) == VURO_OK, "term stubborn");
    CHECK(vuro_worker_poll(h2, &wst) == VURO_OK && wst.state == VURO_WORKER_STATE_SIGNALED && wst.term_signal == SIGKILL, "SIGKILL");
    errno = 0;
    CHECK(waitpid(pid2, &raw_st, WNOHANG) == -1 && errno == ECHILD, "zero zombie stubborn");
    vuro_worker_handle_destroy(h2);
    munmap(shm2, 4096);
    close(shm_fd2);
    close(decoy[0]);
    close(decoy[1]);
    close(lfd);
    (void)unsetenv("VURO_SENTINEL_FD");
    PASS_STEP("stubborn worker SIGTERM->SIGKILL escalation + zero zombie");

    VuroWinAppContainerProfileSpec wspec;
    VuroWinAppContainerCheckResult wres;
    memset(&wspec, 0, sizeof(wspec));
    memset(&wres, 0, sizeof(wres));
    wspec.struct_size = (uint32_t)sizeof(wspec);
    wspec.package_moniker = "org.vuro.example.worker";
    wres.struct_size = (uint32_t)sizeof(wres);
    wres.live_api_executed = 1;
    CHECK(vuro_sandbox_win_appcontainer_check(&wspec, &wres) == VURO_ERR_UNSUPPORTED_PLATFORM, "win unsupported");
    CHECK(wres.live_api_executed == 0 && wres.manifest_valid == 1 && strncmp(wres.derived_sid_utf8, "S-1-15-2-", 9) == 0, "sid");
#if defined(__APPLE__) && defined(__aarch64__)
    CHECK(strcmp(wres.status_note_utf8, "untested_on_darwin_arm64_requires_windows_runner") == 0, "status note");
#endif
    PASS_STEP("vuro_sandbox_win_appcontainer_check honest unsupported status");
}

static void test_pinned_network(void) {
    const char *blocked[] = {
        "127.0.0.1", "169.254.169.254", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1",
        "0.0.0.0", "[::ffff:127.0.0.1]", "[::1]", "[fc00::1]", "[fe80::1]", "localhost",
        "metadata.google.internal", "0x7f000001", "2130706433"
    };
    VuroPinnedConn *conn = NULL;
    uint8_t ip[16], peer_ip[16], fam = 0, peer_fam = 0;
    uint32_t reason = 0;
    CHECK(vuro_net_ssrf_check_ip("169.254.169.254", 0, &reason) == VURO_ERR_SSRF_BLOCKED && reason != 0, "ssrf check");
    for (size_t i = 0; i < sizeof(blocked) / sizeof(blocked[0]); i++) {
        CHECK(vuro_net_tcp_connect_pinned(blocked[i], 80, 0, 200, &conn, ip, &fam) == VURO_ERR_SSRF_BLOCKED && !conn, blocked[i]);
    }
    const char *still_blocked[] = { "169.254.169.254", "::ffff:169.254.169.254", "[::ffff:169.254.169.254]", "10.0.0.1", "192.168.1.1", "[fe80::1]", "[fc00::1]" };
    for (size_t i = 0; i < sizeof(still_blocked) / sizeof(still_blocked[0]); i++) {
        CHECK(vuro_net_tcp_connect_pinned(still_blocked[i], 80, VURO_NET_FLAG_ALLOW_LOOPBACK_TEST, 200, &conn, ip, &fam) == VURO_ERR_SSRF_BLOCKED, still_blocked[i]);
    }
    uint16_t port = 0, peer_port = 0;
    int lfd = open_loopback_listener(&port);
    pthread_t tid;
    CHECK(pthread_create(&tid, NULL, echo_server_thread, &lfd) == 0, "echo thread");
    CHECK(vuro_net_tcp_connect_pinned("127.0.0.1", port, VURO_NET_FLAG_ALLOW_LOOPBACK_TEST, 1000, &conn, ip, &fam) == VURO_OK, "connect loopback");
    CHECK(fam == 4 && ip[0] == 127 && ip[1] == 0 && ip[2] == 0 && ip[3] == 1, "127.0.0.1");
    CHECK(vuro_net_conn_peer_ip(conn, peer_ip, &peer_fam, &peer_port) == VURO_OK && peer_fam == 4 && peer_port == port && memcmp(peer_ip, ip, 16) == 0, "peer ip");
    const char *msg = "hello-vuro-pinned-v131";
    size_t mlen = strlen(msg), wr = 0, got = 0;
    uint8_t echo[64] = {0};
    CHECK(vuro_net_conn_write(conn, (const uint8_t *)msg, mlen, &wr) == VURO_OK && wr == mlen, "write");
    while (got < mlen) {
        size_t chunk = 0;
        CHECK(vuro_net_conn_read(conn, echo + got, mlen - got, &chunk) == VURO_OK && chunk > 0, "read");
        got += chunk;
    }
    CHECK(memcmp(echo, msg, mlen) == 0, "echo match");
    vuro_net_conn_close(conn);
    vuro_net_conn_close(NULL);
    pthread_join(tid, NULL);
    close(lfd);
    PASS_STEP("vuro_net_tcp_connect_pinned SSRF blocks + live loopback echo");
}

static void test_tls13_pki(const char *dir) {
    const uint64_t now = 1780000000ULL;
    VuroTlsConfig *cfg = vuro_tls_config_new();
    const char *alpn[2] = {"h2", "http/1.1"};
    CHECK(cfg && vuro_tls_config_set_min_version(cfg, VURO_TLS_VERSION_1_2) == VURO_ERR_TLS_VERSION_REJECTED, "reject 1.2");
    CHECK(vuro_tls_config_set_min_version(cfg, VURO_TLS_VERSION_1_3) == VURO_OK, "accept 1.3");
    CHECK(vuro_tls_config_set_sni(cfg, "api.example.test") == VURO_OK && vuro_tls_config_set_alpn(cfg, alpn, 2) == VURO_OK, "sni/alpn");

    uint8_t rnd[32], pub[32], zeros[32] = {0}, buf[512];
    memset(rnd, 0xA1, 32);
    memset(pub, 0x5B, 32);
    size_t need = 0, out_len = 0;
    CHECK(vuro_tls_client_hello_build(cfg, rnd, zeros, buf, sizeof(buf), &need) == VURO_ERR_INVALID_ARG, "zero key");
    CHECK(vuro_tls_client_hello_build(cfg, rnd, pub, buf, 16, &need) == VURO_ERR_BUFFER_TOO_SMALL && need > 64, "small buf");
    CHECK(vuro_tls_client_hello_build(cfg, rnd, pub, buf, sizeof(buf), &out_len) == VURO_OK && out_len == need, "build CH");
    CHECK(buf[0] == 0x16 && buf[1] == 0x03 && buf[2] == 0x01 && buf[5] == 0x01, "record hdr");
    size_t pos = 43;
    pos += 1u + buf[pos];
    pos += 2u + be16(buf + pos);
    pos += 1u + buf[pos];
    CHECK(pos + 2u + be16(buf + pos) == out_len, "ext total");
    pos += 2;
    int mask = 0;
    while (pos < out_len) {
        uint16_t et = be16(buf + pos), el = be16(buf + pos + 2);
        const uint8_t *ev = buf + pos + 4;
        if (et == 0x0000u && el == 21 && memcmp(ev + 5, "api.example.test", 16) == 0) mask |= 1;
        if (et == 0x0010u && el == 14 && ev[2] == 2 && memcmp(ev + 3, "h2", 2) == 0) mask |= 2;
        if (et == 0x002bu && el == 3 && ev[0] == 2 && ev[1] == 0x03 && ev[2] == 0x04) mask |= 4;
        if (et == 0x0033u && el == 38 && be16(ev + 2) == 0x001du && memcmp(ev + 6, pub, 32) == 0) mask |= 8;
        pos += 4u + el;
    }
    CHECK(mask == 15, "SNI/ALPN/supported_versions/key_share verified");
    PASS_STEP("TLS 1.3 config min-version + RFC 8446 ClientHello extensions");

    const char *names[10] = { "root.der", "leaf_direct.der", "leaf_wildcard.der", "inter_p0.der", "leaf_via_inter.der", "inter_deep.der", "leaf_too_deep.der", "leaf_untrusted.der", "non_ca.der", "leaf_under_non_ca.der" };
    uint8_t *d[10];
    size_t n[10];
    for (int i = 0; i < 10; i++) d[i] = load_file(dir, names[i], &n[i]);
    CHECK(vuro_tls_config_add_root_ca_der(cfg, d[0], n[0] / 2) == VURO_ERR_TLS_DECODE, "trunc root");
    CHECK(vuro_tls_config_add_root_ca_der(cfg, d[8], n[8]) == VURO_ERR_TLS_CA_CONSTRAINT, "non-CA root");
    CHECK(vuro_tls_config_add_root_ca_der(cfg, d[0], n[0]) == VURO_OK, "add root");

    VuroTlsVerifyReport rep = { (uint32_t)sizeof(VuroTlsVerifyReport), 0, 0, 0, 0, 0, {0}, {0} };
    const uint8_t *c1[1] = {d[1]}, *cw[1] = {d[2]}, *cu[1] = {d[7]}, *c3[2] = {d[4], d[3]}, *cdeep[3] = {d[6], d[5], d[3]}, *cnc[2] = {d[9], d[8]};
    size_t l1[1] = {n[1]}, lw[1] = {n[2]}, lu[1] = {n[7]}, l3[2] = {n[4], n[3]}, ldeep[3] = {n[6], n[5], n[3]}, lnc[2] = {n[9], n[8]}, lt[1] = {n[1] - 17};
    CHECK(vuro_tls_verify_peer_chain_der(cfg, c1, l1, 1, now, &rep) == VURO_OK && rep.verified_depth == 2 && rep.matched_san_kind == VURO_TLS_SAN_DNS_EXACT, "direct");
    CHECK(vuro_tls_verify_peer_chain_der(cfg, cw, lw, 1, now, &rep) == VURO_OK && rep.matched_san_kind == VURO_TLS_SAN_DNS_WILDCARD, "wildcard");
    CHECK(vuro_tls_verify_peer_chain_der(cfg, c3, l3, 2, now, &rep) == VURO_OK && rep.verified_depth == 3, "3-cert");
    CHECK(vuro_tls_verify_peer_chain_der(cfg, cdeep, ldeep, 3, now, NULL) == VURO_ERR_TLS_CA_CONSTRAINT, "pathLen");
    CHECK(vuro_tls_verify_peer_chain_der(cfg, c1, l1, 1, 1990000000ULL, NULL) == VURO_ERR_TLS_CERT_EXPIRED, "expired");
    CHECK(vuro_tls_verify_peer_chain_der(cfg, c1, l1, 1, 1700000000ULL, NULL) == VURO_ERR_TLS_CERT_NOT_YET_VALID, "not yet valid");
    CHECK(vuro_tls_verify_peer_chain_der(cfg, cu, lu, 1, now, NULL) == VURO_ERR_TLS_UNTRUSTED_ROOT, "untrusted");
    CHECK(vuro_tls_verify_peer_chain_der(cfg, cnc, lnc, 2, now, NULL) == VURO_ERR_TLS_CA_CONSTRAINT, "non-CA inter");
    d[1][n[1] - 1] ^= 1u;
    CHECK(vuro_tls_verify_peer_chain_der(cfg, c1, l1, 1, now, NULL) == VURO_ERR_TLS_BAD_SIGNATURE, "bad sig");
    d[1][n[1] - 1] ^= 1u;
    CHECK(vuro_tls_verify_peer_chain_der(cfg, c1, lt, 1, now, NULL) == VURO_ERR_TLS_DECODE, "trunc leaf");
    CHECK(vuro_tls_config_set_sni(cfg, "evil.example.test") == VURO_OK && vuro_tls_verify_peer_chain_der(cfg, c1, l1, 1, now, NULL) == VURO_ERR_TLS_HOSTNAME_MISMATCH, "wrong sni");
    CHECK(vuro_tls_config_set_sni(cfg, "a.b.example.test") == VURO_OK && vuro_tls_verify_peer_chain_der(cfg, cw, lw, 1, now, NULL) == VURO_ERR_TLS_HOSTNAME_MISMATCH, "deep wildcard");
    uint32_t sys_roots = 0;
    CHECK(vuro_tls_system_root_count(&sys_roots) == VURO_OK, "sys root count");
    for (int i = 0; i < 10; i++) free(d[i]);
    vuro_tls_config_free(cfg);
    vuro_tls_config_free(NULL);
    PASS_STEP("RFC 5280 Ed25519 X.509 DER chain accept + adversarial reject matrix");
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "--worker") == 0) return run_worker_mode(argv[2], argv[3], atoi(argv[4]));
    CHECK(argc >= 2, "usage: c11_embedder_test <fixtures_dir> [extra_read_dir]");
    char self_path[PATH_MAX];
    CHECK(realpath(argv[0], self_path) != NULL, "realpath");
    CHECK(vuro_embedder_abi_version() == VURO_EMBEDDER_ABI_VERSION && vuro_embedder_strerror(VURO_OK) != NULL, "abi version");
    CHECK(vuro_worker_spawn_persistent(NULL, -1, 0, NULL) == VURO_ERR_NULL_PTR, "null spawn");
    VuroWorkerSpawnSpec bad;
    memset(&bad, 0, sizeof(bad));
    bad.struct_size = 4;
    VuroWorkerHandle *h = NULL;
    CHECK(vuro_worker_spawn_persistent(&bad, -1, 0, &h) == VURO_ERR_INVALID_ARG, "bad struct_size");
    PASS_STEP("ABI version, strerror, null-pointer and struct_size guards");
    test_worker_lifecycle(self_path, argv[1], argc >= 3 ? argv[2] : NULL);
    test_pinned_network();
    test_tls13_pki(argv[1]);
    fprintf(stderr, "=== ALL %d C11 EMBEDDER ABI v1.3.1 TEST GROUPS PASSED ===\n", g_passed);
    return 0;
}
