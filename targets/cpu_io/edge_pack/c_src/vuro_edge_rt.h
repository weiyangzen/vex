/* VURO Edge Minimal Runtime (Freestanding Linux x86_64 + Hosted POSIX) */
#ifndef VURO_EDGE_RT_H
#define VURO_EDGE_RT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(VURO_LINUX_FREESTANDING) && defined(__linux__) && defined(__x86_64__)
#define VURO_IS_FREESTANDING 1
#else
#define VURO_IS_FREESTANDING 0
#include <errno.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
#endif

#define VURO_FNV64_OFFSET 0xcbf29ce484222325ULL
#define VURO_FNV64_PRIME  0x100000001b3ULL

typedef struct { uint32_t state; } VuroRng;
typedef struct { char *data; size_t len; size_t cap; } VuroBuf;

static inline VuroRng vuro_rng_init(uint32_t seed) { VuroRng r = { seed ? seed : 0x9e3779b9u }; return r; }
static inline uint32_t vuro_rng_next_u32(VuroRng *r) {
    r->state += 0x9e3779b9u;
    uint32_t z = r->state;
    z = (z ^ (z >> 16)) * 0x85ebca6bu;
    z = (z ^ (z >> 13)) * 0xc2b2ae35u;
    return z ^ (z >> 16);
}
static inline uint64_t vuro_fnv64_byte(uint64_t h, uint8_t b) { return (h ^ (uint64_t)b) * VURO_FNV64_PRIME; }
static inline uint64_t vuro_fnv64_bytes(uint64_t h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) h = (h ^ (uint64_t)p[i]) * VURO_FNV64_PRIME;
    return h;
}
static inline uint64_t vuro_fnv64_u32(uint64_t h, uint32_t v) {
    h = vuro_fnv64_byte(h, (uint8_t)(v & 0xffu));
    h = vuro_fnv64_byte(h, (uint8_t)((v >> 8) & 0xffu));
    h = vuro_fnv64_byte(h, (uint8_t)((v >> 16) & 0xffu));
    return vuro_fnv64_byte(h, (uint8_t)((v >> 24) & 0xffu));
}

static inline size_t vuro_strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static inline int vuro_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}
static inline int vuro_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) if (a[i] != b[i] || !a[i]) return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
    return 0;
}
static inline bool vuro_memeq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return false;
    return true;
}
static inline const char *vuro_getenv(char **envp, const char *key) {
    if (!envp || !key) return NULL;
    size_t kl = vuro_strlen(key);
    for (size_t i = 0; envp[i]; i++)
        if (vuro_strncmp(envp[i], key, kl) == 0 && envp[i][kl] == '=') return envp[i] + kl + 1;
    return NULL;
}

static inline bool vuro_parse_i64_js(const char *s, size_t len, int64_t *out) {
    size_t i = 0;
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == '\f' || s[i] == '\v')) i++;
    bool neg = false;
    if (i < len && (s[i] == '-' || s[i] == '+')) { neg = (s[i] == '-'); i++; }
    uint64_t acc = 0;
    bool any = false;
    while (i < len && s[i] >= '0' && s[i] <= '9') { acc = acc * 10u + (uint64_t)(s[i++] - '0'); any = true; }
    if (!any) return false;
    *out = neg ? -(int64_t)acc : (int64_t)acc;
    return true;
}
static inline bool vuro_parse_u32_js(const char *s, size_t len, uint32_t *out) {
    int64_t v = 0;
    if (!vuro_parse_i64_js(s, len, &v)) return false;
    *out = (uint32_t)v;
    return true;
}

static inline void vuro_buf_char(VuroBuf *b, char c) { if (b->len < b->cap) b->data[b->len++] = c; }
static inline void vuro_buf_bytes(VuroBuf *b, const char *s, size_t n) {
    size_t avail = b->cap > b->len ? b->cap - b->len : 0;
    if (n > avail) n = avail;
    for (size_t i = 0; i < n; i++) b->data[b->len + i] = s[i];
    b->len += n;
}
static inline void vuro_buf_str(VuroBuf *b, const char *s) { vuro_buf_bytes(b, s, vuro_strlen(s)); }
static inline void vuro_buf_u64(VuroBuf *b, uint64_t v) {
    char tmp[24]; size_t n = 0;
    if (!v) { vuro_buf_char(b, '0'); return; }
    while (v) { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; }
    while (n) vuro_buf_char(b, tmp[--n]);
}
static inline void vuro_buf_i64(VuroBuf *b, int64_t v) {
    if (v < 0) { vuro_buf_char(b, '-'); vuro_buf_u64(b, (uint64_t)(-(v + 1)) + 1u); }
    else vuro_buf_u64(b, (uint64_t)v);
}
static inline void vuro_buf_hex64(VuroBuf *b, uint64_t v) {
    static const char HEX[] = "0123456789abcdef";
    for (int sh = 60; sh >= 0; sh -= 4) vuro_buf_char(b, HEX[(v >> sh) & 0xfu]);
}
static inline void vuro_buf_ms4_from_ns(VuroBuf *b, uint64_t ns) {
    uint64_t sc = (ns + 50u) / 100u;
    if (!sc) sc = 1;
    vuro_buf_u64(b, sc / 10000u);
    vuro_buf_char(b, '.');
    uint64_t f = sc % 10000u;
    vuro_buf_char(b, (char)('0' + (f / 1000u) % 10u));
    vuro_buf_char(b, (char)('0' + (f / 100u) % 10u));
    vuro_buf_char(b, (char)('0' + (f / 10u) % 10u));
    vuro_buf_char(b, (char)('0' + f % 10u));
}
static inline void vuro_buf_json_str(VuroBuf *b, const char *s, size_t n) {
    static const char HEX[] = "0123456789abcdef";
    vuro_buf_char(b, '"');
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c == '"') vuro_buf_bytes(b, "\\\"", 2);
        else if (c == '\\') vuro_buf_bytes(b, "\\\\", 2);
        else if (c == '\b') vuro_buf_bytes(b, "\\b", 2);
        else if (c == '\f') vuro_buf_bytes(b, "\\f", 2);
        else if (c == '\n') vuro_buf_bytes(b, "\\n", 2);
        else if (c == '\r') vuro_buf_bytes(b, "\\r", 2);
        else if (c == '\t') vuro_buf_bytes(b, "\\t", 2);
        else if (c < 0x20u) { char e[6] = {'\\','u','0','0',HEX[c>>4],HEX[c&15]}; vuro_buf_bytes(b, e, 6); }
        else vuro_buf_char(b, (char)c);
    }
    vuro_buf_char(b, '"');
}

#if VURO_IS_FREESTANDING
typedef struct { long tv_sec; long tv_nsec; } VuroTimespec;
static inline long vuro_sys1(long n, long a1) {
    long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory"); return r;
}
static inline long vuro_sys2(long n, long a1, long a2) {
    long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2) : "rcx", "r11", "memory"); return r;
}
static inline long vuro_sys3(long n, long a1, long a2, long a3) {
    long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory"); return r;
}
static inline long vuro_sys4(long n, long a1, long a2, long a3, long a4) {
    long r; register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
static inline long vuro_fd_read(int fd, void *buf, size_t n) { return vuro_sys3(0L, fd, (long)buf, (long)n); }
static inline int vuro_open_rdonly(const char *p) { return (int)vuro_sys4(257L, -100L, (long)p, 0L, 0L); }
static inline void vuro_fd_close(int fd) { (void)vuro_sys1(3L, fd); }
static inline uint64_t vuro_now_ns(void) {
    VuroTimespec ts = {0, 0}; (void)vuro_sys2(228L, 1L, (long)&ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static inline void vuro_write_all(int fd, const char *buf, size_t n) {
    for (size_t off = 0; off < n;) {
        long w = vuro_sys3(1L, fd, (long)(buf + off), (long)(n - off));
        if (w == -4L) continue;
        if (w <= 0) break;
        off += (size_t)w;
    }
}
__attribute__((used)) void *memset(void *d, int c, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)d;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)c;
    return d;
}
__attribute__((used)) void *memcpy(void *d, const void *s, size_t n) {
    volatile uint8_t *dp = (volatile uint8_t *)d;
    const volatile uint8_t *sp = (const volatile uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i];
    return d;
}
extern int vuro_edge_main(int argc, char **argv, char **envp);
__attribute__((used)) int vuro_edge_entry(long ac, char **av, char **ep) { return vuro_edge_main((int)ac, av, ep); }
__attribute__((naked, noreturn, used)) void _start(void) {
    __asm__ volatile(
        "xor %%ebp, %%ebp\n\tmov (%%rsp), %%rdi\n\tlea 8(%%rsp), %%rsi\n\t"
        "lea 16(%%rsp, %%rdi, 8), %%rdx\n\tand $-16, %%rsp\n\tcall vuro_edge_entry\n\t"
        "mov %%eax, %%edi\n\tmov $231, %%eax\n\tsyscall\n\tud2\n\t" ::: "memory");
}
#else
static inline long vuro_fd_read(int fd, void *buf, size_t n) { return (long)read(fd, buf, n); }
static inline int vuro_open_rdonly(const char *p) { return open(p, O_RDONLY); }
static inline void vuro_fd_close(int fd) { (void)close(fd); }
static inline uint64_t vuro_now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static inline void vuro_write_all(int fd, const char *buf, size_t n) {
    for (size_t off = 0; off < n;) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        off += (size_t)w;
    }
}
extern int vuro_edge_main(int argc, char **argv, char **envp);
int main(int argc, char **argv) { return vuro_edge_main(argc, argv, environ); }
#endif

static inline uint64_t vuro_parse_proc_kb_field(const char *buf, size_t n, const char *prefix) {
    size_t pl = vuro_strlen(prefix);
    for (size_t i = 0; i < n;) {
        size_t s = i;
        while (i < n && buf[i] != '\n') i++;
        size_t ll = i - s;
        if (i < n) i++;
        if (ll > pl && vuro_memeq(buf + s, prefix, pl)) {
            int64_t val = 0;
            if (vuro_parse_i64_js(buf + s + pl, ll - pl, &val) && val > 0) return (uint64_t)val;
        }
    }
    return 0;
}

static inline uint64_t vuro_get_peak_rss_kb(void) {
#if defined(__linux__)
    int fd = vuro_open_rdonly("/proc/self/status");
    if (fd >= 0) {
        char buf[4096]; size_t tot = 0;
        while (tot < sizeof(buf)) { long r = vuro_fd_read(fd, buf + tot, sizeof(buf) - tot); if (r <= 0) break; tot += (size_t)r; }
        vuro_fd_close(fd);
        uint64_t v = vuro_parse_proc_kb_field(buf, tot, "VmHWM:");
        if (v > 0) return v;
        v = vuro_parse_proc_kb_field(buf, tot, "VmRSS:");
        if (v > 0) return v;
    }
#endif
#if !VURO_IS_FREESTANDING
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0 && ru.ru_maxrss > 0) {
#if defined(__APPLE__)
        uint64_t kb = ((uint64_t)ru.ru_maxrss + 512u) / 1024u;
        return kb > 0 ? kb : 4u;
#else
        return (uint64_t)ru.ru_maxrss;
#endif
    }
#endif
    return 4u;
}
#endif
