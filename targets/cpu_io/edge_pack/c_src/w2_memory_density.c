/* W2: Memory Density Coordinator — spawns N isolated W2_worker processes and measures PSS/RSS. */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

#define FNV64_OFFSET 0xcbf29ce484222325ULL
#define FNV64_PRIME  0x100000001b3ULL
#define MAX_INSTANCES 1024

typedef struct {
    pid_t pid;
    int stdin_fd, stdout_fd;
    char line[128], digest[32];
    size_t line_len;
    bool ready;
} WorkerProc;

static uint64_t now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static uint64_t fnv64_bytes(uint64_t h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) h = (h ^ (uint64_t)p[i]) * FNV64_PRIME;
    return h;
}
static void set_cloexec(int fd) { int f = fcntl(fd, F_GETFD); if (f >= 0) (void)fcntl(fd, F_SETFD, f | FD_CLOEXEC); }

static bool resolve_worker_path(const char *argv0, char *out, size_t cap) {
    char self[PATH_MAX]; size_t len = 0;
#if defined(__linux__)
    ssize_t r = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (r > 0) { self[r] = '\0'; len = (size_t)r; }
#elif defined(__APPLE__)
    uint32_t sz = (uint32_t)sizeof(self);
    if (_NSGetExecutablePath(self, &sz) == 0) len = strlen(self);
#endif
    if (!len && argv0) snprintf(self, sizeof(self), "%s", argv0);
    char *slash = strrchr(self, '/');
    int n = slash ? (*slash = '\0', snprintf(out, cap, "%s/W2_worker", self)) : snprintf(out, cap, "./W2_worker");
    return n > 0 && (size_t)n < cap && access(out, X_OK) == 0;
}

static bool read_smaps_rollup(pid_t pid, uint64_t *rss_kb, uint64_t *pss_kb) {
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/%d/smaps_rollup", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return false;
    bool got_r = false, got_p = false;
    uint64_t r = 0, p = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Rss:", 4) == 0) { r = strtoull(line + 4, NULL, 10); got_r = true; }
        else if (strncmp(line, "Pss:", 4) == 0) { p = strtoull(line + 4, NULL, 10); got_p = true; }
    }
    fclose(f);
    if (!got_r) return false;
    *rss_kb = r; *pss_kb = got_p ? p : r;
    return true;
}

static bool read_ps_rss_total(const WorkerProc *w, int n, uint64_t *tot) {
    char cmd[8192]; size_t pos = (size_t)snprintf(cmd, sizeof(cmd), "ps -o pid=,rss= -p ");
    for (int i = 0; i < n; i++) {
        if (i > 0 && pos + 2 < sizeof(cmd)) cmd[pos++] = ',';
        int k = snprintf(cmd + pos, sizeof(cmd) - pos, "%d", (int)w[i].pid);
        if (k <= 0 || pos + (size_t)k >= sizeof(cmd)) return false;
        pos += (size_t)k;
    }
    FILE *fp = popen(cmd, "r");
    if (!fp) return false;
    uint64_t sum = 0; long pid = 0; unsigned long long rss = 0;
    while (fscanf(fp, "%ld %llu", &pid, &rss) == 2) sum += (uint64_t)rss;
    pclose(fp);
    *tot = sum;
    return sum > 0;
}

static void shutdown_workers(WorkerProc *w, int count) {
    for (int i = 0; i < count; i++) {
        if (w[i].stdin_fd >= 0) { close(w[i].stdin_fd); w[i].stdin_fd = -1; }
        if (w[i].stdout_fd >= 0) { close(w[i].stdout_fd); w[i].stdout_fd = -1; }
    }
    for (int i = 0; i < count; i++) {
        if (w[i].pid > 0) { int st = 0; while (waitpid(w[i].pid, &st, 0) < 0 && errno == EINTR) {} }
    }
}

int main(int argc, char **argv) {
    const char *mode = "fast"; uint32_t seed = 1337u;
    const char *es = getenv("B3_ORACLE_SEED");
    if (es) { long v = strtol(es, NULL, 10); if (v) seed = (uint32_t)v; }
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--mode") == 0 && i + 1 < argc) mode = argv[++i];
        else if (strncmp(a, "--mode=", 7) == 0) mode = a + 7;
        else if (strcmp(a, "--seed") == 0 && i + 1 < argc) seed = (uint32_t)strtol(argv[++i], NULL, 10);
        else if (strncmp(a, "--seed=", 7) == 0) seed = (uint32_t)strtol(a + 7, NULL, 10);
    }
    if (strcmp(mode, "fast") != 0 && strcmp(mode, "full") != 0) {
        fprintf(stderr, "Invalid --mode '%s'; expected 'fast' or 'full'\n", mode);
        return 1;
    }

    char worker_path[PATH_MAX];
    if (!resolve_worker_path(argv[0], worker_path, sizeof(worker_path))) {
        fprintf(stderr, "Failed to locate sibling executable W2_worker\n");
        return 1;
    }

    const int instances = (strcmp(mode, "full") == 0) ? 100 : 20;
    WorkerProc workers[MAX_INSTANCES];
    memset(workers, 0, sizeof(workers));
    for (int i = 0; i < instances; i++) { workers[i].stdin_fd = -1; workers[i].stdout_fd = -1; }

    uint64_t t0 = now_ns();
    char seed_arg[32]; snprintf(seed_arg, sizeof(seed_arg), "%u", seed);

    for (int i = 0; i < instances; i++) {
        int in_p[2], out_p[2];
        if (pipe(in_p) != 0 || pipe(out_p) != 0) { shutdown_workers(workers, i); return 1; }
        set_cloexec(in_p[0]); set_cloexec(in_p[1]); set_cloexec(out_p[0]); set_cloexec(out_p[1]);
        char id_arg[32]; snprintf(id_arg, sizeof(id_arg), "%d", i);
        pid_t pid = fork();
        if (pid < 0) { shutdown_workers(workers, i); return 1; }
        if (pid == 0) {
            if (in_p[0] != 0) dup2(in_p[0], 0); else fcntl(0, F_SETFD, 0);
            if (out_p[1] != 1) dup2(out_p[1], 1); else fcntl(1, F_SETFD, 0);
            char *av[] = { worker_path, "--worker", "--seed", seed_arg, "--worker-id", id_arg, NULL };
            execv(worker_path, av);
            _exit(127);
        }
        close(in_p[0]); close(out_p[1]);
        workers[i].pid = pid; workers[i].stdin_fd = in_p[1]; workers[i].stdout_fd = out_p[0];
    }

    struct pollfd pfds[MAX_INSTANCES]; int idx_map[MAX_INSTANCES];
    for (int rem = instances; rem > 0;) {
        int nfds = 0;
        for (int i = 0; i < instances; i++) {
            if (!workers[i].ready && workers[i].stdout_fd >= 0) {
                pfds[nfds] = (struct pollfd){ workers[i].stdout_fd, POLLIN, 0 };
                idx_map[nfds++] = i;
            }
        }
        if (!nfds) break;
        int pr = poll(pfds, (nfds_t)nfds, 30000);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) { fprintf(stderr, "W2 poll error/timeout\n"); shutdown_workers(workers, instances); return 1; }
        for (int k = 0; k < nfds; k++) {
            if (!pfds[k].revents) continue;
            WorkerProc *w = &workers[idx_map[k]];
            char chunk[128]; ssize_t n = read(w->stdout_fd, chunk, sizeof(chunk));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { fprintf(stderr, "W2 worker %d exited before READY\n", idx_map[k]); shutdown_workers(workers, instances); return 1; }
            for (ssize_t c = 0; c < n; c++) {
                if (chunk[c] == '\n') {
                    w->line[w->line_len] = '\0';
                    if (strncmp(w->line, "READY ", 6) == 0 && w->line_len >= 22) {
                        memcpy(w->digest, w->line + 6, 16); w->digest[16] = '\0';
                        w->ready = true; rem--; close(w->stdout_fd); w->stdout_fd = -1;
                        break;
                    }
                    w->line_len = 0;
                } else if (w->line_len + 1 < sizeof(w->line)) w->line[w->line_len++] = chunk[c];
            }
        }
    }

    uint64_t tot_rss = 0, tot_pss = 0; bool has_smaps = true;
    for (int i = 0; i < instances; i++) {
        uint64_t r = 0, p = 0;
        if (read_smaps_rollup(workers[i].pid, &r, &p)) { tot_rss += r; tot_pss += p; }
        else { has_smaps = false; break; }
    }
    if (!has_smaps && read_ps_rss_total(workers, instances, &tot_rss)) tot_pss = tot_rss;

    shutdown_workers(workers, instances);
    double elapsed_ms = (double)(now_ns() - t0) * 1e-6;
    if (elapsed_ms < 0.0001) elapsed_ms = 0.0001;

    uint64_t h = FNV64_OFFSET;
    for (int i = 0; i < instances; i++) h = fnv64_bytes(h, (const uint8_t *)workers[i].digest, strlen(workers[i].digest));
    double per_r = (double)tot_rss / (double)instances, per_p = (double)tot_pss / (double)instances;

    printf(
        "{\"checksum\":\"%016llx\",\"elapsed_ms\":%.4f,\"rss_kb\":%llu,\"workload\":\"W2\","
        "\"mode\":\"%s\",\"seed\":%u,\"total_rss_kb\":%llu,\"total_pss_kb\":%llu,"
        "\"per_instance_rss_kb\":%.2f,\"per_instance_pss_kb\":%.2f,"
        "\"projected_1000_pss_mb\":%.2f,\"smaps_source\":\"%s\",\"instances\":%d}\n",
        (unsigned long long)h, elapsed_ms, (unsigned long long)tot_pss, mode, seed,
        (unsigned long long)tot_rss, (unsigned long long)tot_pss, per_r, per_p,
        (per_p * 1000.0) / 1024.0, has_smaps ? "/proc/smaps_rollup" : "ps_rss", instances
    );
    return 0;
}
