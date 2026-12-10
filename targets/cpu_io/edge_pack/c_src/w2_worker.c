/* W2 Worker: Freestanding static isolated sandbox holding live 1,024-entry hash table + routes. */
#include "vuro_edge_rt.h"

#define W2_TABLE_SIZE 1024u
#define W2_HASH_CAP   2048u
#define W2_HASH_MASK  (W2_HASH_CAP - 1u)
#define W2_TAG_MAX    24u

typedef struct { uint32_t id, tenant, balance, flags, tag_len; char tag[W2_TAG_MAX]; } W2Record;
typedef struct W2WorkerCtx W2WorkerCtx;
typedef uint32_t (*W2RouteFn)(const W2WorkerCtx *, uint32_t);
typedef struct { const char *path; W2RouteFn handler; } W2Route;

struct W2WorkerCtx {
    uint32_t worker_id, count;
    W2Record records[W2_TABLE_SIZE];
    int32_t buckets[W2_HASH_CAP];
    W2Route routes[2];
};

static W2WorkerCtx g_ctx;
static volatile uint32_t g_live_sink;

static size_t format_tag(char out[W2_TAG_MAX], uint32_t wid, uint32_t idx) {
    VuroBuf b = { out, 0, W2_TAG_MAX };
    vuro_buf_bytes(&b, "k_", 2); vuro_buf_u64(&b, wid); vuro_buf_char(&b, '_'); vuro_buf_u64(&b, idx);
    return b.len;
}

static void table_insert(W2WorkerCtx *ctx, uint32_t ridx) {
    const W2Record *rec = &ctx->records[ridx];
    uint32_t slot = (uint32_t)vuro_fnv64_bytes(VURO_FNV64_OFFSET, (const uint8_t *)rec->tag, rec->tag_len) & W2_HASH_MASK;
    while (ctx->buckets[slot] >= 0) slot = (slot + 1u) & W2_HASH_MASK;
    ctx->buckets[slot] = (int32_t)ridx;
}

static const W2Record *table_lookup(const W2WorkerCtx *ctx, const char *k, size_t kl) {
    uint32_t slot = (uint32_t)vuro_fnv64_bytes(VURO_FNV64_OFFSET, (const uint8_t *)k, kl) & W2_HASH_MASK;
    for (uint32_t p = 0; p < W2_HASH_CAP; p++) {
        int32_t idx = ctx->buckets[slot];
        if (idx < 0) return NULL;
        const W2Record *rec = &ctx->records[(uint32_t)idx];
        if (rec->tag_len == kl && vuro_memeq(rec->tag, k, kl)) return rec;
        slot = (slot + 1u) & W2_HASH_MASK;
    }
    return NULL;
}

static uint32_t route_health(const W2WorkerCtx *ctx, uint32_t arg) { (void)arg; return ctx->count; }
static uint32_t route_lookup(const W2WorkerCtx *ctx, uint32_t idx) {
    char key[W2_TAG_MAX];
    size_t kl = format_tag(key, ctx->worker_id, idx & (W2_TABLE_SIZE - 1u));
    const W2Record *rec = table_lookup(ctx, key, kl);
    return rec ? rec->balance : 0u;
}
static uint32_t dispatch_route(const W2WorkerCtx *ctx, const char *path, uint32_t arg) {
    for (size_t i = 0; i < 2u; i++)
        if (vuro_strcmp(ctx->routes[i].path, path) == 0) return ctx->routes[i].handler(ctx, arg);
    return 0u;
}

int vuro_edge_main(int argc, char **argv, char **envp) {
    uint32_t seed = 1337u, worker_id = 0u;
    const char *es = vuro_getenv(envp, "B3_ORACLE_SEED");
    if (es) { int64_t ev = 0; if (vuro_parse_i64_js(es, vuro_strlen(es), &ev) && ev) seed = (uint32_t)ev; }

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (vuro_strcmp(a, "--seed") == 0 && i + 1 < argc) { const char *v = argv[++i]; uint32_t u = 0; (void)vuro_parse_u32_js(v, vuro_strlen(v), &u); seed = u; }
        else if (vuro_strncmp(a, "--seed=", 7) == 0) { uint32_t u = 0; (void)vuro_parse_u32_js(a + 7, vuro_strlen(a + 7), &u); seed = u; }
        else if (vuro_strcmp(a, "--worker-id") == 0 && i + 1 < argc) { const char *v = argv[++i]; uint32_t u = 0; (void)vuro_parse_u32_js(v, vuro_strlen(v), &u); worker_id = u; }
        else if (vuro_strncmp(a, "--worker-id=", 12) == 0) { uint32_t u = 0; (void)vuro_parse_u32_js(a + 12, vuro_strlen(a + 12), &u); worker_id = u; }
    }

    g_ctx.worker_id = worker_id;
    g_ctx.count = W2_TABLE_SIZE;
    for (uint32_t i = 0; i < W2_HASH_CAP; i++) g_ctx.buckets[i] = -1;

    VuroRng rng = vuro_rng_init(seed ^ ((worker_id + 1u) * 0x9e3779b1u));
    uint64_t h = VURO_FNV64_OFFSET;
    for (uint32_t i = 0; i < W2_TABLE_SIZE; i++) {
        uint32_t val = vuro_rng_next_u32(&rng);
        W2Record *rec = &g_ctx.records[i];
        rec->id = i; rec->tenant = worker_id;
        rec->balance = val & 0x00ffffffu; rec->flags = val >> 24;
        rec->tag_len = (uint32_t)format_tag(rec->tag, worker_id, i);
        table_insert(&g_ctx, i);
        h = vuro_fnv64_u32(vuro_fnv64_u32(h, rec->balance), rec->flags);
    }

    g_ctx.routes[0] = (W2Route){ "/health", route_health };
    g_ctx.routes[1] = (W2Route){ "/lookup", route_lookup };
    h = vuro_fnv64_u32(h, dispatch_route(&g_ctx, "/lookup", worker_id));

    char rbuf[32];
    VuroBuf out = { rbuf, 0, sizeof(rbuf) };
    vuro_buf_bytes(&out, "READY ", 6); vuro_buf_hex64(&out, h); vuro_buf_char(&out, '\n');
    vuro_write_all(1, out.data, out.len);

    char rx[64];
    for (;;) {
        long n = vuro_fd_read(0, rx, sizeof(rx));
        if (n == -4L) continue;
        if (n <= 0) break;
        g_live_sink ^= dispatch_route(&g_ctx, (n >= 7 && vuro_memeq(rx, "/health", 7)) ? "/health" : "/lookup", (uint32_t)(uint8_t)rx[0]);
    }
    g_live_sink ^= dispatch_route(&g_ctx, "/health", 0u);
    return 0;
}
