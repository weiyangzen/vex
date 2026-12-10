/* W1: Cold Start — Dead-stripped native CLI + JSON route handler (exact W1_cold_start.mjs parity). */
#include "vuro_edge_rt.h"

typedef struct { const char *ptr; size_t len; } StrSlice;
static bool slice_eq(StrSlice s, const char *lit) { size_t n = vuro_strlen(lit); return s.len == n && vuro_memeq(s.ptr, lit, n); }

int vuro_edge_main(int argc, char **argv, char **envp) {
    uint64_t t0 = vuro_now_ns();
    const char *mode = "fast", *route = "/api/v1/items/42?limit=10";
    uint32_t seed = 1337u;

    const char *es = vuro_getenv(envp, "B3_ORACLE_SEED");
    if (es) { int64_t ev = 0; if (vuro_parse_i64_js(es, vuro_strlen(es), &ev) && ev) seed = (uint32_t)ev; }

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (vuro_strcmp(a, "--mode") == 0 && i + 1 < argc) mode = argv[++i];
        else if (vuro_strncmp(a, "--mode=", 7) == 0) mode = a + 7;
        else if (vuro_strcmp(a, "--seed") == 0 && i + 1 < argc) { const char *v = argv[++i]; uint32_t u = 0; (void)vuro_parse_u32_js(v, vuro_strlen(v), &u); seed = u; }
        else if (vuro_strncmp(a, "--seed=", 7) == 0) { uint32_t u = 0; (void)vuro_parse_u32_js(a + 7, vuro_strlen(a + 7), &u); seed = u; }
        else if (vuro_strcmp(a, "--route") == 0 && i + 1 < argc) route = argv[++i];
        else if (vuro_strncmp(a, "--route=", 8) == 0) route = a + 8;
    }
    if (vuro_strcmp(mode, "fast") != 0 && vuro_strcmp(mode, "full") != 0) {
        const char err[] = "Invalid --mode; expected 'fast' or 'full'\n";
        vuro_write_all(2, err, sizeof(err) - 1u);
        return 1;
    }

    size_t rlen = vuro_strlen(route), qpos = rlen;
    for (size_t i = 0; i < rlen; i++) if (route[i] == '?') { qpos = i; break; }
    StrSlice path = { route, qpos }, limit_val = { NULL, 0 };
    bool has_limit = false;
    for (size_t p = qpos + 1u; qpos < rlen && p <= rlen;) {
        size_t end = p, eq = rlen;
        while (end < rlen && route[end] != '&') { if (eq == rlen && route[end] == '=') eq = end; end++; }
        if (eq > p && eq < end && slice_eq((StrSlice){route + p, eq - p}, "limit")) {
            has_limit = true; limit_val = (StrSlice){route + eq + 1u, end - eq - 1u};
        }
        if (end >= rlen) break;
        p = end + 1u;
    }

    StrSlice segs[8]; size_t seg_count = 0;
    for (size_t p = 0; p < path.len;) {
        while (p < path.len && path.ptr[p] == '/') p++;
        size_t s = p;
        while (p < path.len && path.ptr[p] != '/') p++;
        if (p > s) { if (seg_count < 8u) segs[seg_count] = (StrSlice){path.ptr + s, p - s}; seg_count++; }
    }

    char body_mem[8192];
    VuroBuf body = { body_mem, 0, sizeof(body_mem) };
    if (seg_count == 4u && slice_eq(segs[0], "api") && slice_eq(segs[1], "v1") && slice_eq(segs[2], "items")) {
        int64_t item_id = 0, plim = 0;
        if (!vuro_parse_i64_js(segs[3].ptr, segs[3].len, &item_id)) item_id = 0;
        bool lok = has_limit && vuro_parse_i64_js(limit_val.ptr, limit_val.len, &plim);
        int64_t limit = (lok && plim != 0) ? plim : 10;
        if (limit < 1) limit = 1; else if (limit > 32) limit = 32;

        VuroRng rng = vuro_rng_init(seed ^ ((uint32_t)((int32_t)item_id + 1) * 2654435761u));
        vuro_buf_str(&body, "{\"status\":200,\"mode\":"); vuro_buf_json_str(&body, mode, vuro_strlen(mode));
        vuro_buf_str(&body, ",\"route\":"); vuro_buf_json_str(&body, path.ptr, path.len);
        vuro_buf_str(&body, ",\"seed\":"); vuro_buf_u64(&body, seed);
        vuro_buf_str(&body, ",\"count\":"); vuro_buf_i64(&body, limit);
        vuro_buf_str(&body, ",\"items\":[");
        for (int64_t i = 0; i < limit; i++) {
            uint32_t v = vuro_rng_next_u32(&rng);
            if (i > 0) vuro_buf_char(&body, ',');
            vuro_buf_str(&body, "{\"id\":"); vuro_buf_i64(&body, item_id + i);
            vuro_buf_str(&body, ",\"code\":"); vuro_buf_u64(&body, v & 0xffffu);
            vuro_buf_str(&body, ",\"active\":"); vuro_buf_str(&body, (v & 1u) ? "true}" : "false}");
        }
        vuro_buf_str(&body, "]}");
    } else {
        vuro_buf_str(&body, "{\"status\":404,\"mode\":"); vuro_buf_json_str(&body, mode, vuro_strlen(mode));
        vuro_buf_str(&body, ",\"route\":"); vuro_buf_json_str(&body, path.ptr, path.len);
        vuro_buf_str(&body, ",\"seed\":"); vuro_buf_u64(&body, seed);
        vuro_buf_str(&body, ",\"error\":\"not_found\"}");
    }

    uint64_t h = vuro_fnv64_bytes(VURO_FNV64_OFFSET, (const uint8_t *)body.data, body.len);
    uint64_t elapsed_ns = vuro_now_ns() - t0, rss_kb = vuro_get_peak_rss_kb();
    char out_mem[512];
    VuroBuf out = { out_mem, 0, sizeof(out_mem) };
    vuro_buf_str(&out, "{\"checksum\":\""); vuro_buf_hex64(&out, h);
    vuro_buf_str(&out, "\",\"elapsed_ms\":"); vuro_buf_ms4_from_ns(&out, elapsed_ns);
    vuro_buf_str(&out, ",\"rss_kb\":"); vuro_buf_u64(&out, rss_kb);
    vuro_buf_str(&out, ",\"workload\":\"W1\",\"mode\":"); vuro_buf_json_str(&out, mode, vuro_strlen(mode));
    vuro_buf_str(&out, ",\"seed\":"); vuro_buf_u64(&out, seed);
    vuro_buf_str(&out, ",\"response_bytes\":"); vuro_buf_u64(&out, body.len);
    vuro_buf_str(&out, "}\n");
    vuro_write_all(1, out.data, out.len);
    return 0;
}
