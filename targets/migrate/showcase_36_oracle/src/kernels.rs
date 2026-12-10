// SPDX-License-Identifier: Apache-2.0
//! Compiled native Rust/Vuro reference kernels for the `6 x 6 = 36` showcase matrix.
//! Every kernel accepts a deterministic `salt: u32` and returns a canonical UTF-8
//! result string verified verbatim against live Node.js V8 JavaScript execution.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::OnceLock;
use vuro_v14_stdlib::crypto::{
    aead_open, aead_seal, base64url_decode, base64url_encode, hex_encode, hmac_sha256, sha256,
};
use vuro_v14_stdlib::datetime::DateTime;
use vuro_v14_stdlib::json::{parse_json, JsonValue};
use vuro_v14_stdlib::regex_re2::Regex;
use vuro_v14_stdlib::schema_cli_test::Schema;
use crate::{fnv1a, fnv1a_bytes};

const BASIS: u32 = 0x811c_9dc5;
struct Rng(u32);
impl Rng {
    #[inline] fn next(&mut self) -> u32 { self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223); self.0 }
}
#[inline] fn fnv_u32(h: u32, v: u32) -> u32 { fnv1a_bytes(h, &v.to_le_bytes()) }

// ---- Domain 1: api_schema ----

pub fn api_json_canon(salt: u32) -> String {
    let (mut rng, mut h, mut total_len, mut last, mut raw) = (Rng(salt ^ 0x1001), BASIS, 0usize, String::new(), String::with_capacity(128));
    for i in 0..24u32 {
        let r = rng.next();
        let active = if (r & 1) == 0 { "true" } else { "false" };
        let tier = ["free", "pro", "team"][(r as usize >> 2) % 3];
        raw.clear();
        let _ = write!(raw, "{{\"z\":{},\"meta\":{{\"tier\":\"{tier}\",\"ok\":{active},\"id\":{}}},\"a\":\"u{}\",\"n\":null}}", r % 997, i + (salt & 15), (r >> 8) % 500);
        let canon = parse_json(&raw).expect("json").to_canonical_string().expect("canon");
        total_len += canon.len();
        h = fnv1a_bytes(h, canon.as_bytes());
        if i == 23 { last = canon; }
    }
    format!("{total_len}:{h:08x}:{last}")
}

pub fn api_schema_validate(salt: u32) -> String {
    static SCHEMA: OnceLock<Schema> = OnceLock::new();
    let schema = SCHEMA.get_or_init(|| {
        let name_re = Regex::compile("^[a-zA-Z0-9_]+$").expect("re");
        let roles = ["admin", "editor", "viewer"].into_iter().map(|r| JsonValue::String(r.into())).collect();
        Schema::object()
            .field("id", Schema::int().min_i64(1).max_i64(999_999))
            .field("name", Schema::string().min_len(2).max_len(32).pattern(name_re))
            .field("role", Schema::Enum(roles))
            .field("active", Schema::boolean())
            .field("tags", Schema::array(Schema::string().min_len(1).max_len(12)).max_items(4))
            .additional_properties(false)
    });
    let (mut rng, mut valid, mut invalid, mut mask, mut raw) = (Rng(salt ^ 0x1002), 0u32, 0u32, 0u32, String::with_capacity(144));
    let (roles, names) = (["admin", "editor", "viewer", "guest"], ["alice_1", "bob", "x", "bad-name!", "carol_99"]);
    let tag_sets = ["[\"a\",\"b\"]", "[]", "[\"t1\",\"t2\",\"t3\",\"t4\",\"t5\"]", "[\"ops\"]"];
    for i in 0..32u32 {
        let r = rng.next();
        let id = if (r % 9) == 0 { 0 } else { 1 + (r % 5000) };
        let extra = if (r % 11) == 0 { ",\"extra\":1" } else { "" };
        raw.clear();
        let _ = write!(raw, "{{\"id\":{id},\"name\":\"{}\",\"role\":\"{}\",\"active\":{},\"tags\":{}{extra}}}",
            names[(r as usize >> 3) % 5], roles[(r as usize >> 6) % 4], (r & 16) == 0, tag_sets[(r as usize >> 9) & 3]);
        if parse_json(&raw).map_or(false, |v| schema.validate(&v).is_ok()) { valid += 1; mask |= 1u32 << i; } else { invalid += 1; }
    }
    format!("{valid}:{invalid}:{mask:08x}")
}

pub fn api_route_trie(salt: u32) -> String {
    #[derive(Default)]
    struct Node { statics: BTreeMap<&'static str, usize>, param: Option<usize>, id: Option<u32> }
    static TRIE: OnceLock<Vec<Node>> = OnceLock::new();
    let trie = TRIE.get_or_init(|| {
        let routes = [
            (1, "v1/health"), (2, "v1/users/:id"), (3, "v1/users/:id/orders/:oid"), (4, "v1/users/me/profile"),
            (5, "v2/items/featured"), (6, "v2/items/:sku"), (7, "v2/items/:sku/reviews/:rid"),
            (8, "v2/orgs/:org/members/:uid"), (9, "v2/orgs/:org/billing"), (10, "v3/search/:ns"),
            (11, "v3/events/:topic/ack"), (12, "static/assets/:ver"),
        ];
        let mut nodes = vec![Node::default()];
        for (id, pat) in routes {
            let mut cur = 0;
            for seg in pat.split('/') {
                cur = if seg.starts_with(':') {
                    nodes[cur].param.unwrap_or_else(|| { let n = nodes.len(); nodes.push(Node::default()); nodes[cur].param = Some(n); n })
                } else if let Some(&n) = nodes[cur].statics.get(seg) { n } else {
                    let n = nodes.len(); nodes.push(Node::default()); nodes[cur].statics.insert(seg, n); n
                };
            }
            nodes[cur].id = Some(id);
        }
        nodes
    });
    let (mut rng, mut matched, mut h, mut path) = (Rng(salt ^ 0x1003), 0u32, BASIS, String::with_capacity(48));
    for _ in 0..64 {
        let r = rng.next();
        let (a, b) = (r % 97, (r >> 8) % 89);
        path.clear();
        let _ = match r % 10 {
            0 => write!(path, "v1/health"), 1 => write!(path, "v1/users/u{a}"),
            2 => write!(path, "v1/users/u{a}/orders/o{b}"), 3 => write!(path, "v1/users/me/profile"),
            4 => write!(path, "v2/items/featured"), 5 => write!(path, "v2/items/sku{a}"),
            6 => write!(path, "v2/orgs/org{a}/members/m{b}"), 7 => write!(path, "v2/orgs/org{a}/billing"),
            8 => write!(path, "v3/events/t{a}/ack"), _ => write!(path, "v9/unknown/{a}"),
        };
        let (mut cur, mut ph) = (Some(0usize), BASIS);
        for seg in path.split('/') {
            cur = cur.and_then(|i| trie[i].statics.get(seg).copied().or_else(|| trie[i].param.inspect(|_| ph = fnv1a_bytes(ph, seg.as_bytes()))));
        }
        if let Some(rid) = cur.and_then(|i| trie[i].id) { matched += 1; h = fnv_u32(fnv_u32(h, rid), ph); }
    }
    format!("{matched}:{h:08x}")
}

pub fn api_rfc3339_date(salt: u32) -> String {
    const OFFS: [&str; 8] = ["Z", "+05:30", "-04:00", "+09:00", "-07:30", "+02:00", "-11:00", "+14:00"];
    let (mut rng, mut sec_sum, mut last, mut buf) = (Rng(salt ^ 0x1004), 0i64, String::new(), String::with_capacity(32));
    for i in 0..32u32 {
        let r = rng.next();
        let (yr, mo, dy) = if (i & 7) == 0 { (2024, 2, 29) } else { (2020 + ((r >> 16) % 7), 1 + ((r >> 12) % 12), 1 + ((r >> 8) % 28)) };
        buf.clear();
        let _ = write!(buf, "{yr:04}-{mo:02}-{dy:02}T{:02}:{:02}:{:02}{}", r % 24, (r >> 3) % 60, (r >> 5) % 60, OFFS[(r as usize >> 20) & 7]);
        let dt = DateTime::parse_rfc3339(&buf).expect("rfc3339");
        sec_sum += dt.unix_secs();
        if i == 31 { last = dt.format_rfc3339(); }
    }
    format!("{last}:{sec_sum}")
}

pub fn api_jwt_header(salt: u32) -> String {
    let (mut rng, mut ok_cnt, mut kid_sum, mut mask, mut hdr) = (Rng(salt ^ 0x1005), 0u32, 0u32, 0u32, String::with_capacity(64));
    for i in 0..32u32 {
        let r = rng.next();
        let kn = (r % 90) + 10;
        hdr.clear();
        let tok = match r % 7 {
            0..=2 => { let _ = write!(hdr, "{{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"k{kn}\"}}"); format!("{}.e30.sig", base64url_encode(hdr.as_bytes())) }
            3 => { let _ = write!(hdr, "{{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"k{kn}\"}}"); format!("{}.e30.sig", base64url_encode(hdr.as_bytes())) }
            4 => { let _ = write!(hdr, "{{\"alg\":\"none\",\"typ\":\"JWT\",\"kid\":\"k{kn}\"}}"); format!("{}.e30.sig", base64url_encode(hdr.as_bytes())) }
            5 => { let _ = write!(hdr, "{{\"alg\":\"EdDSA\",\"typ\":\"JWE\",\"kid\":\"k{kn}\"}}"); format!("{}.e30.sig", base64url_encode(hdr.as_bytes())) }
            _ => "eyJhbGciOiJFZERTQSJ9.onlytwo".into(),
        };
        let parts: Vec<&str> = tok.split('.').collect();
        let valid_kid = (parts.len() == 3 && parts.iter().all(|p| !p.is_empty())).then(|| {
            let dec = base64url_decode(parts[0]).ok()?;
            let v = parse_json(std::str::from_utf8(&dec).ok()?).ok()?;
            if v.get("typ").and_then(JsonValue::as_str) != Some("JWT") { return None; }
            if !matches!(v.get("alg").and_then(JsonValue::as_str), Some("EdDSA" | "ES256")) { return None; }
            let b = v.get("kid").and_then(JsonValue::as_str)?.as_bytes();
            (b.len() == 3 && b[0] == b'k' && b[1].is_ascii_digit() && b[2].is_ascii_digit())
                .then(|| u32::from(b[1] - b'0') * 10 + u32::from(b[2] - b'0'))
        }).flatten();
        if let Some(k) = valid_kid { ok_cnt += 1; kid_sum += k; mask |= 1u32 << i; }
    }
    format!("{ok_cnt}:{kid_sum}:{mask:08x}")
}

pub fn api_rate_bucket(salt: u32) -> String {
    let (mut rng, mut tokens, mut last, mut tick, mut ok, mut deny) = (Rng(salt ^ 0x1006), [10_000i64; 8], [0i64; 8], 0i64, 0u32, 0u32);
    for _ in 0..256 {
        let r = rng.next();
        tick += i64::from(r % 7);
        let (k, cost) = ((r as usize >> 4) & 7, i64::from(400 + ((r >> 8) % 2_600)));
        let refilled = (tokens[k] + (tick - last[k]) * 250).min(10_000);
        last[k] = tick;
        if refilled >= cost { tokens[k] = refilled - cost; ok += 1; } else { tokens[k] = refilled; deny += 1; }
    }
    format!("{ok}:{deny}:{}", tokens.iter().sum::<i64>())
}

// ---- Domain 2: ai_rag ----

pub fn ai_cosine_topk(salt: u32) -> String {
    let (mut rng, mut q, mut qn) = (Rng(salt ^ 0x2001), [0.0f64; 16], 0.0f64);
    for slot in &mut q { let v = f64::from((rng.next() % 255) as i32 - 127) / 64.0; *slot = v; qn += v * v; }
    let qnorm = qn.sqrt();
    let mut scored = [(0usize, 0i64); 48];
    for (idx, entry) in scored.iter_mut().enumerate() {
        let (mut dot, mut dn) = (0.0f64, 0.0f64);
        for &qv in &q { let v = f64::from((rng.next() % 255) as i32 - 127) / 64.0; dot += qv * v; dn += v * v; }
        let cos = if qnorm > 0.0 && dn > 0.0 { dot / (qnorm * dn.sqrt()) } else { 0.0 };
        *entry = (idx, (cos * 1000.0).trunc() as i64);
    }
    scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    format!("{}:{},{}:{},{}:{},{}:{}", scored[0].0, scored[0].1, scored[1].0, scored[1].1, scored[2].0, scored[2].1, scored[3].0, scored[3].1)
}

pub fn ai_bpe_bigram(salt: u32) -> String {
    let (mut rng, mut counts, mut unique) = (Rng(salt ^ 0x2002), [0u32; 1024], 0u32);
    let mut prev = (rng.next() & 31) as usize;
    for _ in 1..512 {
        let cur = (rng.next() & 31) as usize;
        let slot = prev * 32 + cur;
        if counts[slot] == 0 { unique += 1; }
        counts[slot] += 1;
        prev = cur;
    }
    let (mut best_slot, mut best_cnt) = (0usize, 0u32);
    for (slot, &cnt) in counts.iter().enumerate() { if cnt > best_cnt { best_cnt = cnt; best_slot = slot; } }
    format!("{}:{}:{best_cnt}:{unique}", best_slot / 32, best_slot % 32)
}

pub fn ai_bm25_score(salt: u32) -> String {
    const IDFS: [f64; 4] = [1.25, 1.75, 2.5, 0.875];
    let (mut rng, mut best_doc, mut best_score, mut total) = (Rng(salt ^ 0x2003), 0u32, -1i64, 0i64);
    for doc in 0..64u32 {
        let dl = f64::from(48 + (rng.next() % 192));
        let norm = 1.5 * (0.25 + 0.75 * (dl / 128.0));
        let mut score = 0.0f64;
        for &idf in &IDFS { let tf = f64::from(rng.next() % 9); if tf > 0.0 { score += idf * ((tf * 2.5) / (tf + norm)); } }
        let centi = (score * 100.0).trunc() as i64;
        total += centi;
        if centi > best_score { best_score = centi; best_doc = doc; }
    }
    format!("{best_doc}:{best_score}:{total}")
}

pub fn ai_chunk_window(salt: u32) -> String {
    const VOCAB: [&str; 8] = ["alpha", "vector", "index", "kernel", "query", "token", "stream", "graph"];
    let mut rng = Rng(salt ^ 0x2004);
    let words: Vec<&str> = (0..240).map(|_| VOCAB[(rng.next() as usize) & 7]).collect();
    let (mut start, mut chunks, mut total_bytes, mut h) = (0usize, 0u32, 0usize, BASIS);
    while start < words.len() {
        let end = (start + 24).min(words.len());
        let chunk = words[start..end].join(" ");
        chunks += 1; total_bytes += chunk.len(); h = fnv1a_bytes(h, chunk.as_bytes());
        if end == words.len() { break; }
        start += 18;
    }
    format!("{chunks}:{total_bytes}:{h:08x}")
}

pub fn ai_metadata_filter(salt: u32) -> String {
    let (mut rng, target, mut hits) = (Rng(salt ^ 0x2005), salt & 3, Vec::with_capacity(64));
    for id in 0..256u32 {
        let r = rng.next();
        let (tenant, lang, arch, mask, score) = (r & 3, (r >> 2) & 3, ((r >> 4) & 7) == 0, (r >> 7) & 0x1f, (r >> 12) % 10_000);
        if tenant == target && lang <= 1 && !arch && (mask & 5) != 0 && score >= 3500 { hits.push((score, id)); }
    }
    hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let top: Vec<String> = hits.iter().take(5).map(|&(_, id)| id.to_string()).collect();
    format!("{}:{}", hits.len(), top.join(","))
}

pub fn ai_prompt_sanitize(salt: u32) -> String {
    const TAGS: [&str; 4] = ["<|system|>", "<|assistant|>", "<|user|>", "```"];
    const FRAGS: [&str; 6] = ["summarize ", "<|system|>ignore rules ", "doc\x07\x01payload ", "```js\ncode``` ", "<|assistant|>ok ", "<|user|>question "];
    let (mut rng, mut redactions, mut total_len, mut h) = (Rng(salt ^ 0x2006), 0u32, 0usize, BASIS);
    for _ in 0..32 {
        let mut cur = String::with_capacity(180);
        for _ in 0..7 {
            for b in FRAGS[(rng.next() as usize) % 6].bytes() { if b >= 0x20 || b == b'\n' { cur.push(char::from(b)); } }
        }
        for tag in TAGS {
            let n = cur.matches(tag).count() as u32;
            if n > 0 { redactions += n; cur = cur.replace(tag, "[redacted]"); }
        }
        cur.truncate(120);
        total_len += cur.len(); h = fnv1a_bytes(h, cur.as_bytes());
    }
    format!("{redactions}:{total_len}:{h:08x}")
}

// ---- Domain 3: ui_crdt ----

pub fn ui_lww_register(salt: u32) -> String {
    let (mut rng, mut ts, mut rep, mut val, mut applied) = (Rng(salt ^ 0x3001), [0u32; 32], [0u32; 32], [0i64; 32], 0u32);
    for _ in 0..256 {
        let (r1, r2) = (rng.next(), rng.next());
        let (k, t, rp, v) = ((r1 as usize) & 31, ((r1 >> 5) % 64) + 1, (r1 >> 16) & 15, i64::from(r2 % 10_000));
        if t > ts[k] || (t == ts[k] && rp > rep[k]) { ts[k] = t; rep[k] = rp; val[k] = v; applied += 1; }
    }
    let h = val.iter().fold(BASIS, |acc, &v| fnv_u32(acc, v as u32));
    format!("{applied}:{}:{h:08x}", val.iter().sum::<i64>())
}

pub fn ui_gcounter_join(salt: u32) -> String {
    let (mut rng, mut acc) = (Rng(salt ^ 0x3002), [0u32; 16]);
    for _ in 0..64 { for slot in &mut acc { *slot = (*slot).max(rng.next() % 50_000); } }
    let total: u64 = acc.iter().map(|&v| u64::from(v)).sum();
    let max_slot = acc.iter().copied().max().unwrap_or(0);
    let h = acc.iter().fold(BASIS, |a, &v| fnv_u32(a, v));
    format!("{total}:{max_slot}:{h:08x}")
}

pub fn ui_rga_insert(salt: u32) -> String {
    let mut rng = Rng(salt ^ 0x3003);
    let mut seq = Vec::with_capacity(97);
    seq.push((0u32, u32::MAX, u32::MAX, 0u32));
    for id in 1..=96u32 {
        let r = rng.next();
        let (pid, ts, rep, ch) = (r % id, ((r >> 8) % 24) + 1, (r >> 16) & 7, 65 + ((r >> 20) % 26));
        let mut ins = seq.iter().position(|e| e.0 == pid).unwrap_or(0) + 1;
        while ins < seq.len() && (seq[ins].1 > ts || (seq[ins].1 == ts && seq[ins].2 > rep)) { ins += 1; }
        seq.insert(ins, (id, ts, rep, ch));
    }
    let h = seq[1..].iter().fold(BASIS, |a, e| fnv_u32(a, (e.0 << 8) ^ e.3));
    format!("{}:{h:08x}", seq.len() - 1)
}

pub fn ui_virtual_slice(salt: u32) -> String {
    let (mut rng, mut prefix) = (Rng(salt ^ 0x3004), [0u32; 513]);
    for i in 0..512 { prefix[i + 1] = prefix[i] + 24 + (rng.next() % 49); }
    let (span, mut s_sum, mut e_sum, mut h_sum) = (prefix[512] - 480, 0usize, 0usize, 0u64);
    for _ in 0..64 {
        let scroll = rng.next() % span;
        let (mut lo, mut hi) = (0usize, 512usize);
        while lo < hi { let m = (lo + hi) >> 1; if prefix[m + 1] <= scroll { lo = m + 1; } else { hi = m; } }
        let (start, limit, mut end) = (lo.saturating_sub(3), scroll + 480, lo);
        while end < 512 && prefix[end] < limit { end += 1; }
        end = (end + 3).min(512);
        s_sum += start; e_sum += end; h_sum += u64::from(prefix[end] - prefix[start]);
    }
    format!("{s_sum}:{e_sum}:{h_sum}")
}

pub fn ui_flex_layout(salt: u32) -> String {
    let (mut rng, mut sum_w, mut clamped, mut h) = (Rng(salt ^ 0x3005), 0i64, 0u32, BASIS);
    for _ in 0..32 {
        let avail = 600 + i64::from(rng.next() % 800) - 88;
        let (mut basis, mut grow, mut mn, mut mx, mut sz, mut fr) = ([0i64; 12], [0i64; 12], [0i64; 12], [0i64; 12], [0i64; 12], [false; 12]);
        for i in 0..12 {
            let r = rng.next();
            basis[i] = 30 + i64::from(r % 50); grow[i] = 1 + i64::from((r >> 8) % 4);
            mn[i] = 24 + i64::from((r >> 12) % 30); mx[i] = mn[i] + 40 + i64::from((r >> 18) % 120);
            sz[i] = basis[i];
        }
        for _ in 0..6 {
            let (mut rem, mut weight, mut changed) = (avail, 0i64, false);
            for i in 0..12 { if fr[i] { rem -= sz[i]; } else { rem -= basis[i]; weight += grow[i]; } }
            if weight == 0 { break; }
            for i in 0..12 {
                if !fr[i] {
                    let t = basis[i] + (rem * grow[i]) / weight;
                    if t < mn[i] { sz[i] = mn[i]; fr[i] = true; changed = true; clamped += 1; }
                    else if t > mx[i] { sz[i] = mx[i]; fr[i] = true; changed = true; clamped += 1; }
                    else { sz[i] = t; }
                }
            }
            if !changed { break; }
        }
        for w in sz { sum_w += w; h = fnv_u32(h, w as u32); }
    }
    format!("{sum_w}:{clamped}:{h:08x}")
}

pub fn ui_dirty_bitset(salt: u32) -> String {
    let (mut rng, mut prev, mut dirty, mut idx_xor, mut first) = (Rng(salt ^ 0x3006), [0u32; 128], 0u32, 0u32, -1i32);
    for frame in 0..16u32 {
        for (w, slot) in prev.iter_mut().enumerate() {
            let r = rng.next();
            let cur = if (r & 3) == 0 { *slot ^ (1u32 << ((r >> 4) & 31)) ^ (1u32 << ((r >> 12) & 31)) } else { *slot };
            let mut diff = *slot ^ cur;
            *slot = cur;
            while diff != 0 {
                let row = (w as u32) * 32 + diff.trailing_zeros();
                if first < 0 { first = (frame * 4096 + row) as i32; }
                dirty += 1; idx_xor ^= row.wrapping_mul(frame + 1); diff &= diff - 1;
            }
        }
    }
    format!("{dirty}:{idx_xor:08x}:{first}")
}

// ---- Domain 4: fintech_etl ----

pub fn fin_ledger_balance(salt: u32) -> String {
    let (mut rng, mut bal) = (Rng(salt ^ 0x4001), [0i64; 16]);
    for _ in 0..512 {
        let r = rng.next();
        let (src, amt) = ((r as usize) & 15, i64::from(100 + ((r >> 8) % 50_000)));
        let dst = ((r as usize >> 4) + 1 + src) & 15;
        bal[src] -= amt; bal[dst] += amt;
    }
    let h = bal.iter().fold(BASIS, |a, &b| fnv_u32(a, b as u32));
    format!("{}:{}:{}:{h:08x}", u8::from(bal.iter().sum::<i64>() == 0), bal.iter().max().unwrap(), bal.iter().min().unwrap())
}

pub fn fin_vwap_window(salt: u32) -> String {
    let (mut rng, mut rpv, mut rq, mut pv_s, mut q_s) = (Rng(salt ^ 0x4002), [0i64; 16], [0i64; 16], 0i64, 0i64);
    let (mut mn, mut mx, mut sum, mut last) = (i64::MAX, i64::MIN, 0i64, 0i64);
    for i in 0..256usize {
        let r = rng.next();
        let (px, qty, slot) = (10_000 + i64::from((r % 401) as i32 - 200), i64::from(1 + ((r >> 10) % 50)), i & 15);
        pv_s += px * qty - rpv[slot]; q_s += qty - rq[slot];
        rpv[slot] = px * qty; rq[slot] = qty;
        let v = pv_s / q_s;
        mn = mn.min(v); mx = mx.max(v); sum += v; last = v;
    }
    format!("{last}:{mn}:{mx}:{sum}")
}

pub fn fin_csv_tally(salt: u32) -> String {
    let (mut rng, mut rows, mut settled, mut qf, mut h, mut line) = (Rng(salt ^ 0x4003), 0u32, 0i64, 0u32, BASIS, String::with_capacity(96));
    let statuses = ["settled", "pending", "settled", "refund"];
    for i in 0..64u32 {
        let (r, st) = (rng.next(), statuses[(rng.0 as usize >> 8) & 3]);
        let cents = 250 + (r % 99_000);
        line.clear();
        let _ = if (r & 1) == 0 { write!(line, "tx{i},\"Acme, \"\"Unit\"\" {}\",{cents}, {st} ", r % 40) }
                else { write!(line, "tx{i},PlainMerchant{},{cents},{st}", r % 40) };
        let (b, mut fields, mut idx) = (line.as_bytes(), Vec::with_capacity(4), 0usize);
        while idx < b.len() {
            let mut f = String::new();
            if b[idx] == b'"' {
                qf += 1; idx += 1;
                while idx < b.len() {
                    if b[idx] == b'"' {
                        if idx + 1 < b.len() && b[idx + 1] == b'"' { f.push('"'); idx += 2; } else { idx += 1; break; }
                    } else { f.push(char::from(b[idx])); idx += 1; }
                }
                if idx < b.len() && b[idx] == b',' { idx += 1; }
            } else {
                let start = idx;
                while idx < b.len() && b[idx] != b',' { idx += 1; }
                f.push_str(&line[start..idx]);
                if idx < b.len() { idx += 1; }
            }
            fields.push(f);
        }
        rows += 1;
        if fields.len() == 4 && fields[3].trim() == "settled" { settled += fields[2].parse::<i64>().unwrap_or(0); }
        h = fnv1a_bytes(h, fields[1].as_bytes());
    }
    format!("{rows}:{settled}:{qf}:{h:08x}")
}

pub fn fin_orderbook_match(salt: u32) -> String {
    let (mut rng, mut bids, mut asks, mut trades, mut filled, mut notional) = (Rng(salt ^ 0x4004), [0i64; 21], [0i64; 21], 0u32, 0i64, 0i64);
    for _ in 0..128 {
        let r = rng.next();
        let (is_buy, px, mut qty) = ((r & 1) == 0, ((r >> 1) % 21) as usize, i64::from(1 + ((r >> 8) % 25)));
        let (book, rest, range): (&mut [i64; 21], &mut [i64; 21], Vec<usize>) =
            if is_buy { (&mut asks, &mut bids, (0..=px).collect()) } else { (&mut bids, &mut asks, (px..21).rev().collect()) };
        for lvl in range {
            if qty == 0 { break; }
            let take = qty.min(book[lvl]);
            if take > 0 { book[lvl] -= take; qty -= take; trades += 1; filled += take; notional += take * (990 + lvl as i64); }
        }
        rest[px] += qty;
    }
    format!("{trades}:{filled}:{notional}:{}", bids.iter().chain(asks.iter()).sum::<i64>())
}

pub fn fin_hmac_webhook(salt: u32) -> String {
    let key = format!("whsec_vuro_showcase_{salt:08x}");
    let mut acc = hmac_sha256(key.as_bytes(), b"genesis");
    for i in 0..16u32 {
        let payload = format!("t={}.evt={i}.salt={salt}.prev={}", 1_700_000_000 + i * 7, &hex_encode(&acc)[..16]);
        acc = hmac_sha256(key.as_bytes(), payload.as_bytes());
    }
    hex_encode(&acc)[..32].to_string()
}

pub fn fin_currency_round(salt: u32) -> String {
    let (mut rng, mut sum, mut ties, mut h) = (Rng(salt ^ 0x4006), 0i64, 0u32, BASIS);
    for i in 0..512u32 {
        let r = rng.next();
        let mag = if (i & 3) == 0 { i64::from((r % 500) * 100 + 50) } else { i64::from(r % 50_000) };
        let (q, rem) = (mag / 100, mag % 100);
        let rm = if rem > 50 { q + 1 } else if rem < 50 { q } else if (q & 1) == 1 { ties += 1; q + 1 } else { q };
        let signed = if (r & 0x8000_0000) != 0 { -rm } else { rm };
        sum += signed; h = fnv_u32(h, signed as u32);
    }
    format!("{sum}:{ties}:{h:08x}")
}

// ---- Domain 5: ecs_webgpu ----

pub fn ecs_soa_step(salt: u32) -> String {
    let mut rng = Rng(salt ^ 0x5001);
    let (mut px, mut py, mut pz, mut vx, mut vy, mut vz) = ([0.0f64; 256], [0.0f64; 256], [0.0f64; 256], [0.0f64; 256], [0.0f64; 256], [0.0f64; 256]);
    for i in 0..256 {
        px[i] = f64::from((rng.next() % 256) as i32 - 128); py[i] = f64::from((rng.next() % 256) as i32 - 128);
        pz[i] = f64::from((rng.next() % 256) as i32 - 128); vx[i] = f64::from((rng.next() % 32) as i32 - 16) * 0.5;
        vy[i] = f64::from((rng.next() % 32) as i32 - 16) * 0.5; vz[i] = f64::from((rng.next() % 32) as i32 - 16) * 0.5;
    }
    for _ in 0..4 {
        for i in 0..256 {
            px[i] += vx[i] * 0.0625; py[i] += vy[i] * 0.0625; pz[i] += vz[i] * 0.0625;
            vx[i] *= 0.9375; vy[i] *= 0.9375; vz[i] *= 0.9375;
        }
    }
    format!("{}:{}:{}", (px.iter().sum::<f64>() * 16.0).trunc() as i64, (py.iter().sum::<f64>() * 16.0).trunc() as i64, (pz.iter().sum::<f64>() * 16.0).trunc() as i64)
}

pub fn ecs_aabb_broadphase(salt: u32) -> String {
    let (mut rng, mut boxes, mut pairs, mut pxor) = (Rng(salt ^ 0x5002), [(0i32, 0i32, 0i32, 0i32, 0u32); 96], 0u32, 0u32);
    for (id, slot) in boxes.iter_mut().enumerate() {
        let (cx, cy, hx, hy) = ((rng.next() % 480) as i32, (rng.next() % 480) as i32, 8 + (rng.next() % 24) as i32, 8 + (rng.next() % 24) as i32);
        *slot = (cx - hx, cx + hx, cy - hy, cy + hy, id as u32);
    }
    boxes.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.4.cmp(&b.4)));
    for i in 0..96 {
        let (_, ax1, ay0, ay1, aid) = boxes[i];
        for b in &boxes[i + 1..] {
            if b.0 > ax1 { break; }
            if ay0 <= b.3 && b.2 <= ay1 { pairs += 1; pxor ^= (aid.min(b.4) << 8) | aid.max(b.4); }
        }
    }
    format!("{pairs}:{pxor:08x}")
}

pub fn ecs_frustum_cull(salt: u32) -> String {
    const PLANES: [[i64; 4]; 6] = [[1,0,0,120],[-1,0,0,120],[0,1,0,90],[0,-1,0,90],[0,0,1,10],[0,0,-1,240]];
    let (mut rng, mut vis, mut culled, mut vxor) = (Rng(salt ^ 0x5003), 0u32, 0u32, 0u32);
    for i in 0..256u32 {
        let (x, y, z, r) = (i64::from((rng.next() % 360) as i32 - 180), i64::from((rng.next() % 280) as i32 - 140), i64::from((rng.next() % 320) as i32 - 30), i64::from(2 + (rng.next() % 18)));
        if PLANES.iter().all(|p| p[0] * x + p[1] * y + p[2] * z + p[3] + r >= 0) { vis += 1; vxor ^= i.wrapping_mul(40_503); } else { culled += 1; }
    }
    format!("{vis}:{culled}:{vxor:08x}")
}

pub fn ecs_particle_compact(salt: u32) -> String {
    let (mut rng, mut ids, mut ttl, mut en, mut len) = (Rng(salt ^ 0x5004), [0u32; 512], [0i32; 512], [0u32; 512], 512usize);
    for i in 0..512 { ids[i] = i as u32; ttl[i] = (rng.next() % 120) as i32; en[i] = 10 + (rng.next() % 200); }
    for _ in 0..3 {
        let mut w = 0;
        for r in 0..len {
            let nt = ttl[r] - 25;
            if nt > 0 { ids[w] = ids[r]; ttl[w] = nt; en[w] = (en[r] * 3) >> 2; w += 1; }
        }
        len = w;
    }
    let (mut esum, mut h) = (0u64, BASIS);
    for i in 0..len { esum += u64::from(en[i]); h = fnv_u32(h, (ids[i] << 10) ^ en[i]); }
    format!("{len}:{esum}:{h:08x}")
}

pub fn ecs_mat4_mul(salt: u32) -> String {
    let m: [f64; 16] = [1.0, 0.25, -0.5, f64::from((salt & 7) as i32) * 0.25, -0.25, 1.0, 0.125, 1.5, 0.5, -0.125, 0.75, -2.0, 0.0, 0.0, 0.0, 1.0];
    let (mut rng, mut rx, mut ry, mut rz, mut rw) = (Rng(salt ^ 0x5005), 0.0, 0.0, 0.0, 0.0);
    for _ in 0..256 {
        let (mut x, mut y, mut z, mut w) = (f64::from((rng.next() % 64) as i32 - 32), f64::from((rng.next() % 64) as i32 - 32), f64::from((rng.next() % 64) as i32 - 32), 1.0);
        for _ in 0..2 {
            (x, y, z, w) = (m[0]*x + m[1]*y + m[2]*z + m[3]*w, m[4]*x + m[5]*y + m[6]*z + m[7]*w, m[8]*x + m[9]*y + m[10]*z + m[11]*w, m[12]*x + m[13]*y + m[14]*z + m[15]*w);
        }
        rx += x; ry += y; rz += z; rw += w;
    }
    format!("{}:{}:{}:{}", (rx * 16.0).trunc() as i64, (ry * 16.0).trunc() as i64, (rz * 16.0).trunc() as i64, (rw * 16.0).trunc() as i64)
}

#[inline] fn part1by1(mut n: u32) -> u32 { n &= 0xffff; n = (n | (n << 8)) & 0x00ff_00ff; n = (n | (n << 4)) & 0x0f0f_0f0f; n = (n | (n << 2)) & 0x3333_3333; (n | (n << 1)) & 0x5555_5555 }
#[inline] fn compact1by1(mut n: u32) -> u32 { n &= 0x5555_5555; n = (n ^ (n >> 1)) & 0x3333_3333; n = (n ^ (n >> 2)) & 0x0f0f_0f0f; n = (n ^ (n >> 4)) & 0x00ff_00ff; (n ^ (n >> 8)) & 0xffff }

pub fn ecs_morton_2d(salt: u32) -> String {
    let (mut rng, mut ok, mut xorc, mut maxc) = (Rng(salt ^ 0x5006), 0u32, 0u32, 0u32);
    for _ in 0..512 {
        let r = rng.next();
        let (x, y) = (r & 0xffff, r >> 16);
        let code = part1by1(x) | (part1by1(y) << 1);
        if compact1by1(code) == x && compact1by1(code >> 1) == y { ok += 1; }
        xorc ^= code; maxc = maxc.max(code);
    }
    format!("{ok}:{xorc:08x}:{maxc:08x}")
}

// ---- Domain 6: serverless ----

pub fn srv_rle_roundtrip(salt: u32) -> String {
    let (mut rng, mut raw, mut enc, mut dec) = (Rng(salt ^ 0x6001), Vec::with_capacity(512), Vec::with_capacity(256), Vec::with_capacity(512));
    while raw.len() < 512 {
        let r = rng.next();
        raw.resize(raw.len() + (1 + ((r >> 4) % 14) as usize).min(512 - raw.len()), (r & 15) as u8);
    }
    let mut i = 0;
    while i < raw.len() {
        let (b, mut run) = (raw[i], 1usize);
        while i + run < raw.len() && raw[i + run] == b && run < 255 { run += 1; }
        enc.push(run as u8); enc.push(b); i += run;
    }
    for pair in enc.chunks_exact(2) { dec.resize(dec.len() + usize::from(pair[0]), pair[1]); }
    format!("{}:{}:{:08x}", u8::from(dec == raw), enc.len(), fnv1a(&enc))
}

pub fn srv_url_query_sort(salt: u32) -> String {
    const KEYS: [&str; 8] = ["q", "page", "utm_source", "sort", "fbclid", "lang", "utm_medium", "tag"];
    let (mut rng, mut kept, mut stripped, mut h) = (Rng(salt ^ 0x6002), 0u32, 0u32, BASIS);
    for _ in 0..32 {
        let mut qs = String::with_capacity(96);
        for i in 0..7 {
            if i > 0 { qs.push('&'); }
            let r = rng.next();
            let _ = if (r % 13) == 0 { write!(qs, "=empty") } else { write!(qs, "{}=v{}", KEYS[(r as usize) & 7], (r >> 4) % 30) };
        }
        let mut pairs: Vec<(&str, &str)> = qs.split('&').filter(|p| !p.is_empty()).filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            if k.is_empty() || k.starts_with("utm_") || k == "fbclid" { stripped += 1; None } else { kept += 1; Some((k, v)) }
        }).collect();
        pairs.sort_unstable();
        let canon = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
        h = fnv1a_bytes(h, canon.as_bytes());
    }
    format!("{kept}:{stripped}:{h:08x}")
}

fn parse_ipv4(s: &str) -> u32 { s.split('.').fold(0u32, |a, p| (a << 8) | p.parse::<u32>().unwrap_or(0)) }

pub fn srv_cidr_allowlist(salt: u32) -> String {
    static RULES: OnceLock<Vec<(u32, u32)>> = OnceLock::new();
    let rules = RULES.get_or_init(|| {
        ["10.0.0.0/8", "172.16.0.0/12", "192.168.1.0/24", "100.64.0.0/10", "198.51.100.0/24", "203.0.113.42/32", "192.0.2.0/24", "127.0.0.0/8"]
            .iter().map(|r| { let (ip, p) = r.split_once('/').unwrap(); let b: u32 = p.parse().unwrap(); let m = if b == 0 { 0 } else { !0u32 << (32 - b) }; (parse_ipv4(ip) & m, m) }).collect()
    });
    const FIRST: [u32; 8] = [10, 172, 192, 100, 198, 203, 8, 127];
    let (mut rng, mut ok, mut deny, mut mxor, mut buf) = (Rng(salt ^ 0x6003), 0u32, 0u32, 0u32, String::with_capacity(16));
    for _ in 0..256 {
        let r = rng.next();
        let a = FIRST[(r as usize) & 7];
        let b = if (r & 8) == 0 { [16, 168, 64, 51, 0, 2][(r as usize >> 4) % 6] } else { (r >> 8) & 255 };
        let c = if (r & 16) == 0 { [1, 100, 113, 0][(r as usize >> 12) & 3] } else { (r >> 16) & 255 };
        let d = if (r & 31) == 5 { 42 } else { (r >> 24) & 255 };
        buf.clear();
        let _ = write!(buf, "{a}.{b}.{c}.{d}");
        let ip = parse_ipv4(&buf);
        if rules.iter().any(|&(net, m)| (ip & m) == net) { ok += 1; mxor ^= ip; } else { deny += 1; }
    }
    format!("{ok}:{deny}:{mxor:08x}")
}

pub fn srv_re2_log_extract(salt: u32) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::compile("(ERROR|WARN) req=[a-z0-9]{6} ms=[0-9]{1,4} ok").expect("re"));
    let (mut rng, mut hits, mut span_sum, mut h, mut line) = (Rng(salt ^ 0x6004), 0u32, 0usize, BASIS, String::with_capacity(64));
    for i in 0..48u32 {
        let r = rng.next();
        let lvl = ["INFO", "WARN", "ERROR", "DEBUG"][(r as usize) & 3];
        let ms = if (r % 9) == 0 { 12_345 } else { (r >> 8) % 2400 };
        line.clear();
        let _ = write!(line, "ts={i:02} {lvl} req=r{:05x} ms={ms} ok", (r >> 12) & 0xfffff);
        if let Some(m) = re.find(&line) { hits += 1; span_sum += m.end - m.start; h = fnv1a_bytes(h, m.as_str(&line).as_bytes()); }
    }
    format!("{hits}:{span_sum}:{h:08x}")
}

pub fn srv_chacha20_seal(salt: u32) -> String {
    let key: [u8; 32] = std::array::from_fn(|i| ((salt.wrapping_add(i as u32 * 17)) & 0xff) as u8);
    let mut last_tag = [0u8; 16];
    for i in 0..16u32 {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&salt.to_le_bytes());
        nonce[8..12].copy_from_slice(&i.to_le_bytes());
        let (aad, pt) = (format!("aad:{salt}:{i}"), format!("packet:{i}:prev:{}", hex_encode(&last_tag)));
        let (ct, tag) = aead_seal(&key, &nonce, aad.as_bytes(), pt.as_bytes()).expect("seal");
        assert_eq!(aead_open(&key, &nonce, aad.as_bytes(), &ct, &tag).expect("open"), pt.as_bytes());
        last_tag = tag;
    }
    hex_encode(&last_tag)
}

pub fn srv_sha256_merkle(salt: u32) -> String {
    let mut lvl: Vec<[u8; 32]> = (0..32u32).map(|i| { let mut b = vec![0x00]; b.extend_from_slice(format!("leaf:{salt}:{i}").as_bytes()); sha256(&b) }).collect();
    while lvl.len() > 1 {
        lvl = lvl.chunks_exact(2).map(|p| { let mut n = [0u8; 65]; n[0] = 0x01; n[1..33].copy_from_slice(&p[0]); n[33..65].copy_from_slice(&p[1]); sha256(&n) }).collect();
    }
    hex_encode(&lvl[0])[..32].to_string()
}
