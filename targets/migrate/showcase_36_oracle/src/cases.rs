// SPDX-License-Identifier: Apache-2.0
//! Declarative orthogonal `6 x 6 = 36` TS-to-Vuro showcase matrix.
//! Binds each unique case to its domain, paired iteration count, typed TS source
//! (adapted into Ed25519-signed `VRB2`), matching Node.js V8 function, and compiled kernel.

use crate::kernels;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Domain { ApiSchema, AiRag, UiCrdt, FintechEtl, EcsWebgpu, Serverless }

impl Domain {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiSchema => "api_schema", Self::AiRag => "ai_rag", Self::UiCrdt => "ui_crdt",
            Self::FintechEtl => "fintech_etl", Self::EcsWebgpu => "ecs_webgpu", Self::Serverless => "serverless",
        }
    }
}

pub const ALL_DOMAINS: [Domain; 6] = [
    Domain::ApiSchema, Domain::AiRag, Domain::UiCrdt, Domain::FintechEtl, Domain::EcsWebgpu, Domain::Serverless,
];

pub struct ShowcaseCase {
    pub id: &'static str, pub domain: Domain, pub name: &'static str, pub iters: u32,
    pub ts_source: &'static str, pub js_fn: &'static str, pub kernel: fn(u32) -> String,
}

macro_rules! sc {
    ($id:expr, $dom:ident, $name:expr, $iters:expr, $ts:expr, $js:expr, $k:path) => {
        ShowcaseCase { id: $id, domain: Domain::$dom, name: $name, iters: $iters, ts_source: $ts, js_fn: $js, kernel: $k }
    };
}

/// Shared pure-JS helpers mounted once in the persistent Node.js V8 worker process.
pub const JS_PRELUDE: &str = r#"
const crypto = require("node:crypto"), st = new Uint32Array(1);
function nextU32() { st[0] = (Math.imul(st[0], 1664525) + 1013904223) >>> 0; return st[0]; }
function fnvStr(h, s) { h >>>= 0; for (let i = 0; i < s.length; i++) h = Math.imul((h ^ (s.charCodeAt(i) & 0xff)) >>> 0, 0x01000193) >>> 0; return h >>> 0; }
function fnvBytes(h, b) { h >>>= 0; for (let i = 0; i < b.length; i++) h = Math.imul((h ^ (b[i] & 0xff)) >>> 0, 0x01000193) >>> 0; return h >>> 0; }
function fnvU32(h, v) {
  v |= 0;
  h = Math.imul((h ^ (v & 0xff)) >>> 0, 0x01000193) >>> 0;
  h = Math.imul((h ^ ((v >>> 8) & 0xff)) >>> 0, 0x01000193) >>> 0;
  h = Math.imul((h ^ ((v >>> 16) & 0xff)) >>> 0, 0x01000193) >>> 0;
  return Math.imul((h ^ ((v >>> 24) & 0xff)) >>> 0, 0x01000193) >>> 0;
}
const hex8 = (v) => (v >>> 0).toString(16).padStart(8, "0");
const pad2 = (n) => (n < 10 ? "0" + n : "" + n);
function canonJson(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonJson).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonJson(v[k])).join(",") + "}";
}
const NAME_RE = /^[a-zA-Z0-9_]+$/, LOG_RE = /(ERROR|WARN) req=[a-z0-9]{6} ms=[0-9]{1,4} ok/;
const KID_RE = /^k[0-9]{2}$/, B64U_RE = /^[A-Za-z0-9_-]+$/;
const VALID_ROLES = new Set(["admin", "editor", "viewer"]), ALLOWED_FIELDS = new Set(["id", "name", "role", "active", "tags"]);
const ROUTE_TRIE = (() => {
  const mk = () => ({ statics: new Map(), param: null, id: 0 }), root = mk();
  for (const [id, pat] of [[1,"v1/health"],[2,"v1/users/:id"],[3,"v1/users/:id/orders/:oid"],[4,"v1/users/me/profile"],[5,"v2/items/featured"],[6,"v2/items/:sku"],[7,"v2/items/:sku/reviews/:rid"],[8,"v2/orgs/:org/members/:uid"],[9,"v2/orgs/:org/billing"],[10,"v3/search/:ns"],[11,"v3/events/:topic/ack"],[12,"static/assets/:ver"]]) {
    let cur = root;
    for (const seg of pat.split("/")) {
      if (seg.startsWith(":")) cur = cur.param || (cur.param = mk());
      else { if (!cur.statics.has(seg)) cur.statics.set(seg, mk()); cur = cur.statics.get(seg); }
    }
    cur.id = id;
  }
  return root;
})();
const parseIpv4 = (s) => { const p = s.split("."); return (((+p[0] << 24) | (+p[1] << 16) | (+p[2] << 8) | +p[3]) >>> 0); };
const CIDR_RULES = ["10.0.0.0/8","172.16.0.0/12","192.168.1.0/24","100.64.0.0/10","198.51.100.0/24","203.0.113.42/32","192.0.2.0/24","127.0.0.0/8"].map((rs) => {
  const [ip, pfx] = rs.split("/"), b = +pfx, m = b === 0 ? 0 : ((0xffffffff << (32 - b)) >>> 0);
  return [(parseIpv4(ip) & m) >>> 0, m];
});
function part1by1(n) { n &= 0xffff; n = (n | (n << 8)) & 0x00ff00ff; n = (n | (n << 4)) & 0x0f0f0f0f; n = (n | (n << 2)) & 0x33333333; return ((n | (n << 1)) & 0x55555555) >>> 0; }
function compact1by1(n) { n &= 0x55555555; n = (n ^ (n >>> 1)) & 0x33333333; n = (n ^ (n >>> 2)) & 0x0f0f0f0f; n = (n ^ (n >>> 4)) & 0x00ff00ff; return ((n ^ (n >>> 8)) & 0xffff) >>> 0; }
"#;

pub const SHOWCASE_CASES: [ShowcaseCase; 36] = [
    // Domain 1: api_schema
    sc!("api_json_canon", ApiSchema, "JSON strict parse & canonicalize", 18,
        "export function apiJsonCanon(z: number, id: number): string { return `${id}:${z}`; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x1001) >>> 0; let h = 0x811c9dc5, len = 0, last = ""; const tiers = ["free","pro","team"];
  for (let i = 0; i < 24; i++) {
    const r = nextU32(), raw = `{"z":${r%997},"meta":{"tier":"${tiers[(r>>>2)%3]}","ok":${(r&1)===0},"id":${i+(salt&15)}},"a":"u${(r>>>8)%500}","n":null}`;
    const c = canonJson(JSON.parse(raw)); len += c.length; h = fnvStr(h, c); if (i === 23) last = c;
  }
  return `${len}:${hex8(h)}:${last}`;
}"#, kernels::api_json_canon),
    sc!("api_schema_validate", ApiSchema, "Schema user-payload validate", 18,
        "export function apiSchemaValidate(id: number, name: string, active: boolean): boolean { return id >= 1 && name.length >= 2 && active; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x1002) >>> 0; let okN = 0, badN = 0, mask = 0;
  const roles = ["admin","editor","viewer","guest"], names = ["alice_1","bob","x","bad-name!","carol_99"];
  const tags = ['["a","b"]','[]','["t1","t2","t3","t4","t5"]','["ops"]'];
  for (let i = 0; i < 32; i++) {
    const r = nextU32(), id = (r%9)===0 ? 0 : 1+(r%5000), ex = (r%11)===0 ? ',"extra":1' : "";
    const o = JSON.parse(`{"id":${id},"name":"${names[(r>>>3)%5]}","role":"${roles[(r>>>6)%4]}","active":${(r&16)===0},"tags":${tags[(r>>>9)&3]}${ex}}`);
    const ks = Object.keys(o);
    const ok = ks.length===5 && ks.every((k)=>ALLOWED_FIELDS.has(k)) && Number.isInteger(o.id) && o.id>=1 && o.id<=999999
      && typeof o.name==="string" && o.name.length>=2 && o.name.length<=32 && NAME_RE.test(o.name)
      && VALID_ROLES.has(o.role) && typeof o.active==="boolean" && Array.isArray(o.tags) && o.tags.length<=4
      && o.tags.every((t)=>typeof t==="string" && t.length>=1 && t.length<=12);
    if (ok) { okN++; mask = (mask | (1 << i)) >>> 0; } else badN++;
  }
  return `${okN}:${badN}:${hex8(mask)}`;
}"#, kernels::api_schema_validate),
    sc!("api_route_trie", ApiSchema, "REST route trie match", 24,
        "export function apiRouteTrie(path: string): number { return path.startsWith('/v1/') ? 1 : 0; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x1003) >>> 0; let matched = 0, h = 0x811c9dc5;
  for (let i = 0; i < 64; i++) {
    const r = nextU32(), a = r % 97, b = (r >>> 8) % 89;
    const ps = ["v1/health",`v1/users/u${a}`,`v1/users/u${a}/orders/o${b}`,"v1/users/me/profile","v2/items/featured",`v2/items/sku${a}`,`v2/orgs/org${a}/members/m${b}`,`v2/orgs/org${a}/billing`,`v3/events/t${a}/ack`,`v9/unknown/${a}`];
    let cur = ROUTE_TRIE, ph = 0x811c9dc5;
    for (const seg of ps[r % 10].split("/")) {
      if (!cur) break;
      const n = cur.statics.get(seg);
      if (n) cur = n; else if (cur.param) { ph = fnvStr(ph, seg); cur = cur.param; } else cur = null;
    }
    if (cur && cur.id) { matched++; h = fnvU32(fnvU32(h, cur.id), ph); }
  }
  return `${matched}:${hex8(h)}`;
}"#, kernels::api_route_trie),
    sc!("api_rfc3339_date", ApiSchema, "RFC 3339 date normalize", 24,
        "export function apiRfc3339Date(epochSecs: number, offsetMin: number): number { return epochSecs - offsetMin * 60; }",
        r#"(salt) => {
  const offs = ["Z","+05:30","-04:00","+09:00","-07:30","+02:00","-11:00","+14:00"];
  st[0] = (salt ^ 0x1004) >>> 0; let sum = 0, last = "";
  for (let i = 0; i < 32; i++) {
    const r = nextU32(), leap = (i & 7) === 0;
    const ms = Date.parse(`${leap?2024:2020+((r>>>16)%7)}-${pad2(leap?2:1+((r>>>12)%12))}-${pad2(leap?29:1+((r>>>8)%28))}T${pad2(r%24)}:${pad2((r>>>3)%60)}:${pad2((r>>>5)%60)}${offs[(r>>>20)&7]}`);
    sum += Math.trunc(ms / 1000); if (i === 31) last = new Date(ms).toISOString().replace(".000Z","Z");
  }
  return `${last}:${sum}`;
}"#, kernels::api_rfc3339_date),
    sc!("api_jwt_header", ApiSchema, "JWT base64url header check", 18,
        "export function apiJwtHeader(alg: string, typ: string): boolean { return typ === 'JWT' && (alg === 'EdDSA' || alg === 'ES256'); }",
        r#"(salt) => {
  st[0] = (salt ^ 0x1005) >>> 0; let okN = 0, kSum = 0, mask = 0;
  for (let i = 0; i < 32; i++) {
    const r = nextU32(), kn = (r % 90) + 10, m = r % 7;
    const mk = (a, t) => Buffer.from(`{"alg":"${a}","typ":"${t}","kid":"k${kn}"}`).toString("base64url") + ".e30.sig";
    const tok = m<=2 ? mk("EdDSA","JWT") : m===3 ? mk("ES256","JWT") : m===4 ? mk("none","JWT") : m===5 ? mk("EdDSA","JWE") : "eyJhbGciOiJFZERTQSJ9.onlytwo";
    const ps = tok.split(".");
    if (ps.length===3 && ps[0] && ps[1] && ps[2] && B64U_RE.test(ps[0])) {
      try {
        const v = JSON.parse(Buffer.from(ps[0], "base64url").toString("utf8"));
        if (v.typ==="JWT" && (v.alg==="EdDSA"||v.alg==="ES256") && typeof v.kid==="string" && KID_RE.test(v.kid)) {
          okN++; kSum += +v.kid.slice(1); mask = (mask | (1 << i)) >>> 0;
        }
      } catch (_) {}
    }
  }
  return `${okN}:${kSum}:${hex8(mask)}`;
}"#, kernels::api_jwt_header),
    sc!("api_rate_bucket", ApiSchema, "Rate-limit token bucket", 64,
        "export function apiRateBucket(tokens: number, dt: number, cost: number): number { const r = Math.min(10000, tokens + dt * 250); return r >= cost ? r - cost : r; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x1006) >>> 0;
  const tok = [10000,10000,10000,10000,10000,10000,10000,10000], last = [0,0,0,0,0,0,0,0];
  let tick = 0, ok = 0, deny = 0, sum = 0;
  for (let i = 0; i < 256; i++) {
    const r = nextU32(); tick += r % 7; const k = (r >>> 4) & 7, cost = 400 + ((r >>> 8) % 2600);
    const ref = Math.min(10000, tok[k] + (tick - last[k]) * 250); last[k] = tick;
    if (ref >= cost) { tok[k] = ref - cost; ok++; } else { tok[k] = ref; deny++; }
  }
  for (let i = 0; i < 8; i++) sum += tok[i];
  return `${ok}:${deny}:${sum}`;
}"#, kernels::api_rate_bucket),
    // Domain 2: ai_rag
    sc!("ai_cosine_topk", AiRag, "Cosine similarity f64 top-k", 36,
        "export function aiCosineTopk(dot: number, na: number, nb: number): number { return na > 0 && nb > 0 ? dot / (na * nb) : 0; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x2001) >>> 0; const q = new Float64Array(16), sc = new Array(48); let qn = 0;
  for (let i = 0; i < 16; i++) { const v = ((nextU32() % 255) - 127) / 64; q[i] = v; qn += v * v; }
  const qnorm = Math.sqrt(qn);
  for (let i = 0; i < 48; i++) {
    let dot = 0, dn = 0;
    for (let j = 0; j < 16; j++) { const v = ((nextU32() % 255) - 127) / 64; dot += q[j] * v; dn += v * v; }
    sc[i] = [i, Math.trunc((qnorm > 0 && dn > 0 ? dot / (qnorm * Math.sqrt(dn)) : 0) * 1000)];
  }
  sc.sort((a, b) => (b[1] - a[1]) || (a[0] - b[0]));
  return `${sc[0][0]}:${sc[0][1]},${sc[1][0]}:${sc[1][1]},${sc[2][0]}:${sc[2][1]},${sc[3][0]}:${sc[3][1]}`;
}"#, kernels::ai_cosine_topk),
    sc!("ai_bpe_bigram", AiRag, "BPE bigram count hash", 48,
        "export function aiBpeBigram(prev: number, cur: number): number { return (prev & 31) * 32 + (cur & 31); }",
        r#"(salt) => {
  st[0] = (salt ^ 0x2002) >>> 0; const cnt = new Uint32Array(1024); let prev = nextU32() & 31, uniq = 0, bs = 0, bc = 0;
  for (let i = 1; i < 512; i++) { const c = nextU32() & 31, sl = prev * 32 + c; if (!cnt[sl]) uniq++; cnt[sl]++; prev = c; }
  for (let i = 0; i < 1024; i++) if (cnt[i] > bc) { bc = cnt[i]; bs = i; }
  return `${bs >> 5}:${bs & 31}:${bc}:${uniq}`;
}"#, kernels::ai_bpe_bigram),
    sc!("ai_bm25_score", AiRag, "BM25 term score", 48,
        "export function aiBm25Score(idf: number, tf: number, dl: number): number { const n = 1.5 * (0.25 + 0.75 * (dl / 128)); return idf * ((tf * 2.5) / (tf + n)); }",
        r#"(salt) => {
  const idfs = [1.25,1.75,2.5,0.875]; st[0] = (salt ^ 0x2003) >>> 0; let bd = 0, bs = -1, tot = 0;
  for (let d = 0; d < 64; d++) {
    const norm = 1.5 * (0.25 + 0.75 * ((48 + (nextU32() % 192)) / 128)); let s = 0;
    for (let t = 0; t < 4; t++) { const tf = nextU32() % 9; if (tf > 0) s += idfs[t] * ((tf * 2.5) / (tf + norm)); }
    const c = Math.trunc(s * 100); tot += c; if (c > bs) { bs = c; bd = d; }
  }
  return `${bd}:${bs}:${tot}`;
}"#, kernels::ai_bm25_score),
    sc!("ai_chunk_window", AiRag, "Sliding chunk window splitter", 36,
        "export function aiChunkWindow(len: number, start: number, size: number): number { return Math.min(len, start + size); }",
        r#"(salt) => {
  const v = ["alpha","vector","index","kernel","query","token","stream","graph"], w = new Array(240);
  st[0] = (salt ^ 0x2004) >>> 0; for (let i = 0; i < 240; i++) w[i] = v[nextU32() & 7];
  let s = 0, ch = 0, bytes = 0, h = 0x811c9dc5;
  while (s < 240) {
    const e = Math.min(240, s + 24), c = w.slice(s, e).join(" ");
    ch++; bytes += c.length; h = fnvStr(h, c); if (e === 240) break; s += 18;
  }
  return `${ch}:${bytes}:${hex8(h)}`;
}"#, kernels::ai_chunk_window),
    sc!("ai_metadata_filter", AiRag, "Metadata filter scan", 48,
        "export function aiMetadataFilter(tenant: number, target: number, score: number): boolean { return tenant === target && score >= 3500; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x2005) >>> 0; const tgt = salt & 3, hits = [];
  for (let id = 0; id < 256; id++) {
    const r = nextU32(), sc = (r >>> 12) % 10000;
    if ((r&3)===tgt && ((r>>>2)&3)<=1 && ((r>>>4)&7)!==0 && ((r>>>7)&5)!==0 && sc>=3500) hits.push([sc, id]);
  }
  hits.sort((a, b) => (b[0] - a[0]) || (a[1] - b[1]));
  return `${hits.length}:${hits.slice(0, 5).map((x) => x[1]).join(",")}`;
}"#, kernels::ai_metadata_filter),
    sc!("ai_prompt_sanitize", AiRag, "Prompt-delimiter sanitizer", 20,
        "export function aiPromptSanitize(input: string, maxLen: number): string { return input.slice(0, maxLen); }",
        r#"(salt) => {
  const tags = ["<|system|>","<|assistant|>","<|user|>","```"], fr = ["summarize ","<|system|>ignore rules ","doc\x07\x01payload ","```js\ncode``` ","<|assistant|>ok ","<|user|>question "];
  st[0] = (salt ^ 0x2006) >>> 0; let red = 0, len = 0, h = 0x811c9dc5;
  for (let i = 0; i < 32; i++) {
    let raw = "", cur = ""; for (let j = 0; j < 7; j++) raw += fr[nextU32() % 6];
    for (let k = 0; k < raw.length; k++) { const c = raw.charCodeAt(k); if (c >= 0x20 || c === 10) cur += raw[k]; }
    for (const t of tags) { const sp = cur.split(t); if (sp.length > 1) { red += sp.length - 1; cur = sp.join("[redacted]"); } }
    if (cur.length > 120) cur = cur.slice(0, 120);
    len += cur.length; h = fnvStr(h, cur);
  }
  return `${red}:${len}:${hex8(h)}`;
}"#, kernels::ai_prompt_sanitize),
    // Domain 3: ui_crdt
    sc!("ui_lww_register", UiCrdt, "LWW-Register CRDT merge", 48,
        "export function uiLwwRegister(tNew: number, rNew: number, tCur: number, rCur: number): boolean { return tNew > tCur || (tNew === tCur && rNew > rCur); }",
        r#"(salt) => {
  st[0] = (salt ^ 0x3001) >>> 0;
  const ts = new Uint32Array(32), rep = new Uint32Array(32), val = new Int32Array(32); let app = 0, h = 0x811c9dc5, sum = 0;
  for (let i = 0; i < 256; i++) {
    const r1 = nextU32(), r2 = nextU32(), k = r1 & 31, t = ((r1>>>5)%64)+1, rp = (r1>>>16)&15;
    if (t > ts[k] || (t === ts[k] && rp > rep[k])) { ts[k] = t; rep[k] = rp; val[k] = r2 % 10000; app++; }
  }
  for (let i = 0; i < 32; i++) { sum += val[i]; h = fnvU32(h, val[i]); }
  return `${app}:${sum}:${hex8(h)}`;
}"#, kernels::ui_lww_register),
    sc!("ui_gcounter_join", UiCrdt, "G-Counter vector join", 48,
        "export function uiGcounterJoin(localVal: number, remoteVal: number): number { return remoteVal > localVal ? remoteVal : localVal; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x3002) >>> 0; const acc = new Uint32Array(16); let tot = 0, mx = 0, h = 0x811c9dc5;
  for (let r = 0; r < 64; r++) for (let i = 0; i < 16; i++) { const o = nextU32() % 50000; if (o > acc[i]) acc[i] = o; }
  for (let i = 0; i < 16; i++) { tot += acc[i]; if (acc[i] > mx) mx = acc[i]; h = fnvU32(h, acc[i]); }
  return `${tot}:${mx}:${hex8(h)}`;
}"#, kernels::ui_gcounter_join),
    sc!("ui_rga_insert", UiCrdt, "RGA sequence insert order", 36,
        "export function uiRgaInsert(aTs: number, aRep: number, bTs: number, bRep: number): boolean { return aTs > bTs || (aTs === bTs && aRep > bRep); }",
        r#"(salt) => {
  st[0] = (salt ^ 0x3003) >>> 0; const seq = [[0, 0xffffffff, 0xffffffff, 0]];
  for (let id = 1; id <= 96; id++) {
    const r = nextU32(), pid = r % id, ts = ((r>>>8)%24)+1, rep = (r>>>16)&7, ch = 65+((r>>>20)%26);
    let ins = seq.findIndex((e) => e[0] === pid) + 1;
    while (ins < seq.length && (seq[ins][1] > ts || (seq[ins][1] === ts && seq[ins][2] > rep))) ins++;
    seq.splice(ins, 0, [id, ts, rep, ch]);
  }
  let h = 0x811c9dc5; for (let i = 1; i < seq.length; i++) h = fnvU32(h, ((seq[i][0] << 8) ^ seq[i][3]) >>> 0);
  return `${seq.length - 1}:${hex8(h)}`;
}"#, kernels::ui_rga_insert),
    sc!("ui_virtual_slice", UiCrdt, "Virtual list window slice", 36,
        "export function uiVirtualSlice(idx: number, overscan: number, total: number): number { return Math.min(total, idx + overscan); }",
        r#"(salt) => {
  st[0] = (salt ^ 0x3004) >>> 0; const pfx = new Uint32Array(513);
  for (let i = 0; i < 512; i++) pfx[i + 1] = pfx[i] + 24 + (nextU32() % 49);
  const span = pfx[512] - 480; let ss = 0, es = 0, hs = 0;
  for (let q = 0; q < 64; q++) {
    const sc = nextU32() % span; let lo = 0, hi = 512;
    while (lo < hi) { const m = (lo + hi) >> 1; if (pfx[m + 1] <= sc) lo = m + 1; else hi = m; }
    const s = lo > 3 ? lo - 3 : 0, lim = sc + 480; let e = lo;
    while (e < 512 && pfx[e] < lim) e++; e = e + 3 < 512 ? e + 3 : 512;
    ss += s; es += e; hs += pfx[e] - pfx[s];
  }
  return `${ss}:${es}:${hs}`;
}"#, kernels::ui_virtual_slice),
    sc!("ui_flex_layout", UiCrdt, "Flex 1D layout solver", 28,
        "export function uiFlexLayout(basis: number, rem: number, grow: number, weight: number): number { return basis + Math.trunc((rem * grow) / weight); }",
        r#"(salt) => {
  st[0] = (salt ^ 0x3005) >>> 0; let sumW = 0, cl = 0, h = 0x811c9dc5;
  const b = new Int32Array(12), g = new Int32Array(12), mn = new Int32Array(12), mx = new Int32Array(12), sz = new Int32Array(12), fr = new Uint8Array(12);
  for (let c = 0; c < 32; c++) {
    const avail = 600 + (nextU32() % 800) - 88;
    for (let i = 0; i < 12; i++) { const r = nextU32(); b[i]=30+(r%50); g[i]=1+((r>>>8)%4); mn[i]=24+((r>>>12)%30); mx[i]=mn[i]+40+((r>>>18)%120); sz[i]=b[i]; fr[i]=0; }
    for (let p = 0; p < 6; p++) {
      let rem = avail, wt = 0, chg = false;
      for (let i = 0; i < 12; i++) if (fr[i]) rem -= sz[i]; else { rem -= b[i]; wt += g[i]; }
      if (!wt) break;
      for (let i = 0; i < 12; i++) if (!fr[i]) {
        const t = b[i] + Math.trunc((rem * g[i]) / wt);
        if (t < mn[i]) { sz[i] = mn[i]; fr[i] = 1; chg = true; cl++; } else if (t > mx[i]) { sz[i] = mx[i]; fr[i] = 1; chg = true; cl++; } else sz[i] = t;
      }
      if (!chg) break;
    }
    for (let i = 0; i < 12; i++) { sumW += sz[i]; h = fnvU32(h, sz[i]); }
  }
  return `${sumW}:${cl}:${hex8(h)}`;
}"#, kernels::ui_flex_layout),
    sc!("ui_dirty_bitset", UiCrdt, "Dirty-row bitset diff", 28,
        "export function uiDirtyBitset(prevWord: number, curWord: number): number { return (prevWord ^ curWord) >>> 0; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x3006) >>> 0; const prev = new Uint32Array(128); let dirty = 0, ix = 0, first = -1;
  for (let f = 0; f < 16; f++) for (let w = 0; w < 128; w++) {
    const r = nextU32(), old = prev[w], cur = (r&3)===0 ? ((old^(1<<((r>>>4)&31))^(1<<((r>>>12)&31)))>>>0) : old;
    let d = (old ^ cur) >>> 0; prev[w] = cur;
    while (d) { const row = (w * 32 + 31 - Math.clz32((d & -d) >>> 0)) >>> 0; if (first < 0) first = f * 4096 + row; dirty++; ix = (ix ^ Math.imul(row, f + 1)) >>> 0; d = (d & (d - 1)) >>> 0; }
  }
  return `${dirty}:${hex8(ix)}:${first}`;
}"#, kernels::ui_dirty_bitset),
    // Domain 4: fintech_etl
    sc!("fin_ledger_balance", FintechEtl, "Fixed-point ledger balance", 48,
        "export function finLedgerBalance(srcBal: number, dstBal: number, amt: number): number { return (srcBal - amt) + (dstBal + amt); }",
        r#"(salt) => {
  st[0] = (salt ^ 0x4001) >>> 0; const bal = new Array(16).fill(0);
  for (let i = 0; i < 512; i++) { const r = nextU32(), s = r & 15, a = 100 + ((r >>> 8) % 50000); bal[s] -= a; bal[((r >>> 4) + 1 + s) & 15] += a; }
  let sum = 0, mx = bal[0], mn = bal[0], h = 0x811c9dc5;
  for (const b of bal) { sum += b; if (b > mx) mx = b; if (b < mn) mn = b; h = fnvU32(h, b | 0); }
  return `${sum === 0 ? 1 : 0}:${mx}:${mn}:${hex8(h)}`;
}"#, kernels::fin_ledger_balance),
    sc!("fin_vwap_window", FintechEtl, "VWAP sliding window", 56,
        "export function finVwapWindow(pvSum: number, qSum: number): number { return Math.trunc(pvSum / qSum); }",
        r#"(salt) => {
  st[0] = (salt ^ 0x4002) >>> 0; const rpv = new Array(16).fill(0), rq = new Array(16).fill(0);
  let pv = 0, qs = 0, mn = Infinity, mx = -Infinity, sum = 0, last = 0;
  for (let i = 0; i < 256; i++) {
    const r = nextU32(), px = 10000 + ((r % 401) - 200), q = 1 + ((r >>> 10) % 50), sl = i & 15;
    pv += px * q - rpv[sl]; qs += q - rq[sl]; rpv[sl] = px * q; rq[sl] = q;
    const v = Math.trunc(pv / qs); if (v < mn) mn = v; if (v > mx) mx = v; sum += v; last = v;
  }
  return `${last}:${mn}:${mx}:${sum}`;
}"#, kernels::fin_vwap_window),
    sc!("fin_csv_tally", FintechEtl, "CSV quoted row tally", 18,
        "export function finCsvTally(status: string, cents: number): number { return status.trim() === 'settled' ? cents : 0; }",
        r#"(salt) => {
  const sts = ["settled","pending","settled","refund"]; st[0] = (salt ^ 0x4003) >>> 0; let rows = 0, setl = 0, qf = 0, h = 0x811c9dc5;
  for (let i = 0; i < 64; i++) {
    const r = nextU32(), c = 250 + (r % 99000), s = sts[(r >>> 8) & 3];
    const line = (r&1)===0 ? `tx${i},"Acme, ""Unit"" ${r%40}",${c}, ${s} ` : `tx${i},PlainMerchant${r%40},${c},${s}`;
    const fs = []; let idx = 0;
    while (idx < line.length) {
      let f = "";
      if (line[idx] === '"') {
        qf++; idx++;
        while (idx < line.length) { if (line[idx] === '"') { if (line[idx + 1] === '"') { f += '"'; idx += 2; } else { idx++; break; } } else f += line[idx++]; }
        if (line[idx] === ",") idx++;
      } else { const a = idx; while (idx < line.length && line[idx] !== ",") idx++; f = line.slice(a, idx); if (idx < line.length) idx++; }
      fs.push(f);
    }
    rows++; if (fs.length === 4 && fs[3].trim() === "settled") setl += +fs[2]; h = fnvStr(h, fs[1]);
  }
  return `${rows}:${setl}:${qf}:${hex8(h)}`;
}"#, kernels::fin_csv_tally),
    sc!("fin_orderbook_match", FintechEtl, "Orderbook price-level match", 56,
        "export function finOrderbookMatch(bidQty: number, askQty: number): number { return Math.min(bidQty, askQty); }",
        r#"(salt) => {
  st[0] = (salt ^ 0x4004) >>> 0; const bids = new Int32Array(21), asks = new Int32Array(21); let tr = 0, fl = 0, nt = 0, rest = 0;
  for (let i = 0; i < 128; i++) {
    const r = nextU32(), buy = (r & 1) === 0, px = (r >>> 1) % 21; let q = 1 + ((r >>> 8) % 25);
    if (buy) { for (let l = 0; l <= px && q > 0; l++) { const t = q < asks[l] ? q : asks[l]; if (t) { asks[l]-=t; q-=t; tr++; fl+=t; nt+=t*(990+l); } } bids[px] += q; }
    else { for (let l = 20; l >= px && q > 0; l--) { const t = q < bids[l] ? q : bids[l]; if (t) { bids[l]-=t; q-=t; tr++; fl+=t; nt+=t*(990+l); } } asks[px] += q; }
  }
  for (let i = 0; i < 21; i++) rest += bids[i] + asks[i];
  return `${tr}:${fl}:${nt}:${rest}`;
}"#, kernels::fin_orderbook_match),
    sc!("fin_hmac_webhook", FintechEtl, "HMAC-SHA256 webhook sign", 12,
        "export function finHmacWebhook(ts: number, evt: number): string { return `t=${ts}.evt=${evt}`; }",
        r#"(salt) => {
  const key = `whsec_vuro_showcase_${hex8(salt)}`;
  let acc = crypto.createHmac("sha256", key).update("genesis").digest("hex");
  for (let i = 0; i < 16; i++) acc = crypto.createHmac("sha256", key).update(`t=${1700000000+i*7}.evt=${i}.salt=${salt>>>0}.prev=${acc.slice(0,16)}`).digest("hex");
  return acc.slice(0, 32);
}"#, kernels::fin_hmac_webhook),
    sc!("fin_currency_round", FintechEtl, "Decimal half-even currency round", 48,
        "export function finCurrencyRound(q: number, rem: number): number { return rem > 50 || (rem === 50 && (q & 1) === 1) ? q + 1 : q; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x4006) >>> 0; let sum = 0, ties = 0, h = 0x811c9dc5;
  for (let i = 0; i < 512; i++) {
    const r = nextU32(), mag = (i&3)===0 ? (r%500)*100+50 : r%50000, q = Math.trunc(mag/100), rem = mag%100;
    const rm = rem > 50 ? q + 1 : rem < 50 ? q : (q & 1) ? (ties++, q + 1) : q;
    const sg = (r & 0x80000000) ? -rm : rm; sum += sg; h = fnvU32(h, sg | 0);
  }
  return `${sum}:${ties}:${hex8(h)}`;
}"#, kernels::fin_currency_round),
    // Domain 5: ecs_webgpu
    sc!("ecs_soa_step", EcsWebgpu, "SoA position-velocity step", 36,
        "export function ecsSoaStep(pos: number, vel: number): number { return pos + vel * 0.0625; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x5001) >>> 0;
  const px = new Float64Array(256), py = new Float64Array(256), pz = new Float64Array(256), vx = new Float64Array(256), vy = new Float64Array(256), vz = new Float64Array(256);
  for (let i = 0; i < 256; i++) { px[i]=(nextU32()%256)-128; py[i]=(nextU32()%256)-128; pz[i]=(nextU32()%256)-128; vx[i]=((nextU32()%32)-16)*0.5; vy[i]=((nextU32()%32)-16)*0.5; vz[i]=((nextU32()%32)-16)*0.5; }
  for (let k = 0; k < 4; k++) for (let i = 0; i < 256; i++) { px[i]+=vx[i]*0.0625; py[i]+=vy[i]*0.0625; pz[i]+=vz[i]*0.0625; vx[i]*=0.9375; vy[i]*=0.9375; vz[i]*=0.9375; }
  let sx = 0, sy = 0, sz = 0; for (let i = 0; i < 256; i++) { sx += px[i]; sy += py[i]; sz += pz[i]; }
  return `${Math.trunc(sx * 16)}:${Math.trunc(sy * 16)}:${Math.trunc(sz * 16)}`;
}"#, kernels::ecs_soa_step),
    sc!("ecs_aabb_broadphase", EcsWebgpu, "AABB broadphase collision count", 28,
        "export function ecsAabbBroadphase(ax0: number, ax1: number, bx0: number, bx1: number): boolean { return ax0 <= bx1 && bx0 <= ax1; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x5002) >>> 0; const bs = new Array(96); let pairs = 0, px = 0;
  for (let id = 0; id < 96; id++) { const cx = nextU32()%480, cy = nextU32()%480, hx = 8+(nextU32()%24), hy = 8+(nextU32()%24); bs[id] = [cx-hx,cx+hx,cy-hy,cy+hy,id]; }
  bs.sort((a, b) => (a[0] - b[0]) || (a[4] - b[4]));
  for (let i = 0; i < 96; i++) { const a = bs[i]; for (let j = i + 1; j < 96; j++) { const b = bs[j]; if (b[0] > a[1]) break; if (a[2]<=b[3] && b[2]<=a[3]) { pairs++; px = (px ^ (((a[4]<b[4]?a[4]:b[4])<<8)|(a[4]>b[4]?a[4]:b[4])))>>>0; } } }
  return `${pairs}:${hex8(px)}`;
}"#, kernels::ecs_aabb_broadphase),
    sc!("ecs_frustum_cull", EcsWebgpu, "Frustum dot-product cull", 48,
        "export function ecsFrustumCull(nx: number, x: number, d: number, r: number): boolean { return nx * x + d + r >= 0; }",
        r#"(salt) => {
  const pl = [[1,0,0,120],[-1,0,0,120],[0,1,0,90],[0,-1,0,90],[0,0,1,10],[0,0,-1,240]];
  st[0] = (salt ^ 0x5003) >>> 0; let vis = 0, cul = 0, vx = 0;
  for (let i = 0; i < 256; i++) {
    const x=(nextU32()%360)-180, y=(nextU32()%280)-140, z=(nextU32()%320)-30, r=2+(nextU32()%18); let ok = true;
    for (let p = 0; p < 6; p++) if (pl[p][0]*x+pl[p][1]*y+pl[p][2]*z+pl[p][3]+r < 0) { ok = false; break; }
    if (ok) { vis++; vx = (vx ^ Math.imul(i, 40503)) >>> 0; } else cul++;
  }
  return `${vis}:${cul}:${hex8(vx)}`;
}"#, kernels::ecs_frustum_cull),
    sc!("ecs_particle_compact", EcsWebgpu, "Particle lifetime compact", 48,
        "export function ecsParticleCompact(ttl: number, energy: number): number { return ttl > 25 ? (energy * 3) >> 2 : 0; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x5004) >>> 0; const ids = new Uint32Array(512), ttl = new Int32Array(512), en = new Uint32Array(512);
  for (let i = 0; i < 512; i++) { ids[i] = i; ttl[i] = nextU32() % 120; en[i] = 10 + (nextU32() % 200); }
  let len = 512, es = 0, h = 0x811c9dc5;
  for (let f = 0; f < 3; f++) { let w = 0; for (let r = 0; r < len; r++) { const nt = ttl[r] - 25; if (nt > 0) { ids[w]=ids[r]; ttl[w]=nt; en[w]=(en[r]*3)>>>2; w++; } } len = w; }
  for (let i = 0; i < len; i++) { es += en[i]; h = fnvU32(h, ((ids[i] << 10) ^ en[i]) >>> 0); }
  return `${len}:${es}:${hex8(h)}`;
}"#, kernels::ecs_particle_compact),
    sc!("ecs_mat4_mul", EcsWebgpu, "4x4 matrix vector multiply", 48,
        "export function mat4MulX(m0: number, m1: number, m2: number, m3: number, x: number, y: number, z: number, w: number): number { return m0 * x + m1 * y + m2 * z + m3 * w; }",
        r#"(salt) => {
  const m = [1,0.25,-0.5,(salt&7)*0.25,-0.25,1,0.125,1.5,0.5,-0.125,0.75,-2,0,0,0,1];
  st[0] = (salt ^ 0x5005) >>> 0; let rx = 0, ry = 0, rz = 0, rw = 0;
  for (let i = 0; i < 256; i++) {
    let x=(nextU32()%64)-32, y=(nextU32()%64)-32, z=(nextU32()%64)-32, w=1;
    for (let k = 0; k < 2; k++) { const nx=m[0]*x+m[1]*y+m[2]*z+m[3]*w, ny=m[4]*x+m[5]*y+m[6]*z+m[7]*w, nz=m[8]*x+m[9]*y+m[10]*z+m[11]*w, nw=m[12]*x+m[13]*y+m[14]*z+m[15]*w; x=nx; y=ny; z=nz; w=nw; }
    rx += x; ry += y; rz += z; rw += w;
  }
  return `${Math.trunc(rx*16)}:${Math.trunc(ry*16)}:${Math.trunc(rz*16)}:${Math.trunc(rw*16)}`;
}"#, kernels::ecs_mat4_mul),
    sc!("ecs_morton_2d", EcsWebgpu, "Morton 2D Z-order encode", 48,
        "export function ecsMorton2d(x: number): number { const a = (x | (x << 8)) & 0x00ff00ff; return (a | (a << 4)) & 0x0f0f0f0f; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x5006) >>> 0; let ok = 0, xc = 0, mc = 0;
  for (let i = 0; i < 512; i++) { const r = nextU32(), x = r & 0xffff, y = r >>> 16, c = (part1by1(x)|(part1by1(y)<<1))>>>0; if (compact1by1(c)===x && compact1by1(c>>>1)===y) ok++; xc = (xc^c)>>>0; if (c>mc) mc=c; }
  return `${ok}:${hex8(xc)}:${hex8(mc)}`;
}"#, kernels::ecs_morton_2d),
    // Domain 6: serverless
    sc!("srv_rle_roundtrip", Serverless, "Gzip-free RLE codec round-trip", 40,
        "export function srvRleRoundtrip(runLen: number): number { return runLen > 255 ? 255 : runLen; }",
        r#"(salt) => {
  st[0] = (salt ^ 0x6001) >>> 0; const raw = new Uint8Array(512), enc = [], dec = new Uint8Array(512); let p = 0, dp = 0;
  while (p < 512) { const r = nextU32(), sym = r & 15, run = Math.min(512 - p, 1 + ((r >>> 4) % 14)); for (let k = 0; k < run; k++) raw[p++] = sym; }
  for (let i = 0; i < 512; ) { const b = raw[i]; let run = 1; while (i + run < 512 && raw[i + run] === b && run < 255) run++; enc.push(run, b); i += run; }
  for (let j = 0; j + 1 < enc.length; j += 2) for (let k = 0; k < enc[j]; k++) dec[dp++] = enc[j + 1];
  let same = dp === 512; for (let i = 0; same && i < 512; i++) if (dec[i] !== raw[i]) same = false;
  return `${same ? 1 : 0}:${enc.length}:${hex8(fnvBytes(0x811c9dc5, enc))}`;
}"#, kernels::srv_rle_roundtrip),
    sc!("srv_url_query_sort", Serverless, "URL query-param strip & sort", 20,
        "export function srvUrlQuerySort(key: string): boolean { return key.length > 0 && !key.startsWith('utm_') && key !== 'fbclid'; }",
        r#"(salt) => {
  const keys = ["q","page","utm_source","sort","fbclid","lang","utm_medium","tag"]; st[0] = (salt ^ 0x6002) >>> 0; let kept = 0, stp = 0, h = 0x811c9dc5;
  for (let q = 0; q < 32; q++) {
    const raw = []; for (let i = 0; i < 7; i++) { const r = nextU32(); raw.push((r%13)===0 ? "=empty" : `${keys[r&7]}=v${(r>>>4)%30}`); }
    const ps = [];
    for (const part of raw) { const eq = part.indexOf("="), k = eq>=0 ? part.slice(0,eq) : part, v = eq>=0 ? part.slice(eq+1) : ""; if (!k || k.startsWith("utm_") || k==="fbclid") stp++; else { kept++; ps.push([k,v]); } }
    ps.sort((a,b) => a[0]<b[0]?-1:a[0]>b[0]?1:a[1]<b[1]?-1:a[1]>b[1]?1:0);
    h = fnvStr(h, ps.map((p) => `${p[0]}=${p[1]}`).join("&"));
  }
  return `${kept}:${stp}:${hex8(h)}`;
}"#, kernels::srv_url_query_sort),
    sc!("srv_cidr_allowlist", Serverless, "IPv4 CIDR allowlist match", 20,
        "export function srvCidrAllowlist(ip: number, net: number, mask: number): boolean { return ((ip & mask) >>> 0) === (net >>> 0); }",
        r#"(salt) => {
  const f = [10,172,192,100,198,203,8,127], bs = [16,168,64,51,0,2], cs = [1,100,113,0];
  st[0] = (salt ^ 0x6003) >>> 0; let ok = 0, deny = 0, mx = 0;
  for (let i = 0; i < 256; i++) {
    const r = nextU32(), ip = parseIpv4(`${f[r&7]}.${(r&8)?(r>>>8)&255:bs[(r>>>4)%6]}.${(r&16)?(r>>>16)&255:cs[(r>>>12)&3]}.${(r&31)===5?42:(r>>>24)&255}`);
    if (CIDR_RULES.some(([net, m]) => ((ip & m) >>> 0) === net)) { ok++; mx = (mx ^ ip) >>> 0; } else deny++;
  }
  return `${ok}:${deny}:${hex8(mx)}`;
}"#, kernels::srv_cidr_allowlist),
    sc!("srv_re2_log_extract", Serverless, "RE2 linear regex log extract", 20,
        "export function srvRe2LogExtract(line: string): boolean { return line.includes('ERROR') || line.includes('WARN'); }",
        r#"(salt) => {
  const lvls = ["INFO","WARN","ERROR","DEBUG"]; st[0] = (salt ^ 0x6004) >>> 0; let hits = 0, span = 0, h = 0x811c9dc5;
  for (let i = 0; i < 48; i++) {
    const r = nextU32(), m = LOG_RE.exec(`ts=${pad2(i)} ${lvls[r&3]} req=r${((r>>>12)&0xfffff).toString(16).padStart(5,"0")} ms=${(r%9)===0?12345:(r>>>8)%2400} ok`);
    if (m) { hits++; span += m[0].length; h = fnvStr(h, m[0]); }
  }
  return `${hits}:${span}:${hex8(h)}`;
}"#, kernels::srv_re2_log_extract),
    sc!("srv_chacha20_seal", Serverless, "ChaCha20-Poly1305 AEAD seal tag", 12,
        "export function srvChacha20Seal(salt: number, idx: number): number { return (salt + idx * 17) & 0xff; }",
        r#"(salt) => {
  const key = Buffer.alloc(32), nonce = Buffer.alloc(12); for (let i = 0; i < 32; i++) key[i] = ((salt >>> 0) + i * 17) & 0xff;
  let last = "00".repeat(16);
  for (let i = 0; i < 16; i++) {
    nonce.fill(0); nonce.writeUInt32LE(salt >>> 0, 0); nonce.writeUInt32LE(i, 8);
    const aad = Buffer.from(`aad:${salt>>>0}:${i}`), pt = Buffer.from(`packet:${i}:prev:${last}`);
    const c = crypto.createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    c.setAAD(aad, { plaintextLength: pt.length }); const ct = Buffer.concat([c.update(pt), c.final()]), tag = c.getAuthTag();
    const d = crypto.createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    d.setAAD(aad, { plaintextLength: ct.length }); d.setAuthTag(tag);
    if (!Buffer.concat([d.update(ct), d.final()]).equals(pt)) throw new Error("aead mismatch");
    last = tag.toString("hex");
  }
  return last;
}"#, kernels::srv_chacha20_seal),
    sc!("srv_sha256_merkle", Serverless, "SHA-256 Merkle batch root", 12,
        "export function srvSha256Merkle(leafCount: number): number { return leafCount >> 1; }",
        r#"(salt) => {
  const p0 = Buffer.from([0]), p1 = Buffer.from([1]);
  let lvl = Array.from({ length: 32 }, (_, i) => crypto.createHash("sha256").update(p0).update(`leaf:${salt>>>0}:${i}`).digest());
  while (lvl.length > 1) { const n = []; for (let i = 0; i < lvl.length; i += 2) n.push(crypto.createHash("sha256").update(p1).update(lvl[i]).update(lvl[i+1]).digest()); lvl = n; }
  return lvl[0].toString("hex").slice(0, 32);
}"#, kernels::srv_sha256_merkle),
];
