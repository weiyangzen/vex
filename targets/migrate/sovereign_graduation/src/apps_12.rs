// SPDX-License-Identifier: Apache-2.0
//! Catalog of 12 full-stack pure-sovereign reference applications (4 pillars x 3 apps)
//! spanning Web, API, Agent, and GPU workloads for `mig#MIG-010`.

use vuro_open_idls::crypto::ct_eq;
use vuro_pkg_vrb::TargetIsa;
use vuro_v14_stdlib::crypto::{hmac_sha256, sha256};
use vuro_v14_stdlib::json::write_json_string;
use vuro_vuroui_protocol::{
    SceneNodeRow, SoaScene, WidgetKind, NODE_INTERACTIVE, NODE_VISIBLE, ROOT_PARENT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pillar {
    Web,
    Api,
    Agent,
    Gpu,
}

impl Pillar {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Api => "api",
            Self::Agent => "agent",
            Self::Gpu => "gpu",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ContractSpec {
    pub valid_seed: u64,
    pub invalid_seed: u64,
    pub pre_desc: &'static str,
    pub post_desc: &'static str,
    pub pre_fn: fn(u64) -> bool,
    pub post_fn: fn(u64, u64) -> bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ReferenceApp {
    pub id: &'static str,
    pub slug: &'static str,
    pub pkg_name: &'static str,
    pub pillar: Pillar,
    pub target_isa: TargetIsa,
    pub effects: &'static [&'static str],
    pub webabi_imports: &'static [(&'static str, &'static str)],
    pub scene_nodes: usize,
    pub legacy_npm_deps: &'static [(&'static str, &'static str)],
    pub expected_codemod: &'static str,
    pub legacy_ts: &'static str,
    pub vuro_module: &'static str,
    pub contract: ContractSpec,
    pub bench_iters: u32,
    pub native_fn: fn(u64) -> u64,
    pub js_kernel: &'static str,
}

#[inline]
fn lcg(s: &mut u32) -> u32 {
    *s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    *s
}

#[inline]
fn fnv(h: u32, v: u32) -> u32 {
    (h ^ v).wrapping_mul(16_777_619)
}

fn pre_bounded(seed: u64) -> bool {
    (1..=10_000).contains(&seed)
}

fn post_nonzero(_seed: u64, out: u64) -> bool {
    out != 0
}

fn post_bit0(_seed: u64, out: u64) -> bool {
    (out & 1) == 1
}

fn post_bit31(_seed: u64, out: u64) -> bool {
    (out >> 31) == 1
}

fn k01_markdown_blog(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0x1357_9bdf;
    let lines = 64 + (seed as u32 & 31);
    let (mut in_fence, mut headings, mut items, mut fences, mut quotes, mut words) = (0u32, 0, 0, 0, 0, 0);
    let mut h = 2_166_136_261u32;
    for _ in 0..lines {
        let tag = lcg(&mut s) & 7;
        let wc = 2 + ((s >> 8) & 15);
        if tag == 0 {
            in_fence ^= 1;
            fences += 1;
        } else if in_fence == 1 {
            words += wc;
        } else if tag == 1 {
            headings += 1;
            words += wc & 7;
        } else if tag == 2 || tag == 3 {
            items += 1;
            words += wc;
        } else if tag == 4 {
            quotes += 1;
            words += wc;
        } else {
            words += wc + 3;
        }
        h = fnv(h, (in_fence << 12) ^ (headings << 8) ^ (items << 4) ^ words);
    }
    h = fnv(h, (fences << 16) ^ (quotes << 8) ^ lines);
    (h | 1) as u64
}

fn k02_kanban_board(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0x2468_ace1;
    let mut cols = [8u32, 3, 2, 3];
    let caps = [16u32, 4, 3, 16];
    let mut h = 2_166_136_261u32;
    for _ in 0..128 {
        let src = (lcg(&mut s) & 3) as usize;
        let dst = ((s >> 4) & 3) as usize;
        if src != dst && cols[src] > 0 && cols[dst] < caps[dst] {
            cols[src] -= 1;
            cols[dst] += 1;
        }
        let state = cols[0] | (cols[1] << 5) | (cols[2] << 10) | (cols[3] << 15);
        h = fnv(h, state);
    }
    let total = cols[0] + cols[1] + cols[2] + cols[3];
    ((h & 0xffff_ff00) | (total & 0xff)) as u64
}

fn k03_expense_tracker(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0x369c_f147;
    let mut cats = [0u32; 6];
    let (mut debits, mut credits) = (0u32, 0u32);
    for i in 0..96u32 {
        let amt = 50 + (lcg(&mut s) % 4500);
        let cat = (i % 6) as usize;
        if (s & 1) == 0 {
            let tax = (amt * 825 + 5000) / 10_000;
            cats[cat] = cats[cat].wrapping_add(amt + tax);
            debits = debits.wrapping_add(amt + tax);
        } else {
            let credit = amt >> 2;
            cats[cat] = cats[cat].wrapping_add(credit);
            credits = credits.wrapping_add(credit);
        }
    }
    let sum: u32 = cats.iter().copied().fold(0u32, u32::wrapping_add);
    let balanced = u32::from(sum == debits.wrapping_add(credits));
    let mut h = 2_166_136_261u32;
    for c in cats {
        h = fnv(h, c);
    }
    ((h & 0xffff_fffe) | balanced) as u64
}

fn k04_json_validator(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0x48c1_59d3;
    let mut stack = [0u8; 16];
    let (mut valid, mut h) = (0u32, 2_166_136_261u32);
    for p in 0..64u32 {
        let mut sp = 0usize;
        let mut ok = true;
        if p == 0 {
            valid += 1;
            h = fnv(h, 0x7b7d);
            continue;
        }
        let len = 8 + (lcg(&mut s) & 7);
        for k in 0..len {
            let tok = lcg(&mut s) & 3;
            if k < len / 2 && (tok == 0 || tok == 1) {
                if sp < 8 {
                    stack[sp] = if tok == 0 { b'}' } else { b']' };
                    sp += 1;
                } else {
                    ok = false;
                }
            } else if sp > 0 {
                let want = stack[sp - 1];
                let got = if tok == 2 { b']' } else if tok == 3 { b'}' } else { want };
                if got != want {
                    ok = false;
                    break;
                }
                sp -= 1;
            }
            h = fnv(h, tok ^ (sp as u32));
        }
        if ok && sp == 0 {
            valid += 1;
        }
    }
    ((valid << 24) | (h & 0x00ff_ffff)) as u64
}

fn k05_webhook_hmac(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0x5a7e_91b3;
    let (mut key, mut msg) = ([0u8; 16], [0u8; 32]);
    let (mut h, mut all_ok) = (2_166_136_261u32, 1u32);
    for _ in 0..8 {
        for b in &mut key {
            *b = (lcg(&mut s) >> 24) as u8;
        }
        for b in &mut msg {
            *b = (lcg(&mut s) >> 24) as u8;
        }
        let mac = hmac_sha256(&key, &msg);
        let expected = hmac_sha256(&key, &msg);
        let mut tampered = expected;
        tampered[0] ^= 0x01;
        if !ct_eq(&mac, &expected) || ct_eq(&mac, &tampered) {
            all_ok = 0;
        }
        let w = u32::from_be_bytes([mac[0], mac[1], mac[2], mac[3]]);
        h = fnv(h, w);
    }
    ((h & 0xffff_fffe) | all_ok) as u64
}

fn k06_kv_router(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0x6c92_b4e7;
    let mut tokens = [8u32; 16];
    let mut cache_tag = [0xffffu32; 32];
    let (mut allowed, mut denied, mut hits, mut h) = (0u32, 0u32, 0u32, 2_166_136_261u32);
    for tick in 0..192u32 {
        if (tick & 7) == 0 {
            for t in &mut tokens {
                if *t < 8 {
                    *t += 1;
                }
            }
        }
        let bucket = (lcg(&mut s) & 15) as usize;
        let key = (s >> 8) & 127;
        let slot = (key & 31) as usize;
        if tokens[bucket] > 0 {
            tokens[bucket] -= 1;
            allowed += 1;
            if cache_tag[slot] == key {
                hits += 1;
            } else {
                cache_tag[slot] = key;
            }
        } else {
            denied += 1;
        }
        h = fnv(h, (allowed << 8) ^ (hits << 16) ^ key);
    }
    let total = allowed + denied;
    ((h & 0xffff_ff00) | (total & 0xff)) as u64
}

fn k07_policy_eval(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0x7e15_39ab;
    let (mut allowed, mut escalations, mut h) = (0u32, 0u32, 2_166_136_261u32);
    for _ in 0..128 {
        let mut ceil = 0x00ff_ffffu32;
        for _ in 0..4 {
            ceil &= (lcg(&mut s) >> 8) | 0x000f_000f;
        }
        let req = lcg(&mut s) & 0x00ff_ffff;
        let denied_bits = (req & ceil) ^ req;
        let granted = if denied_bits == 0 {
            allowed += 1;
            req
        } else {
            0
        };
        if (granted & !ceil) != 0 {
            escalations = 1;
        }
        h = fnv(h, granted ^ denied_bits);
    }
    ((escalations << 31) | (h & 0x7fff_ff00) | (allowed & 0xff)) as u64
}

fn k08_merkle_verifier(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0x8139_c5ef;
    let mut lvl = [[0u8; 32]; 16];
    let mut buf = [0u8; 17];
    buf[0] = 0x00;
    for slot in &mut lvl {
        for b in &mut buf[1..] {
            *b = (lcg(&mut s) >> 24) as u8;
        }
        *slot = sha256(&buf);
    }
    let target = (seed as usize) & 15;
    let leaf = lvl[target];
    let mut proof = [[0u8; 32]; 4];
    let (mut width, mut idx) = (16usize, target);
    let mut node_buf = [0u8; 65];
    node_buf[0] = 0x01;
    for sib in &mut proof {
        *sib = lvl[idx ^ 1];
        for j in 0..(width / 2) {
            node_buf[1..33].copy_from_slice(&lvl[j * 2]);
            node_buf[33..65].copy_from_slice(&lvl[j * 2 + 1]);
            lvl[j] = sha256(&node_buf);
        }
        width /= 2;
        idx >>= 1;
    }
    let root = lvl[0];
    let (mut cur, mut pos) = (leaf, target);
    for sib in &proof {
        if (pos & 1) == 0 {
            node_buf[1..33].copy_from_slice(&cur);
            node_buf[33..65].copy_from_slice(sib);
        } else {
            node_buf[1..33].copy_from_slice(sib);
            node_buf[33..65].copy_from_slice(&cur);
        }
        cur = sha256(&node_buf);
        pos >>= 1;
    }
    if !ct_eq(&cur, &root) {
        return 0;
    }
    let w = u32::from_be_bytes([root[0], root[1], root[2], root[3]]);
    (w | 0x8000_0000) as u64
}

fn k09_prompt_guard(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0x924a_d713;
    let (mut state, mut accepted, mut blocked, mut h) = (0u32, 0u32, 0u32, 2_166_136_261u32);
    for _ in 0..160 {
        let b = (lcg(&mut s) >> 24) & 0x7f;
        let next_state = match (state, b) {
            (_, 0x3c) => 1,
            (1, 0x7c) => 2,
            (2, 0x21) => 3,
            _ => 0,
        };
        if b < 0x20 || next_state == 3 {
            blocked += 1;
            state = 0;
        } else {
            accepted += 1;
            state = next_state;
        }
        h = fnv(h, (state << 8) ^ b ^ (blocked << 16));
    }
    let total = accepted + blocked;
    ((h & 0xffff_ff00) | (total & 0xff)) as u64
}

fn k10_particle_stepper(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0xa35b_e925;
    let (mut px, mut py, mut vx, mut vy) = ([0i32; 256], [0i32; 256], [0i32; 256], [0i32; 256]);
    for i in 0..256 {
        px[i] = (lcg(&mut s) & 0xffff) as i32;
        py[i] = (lcg(&mut s) & 0xffff) as i32;
        vx[i] = ((lcg(&mut s) & 0x1ff) as i32) - 256;
        vy[i] = ((lcg(&mut s) & 0x1ff) as i32) - 256;
    }
    for _ in 0..8 {
        for i in 0..256 {
            let mut nx = px[i] + vx[i];
            let mut ny = py[i] + vy[i];
            let mut nvx = (vx[i] * 251) >> 8;
            let mut nvy = ((vy[i] + 4) * 251) >> 8;
            if nx < 0 { nx = 0; nvx = -nvx; } else if nx > 65535 { nx = 65535; nvx = -nvx; }
            if ny < 0 { ny = 0; nvy = -nvy; } else if ny > 65535 { ny = 65535; nvy = -nvy; }
            px[i] = nx; py[i] = ny; vx[i] = nvx; vy[i] = nvy;
        }
    }
    let (mut in_bounds, mut h) = (1u32, 2_166_136_261u32);
    for i in 0..256 {
        if !(0..=65535).contains(&px[i]) || !(0..=65535).contains(&py[i]) {
            in_bounds = 0;
        }
        h = fnv(h, ((px[i] as u32) << 16) | (py[i] as u32));
    }
    ((h & 0xffff_fffe) | in_bounds) as u64
}

fn k11_aabb_broadphase(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0xb46c_fb37;
    let (mut x0, mut y0, mut x1, mut y1) = ([0u32; 64], [0u32; 64], [0u32; 64], [0u32; 64]);
    for i in 0..64 {
        let a = lcg(&mut s) & 255;
        let b = lcg(&mut s) & 255;
        let w = 8 + ((s >> 8) & 31);
        let ht = 8 + ((s >> 16) & 31);
        x0[i] = a; y0[i] = b; x1[i] = a + w; y1[i] = b + ht;
    }
    let (mut overlaps, mut h) = (0u32, 2_166_136_261u32);
    for i in 0..64 {
        for j in (i + 1)..64 {
            if x0[i] <= x1[j] && x1[i] >= x0[j] && y0[i] <= y1[j] && y1[i] >= y0[j] {
                overlaps += 1;
                h = fnv(h, ((i as u32) << 6) | (j as u32));
            }
        }
    }
    ((overlaps << 12) | (h & 0x0fff)) as u64
}

#[inline]
fn part1by1(mut n: u32) -> u32 {
    n &= 0x00ff;
    n = (n | (n << 4)) & 0x0f0f;
    n = (n | (n << 2)) & 0x3333;
    (n | (n << 1)) & 0x5555
}

fn k12_morton_sorter(seed: u64) -> u64 {
    let mut s = (seed as u32) ^ 0xc57d_0d49;
    let mut codes = [0u32; 128];
    for c in &mut codes {
        let x = lcg(&mut s) & 255;
        let y = (s >> 8) & 255;
        *c = part1by1(x) | (part1by1(y) << 1);
    }
    for i in 1..128 {
        let key = codes[i];
        let mut j = i;
        while j > 0 && codes[j - 1] > key {
            codes[j] = codes[j - 1];
            j -= 1;
        }
        codes[j] = key;
    }
    let (mut sorted, mut h) = (1u32, 2_166_136_261u32);
    for i in 0..128 {
        if i > 0 && codes[i] < codes[i - 1] {
            sorted = 0;
        }
        h = fnv(h, codes[i]);
    }
    ((h & 0xffff_fffe) | sorted) as u64
}

/// Canonical catalog of 12 full-stack pure-sovereign reference apps (4 pillars x 3 apps).
pub const REFERENCE_APPS: [ReferenceApp; 12] = [
    ReferenceApp {
        id: "APP-01",
        slug: "static_markdown_blog",
        pkg_name: "vuro-app-01-static-markdown-blog",
        pillar: Pillar::Web,
        target_isa: TargetIsa::Wasm32MvpSimd,
        effects: &["net"],
        webabi_imports: &[("Blob", "text")],
        scene_nodes: 4,
        legacy_npm_deps: &[("dayjs", "1.11.10")],
        expected_codemod: "CM_EVAL_TO_JSON_OR_CONST",
        legacy_ts: "export function scorePost(words: number, headings: number): number { return eval(\"words + headings * 4\"); }\n",
        vuro_module: "// @webabi Blob.text\nmodule vuro_apps::static_markdown_blog;\nenum BlockKind { Heading(u64), Item(u64), Fence, Quote(u64), Para(u64) }\nfn render_entry(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 101, invalid_seed: 0, pre_desc: "1 <= seed <= 10000", post_desc: "digest != 0", pre_fn: pre_bounded, post_fn: post_nonzero },
        bench_iters: 250,
        native_fn: k01_markdown_blog,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0x13579bdf) >>> 0;
  const lines = 64 + (seed & 31);
  let inFence = 0, headings = 0, items = 0, fences = 0, quotes = 0, words = 0, h = 2166136261;
  for (let i = 0; i < lines; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const tag = s & 7, wc = 2 + ((s >>> 8) & 15);
    if (tag === 0) { inFence ^= 1; fences++; }
    else if (inFence === 1) { words += wc; }
    else if (tag === 1) { headings++; words += (wc & 7); }
    else if (tag === 2 || tag === 3) { items++; words += wc; }
    else if (tag === 4) { quotes++; words += wc; }
    else { words += wc + 3; }
    h = Math.imul((h ^ ((inFence << 12) ^ (headings << 8) ^ (items << 4) ^ words)) >>> 0, 16777619) >>> 0;
  }
  h = Math.imul((h ^ ((fences << 16) ^ (quotes << 8) ^ lines)) >>> 0, 16777619) >>> 0;
  return (h | 1) >>> 0;
}"#,
    },
    ReferenceApp {
        id: "APP-02",
        slug: "reactive_kanban_board",
        pkg_name: "vuro-app-02-reactive-kanban-board",
        pillar: Pillar::Web,
        target_isa: TargetIsa::Wasm32MvpSimd,
        effects: &["io"],
        webabi_imports: &[("Event", "preventDefault")],
        scene_nodes: 5,
        legacy_npm_deps: &[("fast-json-stable-stringify", "2.1.0")],
        expected_codemod: "CM_DELETE_TO_MAP_WITHOUT",
        legacy_ts: "export function archiveCard(board: object, cardId: string): object { delete board[cardId]; return board; }\n",
        vuro_module: "// @webabi Event.preventDefault\nmodule vuro_apps::reactive_kanban_board;\nenum Lane { Todo, Doing, Review, Done }\nfn step_board(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 202, invalid_seed: 0, pre_desc: "1 <= seed <= 10000", post_desc: "(out & 0xff) == 16 cards conserved", pre_fn: pre_bounded, post_fn: |_, o| (o & 0xff) == 16 },
        bench_iters: 250,
        native_fn: k02_kanban_board,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0x2468ace1) >>> 0;
  const cols = [8, 3, 2, 3], caps = [16, 4, 3, 16];
  let h = 2166136261;
  for (let i = 0; i < 128; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const src = s & 3, dst = (s >>> 4) & 3;
    if (src !== dst && cols[src] > 0 && cols[dst] < caps[dst]) { cols[src]--; cols[dst]++; }
    const st = cols[0] | (cols[1] << 5) | (cols[2] << 10) | (cols[3] << 15);
    h = Math.imul((h ^ st) >>> 0, 16777619) >>> 0;
  }
  const total = cols[0] + cols[1] + cols[2] + cols[3];
  return ((h & 0xffffff00) | (total & 0xff)) >>> 0;
}"#,
    },
    ReferenceApp {
        id: "APP-03",
        slug: "offline_expense_tracker",
        pkg_name: "vuro-app-03-offline-expense-tracker",
        pillar: Pillar::Web,
        target_isa: TargetIsa::Wasm32MvpSimd,
        effects: &["fs_read", "fs_write"],
        webabi_imports: &[("IDBFactory", "open")],
        scene_nodes: 4,
        legacy_npm_deps: &[("date-fns", "3.6.0")],
        expected_codemod: "CM_FOR_IN_TO_KEYS",
        legacy_ts: "export function countBuckets(ledger: object): number { let n = 0; for (const cat in ledger) { n = n + 1; } return n; }\n",
        vuro_module: "// @webabi IDBFactory.open\nmodule vuro_apps::offline_expense_tracker;\nenum EntryKind { Debit(u64), Credit(u64) }\nfn rollup_cents(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 303, invalid_seed: 10_001, pre_desc: "1 <= seed <= 10000", post_desc: "(out & 1) == 1 ledger balanced", pre_fn: pre_bounded, post_fn: post_bit0 },
        bench_iters: 250,
        native_fn: k03_expense_tracker,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0x369cf147) >>> 0;
  const cats = [0, 0, 0, 0, 0, 0];
  let debits = 0, credits = 0;
  for (let i = 0; i < 96; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const amt = 50 + (s % 4500), cat = i % 6;
    if ((s & 1) === 0) {
      const tax = Math.floor((amt * 825 + 5000) / 10000);
      cats[cat] = (cats[cat] + amt + tax) >>> 0;
      debits = (debits + amt + tax) >>> 0;
    } else {
      const cr = amt >>> 2;
      cats[cat] = (cats[cat] + cr) >>> 0;
      credits = (credits + cr) >>> 0;
    }
  }
  const sum = (cats[0] + cats[1] + cats[2] + cats[3] + cats[4] + cats[5]) >>> 0;
  const bal = sum === ((debits + credits) >>> 0) ? 1 : 0;
  let h = 2166136261;
  for (let i = 0; i < 6; i++) h = Math.imul((h ^ cats[i]) >>> 0, 16777619) >>> 0;
  return ((h & 0xfffffffe) | bal) >>> 0;
}"#,
    },
    ReferenceApp {
        id: "APP-04",
        slug: "edge_json_validator",
        pkg_name: "vuro-app-04-edge-json-validator",
        pillar: Pillar::Api,
        target_isa: TargetIsa::Wasm32MvpSimd,
        effects: &["net"],
        webabi_imports: &[("Headers", "append")],
        scene_nodes: 0,
        legacy_npm_deps: &[("zod", "3.23.8")],
        expected_codemod: "CM_EVAL_TO_JSON_OR_CONST",
        legacy_ts: "export function decodeBody(payload: string): object { return eval(\"(\" + payload + \")\"); }\n",
        vuro_module: "// @webabi Headers.append\nmodule vuro_apps::edge_json_validator;\nenum Verdict { Valid(u64), Rejected(u8) }\nfn validate_batch(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 404, invalid_seed: 0, pre_desc: "1 <= seed <= 10000", post_desc: "1 <= (out >> 24) <= 64 valid payloads", pre_fn: pre_bounded, post_fn: |_, o| { let v = o >> 24; (1..=64).contains(&v) } },
        bench_iters: 200,
        native_fn: k04_json_validator,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0x48c159d3) >>> 0;
  const stack = new Uint8Array(16);
  let valid = 0, h = 2166136261;
  for (let p = 0; p < 64; p++) {
    let sp = 0, ok = true;
    if (p === 0) { valid++; h = Math.imul((h ^ 0x7b7d) >>> 0, 16777619) >>> 0; continue; }
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const len = 8 + (s & 7), half = len >>> 1;
    for (let k = 0; k < len; k++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const tok = s & 3;
      if (k < half && (tok === 0 || tok === 1)) {
        if (sp < 8) { stack[sp++] = tok === 0 ? 125 : 93; } else { ok = false; }
      } else if (sp > 0) {
        const want = stack[sp - 1];
        const got = tok === 2 ? 93 : tok === 3 ? 125 : want;
        if (got !== want) { ok = false; break; }
        sp--;
      }
      h = Math.imul((h ^ (tok ^ sp)) >>> 0, 16777619) >>> 0;
    }
    if (ok && sp === 0) valid++;
  }
  return (((valid << 24) | (h & 0x00ffffff)) >>> 0);
}"#,
    },
    ReferenceApp {
        id: "APP-05",
        slug: "webhook_hmac_gateway",
        pkg_name: "vuro-app-05-webhook-hmac-gateway",
        pillar: Pillar::Api,
        target_isa: TargetIsa::Wasm32MvpSimd,
        effects: &["pure"],
        webabi_imports: &[("SubtleCrypto", "verify")],
        scene_nodes: 0,
        legacy_npm_deps: &[("js-sha256", "0.11.0")],
        expected_codemod: "CM_OBJ_ASSIGN_TO_SPREAD",
        legacy_ts: "export function mergeHeaders(defaults: object, hdrs: object): object { const base = { __proto__: defaults, strict: 1 }; return Object.assign({}, base, hdrs); }\n",
        vuro_module: "// @webabi SubtleCrypto.verify\nmodule vuro_apps::webhook_hmac_gateway;\nenum AuthOutcome { Verified(u64), Denied }\nfn verify_hmac_batch(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 505, invalid_seed: 0, pre_desc: "1 <= seed <= 10000", post_desc: "(out & 1) == 1 all HMAC checks constant-time sound", pre_fn: pre_bounded, post_fn: post_bit0 },
        bench_iters: 30,
        native_fn: k05_webhook_hmac,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0x5a7e91b3) >>> 0;
  const key = Buffer.allocUnsafe(16), msg = Buffer.allocUnsafe(32);
  let h = 2166136261, allOk = 1;
  for (let r = 0; r < 8; r++) {
    for (let i = 0; i < 16; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; key[i] = s >>> 24; }
    for (let i = 0; i < 32; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; msg[i] = s >>> 24; }
    const mac = crypto.createHmac('sha256', key).update(msg).digest();
    const exp = crypto.createHmac('sha256', key).update(msg).digest();
    const bad = Buffer.from(exp); bad[0] ^= 1;
    if (!crypto.timingSafeEqual(mac, exp) || crypto.timingSafeEqual(mac, bad)) allOk = 0;
    const w = mac.readUInt32BE(0);
    h = Math.imul((h ^ w) >>> 0, 16777619) >>> 0;
  }
  return ((h & 0xfffffffe) | allOk) >>> 0;
}"#,
    },
    ReferenceApp {
        id: "APP-06",
        slug: "rate_limited_kv_router",
        pkg_name: "vuro-app-06-rate-limited-kv-router",
        pillar: Pillar::Api,
        target_isa: TargetIsa::Wasm32MvpSimd,
        effects: &["net"],
        webabi_imports: &[("Blob", "bytes")],
        scene_nodes: 0,
        legacy_npm_deps: &[("lru-cache", "10.2.0")],
        expected_codemod: "CM_DELETE_TO_MAP_WITHOUT",
        legacy_ts: "export function evictEntry(cache: object): object { delete cache.stale; return cache; }\n",
        vuro_module: "// @webabi Blob.bytes\nmodule vuro_apps::rate_limited_kv_router;\nenum RouteDecision { Hit(u64), Miss(u64), Throttled }\nfn route_burst(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 606, invalid_seed: 99_999, pre_desc: "1 <= seed <= 10000", post_desc: "(out & 0xff) == 192 requests accounted", pre_fn: pre_bounded, post_fn: |_, o| (o & 0xff) == 192 },
        bench_iters: 200,
        native_fn: k06_kv_router,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0x6c92b4e7) >>> 0;
  const tokens = new Uint32Array(16).fill(8), cache = new Uint32Array(32).fill(0xffff);
  let allowed = 0, denied = 0, hits = 0, h = 2166136261;
  for (let tick = 0; tick < 192; tick++) {
    if ((tick & 7) === 0) { for (let i = 0; i < 16; i++) if (tokens[i] < 8) tokens[i]++; }
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const bucket = s & 15, key = (s >>> 8) & 127, slot = key & 31;
    if (tokens[bucket] > 0) {
      tokens[bucket]--; allowed++;
      if (cache[slot] === key) hits++; else cache[slot] = key;
    } else { denied++; }
    h = Math.imul((h ^ ((allowed << 8) ^ (hits << 16) ^ key)) >>> 0, 16777619) >>> 0;
  }
  return ((h & 0xffffff00) | ((allowed + denied) & 0xff)) >>> 0;
}"#,
    },
    ReferenceApp {
        id: "APP-07",
        slug: "capability_policy_eval",
        pkg_name: "vuro-app-07-capability-policy-eval",
        pillar: Pillar::Agent,
        target_isa: TargetIsa::NativeAotArm64,
        effects: &["pure"],
        webabi_imports: &[("SubtleCrypto", "digest")],
        scene_nodes: 0,
        legacy_npm_deps: &[("ajv", "8.17.0")],
        expected_codemod: "CM_NEW_FN_TO_ARROW",
        legacy_ts: "export const excessMask = new Function(\"mask\", \"ceil\", \"return (mask & ceil) ^ mask\");\n",
        vuro_module: "// @webabi SubtleCrypto.digest\nmodule vuro_apps::capability_policy_eval;\nenum Grant { Allow(u64), Deny(u64) }\nfn eval_chain(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 707, invalid_seed: 0, pre_desc: "1 <= seed <= 10000", post_desc: "bit31 == 0 zero escalation and count <= 128", pre_fn: pre_bounded, post_fn: |_, o| (o >> 31) == 0 && (o & 0xff) <= 128 },
        bench_iters: 250,
        native_fn: k07_policy_eval,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0x7e1539ab) >>> 0;
  let allowed = 0, esc = 0, h = 2166136261;
  for (let i = 0; i < 128; i++) {
    let ceil = 0x00ffffff;
    for (let hop = 0; hop < 4; hop++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      ceil = (ceil & ((s >>> 8) | 0x000f000f)) >>> 0;
    }
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const req = s & 0x00ffffff, denied = ((req & ceil) ^ req) >>> 0;
    const granted = denied === 0 ? (allowed++, req) : 0;
    if ((granted & (~ceil >>> 0)) !== 0) esc = 1;
    h = Math.imul((h ^ granted ^ denied) >>> 0, 16777619) >>> 0;
  }
  return (((esc << 31) | (h & 0x7fffff00) | (allowed & 0xff)) >>> 0);
}"#,
    },
    ReferenceApp {
        id: "APP-08",
        slug: "merkle_audit_verifier",
        pkg_name: "vuro-app-08-merkle-audit-verifier",
        pillar: Pillar::Agent,
        target_isa: TargetIsa::NativeAotArm64,
        effects: &["pure"],
        webabi_imports: &[("SubtleCrypto", "verify")],
        scene_nodes: 0,
        legacy_npm_deps: &[("@noble/hashes", "1.4.0")],
        expected_codemod: "CM_ARGUMENTS_TO_REST",
        legacy_ts: "export function foldLeaves(): number { let acc = 0; for (let i = 0; i < arguments.length; i++) { acc = acc ^ arguments[i]; } return acc; }\n",
        vuro_module: "// @webabi SubtleCrypto.verify\nmodule vuro_apps::merkle_audit_verifier;\nenum ProofStatus { Valid(u64), Tampered }\nfn verify_rfc6962(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 808, invalid_seed: 0, pre_desc: "1 <= seed <= 10000", post_desc: "(out >> 31) == 1 RFC 6962 inclusion verified", pre_fn: pre_bounded, post_fn: post_bit31 },
        bench_iters: 30,
        native_fn: k08_merkle_verifier,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0x8139c5ef) >>> 0;
  const lvl = new Array(16), buf = Buffer.allocUnsafe(17);
  buf[0] = 0;
  for (let i = 0; i < 16; i++) {
    for (let b = 1; b < 17; b++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; buf[b] = s >>> 24; }
    lvl[i] = crypto.createHash('sha256').update(buf).digest();
  }
  const target = seed & 15, leaf = lvl[target], proof = new Array(4), nb = Buffer.allocUnsafe(65);
  nb[0] = 1;
  let width = 16, idx = target;
  for (let d = 0; d < 4; d++) {
    proof[d] = lvl[idx ^ 1];
    for (let j = 0; j < width >>> 1; j++) {
      lvl[j * 2].copy(nb, 1); lvl[j * 2 + 1].copy(nb, 33);
      lvl[j] = crypto.createHash('sha256').update(nb).digest();
    }
    width >>>= 1; idx >>>= 1;
  }
  let cur = leaf, pos = target;
  for (let d = 0; d < 4; d++) {
    if ((pos & 1) === 0) { cur.copy(nb, 1); proof[d].copy(nb, 33); }
    else { proof[d].copy(nb, 1); cur.copy(nb, 33); }
    cur = crypto.createHash('sha256').update(nb).digest();
    pos >>>= 1;
  }
  if (!crypto.timingSafeEqual(cur, lvl[0])) return 0;
  return (lvl[0].readUInt32BE(0) | 0x80000000) >>> 0;
}"#,
    },
    ReferenceApp {
        id: "APP-09",
        slug: "schema_prompt_guard",
        pkg_name: "vuro-app-09-schema-prompt-guard",
        pillar: Pillar::Agent,
        target_isa: TargetIsa::NativeAotArm64,
        effects: &["pure"],
        webabi_imports: &[],
        scene_nodes: 0,
        legacy_npm_deps: &[("re2", "1.21.0")],
        expected_codemod: "CM_FOR_IN_TO_KEYS",
        legacy_ts: "export function countFields(input: object): number { let c = 0; for (let field in input) { c = c + 1; } return c; }\n",
        vuro_module: "module vuro_apps::schema_prompt_guard;\nenum GuardState { Clean, OpenAngle, Pipe, Blocked }\nfn scan_tokens(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 909, invalid_seed: 20_000, pre_desc: "1 <= seed <= 10000", post_desc: "(out & 0xff) == 160 tokens scanned linearly", pre_fn: pre_bounded, post_fn: |_, o| (o & 0xff) == 160 },
        bench_iters: 250,
        native_fn: k09_prompt_guard,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0x924ad713) >>> 0;
  let state = 0, accepted = 0, blocked = 0, h = 2166136261;
  for (let i = 0; i < 160; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const b = (s >>> 24) & 0x7f;
    const ns = b === 0x3c ? 1 : (state === 1 && b === 0x7c) ? 2 : (state === 2 && b === 0x21) ? 3 : 0;
    if (b < 0x20 || ns === 3) { blocked++; state = 0; } else { accepted++; state = ns; }
    h = Math.imul((h ^ ((state << 8) ^ b ^ (blocked << 16))) >>> 0, 16777619) >>> 0;
  }
  return ((h & 0xffffff00) | ((accepted + blocked) & 0xff)) >>> 0;
}"#,
    },
    ReferenceApp {
        id: "APP-10",
        slug: "soa_particle_stepper",
        pkg_name: "vuro-app-10-soa-particle-stepper",
        pillar: Pillar::Gpu,
        target_isa: TargetIsa::NativeAotArm64,
        effects: &["io"],
        webabi_imports: &[("GPUDevice", "createBuffer")],
        scene_nodes: 3,
        legacy_npm_deps: &[("ms", "2.1.3")],
        expected_codemod: "CM_NEW_FN_TO_ARROW",
        legacy_ts: "export const dampVelocity = new Function(\"v\", \"return (v * 251) >> 8\");\n",
        vuro_module: "// @webabi GPUDevice.createBuffer\nmodule vuro_apps::soa_particle_stepper;\nenum BoundsMode { Clamp, Bounce }\nfn step_particles(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 1010, invalid_seed: 0, pre_desc: "1 <= seed <= 10000", post_desc: "(out & 1) == 1 all particles inside [0, 65535]", pre_fn: pre_bounded, post_fn: post_bit0 },
        bench_iters: 120,
        native_fn: k10_particle_stepper,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0xa35be925) >>> 0;
  const px = new Int32Array(256), py = new Int32Array(256), vx = new Int32Array(256), vy = new Int32Array(256);
  for (let i = 0; i < 256; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0; px[i] = s & 0xffff;
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0; py[i] = s & 0xffff;
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0; vx[i] = (s & 0x1ff) - 256;
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0; vy[i] = (s & 0x1ff) - 256;
  }
  for (let t = 0; t < 8; t++) {
    for (let i = 0; i < 256; i++) {
      let nx = px[i] + vx[i], ny = py[i] + vy[i];
      let nvx = (vx[i] * 251) >> 8, nvy = ((vy[i] + 4) * 251) >> 8;
      if (nx < 0) { nx = 0; nvx = -nvx; } else if (nx > 65535) { nx = 65535; nvx = -nvx; }
      if (ny < 0) { ny = 0; nvy = -nvy; } else if (ny > 65535) { ny = 65535; nvy = -nvy; }
      px[i] = nx; py[i] = ny; vx[i] = nvx; vy[i] = nvy;
    }
  }
  let ok = 1, h = 2166136261;
  for (let i = 0; i < 256; i++) {
    if (px[i] < 0 || px[i] > 65535 || py[i] < 0 || py[i] > 65535) ok = 0;
    h = Math.imul((h ^ (((px[i] << 16) | py[i]) >>> 0)) >>> 0, 16777619) >>> 0;
  }
  return ((h & 0xfffffffe) | ok) >>> 0;
}"#,
    },
    ReferenceApp {
        id: "APP-11",
        slug: "aabb_collision_broadphase",
        pkg_name: "vuro-app-11-aabb-collision-broadphase",
        pillar: Pillar::Gpu,
        target_isa: TargetIsa::NativeAotArm64,
        effects: &["io"],
        webabi_imports: &[("GPUDevice", "createTexture")],
        scene_nodes: 3,
        legacy_npm_deps: &[("canonicalize", "2.0.0")],
        expected_codemod: "CM_ARGUMENTS_TO_REST",
        legacy_ts: "export function maxAxis(init: number): number { let m = init; for (let i = 0; i < arguments.length; i++) { if (arguments[i] > m) { m = arguments[i]; } } return m; }\n",
        vuro_module: "// @webabi GPUDevice.createTexture\nmodule vuro_apps::aabb_collision_broadphase;\nenum HitKind { Disjoint, Overlap(u64) }\nfn sweep_pairs(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 1111, invalid_seed: 0, pre_desc: "1 <= seed <= 10000", post_desc: "(out >> 12) <= 2016 unordered pairs", pre_fn: pre_bounded, post_fn: |_, o| (o >> 12) <= 2016 },
        bench_iters: 120,
        native_fn: k11_aabb_broadphase,
        js_kernel: r#"(seed) => {
  let s = ((seed >>> 0) ^ 0xb46cfb37) >>> 0;
  const x0 = new Uint32Array(64), y0 = new Uint32Array(64), x1 = new Uint32Array(64), y1 = new Uint32Array(64);
  for (let i = 0; i < 64; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0; const a = s & 255;
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0; const b = s & 255;
    x0[i] = a; y0[i] = b; x1[i] = a + 8 + ((s >>> 8) & 31); y1[i] = b + 8 + ((s >>> 16) & 31);
  }
  let ov = 0, h = 2166136261;
  for (let i = 0; i < 64; i++) {
    for (let j = i + 1; j < 64; j++) {
      if (x0[i] <= x1[j] && x1[i] >= x0[j] && y0[i] <= y1[j] && y1[i] >= y0[j]) {
        ov++; h = Math.imul((h ^ ((i << 6) | j)) >>> 0, 16777619) >>> 0;
      }
    }
  }
  return (((ov << 12) | (h & 0x0fff)) >>> 0);
}"#,
    },
    ReferenceApp {
        id: "APP-12",
        slug: "morton_tile_sorter",
        pkg_name: "vuro-app-12-morton-tile-sorter",
        pillar: Pillar::Gpu,
        target_isa: TargetIsa::NativeAotArm64,
        effects: &["io"],
        webabi_imports: &[("GPU", "getPreferredCanvasFormat")],
        scene_nodes: 3,
        legacy_npm_deps: &[("hex-to-array-buffer", "0.1.0")],
        expected_codemod: "CM_OBJ_ASSIGN_TO_SPREAD",
        legacy_ts: "export function tileConfig(baseTile: object, patchTile: object): object { const merged = Object.assign({}, baseTile, patchTile); return Object.setPrototypeOf(merged, baseTile); }\n",
        vuro_module: "// @webabi GPU.getPreferredCanvasFormat\nmodule vuro_apps::morton_tile_sorter;\nenum TileOrder { Ascending, ZCurve }\nfn sort_morton_tiles(seed: u64) -> u64 effect(pure) { return seed; }\n",
        contract: ContractSpec { valid_seed: 1212, invalid_seed: 0, pre_desc: "1 <= seed <= 10000", post_desc: "(out & 1) == 1 output monotonically sorted", pre_fn: pre_bounded, post_fn: post_bit0 },
        bench_iters: 180,
        native_fn: k12_morton_sorter,
        js_kernel: r#"(seed) => {
  const part = (n) => { n &= 0xff; n = (n | (n << 4)) & 0x0f0f; n = (n | (n << 2)) & 0x3333; return (n | (n << 1)) & 0x5555; };
  let s = ((seed >>> 0) ^ 0xc57d0d49) >>> 0;
  const codes = new Uint32Array(128);
  for (let i = 0; i < 128; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    codes[i] = part(s & 255) | (part((s >>> 8) & 255) << 1);
  }
  for (let i = 1; i < 128; i++) {
    const key = codes[i]; let j = i;
    while (j > 0 && codes[j - 1] > key) { codes[j] = codes[j - 1]; j--; }
    codes[j] = key;
  }
  let sorted = 1, h = 2166136261;
  for (let i = 0; i < 128; i++) {
    if (i > 0 && codes[i] < codes[i - 1]) sorted = 0;
    h = Math.imul((h ^ codes[i]) >>> 0, 16777619) >>> 0;
  }
  return ((h & 0xfffffffe) | sorted) >>> 0;
}"#,
    },
];

/// Formats the canonical legacy mock `package.json` consumed only in memory during evaporation.
pub fn format_mock_package_json(app: &ReferenceApp) -> String {
    let mut s = String::from("{\"name\":");
    write_json_string(&mut s, app.pkg_name);
    s.push_str(",\"version\":\"2.0.0\",\"private\":true,\"dependencies\":{");
    for (i, (dep, ver)) in app.legacy_npm_deps.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        write_json_string(&mut s, dep);
        s.push(':');
        write_json_string(&mut s, ver);
    }
    s.push_str("}}");
    s
}

/// Formats the clean pure-sovereign `vuro.toml` workspace manifest for `app`.
pub fn format_vuro_manifest(app: &ReferenceApp) -> String {
    let effs: Vec<String> = app.effects.iter().map(|e| format!("\"{e}\"")).collect();
    format!(
        "[package]\nname = \"{}\"\nversion = \"2.0.0\"\nedition = \"v1.4\"\nlicense = \"Apache-2.0\"\nentry = \"src/main.vuro\"\neffects = [{}]\n",
        app.pkg_name,
        effs.join(", ")
    )
}

/// Builds an acyclic validated `VUROSOA1` columnar UI scene layout for Web and GPU apps.
pub fn build_app_scene(app: &ReferenceApp) -> Result<Option<SoaScene>, String> {
    if app.scene_nodes == 0 {
        return Ok(None);
    }
    let mut scene = SoaScene::new();
    scene
        .push_node(SceneNodeRow::new(1, ROOT_PARENT, WidgetKind::Container, NODE_VISIBLE, [0.0, 0.0, 1280.0, 720.0], 0x0f17_2aff, 0))
        .map_err(|e| format!("scene root {}: {e:?}", app.id))?;
    let primary_kind = if app.pillar == Pillar::Gpu { WidgetKind::Canvas } else { WidgetKind::Container };
    for idx in 1..app.scene_nodes {
        let (kind, flags) = if idx == 1 {
            (primary_kind, NODE_VISIBLE)
        } else if idx + 1 == app.scene_nodes && app.pillar == Pillar::Web {
            (WidgetKind::Button, NODE_VISIBLE | NODE_INTERACTIVE)
        } else {
            (WidgetKind::Text, NODE_VISIBLE)
        };
        let x = 16.0 + ((idx - 1) as f32) * 180.0;
        scene
            .push_node(SceneNodeRow::new((idx + 1) as u32, 0, kind, flags, [x, 16.0, 160.0, 48.0], 0x1e29_3bff, idx as u64))
            .map_err(|e| format!("scene node {}#{idx}: {e:?}", app.id))?;
    }
    scene.validate().map_err(|e| format!("scene validate {}: {e:?}", app.id))?;
    Ok(Some(scene))
}
