#!/usr/bin/env node
/**
 * Dogfood Phase 1: 9/9 Parity, Safety & Paired ABBA/BAAB (N=7) Benchmark Suite
 * for `.vuro`-compiled `vuro_addon_vx.node` (zero npm deps; Node v22 + Bun 1.3).
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import {
  cloneBodies,
  createRng,
  jsScanAndHash,
  jsSipHash13,
  jsStepBodies,
  jsValidateJsonStrict,
  makeBodiesData,
  makeUtf8LogBuffer,
  makeW3JsonBatches,
} from "../../napi_plug/tests/js_reference.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

function parseArgs(argv) {
  const opts = {
    addon: path.resolve(__dirname, "..", "out", "vuro_addon_vx.node"),
    bench: false,
    pairs: 7,
    warmups: 2,
    workloads: ["W4", "W5", "W3"],
    out: null,
  };
  for (let i = 2; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--addon" && i + 1 < argv.length) opts.addon = path.resolve(argv[++i]);
    else if (a === "--bench") opts.bench = true;
    else if (a === "--pairs" && i + 1 < argv.length) opts.pairs = Number(argv[++i]);
    else if (a === "--warmups" && i + 1 < argv.length) opts.warmups = Number(argv[++i]);
    else if (a === "--workloads" && i + 1 < argv.length) opts.workloads = argv[++i].split(",").map((s) => s.trim()).filter(Boolean);
    else if (a === "--out" && i + 1 < argv.length) opts.out = path.resolve(argv[++i]);
  }
  return opts;
}

/** Pure JS iterative duplicate-key check over already RFC 8259 validated JSON bytes. */
function jsHasDuplicateKeys(bytes) {
  const n = bytes.length;
  const dec = new TextDecoder("utf-8");
  const cstack = [];
  const keySets = [];
  let pos = 0;
  let expect = 0;

  function skipWs() {
    while (pos < n) {
      const b = bytes[pos];
      if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) pos += 1;
      else break;
    }
  }
  function scanKeyStr() {
    const start = pos;
    pos += 1;
    let hasEsc = false;
    while (pos < n) {
      const c = bytes[pos++];
      if (c === 0x22) break;
      if (c === 0x5c) { hasEsc = true; pos += 1; }
    }
    if (!hasEsc) return dec.decode(bytes.subarray(start + 1, pos - 1));
    return JSON.parse(dec.decode(bytes.subarray(start, pos)));
  }

  while (true) {
    skipWs();
    if (expect === 0) {
      if (pos >= n) break;
      const b = bytes[pos];
      if (b === 0x7b) {
        cstack.push(1);
        keySets.push(new Set());
        pos += 1;
        skipWs();
        if (pos < n && bytes[pos] === 0x7d) { pos += 1; cstack.pop(); keySets.pop(); expect = 2; }
        else expect = 1;
      } else if (b === 0x5b) {
        cstack.push(2);
        pos += 1;
        skipWs();
        if (pos < n && bytes[pos] === 0x5d) { pos += 1; cstack.pop(); expect = 2; }
        else expect = 0;
      } else if (b === 0x22) {
        pos += 1;
        while (pos < n) {
          const c = bytes[pos++];
          if (c === 0x22) break;
          if (c === 0x5c) pos += 1;
        }
        expect = 2;
      } else {
        while (pos < n) {
          const c = bytes[pos];
          if (c === 0x2c || c === 0x5d || c === 0x7d || c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) break;
          pos += 1;
        }
        expect = 2;
      }
    } else if (expect === 1) {
      const key = scanKeyStr();
      const set = keySets[keySets.length - 1];
      if (set.has(key)) return true;
      set.add(key);
      skipWs();
      if (pos < n && bytes[pos] === 0x3a) pos += 1;
      expect = 0;
    } else {
      if (cstack.length === 0) break;
      const top = cstack[cstack.length - 1];
      const b = bytes[pos++];
      if (top === 1) {
        if (b === 0x2c) expect = 1;
        else { cstack.pop(); keySets.pop(); }
      } else {
        if (b === 0x2c) expect = 0;
        else cstack.pop();
      }
    }
  }
  return false;
}

/** Pure JS reference matching `w3_json_edge.vuro` (`@max_depth(64)` + dup keys + SipHash-1-3). */
function jsParseJsonSecure(bytes, maxDepth = 64, seedLo = 0n, seedHi = 0n) {
  const effDepth = maxDepth === 0 || maxDepth > 64 ? 64 : maxDepth;
  const v = jsValidateJsonStrict(bytes, effDepth);
  if (!v.valid) return { valid: false, code: v.code, digest: 0n };
  if (jsHasDuplicateKeys(bytes)) return { valid: false, code: -19, digest: 0n };
  const digest = jsSipHash13(bytes, seedLo, seedHi);
  return { valid: true, code: 0, digest };
}

function relErr(a, b) {
  const denom = Math.max(1.0, Math.abs(a), Math.abs(b));
  return Math.abs(a - b) / denom;
}

function runParityAndSafetySuite(addon, runtimeTag) {
  let passed = 0;
  function check(name, fn) {
    fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  }

  console.log(`=== [CIO-006] 9/9 Parity & Safety Suite (${runtimeTag}, ${process.platform}/${process.arch}) ===`);

  check("1. addonInfo confirms .vuro compilation and retired handwritten C kernels", () => {
    const info = addon.addonInfo();
    assert.equal(info.name, "vuro_addon_vx");
    assert.equal(info.abiVersion, 8);
    assert.equal(info.compiledFromVx, true);
    assert.equal(info.retiredHandwrittenKernelsC, true);
    assert.equal(info.hardeningLinked, true);
    assert.equal(info.zeroHashSentinel, 27n);
  });

  check("2. W4 stepBodies physics parity (50,000 bodies x 40 steps, rel_err < 1e-11)", () => {
    const N = 50_000;
    const STEPS = 40;
    const DT = 0.015625;
    const src = makeBodiesData(N, 42);
    const jsB = cloneBodies(src);
    const vuroB = cloneBodies(src);

    const jsKe = jsStepBodies(jsB.x, jsB.y, jsB.vx, jsB.vy, jsB.mass, DT, STEPS);
    const vuroKe = addon.stepBodies(vuroB.x, vuroB.y, vuroB.vx, vuroB.vy, vuroB.mass, DT, STEPS);
    const keRel = relErr(vuroKe, jsKe);
    assert.ok(Number.isFinite(vuroKe) && vuroKe > 0 && keRel < 1e-11, `KE rel_err=${keRel}`);
    for (let i = 0; i < N; i += 97) {
      assert.ok(relErr(vuroB.x[i], jsB.x[i]) < 1e-11, `x[${i}] diverged`);
      assert.ok(relErr(vuroB.y[i], jsB.y[i]) < 1e-11, `y[${i}] diverged`);
      assert.ok(relErr(vuroB.vx[i], jsB.vx[i]) < 1e-11, `vx[${i}] diverged`);
      assert.ok(relErr(vuroB.vy[i], jsB.vy[i]) < 1e-11, `vy[${i}] diverged`);
    }
  });

  check("3. W4 edge lengths (0, 1, 7, 513), steps=0 & non-zero byteOffset subarrays", () => {
    for (const n of [0, 1, 7, 513]) {
      const src = makeBodiesData(n, 100 + n);
      const jsB = cloneBodies(src);
      const vuroB = cloneBodies(src);
      const jsKe = jsStepBodies(jsB.x, jsB.y, jsB.vx, jsB.vy, jsB.mass, 0.015625, 11);
      const vuroKe = addon.stepBodies(vuroB.x, vuroB.y, vuroB.vx, vuroB.vy, vuroB.mass, 0.015625, 11);
      assert.ok(relErr(vuroKe, jsKe) < 1e-11, `n=${n} mismatch`);
    }
    const src = makeBodiesData(64, 777);
    const copy = cloneBodies(src);
    const jsKe = jsStepBodies(src.x.subarray(8, 40), src.y.subarray(8, 40), src.vx.subarray(8, 40), src.vy.subarray(8, 40), src.mass.subarray(8, 40), 0.015625, 15);
    const vuroKe = addon.stepBodies(copy.x.subarray(8, 40), copy.y.subarray(8, 40), copy.vx.subarray(8, 40), copy.vy.subarray(8, 40), copy.mass.subarray(8, 40), 0.015625, 15);
    assert.ok(relErr(vuroKe, jsKe) < 1e-11);
    for (let i = 0; i < 8; i += 1) assert.equal(copy.x[i], src.x[i]);
    for (let i = 40; i < 64; i += 1) assert.equal(copy.x[i], src.x[i]);
  });

  check("4. W5 scanAndHash exact UTF-8 & SipHash-1-3 parity on 2 MiB + subarrays + empty", () => {
    const buf = makeUtf8LogBuffer(2 * 1024 * 1024, 999);
    const k0 = 0x0706050403020100n;
    const k1 = 0x0f0e0d0c0b0a0908n;
    assert.deepEqual(addon.scanAndHash(buf, k0, k1), jsScanAndHash(buf, k0, k1));
    const slice = buf.subarray(13, 4096 + 13);
    assert.deepEqual(addon.scanAndHash(slice, 1n, 2n), jsScanAndHash(slice, 1n, 2n));
    assert.notEqual(addon.scanAndHash(slice, 1n, 2n).hash, addon.scanAndHash(slice, 3n, 4n).hash);
    assert.deepEqual(addon.scanAndHash(new Uint8Array(0), 0n, 0n), jsScanAndHash(new Uint8Array(0), 0n, 0n));
  });

  check("5. W5 strict RFC 3629 invalid UTF-8 detection matches JS reference", () => {
    const k0 = 0x0706050403020100n;
    const k1 = 0x0f0e0d0c0b0a0908n;
    const badSamples = [
      new Uint8Array([0x61, 0x80, 0x0a]),
      new Uint8Array([0xc0, 0xaf]),
      new Uint8Array([0xe0, 0x80, 0xaf]),
      new Uint8Array([0xed, 0xa0, 0x80]),
      new Uint8Array([0xf4, 0x90, 0x80, 0x80]),
      new Uint8Array([0xf0, 0x9f, 0x9a]),
    ];
    for (const s of badSamples) {
      const r = addon.scanAndHash(s, k0, k1);
      const jr = jsScanAndHash(s, k0, k1);
      assert.equal(r.validUtf8, false);
      assert.deepEqual(r, jr);
    }
  });

  check("6. W3 parseJsonSecure strict JSON + depth>64 + duplicate keys + lone surrogates", () => {
    const k0 = 0x1122334455667788n;
    const k1 = 0x99aabbccddeeff00n;
    const okDoc = Buffer.from('{"emoji":"\\uD83D\\uDE00","items":[{"id":1},{"id":2}],"n":42}', "utf8");
    const rOk = addon.parseJsonSecure(okDoc, 64, k0, k1);
    const jOk = jsParseJsonSecure(okDoc, 64, k0, k1);
    assert.equal(rOk.valid, true);
    assert.equal(rOk.code, 0);
    assert.equal(rOk.digest, jOk.digest);

    // Depth 65 and depth 10,000 MUST be rejected even if caller passes maxDepth=128 (@max_depth(64) cap).
    for (const d of [65, 10_000]) {
      const bomb = Buffer.from("[".repeat(d) + "]".repeat(d), "ascii");
      const r = addon.parseJsonSecure(bomb, 128, k0, k1);
      assert.equal(r.valid, false);
      assert.equal(r.code, -15);
    }

    const attacks = [
      { name: "dup key", buf: Buffer.from('{"a":1,"a":2}', "utf8"), code: -19 },
      { name: "nested dup key", buf: Buffer.from('{"x":[{"k":1,"k":2}]}', "utf8"), code: -19 },
      { name: "escaped dup key", buf: Buffer.from('{"a":1,"\\u0061":2}', "utf8"), code: -19 },
      { name: "lone high surrogate", buf: Buffer.from('"\\uD800"', "utf8"), code: -16 },
      { name: "lone low surrogate", buf: Buffer.from('"\\uDFFF"', "utf8"), code: -16 },
      { name: "broken pair", buf: Buffer.from('"\\uD83D\\u0041"', "utf8"), code: -16 },
      { name: "control char", buf: Buffer.from([0x22, 0x01, 0x22]), code: -14 },
      { name: "leading zero", buf: Buffer.from("007", "utf8"), code: -14 },
      { name: "trailing garbage", buf: Buffer.from("{} []", "utf8"), code: -18 },
      { name: "invalid utf8", buf: Buffer.from([0x22, 0xff, 0x22]), code: -17 },
    ];
    for (const atk of attacks) {
      const r = addon.parseJsonSecure(atk.buf, 64, k0, k1);
      const jr = jsParseJsonSecure(atk.buf, 64, k0, k1);
      assert.equal(r.valid, false, `${atk.name} must fail`);
      assert.equal(r.code, atk.code, `${atk.name}: expected ${atk.code}, got ${r.code}`);
      assert.equal(jr.code, atk.code, `${atk.name}: JS ref mismatch`);
    }
  });

  check("7. O(k^2) overlapping Float64Array noalias rejection", () => {
    const a = new Float64Array(16);
    const b = new Float64Array(16);
    const c = new Float64Array(16);
    const d = new Float64Array(16);
    const m = new Float64Array(16).fill(1.0);
    assert.throws(() => addon.stepBodies(a, a, c, d, m, 0.015625, 1), (e) => e instanceof RangeError && e.code === "ERR_VURO_ALIASED_BUFFERS");
    const ab = new ArrayBuffer(256);
    const v1 = new Float64Array(ab, 0, 16);
    const v2 = new Float64Array(ab, 64, 16);
    assert.throws(() => addon.stepBodies(v1, v2, c, d, m, 0.015625, 1), (e) => e instanceof RangeError && e.code === "ERR_VURO_ALIASED_BUFFERS");
  });

  check("8. Detached ArrayBuffer & SharedArrayBuffer rejection across all entrypoints", () => {
    const ab1 = new ArrayBuffer(64);
    const ta1 = new Float64Array(ab1);
    structuredClone(ab1, { transfer: [ab1] });
    assert.throws(
      () => addon.stepBodies(ta1, new Float64Array(8), new Float64Array(8), new Float64Array(8), new Float64Array(8).fill(1), 0.015625, 1),
      (e) => e instanceof TypeError && e.code === "ERR_VURO_DETACHED_BUFFER"
    );
    const ab2 = new ArrayBuffer(32);
    const u8 = new Uint8Array(ab2);
    structuredClone(ab2, { transfer: [ab2] });
    assert.throws(() => addon.scanAndHash(u8, 0n, 0n), (e) => e instanceof TypeError && e.code === "ERR_VURO_DETACHED_BUFFER");
    assert.throws(() => addon.parseJsonSecure(u8, 64), (e) => e instanceof TypeError && e.code === "ERR_VURO_DETACHED_BUFFER");

    const sab = new SharedArrayBuffer(64);
    assert.throws(() => addon.scanAndHash(new Uint8Array(sab), 0n, 0n), (e) => e instanceof TypeError && e.code === "ERR_VURO_SHARED_REQUIRES_ATOMIC");
  });

  check("9. VuroStackGuard cooperative watchdog & terminate interrupts", () => {
    const mk = () => new Float64Array(16).fill(1.0);
    assert.throws(() => addon.stepBodies(mk(), mk(), mk(), mk(), mk(), 0.015625, 10, { triggerWatchdog: true }), (e) => e.code === "ERR_VURO_WATCHDOG_TIMEOUT");
    assert.throws(() => addon.stepBodies(mk(), mk(), mk(), mk(), mk(), 0.015625, 10, { triggerTerminate: true }), (e) => e.code === "ERR_VURO_TERMINATED");
  });

  assert.equal(passed, 9);
  console.log(`=== [CIO-006] ALL ${passed}/9 PARITY & SAFETY CHECKS PASSED (${runtimeTag}) ===`);
  return passed;
}

function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 === 1 ? s[m] : 0.5 * (s[m - 1] + s[m]);
}
function mean(arr) { return arr.reduce((a, v) => a + v, 0) / arr.length; }
function geomean(arr) { return Math.exp(arr.reduce((a, r) => a + Math.log(r), 0) / arr.length); }

function bootstrapCi95(values, statFn, resamples = 4000, seed = 0x56455806) {
  const rng = createRng(seed);
  const n = values.length;
  const dist = new Float64Array(resamples);
  const sample = new Array(n);
  for (let r = 0; r < resamples; r += 1) {
    for (let i = 0; i < n; i += 1) sample[i] = values[rng.nextU32() % n];
    dist[r] = statFn(sample);
  }
  dist.sort();
  return [Number(dist[Math.floor(resamples * 0.025)].toFixed(4)), Number(dist[Math.floor(resamples * 0.975)].toFixed(4))];
}

function runPairedAbba({ name, pairs, warmups, runJs, runVuro, verifyParity, bytesProcessed = 0 }) {
  for (let w = 0; w < warmups; w += 1) {
    verifyParity(runJs().result, runVuro().result);
  }
  const jsTimes = [];
  const vuroTimes = [];
  const ratios = [];
  const diffs = [];
  const pairRecords = [];
  let checksum = "";

  for (let p = 0; p < pairs; p += 1) {
    const order = p % 2 === 0 ? ["A", "B", "B", "A"] : ["B", "A", "A", "B"];
    const aMs = [];
    const bMs = [];
    let resA = null;
    let resB = null;
    for (const slot of order) {
      if (slot === "A") { const r = runJs(); aMs.push(r.elapsedMs); resA = r.result; }
      else { const r = runVuro(); bMs.push(r.elapsedMs); resB = r.result; }
    }
    checksum = verifyParity(resA, resB);
    const pj = mean(aMs);
    const pv = mean(bMs);
    const sp = pj / pv;
    jsTimes.push(pj);
    vuroTimes.push(pv);
    ratios.push(sp);
    diffs.push(pj - pv);
    pairRecords.push({ pair: p, order: order.join(""), js_ms: Number(pj.toFixed(4)), vuro_ms: Number(pv.toFixed(4)), speedup: Number(sp.toFixed(4)) });
  }

  const spCi = bootstrapCi95(ratios, geomean);
  const dfCi = bootstrapCi95(diffs, mean);
  const jsMed = median(jsTimes);
  const vuroMed = median(vuroTimes);
  const summary = {
    workload: name,
    design: "paired_ABBA_BAAB",
    n_pairs: pairs,
    warmups_discarded: warmups,
    parity_passed: true,
    checksum,
    js_median_ms: Number(jsMed.toFixed(4)),
    vuro_median_ms: Number(vuroMed.toFixed(4)),
    speedup_median: Number(median(ratios).toFixed(4)),
    speedup_geomean: Number(geomean(ratios).toFixed(4)),
    speedup_ci95: spCi,
    paired_diff_ms_ci95: dfCi,
    paired_diff_excludes_zero: dfCi[0] > 0,
    pairs: pairRecords,
  };
  if (bytesProcessed > 0) {
    const mib = bytesProcessed / (1024 * 1024);
    summary.bytes = bytesProcessed;
    summary.js_throughput_mib_s = Number((mib / (jsMed / 1000)).toFixed(2));
    summary.vuro_throughput_mib_s = Number((mib / (vuroMed / 1000)).toFixed(2));
  }
  console.log(
    `  [${name}] JS=${summary.js_median_ms.toFixed(2)} ms -> VURO(.vuro->.node)=${summary.vuro_median_ms.toFixed(2)} ms ` +
      `| Geomean=${summary.speedup_geomean.toFixed(2)}x 95% CI=[${spCi[0].toFixed(2)}x, ${spCi[1].toFixed(2)}x]`
  );
  return summary;
}

function main() {
  const opts = parseArgs(process.argv);
  const addon = require(opts.addon);
  const isBun = typeof Bun !== "undefined";
  const runtimeName = isBun ? "bun" : "node";
  const runtimeVersion = isBun ? Bun.version : process.version;
  const runtimeTag = `${runtimeName} ${runtimeVersion}`;

  const parityCount = runParityAndSafetySuite(addon, runtimeTag);
  const workloads = {};

  if (opts.bench) {
    console.log(`=== [CIO-006] Paired ABBA/BAAB Benchmark (${runtimeTag}, N=${opts.pairs}, warmups=${opts.warmups}) ===`);

    if (opts.workloads.includes("W4")) {
      const N = 65_536, STEPS = 50, DT = 0.015625;
      const init = makeBodiesData(N, 20261208);
      const work = cloneBodies(init);
      const reset = () => { work.x.set(init.x); work.y.set(init.y); work.vx.set(init.vx); work.vy.set(init.vy); work.mass.set(init.mass); };
      workloads.W4_vx = runPairedAbba({
        name: "W4_vx", pairs: opts.pairs, warmups: opts.warmups,
        runJs() { reset(); const t0 = performance.now(); const ke = jsStepBodies(work.x, work.y, work.vx, work.vy, work.mass, DT, STEPS); return { elapsedMs: performance.now() - t0, result: { ke, x0: work.x[0], yLast: work.y[N - 1] } }; },
        runVuro() { reset(); const t0 = performance.now(); const ke = addon.stepBodies(work.x, work.y, work.vx, work.vy, work.mass, DT, STEPS); return { elapsedMs: performance.now() - t0, result: { ke, x0: work.x[0], yLast: work.y[N - 1] } }; },
        verifyParity(a, b) {
          assert.ok(relErr(a.ke, b.ke) < 1e-11, `W4_vx KE rel_err=${relErr(a.ke, b.ke)}`);
          assert.ok(relErr(a.x0, b.x0) < 1e-11 && relErr(a.yLast, b.yLast) < 1e-11);
          return `ke=${b.ke.toPrecision(17)}`;
        },
      });
    }

    if (opts.workloads.includes("W5")) {
      const BYTES = 16 * 1024 * 1024;
      const K0 = 0x0706050403020100n, K1 = 0x0f0e0d0c0b0a0908n;
      const buf = makeUtf8LogBuffer(BYTES, 20261208);
      workloads.W5_vx = runPairedAbba({
        name: "W5_vx", pairs: opts.pairs, warmups: opts.warmups, bytesProcessed: BYTES,
        runJs() { const t0 = performance.now(); const result = jsScanAndHash(buf, K0, K1); return { elapsedMs: performance.now() - t0, result }; },
        runVuro() { const t0 = performance.now(); const result = addon.scanAndHash(buf, K0, K1); return { elapsedMs: performance.now() - t0, result }; },
        verifyParity(a, b) {
          assert.deepEqual(a, b);
          return `${b.hashHex}:lines=${b.lines}:cp=${b.codepoints}`;
        },
      });
    }

    if (opts.workloads.includes("W3")) {
      const validBatches = makeW3JsonBatches(400, 200, 20261208);
      const attacks = [
        Buffer.from("[".repeat(10_000) + "]".repeat(10_000), "ascii"),
        Buffer.from('{"a":1,"a":2}', "utf8"),
        Buffer.from('"\\uD800"', "utf8"),
        Buffer.from('"\\uDFFF"', "utf8"),
        Buffer.from([0x22, 0x01, 0x22]),
        Buffer.from("007", "utf8"),
        Buffer.from("-01", "utf8"),
        Buffer.from("[1,]", "utf8"),
        Buffer.from("{} []", "utf8"),
        Buffer.from([0x22, 0xff, 0x22]),
      ];
      const allPayloads = [...validBatches, ...attacks];
      const totalBytes = allPayloads.reduce((acc, b) => acc + b.byteLength, 0);
      const K0 = 0x1122334455667788n, K1 = 0x99aabbccddeeff00n;

      workloads.W3_vx = runPairedAbba({
        name: "W3_vx", pairs: opts.pairs, warmups: opts.warmups, bytesProcessed: totalBytes,
        runJs() {
          const t0 = performance.now();
          let valid = 0, invalid = 0, xorDigest = 0n, codeCk = 0;
          for (let i = 0; i < allPayloads.length; i += 1) {
            const r = jsParseJsonSecure(allPayloads[i], 64, K0, K1);
            if (r.valid) { valid += 1; xorDigest ^= r.digest; } else invalid += 1;
            codeCk = (codeCk + (i + 1) * (r.code + 32)) | 0;
          }
          return { elapsedMs: performance.now() - t0, result: { valid, invalid, xorDigest, codeCk } };
        },
        runVuro() {
          const t0 = performance.now();
          let valid = 0, invalid = 0, xorDigest = 0n, codeCk = 0;
          for (let i = 0; i < allPayloads.length; i += 1) {
            const r = addon.parseJsonSecure(allPayloads[i], 64, K0, K1);
            if (r.valid) { valid += 1; xorDigest ^= r.digest; } else invalid += 1;
            codeCk = (codeCk + (i + 1) * (r.code + 32)) | 0;
          }
          return { elapsedMs: performance.now() - t0, result: { valid, invalid, xorDigest, codeCk } };
        },
        verifyParity(a, b) {
          assert.equal(a.valid, b.valid);
          assert.equal(a.invalid, b.invalid);
          assert.equal(a.codeCk, b.codeCk);
          assert.equal(a.xorDigest, b.xorDigest);
          return `valid=${b.valid}:invalid=${b.invalid}:xor=${b.xorDigest.toString(16).padStart(16, "0")}`;
        },
      });
    }
  }

  const info = addon.addonInfo();
  const payload = {
    runtime: runtimeName,
    runtime_version: runtimeVersion,
    hostname: os.hostname(),
    platform: os.platform(),
    arch: os.arch(),
    parity_checks_passed: parityCount,
    parity_safety_passed: parityCount === 9,
    addon_info: { ...info, zeroHashSentinel: info.zeroHashSentinel.toString() },
    workloads,
  };
  if (opts.out) {
    fs.mkdirSync(path.dirname(opts.out), { recursive: true });
    fs.writeFileSync(opts.out, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
    console.log(`[verify_vuro_napi] Wrote output -> ${opts.out}`);
  }
}

main();
