#!/usr/bin/env node
/**
 * Live Paired ABBA/BAAB (N=7) Hot-Plug Benchmark inside Node v22 & Bun 1.3
 *
 * Compares Pure JS (running inside the host VM) vs `require('../vuro_addon.node')`
 * (hot-plugged into the SAME process) across W4_napi, W5_napi, and W3_json_napi
 * with 100% parity verification and deterministic 95% bootstrap confidence intervals.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import {
  createRng,
  jsScanAndHash,
  jsStepBodies,
  jsValidateJsonStrict,
  makeBodiesData,
  makeUtf8LogBuffer,
  makeW3JsonBatches,
} from "../tests/js_reference.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const addon = require(path.resolve(__dirname, "..", "vuro_addon.node"));

function parseArgs(argv) {
  const opts = {
    pairs: 7,
    warmups: 2,
    output: null,
    mergeBun: null,
    mode: "full",
  };
  for (let i = 2; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--pairs" && i + 1 < argv.length) opts.pairs = Number(argv[++i]);
    else if (a === "--warmups" && i + 1 < argv.length) opts.warmups = Number(argv[++i]);
    else if (a === "--output" && i + 1 < argv.length) opts.output = argv[++i];
    else if (a === "--merge-bun" && i + 1 < argv.length) opts.mergeBun = argv[++i];
    else if (a === "--mode" && i + 1 < argv.length) opts.mode = argv[++i];
  }
  if (opts.mode === "quick" && !argv.includes("--pairs")) {
    opts.pairs = 3;
    opts.warmups = 1;
  }
  return opts;
}

function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 === 1 ? s[m] : 0.5 * (s[m - 1] + s[m]);
}

function mean(arr) {
  return arr.reduce((acc, v) => acc + v, 0) / arr.length;
}

function geomean(ratios) {
  const sumLog = ratios.reduce((acc, r) => acc + Math.log(r), 0);
  return Math.exp(sumLog / ratios.length);
}

function bootstrapCi95(values, statFn, resamples = 4000, seed = 0x56455805) {
  const rng = createRng(seed);
  const n = values.length;
  const dist = new Float64Array(resamples);
  const sample = new Array(n);
  for (let r = 0; r < resamples; r += 1) {
    for (let i = 0; i < n; i += 1) {
      sample[i] = values[rng.nextU32() % n];
    }
    dist[r] = statFn(sample);
  }
  dist.sort();
  const lo = dist[Math.floor(resamples * 0.025)];
  const hi = dist[Math.floor(resamples * 0.975)];
  return [Number(lo.toFixed(4)), Number(hi.toFixed(4))];
}

function runPairedAbba({ name, pairs, warmups, runJs, runVuro, verifyParity, bytesProcessed = 0 }) {
  // Warmup (discarded so JIT tiers up cleanly)
  for (let w = 0; w < warmups; w += 1) {
    const a = runJs();
    const b = runVuro();
    verifyParity(a.result, b.result);
  }

  const pairRecords = [];
  const jsTimes = [];
  const vuroTimes = [];
  const ratios = [];
  const diffs = [];
  let lastChecksum = null;

  for (let p = 0; p < pairs; p += 1) {
    const pattern = p % 2 === 0 ? ["A", "B", "B", "A"] : ["B", "A", "A", "B"];
    const aMs = [];
    const bMs = [];
    let resA = null;
    let resB = null;

    for (const slot of pattern) {
      if (slot === "A") {
        const r = runJs();
        aMs.push(r.elapsedMs);
        resA = r.result;
      } else {
        const r = runVuro();
        bMs.push(r.elapsedMs);
        resB = r.result;
      }
    }

    lastChecksum = verifyParity(resA, resB);
    const pairJs = mean(aMs);
    const pairVuro = mean(bMs);
    const ratio = pairJs / pairVuro;
    const diff = pairJs - pairVuro;

    jsTimes.push(pairJs);
    vuroTimes.push(pairVuro);
    ratios.push(ratio);
    diffs.push(diff);
    pairRecords.push({
      pair: p,
      order: pattern.join(""),
      js_ms: Number(pairJs.toFixed(4)),
      vuro_ms: Number(pairVuro.toFixed(4)),
      speedup: Number(ratio.toFixed(4)),
    });
  }

  const speedupCi95 = bootstrapCi95(ratios, geomean);
  const diffCi95 = bootstrapCi95(diffs, mean);
  const jsMed = median(jsTimes);
  const vuroMed = median(vuroTimes);

  const summary = {
    workload: name,
    design: "paired_ABBA_BAAB",
    n_pairs: pairs,
    warmups_discarded: warmups,
    parity_passed: true,
    checksum: lastChecksum,
    js_median_ms: Number(jsMed.toFixed(4)),
    js_mean_ms: Number(mean(jsTimes).toFixed(4)),
    vuro_median_ms: Number(vuroMed.toFixed(4)),
    vuro_mean_ms: Number(mean(vuroTimes).toFixed(4)),
    speedup_median: Number(median(ratios).toFixed(4)),
    speedup_geomean: Number(geomean(ratios).toFixed(4)),
    speedup_ci95: speedupCi95,
    paired_diff_ms_ci95: diffCi95,
    paired_diff_excludes_zero: diffCi95[0] > 0,
    pairs: pairRecords,
  };

  if (bytesProcessed > 0) {
    const mib = bytesProcessed / (1024 * 1024);
    summary.bytes = bytesProcessed;
    summary.js_throughput_mib_s = Number((mib / (jsMed / 1000)).toFixed(2));
    summary.vuro_throughput_mib_s = Number((mib / (vuroMed / 1000)).toFixed(2));
  }

  return summary;
}

function main() {
  const opts = parseArgs(process.argv);
  const isBun = typeof Bun !== "undefined";
  const runtimeName = isBun ? "bun" : "node";
  const runtimeVersion = isBun ? Bun.version : process.version;
  const info = addon.addonInfo();

  console.log(
    `=== [CIO-005] Live Paired ABBA/BAAB Hot-Plug Benchmark (${runtimeName} ${runtimeVersion}, ${os.hostname()}, ${info.simdIsa}, N=${opts.pairs}) ===`
  );

  // -------------------------------------------------------------------------
  // 1. W4_napi: 65,536 bodies x 50 steps SoA integration (zero-copy Float64Array)
  // -------------------------------------------------------------------------
  const W4_N = 65_536;
  const W4_STEPS = 50;
  const W4_DT = 0.015625;
  const w4Init = makeBodiesData(W4_N, 20261208);
  const w4Work = {
    x: new Float64Array(W4_N),
    y: new Float64Array(W4_N),
    vx: new Float64Array(W4_N),
    vy: new Float64Array(W4_N),
    mass: new Float64Array(W4_N),
  };
  function resetW4() {
    w4Work.x.set(w4Init.x);
    w4Work.y.set(w4Init.y);
    w4Work.vx.set(w4Init.vuro);
    w4Work.vy.set(w4Init.vy);
    w4Work.mass.set(w4Init.mass);
  }

  const w4 = runPairedAbba({
    name: "W4_napi",
    pairs: opts.pairs,
    warmups: opts.warmups,
    runJs() {
      resetW4();
      const t0 = performance.now();
      const ke = jsStepBodies(w4Work.x, w4Work.y, w4Work.vx, w4Work.vy, w4Work.mass, W4_DT, W4_STEPS);
      return { elapsedMs: performance.now() - t0, result: { ke, x0: w4Work.x[0], yLast: w4Work.y[W4_N - 1] } };
    },
    runVuro() {
      resetW4();
      const t0 = performance.now();
      const ke = addon.stepBodiesZeroCopy(w4Work.x, w4Work.y, w4Work.vx, w4Work.vy, w4Work.mass, W4_DT, W4_STEPS);
      return { elapsedMs: performance.now() - t0, result: { ke, x0: w4Work.x[0], yLast: w4Work.y[W4_N - 1] } };
    },
    verifyParity(a, b) {
      assert.ok(Object.is(a.ke, b.ke), `W4_napi KE mismatch: js=${a.ke} vuro=${b.ke}`);
      assert.ok(Object.is(a.x0, b.x0), `W4_napi x[0] mismatch`);
      assert.ok(Object.is(a.yLast, b.yLast), `W4_napi y[last] mismatch`);
      return `ke=${b.ke.toPrecision(17)}`;
    },
  });
  w4.bodies = W4_N;
  w4.steps = W4_STEPS;

  // -------------------------------------------------------------------------
  // 2. W5_napi: 16 MiB UTF-8 scan + seeded SipHash-1-3 (zero-copy Uint8Array)
  // -------------------------------------------------------------------------
  const W5_BYTES = 16 * 1024 * 1024;
  const W5_SEED_LO = 0x0706050403020100n;
  const W5_SEED_HI = 0x0f0e0d0c0b0a0908n;
  const w5Buf = makeUtf8LogBuffer(W5_BYTES, 20261208);

  const w5 = runPairedAbba({
    name: "W5_napi",
    pairs: opts.pairs,
    warmups: opts.warmups,
    bytesProcessed: W5_BYTES,
    runJs() {
      const t0 = performance.now();
      const r = jsScanAndHash(w5Buf, W5_SEED_LO, W5_SEED_HI);
      return { elapsedMs: performance.now() - t0, result: r };
    },
    runVuro() {
      const t0 = performance.now();
      const r = addon.scanAndHashZeroCopy(w5Buf, W5_SEED_LO, W5_SEED_HI);
      return { elapsedMs: performance.now() - t0, result: r };
    },
    verifyParity(a, b) {
      assert.equal(a.validUtf8, b.validUtf8);
      assert.equal(a.lines, b.lines);
      assert.equal(a.codepoints, b.codepoints);
      assert.equal(a.bytes, b.bytes);
      assert.equal(a.hash, b.hash);
      return `${b.hashHex}:lines=${b.lines}:cp=${b.codepoints}`;
    },
  });

  // -------------------------------------------------------------------------
  // 3. W3_json_napi: strict RFC 8259 JSON batch validation + DoS guard
  // -------------------------------------------------------------------------
  const validBatches = makeW3JsonBatches(400, 200, 20261208);
  const dosPayloads = [
    Buffer.from("[".repeat(10_000) + "]".repeat(10_000), "ascii"),
    Buffer.from('"\\uD800"', "utf8"),
    Buffer.from('"\\uDFFF"', "utf8"),
    Buffer.from([0x22, 0x01, 0x22]),
    Buffer.from("007", "utf8"),
    Buffer.from("-01", "utf8"),
    Buffer.from("[1,]", "utf8"),
    Buffer.from("{} []", "utf8"),
    Buffer.from([0x22, 0xff, 0x22]),
    Buffer.from('"\\x41"', "utf8"),
  ];
  const allJsonPayloads = [...validBatches, ...dosPayloads];
  const totalJsonBytes = allJsonPayloads.reduce((acc, b) => acc + b.byteLength, 0);

  const w3 = runPairedAbba({
    name: "W3_json_napi",
    pairs: opts.pairs,
    warmups: opts.warmups,
    bytesProcessed: totalJsonBytes,
    runJs() {
      const t0 = performance.now();
      let validCount = 0;
      let invalidCount = 0;
      let codeChecksum = 0;
      for (let i = 0; i < allJsonPayloads.length; i += 1) {
        const r = jsValidateJsonStrict(allJsonPayloads[i], 128);
        if (r.valid) validCount += 1;
        else invalidCount += 1;
        codeChecksum = (codeChecksum + (i + 1) * (r.code + 32)) | 0;
      }
      return { elapsedMs: performance.now() - t0, result: { validCount, invalidCount, codeChecksum } };
    },
    runVuro() {
      const t0 = performance.now();
      let validCount = 0;
      let invalidCount = 0;
      let codeChecksum = 0;
      for (let i = 0; i < allJsonPayloads.length; i += 1) {
        const r = addon.validateJsonHardenedZeroCopy(allJsonPayloads[i], 128);
        if (r.valid) validCount += 1;
        else invalidCount += 1;
        codeChecksum = (codeChecksum + (i + 1) * (r.code + 32)) | 0;
      }
      return { elapsedMs: performance.now() - t0, result: { validCount, invalidCount, codeChecksum } };
    },
    verifyParity(a, b) {
      assert.equal(a.validCount, b.validCount);
      assert.equal(a.invalidCount, b.invalidCount);
      assert.equal(a.codeChecksum, b.codeChecksum);
      assert.equal(b.validCount, validBatches.length);
      assert.equal(b.invalidCount, dosPayloads.length);
      return `valid=${b.validCount}:invalid=${b.invalidCount}:ck=${b.codeChecksum}`;
    },
  });

  // Secondary transparent diagnostics for W3: single-crossing batch call + V8 JSON.parse(utf8) reference.
  addon.validateJsonBatchZeroCopy(allJsonPayloads, 128);
  const tBatch0 = performance.now();
  const batchRes = addon.validateJsonBatchZeroCopy(allJsonPayloads, 128);
  const batchSingleCallMs = performance.now() - tBatch0;
  assert.equal(batchRes.validCount, validBatches.length);
  assert.equal(batchRes.invalidCount, dosPayloads.length);

  // Measure V8 built-in JSON.parse(buf.toString('utf8')) on valid payloads only (note: does not reject lone surrogates).
  for (let i = 0; i < validBatches.length; i += 1) JSON.parse(validBatches[i].toString("utf8"));
  const tParse0 = performance.now();
  for (let i = 0; i < validBatches.length; i += 1) JSON.parse(validBatches[i].toString("utf8"));
  const jsonParseValidOnlyMs = performance.now() - tParse0;

  w3.valid_payloads = validBatches.length;
  w3.adversarial_payloads = dosPayloads.length;
  w3.secondary = {
    vuro_single_batch_call_ms: Number(batchSingleCallMs.toFixed(4)),
    v8_json_parse_valid_only_ms: Number(jsonParseValidOnlyMs.toFixed(4)),
    speedup_vs_v8_json_parse: Number((jsonParseValidOnlyMs / w3.vuro_median_ms).toFixed(4)),
  };

  for (const w of [w4, w5, w3]) {
    console.log(
      `  [${w.workload}] JS=${w.js_median_ms.toFixed(2)} ms -> VURO(.node)=${w.vuro_median_ms.toFixed(2)} ms ` +
        `| Geomean=${w.speedup_geomean.toFixed(2)}x (median=${w.speedup_median.toFixed(2)}x, 95% CI=[${w.speedup_ci95[0].toFixed(2)}x, ${w.speedup_ci95[1].toFixed(2)}x])` +
        (w.vuro_throughput_mib_s ? ` | ${w.vuro_throughput_mib_s} MiB/s` : "")
    );
  }
  console.log(
    `  [W3_json_napi secondary] single-batch-call=${w3.secondary.vuro_single_batch_call_ms} ms | ` +
      `host JSON.parse(valid-only)=${w3.secondary.v8_json_parse_valid_only_ms} ms ` +
      `(${w3.secondary.speedup_vs_v8_json_parse}x vs host JSON.parse)`
  );

  const receipt = {
    schema: "vuro.napi_plug.receipt.v1",
    item: "cio#CIO-005",
    timestamp_utc: new Date().toISOString(),
    host: {
      hostname: os.hostname(),
      platform: os.platform(),
      arch: os.arch(),
      cpu_model: os.cpus()[0]?.model || "unknown",
      cpu_cores: os.cpus().length,
      runtime: runtimeName,
      runtime_version: runtimeVersion,
      addon_info: {
        ...info,
        zeroHashSentinel: info.zeroHashSentinel.toString(),
      },
    },
    all_parity_passed: w4.parity_passed && w5.parity_passed && w3.parity_passed,
    workloads: {
      W4_napi: w4,
      W5_napi: w5,
      W3_json_napi: w3,
    },
  };

  if (opts.mergeBun && fs.existsSync(opts.mergeBun)) {
    const bunData = JSON.parse(fs.readFileSync(opts.mergeBun, "utf8"));
    receipt.bun_dual_host = {
      runtime: bunData.host.runtime,
      runtime_version: bunData.host.runtime_version,
      all_parity_passed: bunData.all_parity_passed,
      workloads: {
        W4_napi: {
          js_median_ms: bunData.workloads.W4_napi.js_median_ms,
          vuro_median_ms: bunData.workloads.W4_napi.vuro_median_ms,
          speedup_geomean: bunData.workloads.W4_napi.speedup_geomean,
          checksum: bunData.workloads.W4_napi.checksum,
        },
        W5_napi: {
          js_median_ms: bunData.workloads.W5_napi.js_median_ms,
          vuro_median_ms: bunData.workloads.W5_napi.vuro_median_ms,
          speedup_geomean: bunData.workloads.W5_napi.speedup_geomean,
          checksum: bunData.workloads.W5_napi.checksum,
        },
        W3_json_napi: {
          js_median_ms: bunData.workloads.W3_json_napi.js_median_ms,
          vuro_median_ms: bunData.workloads.W3_json_napi.vuro_median_ms,
          speedup_geomean: bunData.workloads.W3_json_napi.speedup_geomean,
          checksum: bunData.workloads.W3_json_napi.checksum,
        },
      },
    };
  }

  if (opts.output) {
    fs.writeFileSync(opts.output, `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
    console.log(`[vuro-napi] Wrote benchmark receipt -> ${opts.output}`);
  }
}

main();
