// Shared deterministic utilities for VURO W1-W8 reference workloads (Node v22 & Bun 1.3+).
// Zero external dependencies; pure ES module.

import fs from "node:fs";
import { performance } from "node:perf_hooks";

export function parseArgs(argv = process.argv.slice(2)) {
  const opts = {
    mode: "fast",
    seed: Number.parseInt(process.env.B3_ORACLE_SEED || "1337", 10) || 1337,
    threads: "both",
    worker: false,
    workerId: 0,
    route: "/api/v1/items/42?limit=10",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--mode" && i + 1 < argv.length) {
      opts.mode = argv[++i];
    } else if (arg.startsWith("--mode=")) {
      opts.mode = arg.slice(7);
    } else if (arg === "--seed" && i + 1 < argv.length) {
      opts.seed = Number.parseInt(argv[++i], 10) >>> 0;
    } else if (arg.startsWith("--seed=")) {
      opts.seed = Number.parseInt(arg.slice(7), 10) >>> 0;
    } else if (arg === "--threads" && i + 1 < argv.length) {
      opts.threads = argv[++i];
    } else if (arg.startsWith("--threads=")) {
      opts.threads = arg.slice(10);
    } else if (arg === "--worker") {
      opts.worker = true;
    } else if (arg === "--worker-id" && i + 1 < argv.length) {
      opts.workerId = Number.parseInt(argv[++i], 10) >>> 0;
    } else if (arg === "--route" && i + 1 < argv.length) {
      opts.route = argv[++i];
    }
  }
  if (opts.mode !== "fast" && opts.mode !== "full") {
    throw new Error(`Invalid --mode '${opts.mode}'; expected 'fast' or 'full'`);
  }
  return opts;
}

// Deterministic SplitMix32 PRNG: pure 32-bit unsigned ops, bit-exact across JS/Rust/C/VURO.
export function createRng(seed) {
  let state = (seed >>> 0) || 0x9e3779b9;
  function nextU32() {
    state = (state + 0x9e3779b9) >>> 0;
    let z = state;
    z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
    z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
    return (z ^ (z >>> 16)) >>> 0;
  }
  // Exact dyadic binary fraction in [0, 1) with 24-bit mantissa (exact in f32 and f64).
  function nextFloat() {
    return (nextU32() >>> 8) * (1 / 16777216);
  }
  return { nextU32, nextFloat };
}

// Deterministic FNV-1a 64-bit hash (BigInt) for bit-exact integer/string/JSON digests.
const FNV64_OFFSET = 0xcbf29ce484222325n;
const FNV64_PRIME = 0x100000001b3n;
const MASK64 = 0xffffffffffffffffn;

export class Fnv1a64 {
  constructor() {
    this.h = FNV64_OFFSET;
  }
  updateByte(b) {
    this.h = ((this.h ^ BigInt(b & 0xff)) * FNV64_PRIME) & MASK64;
  }
  updateU32(v) {
    const u = v >>> 0;
    this.updateByte(u & 0xff);
    this.updateByte((u >>> 8) & 0xff);
    this.updateByte((u >>> 16) & 0xff);
    this.updateByte((u >>> 24) & 0xff);
  }
  updateBytes(bytes) {
    let h = this.h;
    for (let i = 0; i < bytes.length; i += 1) {
      h = ((h ^ BigInt(bytes[i])) * FNV64_PRIME) & MASK64;
    }
    this.h = h;
  }
  updateString(str) {
    this.updateBytes(Buffer.from(str, "utf8"));
  }
  hex() {
    return this.h.toString(16).padStart(16, "0");
  }
}

// Reads Linux /proc/<pid>/smaps_rollup for exact PSS & RSS in KiB; returns null if unavailable.
export function readProcSmapsRollup(pid = "self") {
  try {
    const raw = fs.readFileSync(`/proc/${pid}/smaps_rollup`, "utf8");
    let rssKb = null;
    let pssKb = null;
    for (const line of raw.split("\n")) {
      if (line.startsWith("Rss:")) {
        rssKb = Number.parseInt(line.slice(4).trim(), 10);
      } else if (line.startsWith("Pss:")) {
        pssKb = Number.parseInt(line.slice(4).trim(), 10);
      }
    }
    if (rssKb !== null) {
      return { rss_kb: rssKb, pss_kb: pssKb ?? rssKb };
    }
  } catch {
    // Non-Linux or exited process
  }
  return null;
}

// Reads Linux Peak RSS (VmHWM) in KiB, falling back to current process.memoryUsage().rss.
export function getPeakRssKb() {
  try {
    const raw = fs.readFileSync("/proc/self/status", "utf8");
    for (const line of raw.split("\n")) {
      if (line.startsWith("VmHWM:")) {
        const val = Number.parseInt(line.slice(6).trim(), 10);
        if (Number.isFinite(val) && val > 0) return val;
      }
    }
  } catch {
    // Fallback below
  }
  return Math.round(process.memoryUsage().rss / 1024);
}

export function nowMs() {
  return performance.now();
}

export function emitResult(payload) {
  const out = {
    checksum: payload.checksum,
    elapsed_ms: Number(payload.elapsed_ms.toFixed(4)),
    rss_kb: Math.round(payload.rss_kb),
    ...payload,
  };
  // Ensure canonical normalized fields stay formatted cleanly.
  out.elapsed_ms = Number(payload.elapsed_ms.toFixed(4));
  out.rss_kb = Math.round(payload.rss_kb);
  process.stdout.write(`${JSON.stringify(out)}\n`);
}
