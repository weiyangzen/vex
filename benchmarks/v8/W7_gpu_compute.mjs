// W7: Heterogeneous GPU Offload Reference (CPU V8/Bun baseline) —
// Dense f32 SAXPY + 1D 3-point stencil (4 passes) + batched 64-dim dense vector search
// over N elements (fast=1M elems, full=10M elems) computing finite f32 checksum.

import { createRng, emitResult, getPeakRssKb, nowMs, parseArgs } from "./common.mjs";

const opts = parseArgs();
const N = opts.mode === "full" ? 10_000_000 : 1_000_000;
const DIM = 64;
const NUM_VECS = N / DIM; // exact integer: 15_625 (fast), 156_250 (full)
const STENCIL_PASSES = 4;
const ALPHA = Math.fround(0.625); // exact binary f32 (5/8)

// Deterministic Float32Array input initialization outside timed kernel.
const rng = createRng(opts.seed);
const a = new Float32Array(N);
const b = new Float32Array(N);
const tmp = new Float32Array(N);
const out = new Float32Array(N);
const query = new Float32Array(DIM);

for (let i = 0; i < N; i += 1) {
  a[i] = Math.fround((rng.nextFloat() - 0.5) * 2.0);
  b[i] = Math.fround((rng.nextFloat() - 0.5) * 2.0);
}
for (let d = 0; d < DIM; d += 1) {
  query[d] = Math.fround((rng.nextFloat() - 0.5) * 2.0);
}

const t0 = nowMs();

// Stage 1: SAXPY initialization into tmp.
for (let i = 0; i < N; i += 1) {
  tmp[i] = Math.fround(Math.fround(ALPHA * a[i]) + b[i]);
}

// Stage 2: 4 passes of 1D 3-point f32 stencil (ping-pong tmp <-> out).
let src = tmp;
let dst = out;
for (let pass = 0; pass < STENCIL_PASSES; pass += 1) {
  dst[0] = src[0];
  dst[N - 1] = src[N - 1];
  for (let i = 1; i < N - 1; i += 1) {
    dst[i] = Math.fround(
      Math.fround(0.25 * src[i - 1]) +
        Math.fround(0.5 * src[i]) +
        Math.fround(0.25 * src[i + 1])
    );
  }
  const swap = src;
  src = dst;
  dst = swap;
}
// After 4 (even) passes, `src` holds the final stenciled array.

// Stage 3: Batched 64-dim dense vector dot-product search + L2 norm & argmax reduction.
let maxScore = -Infinity;
let argmax = -1;
let sumSq = 0.0;
for (let v = 0; v < NUM_VECS; v += 1) {
  const base = v * DIM;
  let dot = 0.0;
  for (let d = 0; d < DIM; d += 1) {
    dot = Math.fround(dot + Math.fround(src[base + d] * query[d]));
  }
  if (dot > maxScore) {
    maxScore = dot;
    argmax = v;
  }
  sumSq += dot * dot;
}

const l2Norm = Math.fround(Math.sqrt(sumSq));
const checksum = Math.fround(l2Norm + maxScore);
const elapsed = nowMs() - t0;

emitResult({
  workload: "W7",
  mode: opts.mode,
  seed: opts.seed,
  checksum,
  l2_norm: l2Norm,
  max_score: maxScore,
  argmax,
  elapsed_ms: elapsed,
  rss_kb: getPeakRssKb(),
  elements: N,
  vectors: NUM_VECS,
  dim: DIM,
  stencil_passes: STENCIL_PASSES,
});
