// W4: Data-Oriented Compute (ECS/SoA) — N Body entities running 20 filtered physics
// integration steps (where active -> update vel/pos -> sum kinetic energy + position f64 checksum).

import { createRng, emitResult, getPeakRssKb, nowMs, parseArgs } from "./common.mjs";

const opts = parseArgs();
const N = opts.mode === "full" ? 1_000_000 : 200_000;
const STEPS = 20;

// Exact binary IEEE-754 physics constants to avoid decimal rounding divergence across languages.
const DT = 0.015625; // 1/64
const DRAG = 0.99609375; // 255/256
const GY = -9.8125; // -157/16
const GY_DT = GY * DT;

class Body {
  constructor(id, active, mass, px, py, pz, vx, vy, vz) {
    this.id = id;
    this.active = active;
    this.mass = mass;
    this.px = px;
    this.py = py;
    this.pz = pz;
    this.vx = vx;
    this.vy = vy;
    this.vz = vz;
  }
}

// Setup deterministic Body entities outside timed physics loop.
const rng = createRng(opts.seed);
const bodies = new Array(N);
for (let i = 0; i < N; i += 1) {
  const active = (rng.nextU32() & 3) !== 0;
  const mass = 0.5 + rng.nextFloat() * 9.5;
  const px = (rng.nextFloat() - 0.5) * 200.0;
  const py = (rng.nextFloat() - 0.5) * 200.0;
  const pz = (rng.nextFloat() - 0.5) * 200.0;
  const vx = (rng.nextFloat() - 0.5) * 20.0;
  const vy = (rng.nextFloat() - 0.5) * 20.0;
  const vz = (rng.nextFloat() - 0.5) * 20.0;
  bodies[i] = new Body(i, active, mass, px, py, pz, vx, vy, vz);
}

const t0 = nowMs();

for (let s = 0; s < STEPS; s += 1) {
  for (let i = 0; i < N; i += 1) {
    const b = bodies[i];
    if (b.active) {
      b.vx = b.vx * DRAG;
      b.vy = (b.vy + GY_DT) * DRAG;
      b.vz = b.vz * DRAG;
      b.px += b.vx * DT;
      b.py += b.vy * DT;
      b.pz += b.vz * DT;
    }
  }
}

let keSum = 0.0;
let posSum = 0.0;
let activeCount = 0;
for (let i = 0; i < N; i += 1) {
  const b = bodies[i];
  if (b.active) {
    keSum += 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy + b.vz * b.vz);
    posSum += b.px + b.py + b.pz;
    activeCount += 1;
  }
}

const checksum = keSum + 0.001 * posSum;
const elapsed = nowMs() - t0;

emitResult({
  workload: "W4",
  mode: opts.mode,
  seed: opts.seed,
  checksum,
  ke_sum: keSum,
  pos_sum: posSum,
  elapsed_ms: elapsed,
  rss_kb: getPeakRssKb(),
  entities: N,
  active_count: activeCount,
  steps: STEPS,
});
