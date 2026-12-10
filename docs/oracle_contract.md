# VURO Full-Spectrum Frozen Oracle Contract (`W1–W8`)

> Governed by `b3ehive core v2` Law 2 (*Oracle first*) & Law 4 (*Accept only what you re-run*) and `optimization-cron-builder/references/measured-mode.md`.
> Workers read this file and **never** edit oracle harnesses, baselines, fixtures, or thresholds.

## 1. Statistical & Anti-Gaming Protocol (`B3_STATS=on`)

- **Trial Design**: Paired, alternating, fresh-process runs (`ABBA` / `BAAB`), `N >= 7` pairs per workload for acceptance (`N >= 3` for `oracle.fast`). Warmups are recorded and excluded.
- **Decision Rule**: Master recomputes aggregates from raw trial rows. A speedup counts only if the 95% confidence interval of the paired difference excludes `0` and its lower bound clears the minimum effect threshold. Intervals crossing `0` are logged as unchanged.
- **Experiment Identity Key**: Every trial hashes `source_rev`, `build_flags`, `rustc_ver`, `mlir_ver`, `llvm_ver`, `node_v8_ver`, `bun_ver`, `kernel_ver`, `cpu_model`, `cpu_governor`, `gpu_driver`, and `oracle_contract_sha256`. Mismatched pairs are discarded, never averaged.
- **Anti-Gaming**:
  - `oracle.fast` (< 45s): small deterministic fixtures for local iteration.
  - `oracle.full` (Master acceptance): held-out datasets, fresh random seeds (`B3_ORACLE_SEED`), evaluator scripts outside worker `owned_paths`, and mandatory output equivalence check against the reference implementation (bit-exact for integer/JSON/UTF-8, relative L2 `<= 1e-5` for `f32` / `<= 1e-12` for `f64`, all finite).
  - Memory/Correctness Guardrails: exceeding peak RSS budget or failing differential parity triggers `REGRESSED` and automatic ratchet revert.

## 2. Reference Baselines (Pinned at `PLT-001` Execution)

- **Primary Baseline**: Pinned Node.js (V8) on `sansha-249` (AMD Ryzen 9 9950X3D2, fixed governor, pinned cores).
- **Secondary Reference**: Pinned Bun (JavaScriptCore, `1.3.14` on `sansha-249`) + idiomatic Rust (`-C opt-level=3 -C target-cpu=native`) as upper-bound sanity ceiling.

## 3. Eight-Workload Full-Spectrum Matrix

| ID | Arena Dimension | Workload Definition | Target vs V8 (Lower CI Bound) | Primary Instruments |
| :--- | :--- | :--- | :---: | :--- |
| `W1` | Cold Start | 1,000 fresh process invocations executing CLI parse + minimal route handler | `>= 20x` faster | `hyperfine`, `perf stat` |
| `W2` | Memory Density | 1,000 concurrent isolated sandboxes/instances total RSS | `<= 1/15` RSS | `/proc/smaps`, `dhat` |
| `W3` | Backend I/O + JSON | Zero-copy HTTP server (`io_uring`) + structured JSON decode/filter/encode end-to-end | `>= 8x` RPS & p99 | `wrk2`, `perf record` |
| `W4` | Data-Oriented Compute (ECS/SoA) | 1,000,000 `Table<Body>` filtered physics update + kinetic energy reduction | `>= 20x` faster | `perf` (L1/L2/LLC miss), `llvm-mca` |
| `W5` | Parsing / UTF-8 / Crypto | Multi-GB UTF-8 log tokenization + structural scan + BLAKE3 pipeline | `>= 12x` faster | `perf`, `llvm-mca` |
| `W6` | Multi-Core `pure` Auto-Parallel | 9950X3D2 16C/32T lock-free graph traversal + columnar aggregation | `>= 40x` vs V8 1T / `>= 6x` vs Worker pool | `perf c2c`, `perf stat` |
| `W7` | Heterogeneous GPU Offload | 10M-element vector search / GEMM / stencil kernel lowered from `effect(pure)` on RTX 3090 | `>= 150x` faster | `ncu`, `nsys` |
| `W8` | Multi-Core Self-Compilation | `VuroCore` compiling a 100k-LOC synthetic multi-module Vuro workspace on 9950X3D2 | `< 1.5s` Dev / `< 6.0s` Release | Compiler trace JSON |
