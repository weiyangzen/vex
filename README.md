# VEX — `Vex` Language + `VexCore` Engine

**English** · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Lean 4: 65 Theorems · 0 sorry](https://img.shields.io/badge/Lean_4-65_Theorems_%C2%B7_0_sorry-2ea44f.svg)](formal/Proofs/VexModel.lean)
[![State Coverage: 100%](https://img.shields.io/badge/Lean_4_MBT-89%2F89_Reachable_(100%25)-2ea44f.svg)](verify/formal_mbt/mbt_coverage_receipt.json)
[![Zero External Crates](https://img.shields.io/badge/Rust_Deps-0_External_Crates-informational.svg)](platform/hardening/Cargo.toml)

> **A 16-core 3D V-Cache workstation with two RTX 3090s should not spend 90% of its time waiting on a 1995 single-threaded dynamic object graph.**

**VEX** is a co-designed **AI-native, zero-GC, pure-static language (`Vex`)** and **decoupled MLIR-20 / LLVM-20 / GPU / Wasm engine (`VexCore`)**. Instead of bolting another JIT tier onto JavaScript's dynamic heap, VEX leaves 1995 dynamic scripting baggage behind — dedicating that complexity budget to columnar SoA memory, Lean 4-proved parallel pure effects, finite-width sandbox state machines, and zero-copy hot-plug bridges into Node.js, Bun, and browsers.

| Dimension (Measured vs Node.js `v22.14.0` V8) | Result | Scope & Receipt |
| :--- | :---: | :--- |
| **Native CPU Latency** (6-arm geomean: `W1, W3–W6_pool`) | **`22.70x`** | Cold start, I/O, SoA, SIMD, multi-core ([receipt](verify/waves/wave2_receipt.json)) |
| **100-Sandbox Memory Density** (`W2` Linux PSS) | **`159.11x`** (`6.21 MiB` vs `987.71 MiB`) | `/proc/smaps_rollup` PSS ([receipt](targets/cpu_io/edge_pack/w1_w2_w4_receipt_sansha249.json)) |
| **GPU Kernel Offload** (`W7`, RTX 3090 CUDA) | **`572.54x`** kernel (`0.146 ms` vs `83.46 ms`) | Kernel-only; see wall-time note below ([receipt](targets/parallel_gpu/gpu_offload/w7_receipt_sansha249.json)) |
| **Node.js / Bun Hot-Plug** (`vex-napi` `.node`) | **`8.00x–24.14x`** (Bun **`35.56x`**) | Zero-copy N-API v8, no `node-gyp` ([receipt](targets/cpu_io/napi_plug/napi_receipt_sansha249.json)) |
| **Browser Wasm Scene Tree** (`vex-web`, 10k nodes) | **`11.15x`** vs JS VDOM (Web == Native CRC32) | Live V8 Wasm + WebIDL/WIT codegen ([receipt](targets/migrate/web_plug/web_plug_receipt_sansha249.json)) |
| **Lean 4 Proofs & Lock-Step MBT** | **`65`** public theorems · **`89/89 (100%)`** cells | `0 sorry`, ASan/UBSan/TSan PASS ([receipt](verify/formal_mbt/mbt_coverage_receipt.json)) |

---

## What `Vex` Looks Like

No tracing GC. No Rust `'a` lifetime annotations. No hidden object shapes. Every function declares its effect locally, and `Table<T>` stores structs in 64-byte-aligned Struct-of-Arrays (SoA) columns that lower directly into strided MLIR/LLVM loops:

```vex
module physics::integrator;

struct Body {
    x: f64, y: f64,
    vx: f64, vy: f64,
    mass: f64,
}

fn step_bodies(bodies: inout Table<Body>, dt: f64) -> f64
    effect(pure)
    pre(dt > 0.0)
    post(ke -> ke >= 0.0)
{
    bodies.where(b -> b.mass > 0.0).update(b -> {
        b.x += b.vx * dt;
        b.y += b.vy * dt;
    });
    return bodies
        .where(b -> b.mass > 0.0)
        .map(b -> 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy))
        .sum(v -> v);
}
```

Four co-designed rules do the heavy lifting:

1. **Canonical zero-sugar syntax** — one unambiguous form per construct, strictly acyclic module DAGs, and structured JSON `fix_hint` diagnostics built for parallel compilation (`100,828 LOC` across 100 modules in `1.05 s` Dev / `4.13 s` Release on 32 threads).
2. **Mutable Value Semantics (MVS) + `Pool<T>` / `Handle<T>`** — flat C-ABI value structs, explicit `inout` exclusivity, Perceus reuse, and finite 32-bit generational handles (`RETIRED_GEN = 0xFFFFFFFF`) immune to use-after-free and ABA bugs.
3. **Algebraic Effect Lattice (`pure <= io <= async`)** — `VexFormal.pure_disjoint_commute` proves in Lean 4 that disjoint `effect(pure)` passes commute across arbitrary thread schedules, breaking JavaScript's single-thread lock safely.
4. **Columnar `Table<T>` Deforestation** — `.where` / `.update` / `.map` / `.sum` chains fuse in `VexHIR` into single-pass SIMD loops with zero intermediate heap allocations.

---

## Architecture at a Glance

```text
  .vx Source / .webidl & .wit Interface Specs
                 │
                 ▼
  ┌──────────────────────────────┐   32-thread acyclic Rust frontend (0 external crates)
  │  platform/frontend + spec    │   MVS exclusivity · Effect lattice · pre/post contracts
  └──────────────┬───────────────┘
                 ▼
  ┌──────────────────────────────┐   Deforestation · Auto-SoA · Perceus FBIP reuse
  │       platform/hir           │   Pure dependency graph · Strict IEEE-754 parity
  └──────────────┬───────────────┘
                 ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │                 Decoupled Backends & Hot-Plug Bridges               │
  │  MLIR-20 / LLVM-20 (-O3, AVX-512, Cross-OS)  │  CUDA PTX / SPIR-V   │
  │  vex-napi (Node-API v8 .node, zero node-gyp) │  vex-web (.wasm/.wgsl)│
  └──────────────┬──────────────────────────────────────────────────────┘
                 ▼
  ┌──────────────────────────────┐   VirtualCage (PROT_NONE) · TaggedHandle · StackGuard
  │ platform/{pal,runtime_mem,   │   SandboxQuota · ExternalBufferLease · RFC 8259 JSON
  │          hardening}          │   Fair FutexQueue · Seeded SipHash-1-3
  └──────────────┬───────────────┘
                 ▼
  ┌──────────────────────────────┐   Lean 4: VexFormal + VexModel (65 theorems, 0 sorry)
  │   formal/ + verify/          │   Lock-step MBT (89/89 = 100% cells) · ASan/UBSan/TSan
  └──────────────────────────────┘
```

| Directory | Role | Contents |
| :--- | :--- | :--- |
| [platform/](platform/) | Language & engine core | `spec/`, `pal/`, `runtime_mem/`, `hardening/`, `frontend/`, `hir/`, `mlir_backend/` |
| [targets/cpu_io/](targets/cpu_io/) | CPU, I/O & Node/Bun bridge | `io_runtime/` (`io_uring`/DST), `codecs/` (SIMD JSON/BLAKE3), `edge_pack/`, `ffi_wasm/`, `napi_plug/` |
| [targets/parallel_gpu/](targets/parallel_gpu/) | Multi-core & GPU offload | `multicore/` (M:N work-stealing), `simd_tiling/`, `gpu_offload/` (CUDA PTX / SPIR-V) |
| [targets/migrate/](targets/migrate/) | Migration, Cross-OS & Web | `ts_to_vex/`, `diff_fuzz/` (60/60 parity), `cross_dist/` (8 targets), `web_plug/` (WebIDL/WIT + Wasm/WGSL) |
| [formal/](formal/) | Lean 4 proofs & oracle | `VexFormal` (18 theorems), `VexModel` (47 theorems), `coverage_obligations.json`, `StackCert.lean` |
| [verify/](verify/) | Oracle harness & MBT | Frozen `W1–W8` runner, `formal_mbt/` (100% Lean-guided coverage + sanitizers), `gates/`, `waves/` |
| [vexlang/](vexlang/) | Language evolution log | 7 engineering reflections + index charting Vex `v1.1 -> v2.0` |

Codebase footprint: **64,426 LOC** across Rust, C11, Lean 4, MLIR, JS/Wasm, and WebIDL/WIT — **zero external crates.io packages**, **zero npm packages**, and **zero `node-gyp`**.

---

## Benchmarks: Native, Node/Bun Hot-Plug, and Browser Wasm

All timed comparisons use paired **`ABBA/BAAB`** trials (`N = 7` valid pairs, warmups discarded, 95% bootstrap CI) against pinned **Node.js `v22.14.0` (V8)** and **Bun `1.3.14` (JSC)** on an **AMD Ryzen 9 9950X3D2** (16C/32T, 192 MiB L3 3D V-Cache, AVX-512) + **2× NVIDIA RTX 3090**, governed by [docs/oracle_contract.md](docs/oracle_contract.md). Every row below explicitly states its statistic (`mean` or `median`) and exact code path so you can separate `.vx` compiler output from hand-written runtime/bridge kernels.

### 1. Native `VexCore` Full-Spectrum Suite (`W1–W8`)

| Workload | V8 (`Node v22.14.0`, mean) | `VexCore` (mean) | Geomean Speedup (95% CI) | Code Path & Measurement Notes |
| :--- | ---: | ---: | :---: | :--- |
| **`W1`** Cold Start (`200` spawns) | `2,288.4 ms` (`11.44 ms/ea`) | `62.5 ms` (`0.313 ms/ea`) | **`36.59x`** `[36.01x, 37.18x]` | Dead-stripped AOT ELF (`edge_pack` prototype) |
| **`W2`** 100-Sandbox Memory (`PSS`) | `987.71 MiB` (`1,011,419 KiB`) | `6.21 MiB` (`6,357 KiB`) | **`159.11x`** `[158.88x, 159.35x]` | `/proc/smaps_rollup` PSS across 100 live sandboxes (projected 1,000: `9,876 MiB` vs `61.95 MiB`) |
| **`W3`** Zero-Copy HTTP/JSON I/O | `49.75 ms` | `3.63 ms` | **`13.72x`** `[12.91x, 14.58x]` | Schema-specialized Rust SIMD codecs + `io_uring` |
| **`W4`** ECS / SoA Compute | `157.50 ms` | `3.42 ms` | **`46.18x`** `[42.92x, 49.69x]` | `.vx` -> `VexHIR` -> MLIR-20/LLVM-20 AOT binary |
| **`W5`** UTF-8 + BLAKE3 Scan | `1,063.34 ms` | `26.23 ms` | **`40.57x`** `[39.07x, 42.13x]` | AVX-512 SIMD scan pipeline (`codecs` Rust/SIMD) |
| **`W6`** Multi-Core Graph (vs V8 1T) | `154.42 ms` | `8.01 ms` | **`19.28x`** `[18.57x, 20.03x]` | M:N work-stealing runtime; hits 87% of 96 MiB L3 gather roofline ([L-001](canon/lessons.tsv)) |
| **`W6_pool`** Multi-Core (vs `worker_threads`) | `63.75 ms` | `8.46 ms` | **`7.54x`** `[6.94x, 8.20x]` | Zero isolate copy, zero STW GC |
| **`W7`** GPU Kernel Offload (RTX 3090) | `83.46 ms` | `0.146 ms` (kernel) | **`572.54x`** `[566.66x, 578.47x]` | `nvcc` CUDA prototype (`w7_cuda.cu`), kernel-only (`wall_ms` incl. CUDA ctx init: `191.7 ms` vs Node `178.3 ms`); separate `saxpy_kernel.vx` verifies `MLIR-20 -> PTX` lowering |
| **`W8`** Self-Compile (`100,828 LOC`) | — | `1.05 s` Dev / `4.13 s` Rel | **PASS** (upper `1.31 s` / `4.48 s`) | `vex` compiler frontend/HIR/MLIR emitter (100 modules, 5,800 fns, 32T) |

- **6-arm CPU latency geometric mean (`W1, W3, W4, W5, W6, W6_pool`)**: **`22.70x`** vs Node.js v22 *(composite 8-arm geomean including `W2` PSS and `W7` GPU kernel: `43.34x`)*.
- **V8 differential fuzzer** (`targets/migrate/diff_fuzz/`): **60/60** exact parity (`12.28x` median, `41.40x` SoA pipeline geomean).

### 2. Zero-Copy Node.js & Bun Hot-Plug (`vex-napi`)

Hand-tuned C11 AVX-512 kernels (`targets/cpu_io/napi_plug/src/kernels.c`) linked with Rust `libvex_hardening.a` into `vex_addon.node` (zero `node-gyp`, zero external N-API headers), operating directly on V8/JSC `TypedArray` backing stores:

| Workload | Node v22 JS (median) | `vex-napi` (median) | Node v22 Geomean (95% CI) | Bun 1.3.14 Geomean | Parity & Throughput |
| :--- | ---: | ---: | :---: | :---: | :--- |
| **`W4_napi`** (65,536 bodies × 50 steps) | `10.18 ms` | `1.27 ms` | **`8.00x`** `[7.99x, 8.01x]` | **`7.91x`** | Bit-exact (`Object.is`), 8-lane AVX-512 |
| **`W5_napi`** (16 MiB UTF-8 + SipHash-1-3) | `185.18 ms` | `7.88 ms` | **`24.14x`** `[23.40x, 24.90x]` | **`35.56x`** | `2,030.5 MiB/s` Node / `1,957.6 MiB/s` Bun |
| **`W3_json_napi`** (400 batches + 10 DoS) | `12.56 ms` | `4.89 ms` | **`2.59x`** `[2.57x, 2.61x]` | **`2.40x`** | Strict RFC 8259 validation (`1,365 MiB/s`); **`3.06x`** faster than V8 `JSON.parse` (validation-only vs JS object construction, plus blocks 10k-deep DoS) |

### 3. Browser & Future-Browser Web Layer (`vex-web`)

Direct zero-dep Rust Wasm32 emitter prototype (`targets/migrate/web_plug/src/wasm_emit.rs`) emitting a `1,480`-byte dead-stripped `.wasm` (with a `211`-byte custom `name` section for DevTools profiling) + `.wgsl` WebGPU compute shaders + reactive `Signal<T>` / SoA scene tree:

| Workload (Node v22 V8 Wasm) | JS Baseline (median / mean) | `vex-web` `.wasm` (median / mean) | Geomean Speedup (95% CI) | Native Parity |
| :--- | ---: | ---: | :---: | :--- |
| **`reactive_scene_tick`** (10k nodes × 200 ticks, vs JS Object/VDOM) | `29.66 ms` / `29.63 ms` | `2.65 ms` / `2.66 ms` | **`11.15x`** `[10.84x, 11.46x]` | Bit-exact `CRC32` vs `--target native` C-ABI |
| **`reactive_scene_tick`** (vs hand-tuned JS TypedArray SoA) | `5.01 ms` / `5.36 ms` | `2.65 ms` / `2.66 ms` | **`2.00x`** `[1.82x, 2.21x]` | 0 heap allocs during reactive flush |
| **`step_bodies_soa`** (100k bodies × 20 steps, vs JS AoS / SoA) | `6.74 ms` (`8.14 ms`) / `7.44 ms` (`7.96 ms`) | `4.51 ms` (`4.54 ms`) | **`1.73x`** / **`1.74x`** | `0` ULP; note JS AoS pairs 0–1 show early JIT tier-up |

---

## Fast Is Easy to Fake. Correctness Isn't.

Benchmarks hide the hardest part of building a systems runtime: **the non-API security and state-machine invariants buried inside a mature engine**. We audited **16 core V8 source files** line by line (`v8/v8@b280bda3`, 600+ verified `path:line` citations — see [docs/learn/v8_gap_matrix.md](docs/learn/v8_gap_matrix.md)) and closed **13 concrete gap clusters (`G01–G13`)**:

- **Memory & Sandbox**: Replaced inline `user_addr - 64` headers (underflow forgery risk) with out-of-band metadata + `PROT_NONE` guard pages (`VirtualCage`), retired finite `u32` handles permanently at `RETIRED_GEN = 0xFFFFFFFF` with runtime `TagRange` + host `zap()`, and replaced panicking allocators with per-sandbox soft/hard OOM quotas + deterministic OOM fault injection.
- **Execution & Buffer Boundaries**: Added a lock-free `VexStackGuard` interrupt lattice (`TerminateOnly < NoHeapWrites < AnyEffect`), non-swallowable termination propagation across nested `TryFrame`s, `ExternalBufferLease` blocking `detach`/`resize`/`WasmMemory.grow` while pinned, and atomic-only `SharedArrayBuffer` access forbidding non-atomic `&mut` data-race UB.
- **Numerics, Parsing, Concurrency & Hashing**: Total UB-free `DoubleToInt32` (mod $2^{32}$), `f64_to_f16` (round-half-to-even verified across all 65,536 bit patterns), `INT64_MIN / -1` trapping, iterative bounded-depth RFC 8259 JSON defeating 10,000-deep nesting DoS & lone UTF-16 surrogates, fair per-address `FutexQueue` preventing bucket-collision lost wakeups, and process-seeded SipHash-1-3 (`kZeroHash = 27`).

All five core state machines (`PoolU32`, `PerceusI32`, `IoReactor`, `SandboxLease`, `VexCoreSem`) are formalized and proved in **Lean 4**:

- **65 public theorems** across `VexFormal` (18) + `VexModel` (47), with **zero `sorry`**, **zero custom `axiom`**, and **zero `native_decide`**, kernel-checked by `leanchecker`.
- **116 coverage obligations** exported directly from the compiled Lean 4 oracle executable (`vex_model_oracle`): **89 reachable** + **27 mathematically proved unreachable**.
- **Lock-Step Model-Based Fuzzing**: `12,763` transitions (and `63,890` across 5 seeds) driving the Lean 4 oracle alongside real Rust/C implementations with **0 mismatches**, **`89/89 (100.0%)` reachable cells hit**, **`0/27` unreachable cells triggered**, DDMIN trace shrinking (`65 -> 4` ops), **45/45** 3-way semantic parity (`Lean 4 == MLIR-20 ELF == Node v22 V8 JS/Wasm`), and clean **ASan/LSan/UBSan + 4-thread TSan** runs on Linux x86_64 *(note: `Miri` is not installed in the test toolchain and is explicitly reported as `not_installed_in_toolchain` in the receipt)*.
- **Real bugs caught in the wild**: Live Bun 1.3.14 testing exposed a genuine JavaScriptCore N-API `FastTypedArray` pre-materialization stale-pointer bug (fixed via pointer-containment reconciliation); lock-step MBT caught 5 subtle spec-vs-implementation edge cracks (Perceus 30-bit sticky guard bands, zero-length lease pinning, deferred `zap()` generation bumps, DMA quarantine bitmasks, and C11 UBSan unsigned wraparound at `w == 1`).

---

## Honest Scope, Current Maturity & Pluggability Boundaries

### Current Maturity Matrix

| Layer | Available Today | Where It Lives | Planned in `v1.1 -> v2.0` ([vexlang/](vexlang/README.md)) |
| :--- | :--- | :--- | :--- |
| **`.vx` Language (`v1.0`)** | `i32/i64/u32/u64/f32/f64/bool/str`, C-ABI `struct`, `Table<T>` pipelines, `Pool<T>/Handle<T>`, `Option<T>`, `effect(pure\|io\|async)`, `pre/post` -> MLIR-20/LLVM-20 | `platform/{spec,frontend,hir,mlir_backend}/` | `u8/i16/f16`, `Result<T, E>` + `?`, `SharedSlice<T>`, `lease(buf)`, `extern webidl/wit`, `@export(napi\|web)`, `signal/derived`, `@shader` |
| **Runtime & Hardening** | Zero-dep Rust + C11 ABI (`VirtualCage`, `TaggedHandle`, `VexStackGuard`, `SandboxQuota`, `ExternalBufferLease`, total numerics, strict JSON, `FutexQueue`, SipHash-1-3) | `platform/{pal,runtime_mem,hardening}/` | Wire hardening primitives directly into `.vx` compiler codegen |
| **Hot-Plug & Web Bridges** | Working `vex-napi` `.node` addon (C11+Rust) + `vex-web` Wasm/WGSL bundler + WebIDL/WIT 4-artifact codegen (3 sample specs) | `targets/cpu_io/napi_plug/`, `targets/migrate/web_plug/` | Emit `.node` / `.wasm` / `.wgsl` directly from `.vx` source annotations |

### Three-Tier Pluggability Boundary

| Tier | Pluggability Boundary | Is `libv8.so` Still Present? | Best Fit |
| :--- | :--- | :---: | :--- |
| **1. Server / Desktop Hot-Plug (`vex-napi`)** | Stable Node-API v8 (`.node`) | Yes (runs Express / npm glue) | Drop into existing Node / Bun / Electron apps to replace the 10–20% hot modules burning 80–95% of CPU |
| **2. Current Browser Hot-Plug (`vex-web`)** | Wasm32 linear memory + WebGPU `.wgsl` + `.mjs`/`.d.ts` | Yes (runs Blink DOM / Web APIs) | Heavy web apps (editors, maps, 3D, local AI, large reactive grids) offloading compute & layout off the main thread |
| **3. Full Native / Future Browser (`VexCore`)** | Whole process / `NativeVTable` C-ABI host boundary | **No — zero `libv8.so`** | Standalone services, edge FaaS sandboxes, CLI tools, or a future native VEX browser |

**Three candid answers before you ask:**

- **Can I rename `libvex.so` to `libv8.so` and drop it straight into Chrome or Node?**
  **No.** `libv8.so` exposes an unstable internal C++ ABI (`v8.h`, Oilpan GC hooks, hidden-class layouts) tightly coupled to 1995 dynamic JS. Rebuilding `v8.h` would resurrect the exact tracing GC and single-thread locks we eliminated. VEX plugs in one layer up — at **N-API**, **Wasm + WebGPU**, or the **native process / `NativeVTable` boundary**.
- **Did you re-implement all 3,000+ browser Web APIs?**
  **No.** HTML5 parsing, CSS layout, Blink DOM, HarfBuzz, Skia, WebRTC, and media codecs remain delegated to the host browser (or future native host engines). What VEX ships today is the **declarative `WebIDL / WIT -> VEX` codegen pipeline** (`targets/migrate/web_plug/src/bindgen.rs`, verified on 3 sample specs totaling 28 methods: `dom_scene.webidl`, `fetch_streams.webidl`, `webgpu_compute.wit`) emitting typed `.vx` bindings, `.mjs`/`.d.ts` browser glue, C11 `-Werror` native `NativeVTable` headers, and zero-`sorry` Lean 4 contracts in `< 0.08 ms` per spec.
- **Does VEX fix JavaScript's single-threaded bottleneck, and can I auto-convert legacy JS?**
  **Yes on single-threading** — pure SoA parallel execution beats Node 1T by `19.28x` and Node `worker_threads` by `7.54x` with TSan-verified race freedom. **On legacy JS migration**: pure numeric/data-oriented TypeScript hot modules migrate cleanly (`targets/migrate/ts_to_vex/` + 60/60 diff-fuzz parity), while dynamic legacy code using `eval`/`Proxy`/prototype mutation should stay in V8.

---

## Quick Start & Reproducible Verification

Every command below is self-contained (zero external crates.io downloads, zero npm packages, zero private scripts). Prerequisites: **Rust** (`cargo`), a **C11 compiler** (`cc` / `clang`), **Node.js `v22+`**, and optionally **Lean 4** (`elan`, `v4.34.0`).

```bash
git clone https://github.com/weiyangzen/vex.git
cd vex

# 1. Compile a real .vx file through the VEX frontend, VexHIR, and typed MLIR-20 emitter
cargo build --manifest-path platform/mlir_backend/Cargo.toml --release --bin vex
./platform/mlir_backend/target/release/vex emit-mlir platform/mlir_backend/examples/w4_kernel.vx -o /tmp/w4.mlir
head -n 25 /tmp/w4.mlir

# 2. Build & run the zero-dep runtime hardening suite (Rust unit + adversarial + C11 -Werror ABI)
cargo build --manifest-path platform/hardening/Cargo.toml --release
cargo test  --manifest-path platform/hardening/Cargo.toml --release
cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -Iplatform/hardening/include platform/hardening/tests/c_abi_smoke.c \
  platform/hardening/target/release/libvex_hardening.a -lpthread -ldl -lm -o /tmp/c_abi_smoke
/tmp/c_abi_smoke

# 3. Build & live-test the zero-copy Node-API v8 hot-plug addon in Node.js (zero node-gyp)
node targets/cpu_io/napi_plug/tools/vex-napi.mjs build
node targets/cpu_io/napi_plug/tests/napi_test.mjs

# 4. Build & live-test vex-web (WebIDL/WIT codegen + dead-stripped Wasm/WGSL + V8 Wasm == Native CRC32 parity)
cargo build --manifest-path targets/migrate/web_plug/Cargo.toml --release --bin vex-web
cargo test  --manifest-path targets/migrate/web_plug/Cargo.toml --release
./targets/migrate/web_plug/target/release/vex-web bundle --out-dir /tmp/vex_web_dist
./targets/migrate/web_plug/target/release/vex-web bindgen --all-specs targets/migrate/web_plug/specs --out-dir /tmp/vex_web_bindgen
node targets/migrate/web_plug/tests/web_plug_test.mjs --verify \
  --dist /tmp/vex_web_dist --bindgen-dir /tmp/vex_web_bindgen \
  --vex-web-bin ./targets/migrate/web_plug/target/release/vex-web

# 5. Kernel-verify all 65 Lean 4 soundness theorems standalone (requires elan / Lean v4.34.0)
(cd formal && lake build && lake env leanchecker VexFormal && lake env leanchecker VexModel)
```

---

## Language Evolution Roadmap (`vexlang/`) & Engineering Governance

Building VexCore exposed concrete ways to lift runtime guards into zero-cost language syntax. Seven post-milestone engineering reflections plus an index live under **[vexlang/](vexlang/README.md)**:

- **[Master Roadmap (`v1.1 -> v2.0`)](vexlang/06_after_M-005_wave3_synthesis.md)** — Top-10 ROI upgrades across three sprints:
  - **Sprint A (`v1.1`)**: First-class 12-width scalars (`u8/i8/u16/i16/f16/u8_clamped`), zero-alloc `Result<T, E>` + `?`, overflow-free subtraction/shift slice bounds, zero-`errno` + `no_fma` cross-engine parity, unified 30-bit Perceus sticky guard band.
  - **Sprint B (`v1.2`)**: First-class `extern host fn`, `extern webidl/wit`, `@export(napi | web)` with automatic JSC/V8 pointer reconciliation & O(k²) `noalias` guards, lexical `lease(buf)`, `SharedSlice<T>`, uncatchable `!Terminate`, and effect-driven safepoint / `memory.grow` check hoisting.
  - **Sprint C (`v2.0`)**: Declarative `signal` / `derived` lowered to flat CSR dirty-bitsets, unified `@shader(workgroup = N)` (WGSL + PTX + SPIR-V), `monotonic enum`, and `spec machine` blocks auto-emitting Lean 4 coverage obligations.
- **Engineering Governance**: The repository's 5-blueprint architecture (`docs/00_Master_Blueprint.md` .. `docs/04_Leaf_Migrate_Blueprint.md`), boundary rules, and verified receipts (`verify/waves/wave2_receipt.json`, `verify/waves/wave3_receipt.json`) are formally checked by [formal/StackCert.lean](formal/StackCert.lean).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
