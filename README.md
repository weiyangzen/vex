# VURO — `Vuro` Language + `VuroCore` Engine

> ### **Verify Upfront, Run Optimally.**
> Official site: **[vurolang.com](https://vurolang.com)**

**English** · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

[![Website: vurolang.com](https://img.shields.io/badge/Website-vurolang.com-0969da.svg)](https://vurolang.com)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Lean 4: 102 Theorems · 0 sorry](https://img.shields.io/badge/Lean_4-102_Theorems_%C2%B7_0_sorry-2ea44f.svg)](formal/Proofs/VuroHirTV.lean)
[![VuroHIR TV: 19/19 Certified](https://img.shields.io/badge/VuroHIR_TV-19%2F19_Certified-2ea44f.svg)](verify/waves/wave4_receipt.json)
[![State Coverage: 100%](https://img.shields.io/badge/Lean_4_MBT-89%2F89_Reachable_(100%25)-2ea44f.svg)](verify/formal_mbt/mbt_coverage_receipt.json)
[![Zero External Crates](https://img.shields.io/badge/Rust_Deps-0_External_Crates-informational.svg)](verify/waves/wave4_receipt.json)

> **A 16-core 3D V-Cache workstation with two RTX 3090s should not spend 90% of its time waiting on a 1995 single-threaded dynamic object graph.**

**VURO** is a co-designed **compiler-friendly, AI-native, zero-GC, pure-static language (`Vuro v1.2`)** and **decoupled tri-backend engine (`VuroCore`)**. Instead of bolting another JIT tier onto JavaScript's dynamic heap, VURO drops 1995 dynamic scripting baggage and compiles a **single `.vuro` source of truth** through Lean 4 translation-validated `VuroHIR` into:

- **Zero-LLVM C11 native binaries (`< 0.1 s` cold `vuro run`)** using only system `cc`,
- **Zero-copy Node.js / Bun `.node` addons & multi-tenant HTTP Edge sandboxes** (`@export(napi | faas)`, zero `node-gyp`),
- **Direct CUDA PTX (`sm_86`), WebGPU `.wgsl`, and binary SPIR-V** (`@shader(workgroup = N)`, zero `nvcc` / zero `.cu`), and
- **Pure-Rust zero-LLVM WebAssembly (`.wasm` + `.mjs`/`.d.ts`)** with bit-exact Web == Native `CRC32` parity.

| Dimension (vs Node.js `v22.14.0` V8 & Standalone Gates) | Result | Scope & Receipt |
| :--- | :---: | :--- |
| **Zero-LLVM Local Run** (`vuro run`, C11 fallback) | **`45.6 ms`** Linux / **`86.6 ms`** Mac cold (`6.0 ms` cached) | Representative `PLT-012` gate timings (`< 300 ms` budget), zero LLVM-20 ([gate](verify/gates/PLT-012.sh)) |
| **`.vuro` -> Node/Bun Hot-Plug** (`@export(napi)` `.node`) | **`7.85x–17.87x`** Node · **`27.66x`** Bun | 100% `.vuro`-compiled (retired `kernels.c` in Wave 4), 9/9 safety ([receipt](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)) |
| **Multi-Tenant Edge Runner** (`vuro-edge-serve`) | **`2.28 MiB`** / 100 tenants · **`3/3`** hostile attacks isolated | Linux `/proc/smaps_rollup` PSS (`23.38 KiB/tenant`) ([receipt](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)) |
| **`.vuro @shader` GPU Offload** (RTX 3090 direct PTX) | **`697.09x`** kernel (`0.120 ms` vs `83.89 ms`) | 100% `.vuro -> PTX` (zero `nvcc`/`.cu`), exact `argmax` ([receipt](targets/parallel_gpu/shader_dogfood/gpu004_receipt_sansha249.json)) |
| **`.vuro` -> Pure-Rust Wasm32** (10k-node interactive demo) | **`5.54x`** vs JS VDOM · **`7,005 B`** `.wasm` | 5-way bit-exact `CRC32 0xcdd752c7` (macOS/Linux Wasm == C11 == JS) ([receipt](targets/migrate/web_demo/mig005_receipt_sansha249.json)) |
| **Native CPU Baseline** (`W1, W3–W6_pool` 6-arm geomean) | **`22.70x`** · `W2` 100-sandbox PSS **`159.11x`** | Full-spectrum native suite + `100,828 LOC` compile in `1.05 s` ([receipt](verify/waves/wave2_receipt.json)) |
| **Lean 4 Proofs, `VuroHIR` TV & Lock-Step MBT** | **`102`** theorems · **`19/19`** live TV · **`89/89 (100%)`** MBT | `0 sorry`, `0` custom axioms, ASan/UBSan/TSan PASS ([receipt](verify/waves/wave4_receipt.json)) |

---

## What `Vuro v1.2` Looks Like

No tracing GC. No Rust `'a` lifetime puzzles. No hidden object shapes. Every function states its effect and deployment boundary in plain syntax, while `Table<T>` stores structs in 64-byte-aligned Struct-of-Arrays (SoA) columns that `VuroHIR` fuses into single-pass loops — verified by Lean 4 before codegen:

```vuro
module vuro::w4_bodies;

struct Body {
    x: f64, y: f64,
    vx: f64, vy: f64,
    mass: f64, dt_inv_m: f64,
}

@export(napi, batch)
fn step_bodies_vuro(bodies: inout Table<Body>, dt: f64, steps: i64) -> Result<f64, i32>
    effect(pure)
    pre(dt > 0.0)
{
    let checked_steps: i64 = div_checked(steps, 1i64)?;
    if checked_steps > 0i64 {
        bodies.where(b -> b.mass > 0.0).update(b -> {
            b.dt_inv_m = dt / b.mass;
        });
        for _s in 0i64..checked_steps {
            bodies.update(b -> {
                let r2: f64 = (b.x * b.x + b.y * b.y) + 1.0;
                let inv_r: f64 = 1.0 / sqrt_pure(r2);
                let coeff: f64 = (-16.0 * inv_r * inv_r * inv_r - 0.0625) * b.dt_inv_m;
                b.vx = (b.vx + b.x * coeff) * 0.99609375;
                b.vy = (b.vy + (b.y * coeff - 9.8125 * dt)) * 0.99609375;
                b.x = b.x + b.vx * dt;
                b.y = b.y + b.vy * dt;
            });
        }
    }
    return ok(bodies.where(b -> b.mass > 0.0)
        .map(b -> 0.5 * b.mass * (b.vx * b.vx + b.vy * b.vy))
        .sum(v -> v));
}
```

Four co-designed rules make `Vuro` simultaneously **compiler-friendly** and **AI-friendly**:

1. **Canonical zero-sugar syntax + structured diagnostics** — one unambiguous form per construct, 12 explicit scalar widths (`u8..f64`, `f16`, `u8_clamped`) with zero implicit coercion (`VURO3101`), strictly acyclic module DAGs (`100,828 LOC` across 100 modules in `1.05 s` Dev / `4.13 s` Release on 32 threads), and JSON `fix_hint` + `vuro-lsp-lite` quick-fixes built for both humans and coding agents.
2. **Mutable Value Semantics (MVS) + lexical `lease` + `Pool<T>` / `Handle<T>`** — flat C-ABI structs, explicit `inout` exclusivity with automatic $O(k^2)$ `noalias` guards, and zero-alloc `Result<T, E>` + `?` with uncatchable `!Terminate`. Lexical `lease(buf)` blocks `detach`/`resize`/`memory.grow` while borrowed, paired with unified 30-bit Perceus sticky reuse (`RC_STICKY = -0x4000_0000`) and finite 32-bit generational handles (`RETIRED_GEN = 0xFFFFFFFF`).
3. **Algebraic Effect Lattice (`pure <= io <= async`)** — `VuroFormal.pure_disjoint_commute` proves in Lean 4 that disjoint `effect(pure)` passes commute across arbitrary thread schedules, breaking JavaScript's single-thread lock without data races (`SharedSlice<T>` enforces atomic-only access).
4. **Columnar `Table<T>` Deforestation + Static CSR Reactives + `@shader`** — `.where` / `.update` / `.map` / `.sum` chains fuse into single-pass loops with zero temporary heap allocations; `signal` / `derived` lower to static CSR `u64` dirty-bitsets; `@shader(workgroup = N)` lowers one `.vuro` kernel straight to CUDA PTX, WGSL, and SPIR-V.

---

## Architecture at a Glance

```text
  .vuro v1.2 Source (14 real .vuro programs, 1,004 LOC) / .webidl & .wit Interface Specs
                 │
                 ▼
  ┌─────────────────────────────────┐  Acyclic zero-dep Rust frontend + vuro-lsp-lite
  │ platform/{spec,frontend,vuro_v12,│  12 scalars · MVS · Result+? · lease · SharedSlice
  │          lsp_lite}              │  @export · @shader · signal/derived CSR · fix_hint
  └──────────────┬──────────────────┘
                 ▼
  ┌─────────────────────────────────┐  Deforestation · Auto-SoA (64B) · 30-bit Perceus
  │  platform/hir + VuroHIR v1.2     │══▶ formal/ vuro_hir_tv (Lean 4 Translation Validation:
  └──────────────┬──────────────────┘    37 theorems, 19/19 live TV_PASS before codegen)
                 ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │                 Tri-Backend Zero-Friction Execution Spine               │
  │  1. Fast Path: VuroHIR -> ISO C11 (<0.1s vuro run, zero LLVM, napi/faas)  │
  │  2. Web Path:  Pure-Rust VuroHIR -> Wasm32 + .mjs/.d.ts + .wgsl (0 LLVM) │
  │  3. Turbo:     MLIR-20 / LLVM-20 (-O3, AVX-512) · Direct PTX / SPIR-V   │
  └──────────────┬──────────────────────────────────────────────────────────┘
                 ▼
  ┌─────────────────────────────────┐  VirtualCage (PROT_NONE) · TaggedHandle · StackGuard
  │ platform/{pal,runtime_mem,      │  SandboxQuota · ExternalBufferLease · RFC 8259 JSON
  │          hardening}             │  Fair FutexQueue · Seeded SipHash-1-3
  └──────────────┬──────────────────┘
                 ▼
  ┌─────────────────────────────────┐  Lean 4: VuroFormal(18) + VuroModel(47) + VuroHirTV(37)
  │   formal/ + verify/             │  = 102 theorems (0 sorry) · MBT 89/89 (100%) · TSan
  └─────────────────────────────────┘
```

| Directory | Role | Contents |
| :--- | :--- | :--- |
| [platform/](platform/) | Language, tri-backend core & LSP | `spec/`, `pal/`, `runtime_mem/`, `hardening/`, `frontend/`, `hir/`, `mlir_backend/`, `vuro_v12/`, `c11_backend/` (`vuro` CLI), `lsp_lite/` (`vuro-lsp-lite`) |
| [targets/cpu_io/](targets/cpu_io/) | CPU, I/O, N-API & Edge Runner | `io_runtime/`, `codecs/`, `edge_pack/`, `ffi_wasm/`, `napi_plug/` (`vuro_src/*.vuro`), `edge_runner/` (`vuro-edge-serve`) |
| [targets/parallel_gpu/](targets/parallel_gpu/) | Multi-core & `.vuro @shader` GPU | `multicore/` (M:N work-stealing), `simd_tiling/`, `gpu_offload/`, `shader_dogfood/` (`.vuro -> PTX/WGSL/SPIR-V`, zero `.cu`) |
| [targets/migrate/](targets/migrate/) | Migration, Cross-OS & Web Wasm | `ts_to_vuro/`, `diff_fuzz/` (60/60 parity), `cross_dist/` (8 targets), `web_plug/`, `wasm_backend/` (`vuro-wasm`), `web_demo/` (`scene_grid.vuro` + `index.html`) |
| [formal/](formal/) | Lean 4 proofs & TV validator | `VuroFormal` (18), `VuroModel` (47), `VuroHirTV` (37) = **102 theorems**, `vuro_model_oracle`, `vuro_hir_tv`, `StackCert.lean` (34/34) |
| [verify/](verify/) | Oracle harness, MBT & closures | Frozen `W1–W8` runner, `formal_mbt/` (100% Lean-guided MBT), `gates/` (34 gates), `waves/wave{2,3,4}_receipt.json` |
| [vurolang/](vurolang/) | Constitution & evolution log | [ARCHITECTURE_CONSTITUTION.md](vurolang/ARCHITECTURE_CONSTITUTION.md) + 7 engineering reflections + `v1.1 -> v2.0` roadmap |

Codebase footprint: **`83,126 LOC`** (`platform: 25,807` · `formal: 6,953` · `targets: 39,925` · `verify: 10,441`) across **`24` Cargo manifests** — **zero external crates.io packages**, **zero npm packages**, and **zero `node-gyp`**.

---

## Benchmarks: Single-Source `.vuro` Dogfooding & Native Suite

All head-to-head benchmark comparisons vs pinned **Node.js `v22.14.0` (V8)** and **Bun `1.3.14` (JSC)** use paired **`ABBA/BAAB`** trials (`N = 7` valid pairs, warmups discarded, 95% CI, serialized via `flock`) on an **AMD Ryzen 9 9950X3D2** (16C/32T, 192 MiB L3 3D V-Cache, AVX-512) + **2× NVIDIA RTX 3090**, governed by frozen [docs/oracle_contract.md](docs/oracle_contract.md).

### 1. Wave 4 Single-Source-of-Truth `.vuro` Dogfooding (Zero Hand-Written Kernels)

Every benchmark below compiles directly from real `.vuro` files in this repository — passing Lean 4 `vuro_hir_tv` translation validation before emitting native C11, `.node`, CUDA PTX, or `.wasm` (retiring `kernels.c`, `w7_cuda.cu`, and hand-assembled Wasm from all Wave 4 paths; Wave 3 prototypes stay frozen only for historical gates):

| Target & `.vuro` Source | JS / V8 Baseline | `.vuro`-Compiled Output | Geomean Speedup (95% CI) | Parity, Memory & Verification Notes |
| :--- | ---: | ---: | :---: | :--- |
| **`vuro run`** (`hello_physics.vuro`, C11 fallback) | — | **`45.6 ms`** Linux / **`86.6 ms`** Mac | **Zero LLVM** (`6.0 ms` cached) | Representative `PLT-012` gate timings (`< 300 ms` budget, system `cc` only); `3/3` Lean TV PASS in `M-006` ([gate](verify/gates/PLT-012.sh), [receipt](verify/waves/wave4_receipt.json)) |
| **`W4_vx` N-API** (`w4_bodies.vuro -> .node`, Node v22) | `10.57 ms` (med) | `1.34 ms` (med) | **`7.85x`** `[7.84x, 7.86x]` | 65,536 bodies × 50 steps, `rel_err < 1e-11`, 9/9 safety PASS, zero `kernels.c` ([receipt](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)) |
| **`W5_vx` N-API** (`w5_scan_hash.vuro -> .node`, Node / Bun) | `185.98 ms` / `286.90 ms` (med) | `10.41 ms` / `10.39 ms` (med) | Node **`17.87x`** `[17.86x, 17.89x]` · Bun **`27.66x`** `[27.55x, 27.84x]` | 16 MiB strict RFC 3629 UTF-8 + SipHash-1-3 (`1,539.8 MiB/s` on Bun) ([receipt](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)) |
| **`W3_vx` N-API** (`w3_json_edge.vuro -> .node`, Node v22) | `112.22 ms` (med) | `9.83 ms` (med) | **`11.55x`** `[11.37x, 11.74x]` | Strict RFC 8259 depth-64 + duplicate keys + lone surrogates + SipHash-1-3 ([receipt](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)) |
| **Edge Runner** (`vuro-edge-serve` + `w3_json_edge.vuro`) | — | **`2.28 MiB`** / 100 tenants | **`3/3`** hostile attacks isolated | Linux `/proc/smaps_rollup` PSS (`2,338 KiB`); blocks depth-128 (`422`), oversize/quota (`413`), spin-DoS (`408` in `52.1 ms`) ([receipt](targets/cpu_io/edge_runner/cio006_receipt_sansha249.json)) |
| **`W7_vx` GPU** (`w7_stencil_vsearch.vuro -> PTX`, RTX 3090) | `83.89 ms` (mean) | `0.120 ms` kernel / `0.163 ms` launch+sync+D2H (mean) | **`697.09x`** `[678.62x, 716.06x]` | Direct `.vuro -> PTX sm_86` (zero `nvcc`/`.cu`), `max_rel_err 1.84e-7`, 7/7 exact `argmax`; launch+sync+D2H (excl. 80 MiB H2D) **`513.90x`**; cold in-process `wall_ms`: `251.94 ms` (`303.82 ms` proc-wall incl. `cuCtxDestroy`) vs Node `179.75 ms` ([receipt](targets/parallel_gpu/shader_dogfood/gpu004_receipt_sansha249.json)) |
| **`Web Demo`** (`scene_grid.vuro -> Wasm32`, 10k nodes × 30f) | `21.90 ms` (mean) | `3.95 ms` (mean) | **`5.54x`** `[5.43x, 5.64x]` | Pure-Rust zero-LLVM `7,005 B` `.wasm` (`817 B` `name` sec); **5-way bit-exact `CRC32 0xcdd752c7`** (macOS & Linux Wasm == macOS & Linux C11 Native == JS Ref; Linux receipt + `MIG-005.sh` cross-OS gate); `memory.grow` epoch guard PASS ([receipt](targets/migrate/web_demo/mig005_receipt_sansha249.json)) |

### 2. Full-Spectrum Native `VuroCore` Baseline (`W1–W8`, Wave 2)

Preserved native engine measurements against Node.js `v22.14.0` ([wave2_receipt.json](verify/waves/wave2_receipt.json)):

| Workload | V8 (`Node v22.14.0`, mean) | `VuroCore` (mean) | Geomean Speedup (95% CI) | Scope & Notes |
| :--- | ---: | ---: | :---: | :--- |
| **`W1`** Cold Start (`200` spawns) | `2,288.4 ms` (`11.44 ms/ea`) | `62.5 ms` (`0.313 ms/ea`) | **`36.59x`** `[36.01x, 37.18x]` | Dead-stripped AOT ELF (`edge_pack`) |
| **`W2`** 100-Sandbox Memory (`PSS`) | `987.71 MiB` (`1,011,419 KiB`) | `6.21 MiB` (`6,357 KiB`) | **`159.11x`** `[158.88x, 159.35x]` | `/proc/smaps_rollup` PSS across 100 live sandboxes |
| **`W3`** Zero-Copy HTTP/JSON I/O | `49.75 ms` | `3.63 ms` | **`13.72x`** `[12.91x, 14.58x]` | Schema-specialized Rust SIMD codecs + `io_uring` |
| **`W4`** ECS / SoA Compute | `157.50 ms` | `3.42 ms` | **`46.18x`** `[42.92x, 49.69x]` | `.vuro` -> `VuroHIR` -> MLIR-20/LLVM-20 AOT binary |
| **`W5`** UTF-8 + BLAKE3 Scan | `1,063.34 ms` | `26.23 ms` | **`40.57x`** `[39.07x, 42.13x]` | AVX-512 SIMD scan pipeline |
| **`W6`** Multi-Core Graph (vs V8 1T) | `154.42 ms` | `8.01 ms` | **`19.28x`** `[18.56x, 20.03x]` | M:N work-stealing runtime (87% of 96 MiB/CCD L3 gather roofline, [L-001](canon/lessons.tsv)) |
| **`W6_pool`** Multi-Core (vs `worker_threads`) | `63.75 ms` | `8.46 ms` | **`7.54x`** `[6.94x, 8.20x]` | Zero isolate copy, zero STW GC |
| **`W8`** Self-Compile (`100,828 LOC`) | — | `1.05 s` Dev / `4.13 s` Rel | **PASS** (upper `1.31 s` / `4.48 s`) | 100 modules, 5,800 fns, 32 threads |

- **6-arm CPU latency geometric mean (`W1, W3, W4, W5, W6, W6_pool`)**: **`22.70x`** vs Node.js v22 *(8-arm Wave 2 composite including `W2` PSS and Wave 2 `W7` GPU prototype: `43.35x`; superseded in Wave 4 by `.vuro`-compiled `W7_vx` above at `697.09x` kernel)*.
- **V8 differential fuzzer** (`targets/migrate/diff_fuzz/`): **60/60** exact parity (`12.28x` median, `41.40x` SoA pipeline geomean).

---

## Fast Is Easy to Fake. Correctness Isn't.

Benchmarks hide the hardest part of building a runtime: **the non-API security invariants and compiler-pass bugs buried inside mature engines**. We audited **16 core V8 source files** line by line (`v8/v8@b280bda3`, 600+ verified `path:line` citations — see [docs/learn/v8_gap_matrix.md](docs/learn/v8_gap_matrix.md)) and closed **13 concrete gap clusters (`G01–G13`)**:

- **Memory & Sandbox**: Out-of-band metadata + `PROT_NONE` guard pages (`VirtualCage`), finite `u32` handles permanently retired at `RETIRED_GEN = 0xFFFFFFFF` with runtime `TagRange` + host `zap()`, and per-sandbox soft/hard OOM quotas with deterministic OOM fault injection.
- **Execution & Buffer Boundaries**: Lock-free `VuroStackGuard` interrupt lattice (`TerminateOnly < NoHeapWrites < AnyEffect`), uncatchable `!Terminate` propagation across nested `TryFrame`s, lexical `lease(buf)` / `ExternalBufferLease` blocking `detach`/`resize`/`memory.grow` while pinned, and atomic-only `SharedSlice<T>` forbidding non-atomic `&mut` data-race UB.
- **Numerics, Parsing, Concurrency & Hashing**: Total UB-free `DoubleToInt32`, `f64_to_f16` (round-half-to-even verified across all 65,536 bit patterns), `INT64_MIN / -1` trapping, iterative bounded-depth RFC 8259 JSON defeating 10,000-deep nesting DoS & lone UTF-16 surrogates, fair per-address `FutexQueue` eliminating bucket-collision lost wakeups, and process-seeded SipHash-1-3 (`kZeroHash = 27`).

Formal verification sits at the exact sweet spot — **TCB state machines + one layer up into `VuroHIR` Translation Validation** (keeping all Lean 4 proofs compact at `6,953 LOC`, deliberately avoiding CompCert-scale >100k LOC machine-backend proofs):

- **`102` public Lean 4 theorems** across **`VuroFormal` (18)** + **`VuroModel` (47)** + **`VuroHirTV` (37)**, with **zero `sorry`**, **zero custom `axiom`**, and **zero `native_decide`**, kernel-checked by `leanchecker`.
- **`VuroHIR` Translation Validation (`VuroHirTV.hir_passes_sound`)**: Proves soundness of Deforestation fusion, 64-byte Auto-SoA columnar layout, and 30-bit Perceus sticky FBIP reuse (`RC_STICKY = -0x4000_0000`), backed by the compiled validator binary `vuro_hir_tv` (`27/27` positive + adversarial witness self-tests, plus **`19/19` live `TV_PASS`** across all 7 dogfooded `.vuro` programs in `M-006`).
- **Lean 4-Guided Lock-Step MBT**: `12,763` transitions (`63,890` across 5 seeds) drive `vuro_model_oracle` alongside real Rust/C implementations with **0 mismatches**, **`89/89 (100.0%)` reachable cells hit**, and **`0/27` proved-unreachable cells triggered**. The suite adds DDMIN trace shrinking (`65 -> 4` ops), **45/45** 3-way parity (`Lean 4 == MLIR-20 ELF == Node v22 JS/Wasm`), and clean **ASan/LSan/UBSan + 4-thread TSan** on Linux x86_64 *(note: `Miri` is not installed in the test toolchain and is recorded as `not_installed_in_toolchain`)*.
- **Real bugs caught in the wild**: Live Bun 1.3.14 testing caught a genuine JavaScriptCore N-API `FastTypedArray` pre-materialization stale-pointer trap. Lock-step MBT exposed 5 spec-vs-implementation cracks (Perceus 30-bit sticky guard bands, zero-length lease pinning, deferred `zap()` generation bumps, DMA quarantine bitmasks, and soft-quota `>=` vs `>` boundary), while Clang-20 UBSan caught C11 unsigned wraparound at `w == 1`.

---

## Honest Scope, Maturity Matrix & Three-Tier Pluggability Boundary

### Current Maturity Matrix (Wave 4 — `Vuro v1.2`)

| Layer | Shipped & Verified Today | Where It Lives | Planned in `v2.0` ([Constitution](vurolang/ARCHITECTURE_CONSTITUTION.md)) |
| :--- | :--- | :--- | :--- |
| **`.vuro` Language (`v1.2`)** | 12 scalar widths (`u8..f64`, `f16`, `u8_clamped`), zero-alloc `Result<T,E>`+`?`, `!Terminate`, `SharedSlice<T>`, lexical `lease`, `extern host/webidl/wit`, `@export(napi\|web\|faas)`, `@shader`, static CSR `signal`/`derived`, 30-bit Perceus sticky, overflow-free `BoundsCheckShift` | `platform/{spec,frontend,hir,vuro_v12}/` | `monotonic enum`, `spec machine` blocks auto-emitting Lean 4 obligations |
| **Tri-Backend & DX** | Zero-LLVM C11 fallback (`vuro run <0.1s`), pure-Rust zero-LLVM Wasm32 (`vuro-wasm`), MLIR-20/LLVM-20 turbo, direct CUDA PTX/WGSL/SPIR-V (`vuro-shader-dogfood`), `vuro-lsp-lite` + TextMate grammar | `platform/{c11_backend,mlir_backend,lsp_lite}/`, `targets/{migrate/wasm_backend,parallel_gpu/shader_dogfood}/` | Full MLIR-20 GPU/CPU auto-tuning profiles & editor extension packaging |
| **Runtime, N-API & Edge** | Zero-dep Rust + C11 hardening (`libvuro_hardening.a`), `.vuro`-compiled `vuro_addon_vx.node` (Node & Bun 9/9 PASS), single-command multi-tenant HTTP `vuro-edge-serve`, 10k-node interactive `web_demo` (`index.html`) | `platform/{pal,runtime_mem,hardening}/`, `targets/cpu_io/edge_runner/`, `targets/migrate/web_demo/` | Multi-worker cluster scheduler & expanded WebIDL/WIT binding library |

### Three-Tier Pluggability Boundary

| Tier | Stable Pluggability Boundary | Is `libv8.so` Still Present? | Best Fit |
| :--- | :--- | :---: | :--- |
| **1. Server / Desktop Hot-Plug** | Official Node-API v8 (`.node` compiled from `.vuro`) | Yes (runs Express / npm glue) | Drop into Node / Bun / Electron apps to replace the 10–20% hot modules burning 80–95% of CPU |
| **2. Current Browser Hot-Plug** | Pure-Rust Wasm32 linear memory + WebGPU `.wgsl` + `.mjs`/`.d.ts` | Yes (runs Blink DOM / Web APIs) | Heavy web apps (editors, maps, 3D, local AI, large reactive grids) offloading compute off the main thread |
| **3. Full Native / Edge FaaS** | Whole process / `vuro-edge-serve` / `NativeVTable` C-ABI | **No — zero `libv8.so`** | Multi-tenant edge FaaS sandboxes (`2.28 MiB` / 100 tenants), native services, CLI tools |

**Three candid answers before you ask:**

- **Can I rename `libvuro.so` to `libv8.so` and drop it straight into Chrome or Node?**
  **No.** `libv8.so` exposes an unstable internal C++ ABI (`v8.h`, Oilpan GC hooks, hidden-class layouts) tightly coupled to 1995 dynamic JS. Rebuilding `v8.h` would resurrect the exact tracing GC and single-thread locks we eliminated. VURO plugs in one layer up — at **N-API**, **Wasm + WebGPU**, or the **native process / `NativeVTable` boundary**.
- **Did you re-implement all 3,000+ browser Web APIs?**
  **No — and by constitutional rule, we will not.** HTML5 parsing, CSS layout, Blink DOM, HarfBuzz, Skia, WebRTC, and media codecs stay delegated to the host browser. VURO ships the **declarative `WebIDL / WIT -> VURO` bindgen pipeline** (`< 0.08 ms` per spec across 3 sample specs / 28 methods) and keeps every subsystem strictly under `100k LOC`.
- **Does VURO fix JavaScript's single-threaded bottleneck, and can I auto-convert legacy JS?**
  **Yes on single-threading** — pure SoA parallel execution beats Node 1T by `19.28x` and Node `worker_threads` by `7.54x` with TSan-verified race freedom. **On legacy JS migration**: pure numeric/data-oriented TypeScript hot modules migrate cleanly (`targets/migrate/ts_to_vuro/` + 60/60 diff-fuzz parity), while dynamic legacy code using `eval`/`Proxy`/prototype mutation should stay in V8.

---

## Quick Start & Reproducible Verification

Every command below is self-contained (zero external crates.io downloads, zero npm packages, zero `node-gyp`, zero 2 GB LLVM install required for local execution). Prerequisites: **Rust** (`cargo`), a **C11 compiler** (`cc` / `clang`), **Node.js `v22+`**, and optionally **Lean 4** (`elan`, `v4.34.0`).

```bash
git clone https://github.com/weiyangzen/vuro.git
cd vuro

# 1. Zero-LLVM sub-0.1s execution of a real .vuro v1.2 program (auto-detects MLIR-20 or falls back to C11)
cargo build --manifest-path platform/c11_backend/Cargo.toml --release --bin vuro
./platform/c11_backend/target/release/vuro run platform/c11_backend/examples/hello_physics.vuro --backend auto

# 2. Compile real .vuro @export(napi) modules -> vuro_addon_vx.node (zero kernels.c / zero node-gyp)
#    and verify live Node.js 9/9 parity & safety + multi-tenant Edge Sandbox Runner (3/3 hostile attacks isolated)
cargo build --manifest-path platform/hardening/Cargo.toml --release
cargo build --manifest-path targets/cpu_io/edge_runner/Cargo.toml --release --bin vuro-edge-serve
./targets/cpu_io/edge_runner/target/release/vuro-edge-serve build-napi \
  --vuro-dir targets/cpu_io/napi_plug/vuro_src --out-dir /tmp/vuro_napi_vuro
node targets/cpu_io/edge_runner/bench/verify_vuro_napi.mjs --addon /tmp/vuro_napi_vuro/vuro_addon_vx.node
./targets/cpu_io/edge_runner/target/release/vuro-edge-serve serve \
  targets/cpu_io/napi_plug/vuro_src/w3_json_edge.vuro --bind 127.0.0.1:0 --self-test

# 3. Compile 10,000-node scene_grid.vuro via pure-Rust zero-LLVM Wasm32 AND native C11 -> verify bit-exact CRC32
cargo build --manifest-path targets/migrate/wasm_backend/Cargo.toml --release --bin vuro-wasm
./targets/migrate/wasm_backend/target/release/vuro-wasm build \
  targets/migrate/web_demo/scene_grid.vuro --out-dir /tmp/vuro_web_demo_dist
./platform/c11_backend/target/release/vuro build \
  targets/migrate/web_demo/scene_grid.vuro --target native --backend c11 -o /tmp/scene_grid_native
node targets/migrate/web_demo/verify_demo.mjs \
  --dist /tmp/vuro_web_demo_dist --native-bin /tmp/scene_grid_native

# 4. Compile real .vuro @shader kernels -> CUDA PTX + WebGPU WGSL + binary SPIR-V (zero nvcc / zero .cu)
cargo build --manifest-path targets/parallel_gpu/shader_dogfood/Cargo.toml --release --bin vuro-shader-dogfood
./targets/parallel_gpu/shader_dogfood/target/release/vuro-shader-dogfood compile \
  targets/parallel_gpu/shader_dogfood/vuro_src/w7_stencil_vsearch.vuro --out-dir /tmp/vuro_shader_out
ls -lh /tmp/vuro_shader_out

# 5. Kernel-verify all 102 Lean 4 soundness theorems + VuroHIR Translation Validation self-test (requires elan / Lean v4.34.0)
(cd formal && lake build && lake build vuro_hir_tv && lake env leanchecker VuroFormal && lake env leanchecker VuroModel && lake env leanchecker VuroHirTV)
./formal/.lake/build/bin/vuro_hir_tv --self-test
```

---

## Architecture Constitution, Roadmap (`vurolang/`) & Governance

- **[Architecture Constitution](vurolang/ARCHITECTURE_CONSTITUTION.md)** — Seven ratified principles governing VURO: focused scope (Node/Bun/Web hot-plug, multi-tenant Edge FaaS, and formally verifiable AI-native core — no 15M-LOC browser shell), strong single-source `.vuro` dogfooding, tri-backend zero-friction spine, 90% AI-native language + zero-friction human CLI/LSP, bounded Lean 4 TCB + `VuroHIR` translation validation, sequenced real-world dogfood verification, and `< 5,000 LOC` atomic delivery.
- **[Language Evolution Archive (`vurolang/`)](vurolang/README.md)** — Seven post-milestone engineering reflections plus the [`v1.1 -> v2.0` roadmap](vurolang/06_after_M-005_wave3_synthesis.md); Sprint A (`v1.1`) and Sprint B (`v1.2`) plus Sprint C's CSR `signal`/`derived` and unified `@shader` shipped in Wave 4.
- **Formal Governance (`34/34 [x]`, 83 edges)**: All 5 blueprints (`docs/00_Master_Blueprint.md` .. `docs/04_Leaf_Migrate_Blueprint.md`), boundary rules, and verified receipts (`verify/waves/wave{2,3,4}_receipt.json`) are kernel-certified in [formal/StackCert.lean](formal/StackCert.lean).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
