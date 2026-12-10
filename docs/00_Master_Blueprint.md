# VURO — Master Blueprint (`top`)

```yaml
blueprint_id: top
role: master
same_name_gantt: docs/00_Master_Gantt.md
stable_id_pattern: ^M-\d{3}$
revision: v3
```

> **Philosophy**: Abandon 1995 dynamic scripting baggage; collapse AI-Native canonical value semantics, `Pool<T>/Handle<T>` SoA memory, algebraic effects, and native contracts through a multi-core Rust frontend and decoupled MLIR/LLVM/GPU spine to saturate single-core, multi-core, and heterogeneous hardware across every operating system.

## Frozen `DECIDE` Ledger

```text
DECIDE project_name=VURO because concise, AI-native, signals Vector-Effect-Execution surpassing V8; else rename before Wave 1
DECIDE dyn_lane=none because removing legacy dynamic JS eliminates tracing GC, JIT/W^X, UTF-16, and cross-heap bridges; else offline b3ehive learn transform + C-ABI/Wasm FFI
DECIDE compiler_spine=rust_hir_plus_decoupled_textual_mlir because unlocks full LLVM -O3/AVX-512 + MLIR fusion + GPU (CUDA/SPIR-V/Naga) with 2s Rust builds and FileCheck auditability; else melior C-API
DECIDE build_host=sansha-249_9950x3d2 because 16C/32T 192MiB L3 V-Cache + AVX-512 + 2xRTX3090 runs parallel builds, cross-OS LLVM linking, and GPU oracles natively; else any >=8C Linux host
DECIDE memory_paradigm=route_x_mvs_pool_arena because Value Types + Pool<T>/Handle<T> + Lexical Arena + Perceus FBIP eliminates GC pauses, cycle leaks, and Rust 'a lifetime complexity; else explicit weak RC
DECIDE surface_paradigm=ai_native_canonical_zero_sugar because agents generate and verify code under mechanical oracles; one canonical form + local effect/contract headers minimizes token entropy; else none viable
DECIDE target_arena=full_spectrum_8_workloads because cold start, memory density, I/O/JSON, ECS/SoA, SIMD, multi-core, GPU, and self-compile speed reinforce one unified IR; else narrow to backend-only
DECIDE co_design=monorepo_3tier_stack because language invariants and MLIR lowering passes must co-evolve under b3ehive Law 1; else split repos
DECIDE w6_1t_target_calibration=18.0x_roofline_grounded because measured 9950X3D2 96MiB L3 V-Cache read-only gather roofline on 8-core CCD0 is 6.884ms (22.0x vs V8 1T 151.63ms) and dual-CCD Infinity Fabric barrier roofline is 5.56ms (27.3x) — canon L-001; VURO 19.16x [18.63x, 19.70x] hits 87% of hardware ceiling while W6_pool clears >=6.0x at 8.17x [7.32x, 9.13x]; else scale W6 graph > 256MiB DRAM-bound
DECIDE wave3_roi_scope=v8_1to1_gap_plus_lean4_mbt_plus_hotplug because in non-trivial web/Node/edge/AI workloads V8 consumes 75-99% while browser HTML/CSS/DOM is negative ROI; 1:1 V8 learn exposes non-API invariants (OOM quotas, StackGuard interrupts, ArrayBuffer detach leases, NaN/overflow, JSON DoS) that Lean 4 executable state machines turn into 100% transition coverage obligations; else build browser from scratch (rejected)
DECIDE pluggability_strategy=napi_and_web_bridges because zero-copy N-API (.node) and Wasm+WGSL (.mjs/.d.ts) drop directly into existing Node/Bun/Electron/Chrome hosts with <5k LOC per bridge and zero v8.h C++ ABI coupling; else implement 250k LOC dynamic ECMA-262 VM
DECIDE web_browser_readiness=webidl_wit_bindgen_plus_reactive_soa because future browser & web-API velocity requires declarative WebIDL/WIT->VURO instant API codegen (emitting typed Vuro effect headers, Chrome .mjs/.d.ts glue, native browser C-ABI host stubs, and Lean 4 contract stubs) paired with web-dev-friendly zero-GC fine-grained Signal<T>/Handle<Node> SoA scene trees targeting both --target web today and --target native future VURO browsers; else manual per-API bindings
DECIDE wave4_dogfood_single_source_of_truth=replace_handwritten_prototypes_with_vx because keeping 64k LOC of hand-written C11/CUDA/Wasm prototypes disconnected from .vuro creates a prototype museum; every backend opened in v1.1-v1.2 MUST compile real .vuro kernels and retire hand-written prototype kernels while keeping every single subsystem strictly <100k LOC and every item <5k LOC; else permanent language-engine split
DECIDE wave4_tri_backend_zero_friction=c11_fallback_plus_pure_rust_wasm_plus_mlir20_turbo because local Mac/Linux developers without 2GB LLVM-20 must run vuro run/build in <0.3s via zero-dep VuroHIR->C11 and emit ultra-tiny .wasm via pure-Rust VuroHIR->Wasm32, while LLVM/MLIR-20/CUDA hosts auto-engage full AVX-512/PTX turbo; else high local onboarding cliff
DECIDE wave4_formal_boundary=tcb_plus_vurohir_translation_validation because extending Lean 4 one layer up to verify VuroHIR Deforestation, Auto-SoA, and Perceus 30-bit reuse passes delivers unique end-to-end soundness in <10k LOC without CompCert-scale >100k LOC machine-backend bloat; else runtime-only TCB
DECIDE anti_cartesian_migration_matrix=one_adapt_pipeline_times_6x6_orthogonal_showcases because building N separate demo harnesses × M targets explodes O(N*M) glue; one single-source `vuro adapt` pipeline emitting (.node, .wasm+.mjs, .vrb) + ABBA/BAAB SpeedupReceipt drives 36 (6 domains × 6 archetypes) real-world showcases and both in-browser Wasm + OS-sandboxed online adaptation services in O(N+M); else unmaintainable demo zoo
DECIDE post_npm_eviction_strategy=embrace_3tier_then_absorb_hermetic_then_pure_sovereign because banning npm on Day 1 starves adoption while wrapping node_modules forever preserves postinstall malware and V8 GC tax; Stage 1 bridges dynamic npm via Tier-C glue, Stage 2 evaporates 80% micro-deps via batteries-included stdlib + `vuro absorb` AOT vendor-compile, and Stage 3–4 enforces zero-postinstall capability-signed `VuroRegistry` + `--pure-sovereign` (0 bytes .js, 0 package.json); else permanent JS/npm parasitism
```

## Checklist

- [x] [M-001] Execute 7-repo surgical `b3ehive learn` (`depth=why`) and lock `canon/manifest.tsv` plus `instruments.tsv`
  - layer: L0
  - depends_on: []
  - owned_paths: docs/learn/, canon/manifest.tsv, canon/excerpts/, instruments.tsv, verify/gates/M-001.sh
  - oracle: verify/gates/M-001.sh
  - tier: T1
  - budget: loc<3000
  - canon: [C-V8, C-ZIG, C-MVS, C-KOKA, C-MLIR, C-SOA, C-TB]

- [x] [M-002] Wave 1 Closure: accept `W1/W2/W4/W8` full-spectrum baseline beats on `sansha-249` (cold start, density, SoA/SIMD, parallel self-compile)
  - layer: L4
  - depends_on: [M-001, plt#PLT-007, cio#CIO-003]
  - owned_paths: verify/waves/wave1_receipt.json, verify/gates/M-002.sh
  - oracle: verify/gates/M-002.sh
  - tier: T2
  - budget: loc<1000
  - canon: [C-V8, C-MLIR, C-SOA]

- [x] [M-003] Wave 2 Full-Spectrum Closure: accept all 8 oracles (`W1-W8`), Lean 4 `StackCert`, and cross-OS release artifacts from `sansha-249`
  - layer: L4
  - depends_on: [M-002, cio#CIO-004, gpu#GPU-003, mig#MIG-003]
  - owned_paths: verify/waves/wave2_receipt.json, formal/StackCert.lean, verify/gates/M-003.sh
  - oracle: verify/gates/M-003.sh
  - tier: T3
  - budget: loc<1500
  - canon: [C-V8, C-ZIG, C-MLIR, C-TB]

- [x] [M-004] Execute 1:1 `b3ehive learn` (`depth=why`) across 16 core V8 source files (8 subsystems) and synthesize VURO-vs-V8 gap & Lean 4 obligation matrix
  - layer: L4
  - depends_on: [M-001, M-003]
  - owned_paths: docs/learn/files/v8_deep/, docs/learn/v8_gap_matrix.md, verify/gates/M-004.sh
  - oracle: verify/gates/M-004.sh
  - tier: T2
  - budget: loc<4500
  - canon: [C-V8]

- [x] [M-005] Wave 3 Closure: accept 100% Lean 4 state-machine transition coverage (`PLT-010`), hardened platform (`PLT-009`), live Node N-API (`CIO-005`) & Web Wasm/WGSL (`MIG-004`) hot-plug bridges, and 27/27 `StackCert.lean`
  - layer: L5
  - depends_on: [M-004, plt#PLT-010, cio#CIO-005, mig#MIG-004]
  - owned_paths: verify/waves/wave3_receipt.json, formal/StackCert.lean, verify/gates/M-005.sh
  - oracle: verify/gates/M-005.sh
  - tier: T3
  - budget: loc<1500
  - canon: [C-V8, C-MVS, C-KOKA, C-TB]

- [x] [M-006] Wave 4 Dogfood & Translation-Validation Closure: accept `.vuro` v1.1–v1.2 single-source-of-truth replacements across Edge/N-API (`CIO-006`), GPU `@shader` (`GPU-004`), and pure-Rust Wasm Web Demo (`MIG-005`), Lean 4 `VuroHirTV.hir_passes_sound` (`PLT-013`), and 34/34 `StackCert.lean`
  - layer: L8
  - depends_on: [M-005, plt#PLT-013, cio#CIO-006, gpu#GPU-004, mig#MIG-005]
  - owned_paths: verify/waves/wave4_receipt.json, formal/StackCert.lean, verify/gates/M-006.sh
  - oracle: verify/gates/M-006.sh
  - tier: T3
  - budget: loc<1500
  - canon: [C-V8, C-MVS, C-KOKA, C-MLIR, C-SOA]

- [x] [M-007] Wave 5 Open-Core Systems & Vibe-Coder AI Tooling Closure (`Vuro v1.3`): accept Apache-2.0 `VuroHostABI v2` (`PLT-015`), streaming SIMD byte cursors (`PLT-014`), persistent `SoaStore` (`PLT-016`), real OS sandboxing (`PLT-017`), open protocol WIT IDLs (`PLT-018`), async TLS/TCP reactor (`PLT-019`), Vibe-Coder & AI-Agent zero-friction pack (`PLT-020`), and 42/42 Wave-5 `StackCert.lean`
  - layer: L10
  - depends_on: [M-006, plt#PLT-014, plt#PLT-015, plt#PLT-016, plt#PLT-017, plt#PLT-018, plt#PLT-019, plt#PLT-020]
  - owned_paths: verify/waves/wave5_receipt.json, formal/StackCert.lean, verify/gates/M-007.sh
  - oracle: verify/gates/M-007.sh
  - tier: T3
  - budget: loc<1500
  - canon: [C-V8, C-MVS, C-KOKA, C-ZIG, C-SOA]

- [ ] [M-008] Wave 6 General-Purpose Language, Orthogonal `6×6` Migration Matrix & Online Vibe-Coder Adaptation Closure (`Vuro v1.4`): accept batteries-included zero-GC app core (`PLT-021`), hermetic zero-`postinstall` `.vrb` package system (`PLT-022`), single-source batch `WebIDL -> VuroWebABI v1` & `VuroUI` protocol (`PLT-023`), industrial ES2024/TS 5.x frontend (`MIG-006`), 3-tier hybrid partitioner + `vuro absorb` npm evaporator (`MIG-007`), `6×6` (36-case) speedup showcase matrix + Test262 oracle (`MIG-008`), 2-tier stateless Wasm + OS-sandboxed Online Adaptation Studio (`MIG-009`), and Wave-6 `StackCert.lean`
  - layer: L12
  - depends_on: [M-007, plt#PLT-021, plt#PLT-022, plt#PLT-023, mig#MIG-006, mig#MIG-007, mig#MIG-008, mig#MIG-009]
  - owned_paths: verify/waves/wave6_receipt.json, formal/StackCert.lean, verify/gates/M-008.sh
  - oracle: verify/gates/M-008.sh
  - tier: T3
  - budget: loc<1500
  - canon: [C-V8, C-MVS, C-KOKA, C-ZIG, C-SOA]

- [ ] [M-009] Wave 7 Post-NPM / Post-JS Sovereign Language Closure (`Vuro v2.0`): accept capability-signed zero-`postinstall` `VuroRegistry` & `--pure-sovereign` zero-JS/zero-NPM build mode (`PLT-024`), full-stack TS+NPM -> pure `.vuro` graduation pipeline across 12 sovereign reference apps (`MIG-010`), and 53/53 `StackCert.lean`
  - layer: L14
  - depends_on: [M-008, plt#PLT-024, mig#MIG-010]
  - owned_paths: verify/waves/wave7_sovereign_receipt.json, formal/StackCert.lean, verify/gates/M-009.sh
  - oracle: verify/gates/M-009.sh
  - tier: T3
  - budget: loc<1500
  - canon: [C-V8, C-MVS, C-KOKA, C-ZIG, C-SOA]
