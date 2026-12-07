# VEX — Master Blueprint (`top`)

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
DECIDE project_name=VEX because concise, AI-native, signals Vector-Effect-Execution surpassing V8; else rename before Wave 1
DECIDE dyn_lane=none because removing legacy dynamic JS eliminates tracing GC, JIT/W^X, UTF-16, and cross-heap bridges; else offline b3ehive learn transform + C-ABI/Wasm FFI
DECIDE compiler_spine=rust_hir_plus_decoupled_textual_mlir because unlocks full LLVM -O3/AVX-512 + MLIR fusion + GPU (CUDA/SPIR-V/Naga) with 2s Rust builds and FileCheck auditability; else melior C-API
DECIDE build_host=sansha-249_9950x3d2 because 16C/32T 192MiB L3 V-Cache + AVX-512 + 2xRTX3090 runs parallel builds, cross-OS LLVM linking, and GPU oracles natively; else any >=8C Linux host
DECIDE memory_paradigm=route_x_mvs_pool_arena because Value Types + Pool<T>/Handle<T> + Lexical Arena + Perceus FBIP eliminates GC pauses, cycle leaks, and Rust 'a lifetime complexity; else explicit weak RC
DECIDE surface_paradigm=ai_native_canonical_zero_sugar because agents generate and verify code under mechanical oracles; one canonical form + local effect/contract headers minimizes token entropy; else none viable
DECIDE target_arena=full_spectrum_8_workloads because cold start, memory density, I/O/JSON, ECS/SoA, SIMD, multi-core, GPU, and self-compile speed reinforce one unified IR; else narrow to backend-only
DECIDE co_design=monorepo_3tier_stack because language invariants and MLIR lowering passes must co-evolve under b3ehive Law 1; else split repos
DECIDE w6_1t_target_calibration=18.0x_roofline_grounded because measured 9950X3D2 96MiB L3 V-Cache read-only gather roofline on 8-core CCD0 is 6.884ms (22.0x vs V8 1T 151.63ms) and dual-CCD Infinity Fabric barrier roofline is 5.56ms (27.3x) — canon L-001; VEX 19.16x [18.63x, 19.70x] hits 87% of hardware ceiling while W6_pool clears >=6.0x at 8.17x [7.32x, 9.13x]; else scale W6 graph > 256MiB DRAM-bound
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
