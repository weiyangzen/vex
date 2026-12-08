# VEX — Platform Blueprint (`plt`: Language × Engine Core)

```yaml
blueprint_id: plt
role: platform
same_name_gantt: docs/01_Platform_Gantt.md
stable_id_pattern: ^PLT-\d{3}$
revision: v3
```

> Shared co-design substrate under `platform/`. Every module here is shared by `>= 2` leaf arenas (`cio`, `gpu`, `mig`) and satisfies `k + M + N < M * N`. Zero reverse dependencies onto `targets/*`.

## Checklist

- [x] [PLT-001] Freeze 8-workload Oracle Harness (`W1-W8`), pinned Node/V8 & Bun baselines on `sansha-249`, and `B3_STATS=on` ABBA/BAAB runner
  - layer: L0
  - depends_on: [top#M-001]
  - owned_paths: verify/oracle/, benchmarks/, verify/gates/PLT-001.sh
  - oracle: verify/gates/PLT-001.sh
  - tier: T1
  - budget: loc<3500
  - capability: oracle_harness
  - canon: [C-V8]

- [x] [PLT-002] Author canonical `Vex` language spec + Lean 4 formal soundness contracts (`EffectSoundness`, `HandleSafety`)
  - layer: L0
  - depends_on: [top#M-001]
  - owned_paths: platform/spec/, formal/Specs/, formal/Proofs/, verify/gates/PLT-002.sh
  - oracle: lean:VexFormal.core_soundness
  - tier: T2
  - budget: loc<3000
  - capability: formal_soundness
  - canon: [C-MVS, C-KOKA, C-SOA]

- [x] [PLT-003] Implement minimal cross-OS PAL (`< 3k LOC`: VM, futex/atomics, `io_uring`/IOCP/kqueue primitives, cross-target sysroot config)
  - layer: L1
  - depends_on: [PLT-001]
  - owned_paths: platform/pal/, verify/gates/PLT-003.sh
  - oracle: verify/gates/PLT-003.sh
  - tier: T1
  - budget: loc<3000
  - capability: cross_os_pal
  - canon: [C-ZIG, C-TB]

- [x] [PLT-004] Build Zero-GC memory substrate (`Arena`, generational `Pool<T>/Handle<T>`, columnar `Table<T>` SoA slabs, Perceus FBIP, native UTF-8)
  - layer: L1
  - depends_on: [PLT-002, PLT-003]
  - owned_paths: platform/runtime_mem/, verify/gates/PLT-004.sh
  - oracle: verify/gates/PLT-004.sh
  - tier: T2
  - budget: loc<4500
  - capability: zero_gc_soa_memory
  - canon: [C-KOKA, C-SOA]

- [x] [PLT-005] Build 32-thread parallel Rust frontend (acyclic module DAG, zero-sugar parser, MVS/type/effect/contract checker, JSON fix-hints)
  - layer: L2
  - depends_on: [PLT-002]
  - owned_paths: platform/frontend/, verify/gates/PLT-005.sh
  - oracle: verify/gates/PLT-005.sh
  - tier: T2
  - budget: loc<5000
  - capability: parallel_frontend
  - canon: [C-ZIG, C-MVS, C-KOKA]

- [x] [PLT-006] Build `VexHIR` semantic optimizer (Deforestation loop fusion, auto-SoA layout transform, Perceus reuse insertion, `pure` dependency graph)
  - layer: L2
  - depends_on: [PLT-004, PLT-005]
  - owned_paths: platform/hir/, verify/gates/PLT-006.sh
  - oracle: verify/gates/PLT-006.sh
  - tier: T2
  - budget: loc<5000
  - capability: hir_semantic_optimizer
  - canon: [C-V8, C-KOKA, C-SOA, C-MLIR]

- [x] [PLT-007] Build decoupled typed textual MLIR emitter + 9950X3D2 parallel `mlir-opt`/LLVM driver (`-O0` Dev fast path & `-O3/ThinLTO/PGO` Release)
  - layer: L3
  - depends_on: [PLT-006]
  - owned_paths: platform/mlir_backend/, verify/gates/PLT-007.sh
  - oracle: verify/gates/PLT-007.sh
  - tier: T2
  - budget: loc<4500
  - capability: decoupled_mlir_backend
  - canon: [C-MLIR, C-ZIG]

- [x] [PLT-008] Build Lean 4 finite-width executable state machines (`PoolU32`, `PerceusI32`, `IoReactor`, `SandboxLease`, `VexCoreSem`) & export `coverage_obligations.json`
  - layer: L4
  - depends_on: [top#M-004, PLT-002]
  - owned_paths: formal/Specs/Models/, formal/Proofs/VexModel/, formal/coverage_obligations.json, verify/gates/PLT-008.sh
  - oracle: lean:VexModel.model_soundness
  - tier: T2
  - budget: loc<4500
  - capability: lean4_executable_models
  - canon: [C-V8, C-MVS, C-KOKA, C-SOA, C-TB]

- [x] [PLT-009] Close V8 1:1 non-API runtime gaps: per-sandbox OOM quota, cooperative StackGuard loop watchdog, zero-copy `ExternalBufferLease`, IEEE/int edge semantics & hardened JSON/UTF-8 security validator
  - layer: L4
  - depends_on: [top#M-004, PLT-004, PLT-008]
  - owned_paths: platform/hardening/, verify/gates/PLT-009.sh
  - oracle: verify/gates/PLT-009.sh
  - tier: T2
  - budget: loc<4500
  - capability: sandbox_runtime_hardening
  - canon: [C-V8, C-SOA, C-TB]

- [x] [PLT-010] Build Lean 4-guided lock-step state-machine fuzzer enforcing 100% reachable transition-cell coverage + 3-way semantic diff + ASan/UBSan/TSan/Miri hardening suite
  - layer: L5
  - depends_on: [PLT-007, PLT-008, PLT-009, cio#CIO-001]
  - harvest: true
  - owned_paths: verify/formal_mbt/, verify/gates/PLT-010.sh
  - oracle: verify/gates/PLT-010.sh
  - tier: T3
  - budget: loc<4800
  - capability: formal_mbt_coverage_gate
  - canon: [C-V8, C-KOKA, C-SOA, C-TB]
