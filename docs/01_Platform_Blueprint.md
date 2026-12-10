# VURO — Platform Blueprint (`plt`: Language × Engine Core)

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

- [x] [PLT-002] Author canonical `Vuro` language spec + Lean 4 formal soundness contracts (`EffectSoundness`, `HandleSafety`)
  - layer: L0
  - depends_on: [top#M-001]
  - owned_paths: platform/spec/, formal/Specs/, formal/Proofs/, verify/gates/PLT-002.sh
  - oracle: lean:VuroFormal.core_soundness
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

- [x] [PLT-006] Build `VuroHIR` semantic optimizer (Deforestation loop fusion, auto-SoA layout transform, Perceus reuse insertion, `pure` dependency graph)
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

- [x] [PLT-008] Build Lean 4 finite-width executable state machines (`PoolU32`, `PerceusI32`, `IoReactor`, `SandboxLease`, `VuroCoreSem`) & export `coverage_obligations.json`
  - layer: L4
  - depends_on: [top#M-004, PLT-002]
  - owned_paths: formal/Specs/Models/, formal/Proofs/VuroModel/, formal/coverage_obligations.json, verify/gates/PLT-008.sh
  - oracle: lean:VuroModel.model_soundness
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

- [x] [PLT-011] Upgrade `Vuro` spec, frontend & `VuroHIR` to `v1.1–v1.2`: 12-width scalars (`u8..f16`), zero-alloc `Result<T, E>`+`?`, `SharedSlice<T>`, lexical `lease(buf)`, `extern host/webidl/wit`, `@export(napi|web|faas)`, `@shader`, static CSR `signal/derived`, 30-bit Perceus sticky & overflow-free bounds
  - layer: L6
  - depends_on: [top#M-005, PLT-002, PLT-005, PLT-006]
  - owned_paths: platform/spec/vuro_spec_v1_2.md, platform/vuro_v12/, verify/gates/PLT-011.sh
  - oracle: verify/gates/PLT-011.sh
  - tier: T2
  - budget: loc<4500
  - capability: vuro_v11_language_core
  - canon: [C-MVS, C-KOKA, C-SOA, C-ZIG]

- [x] [PLT-012] Build zero-dependency `VuroHIR -> C11` fallback backend (`< 2.5k LOC`), unified `vuro run`/`vuro build --backend auto|c11|mlir` CLI (sub-0.3s Mac/Linux zero-LLVM execution), and lightweight syntax/diagnostics LSP (`lsp_lite`)
  - layer: L6
  - depends_on: [PLT-007, PLT-009, PLT-011]
  - owned_paths: platform/c11_backend/, platform/lsp_lite/, verify/gates/PLT-012.sh
  - oracle: verify/gates/PLT-012.sh
  - tier: T2
  - budget: loc<3500
  - capability: zero_dep_c11_backend_and_cli
  - canon: [C-ZIG, C-MLIR]

- [x] [PLT-013] Prove Lean 4 Translation Validation for `VuroHIR` passes (Deforestation fusion, Auto-SoA columnar transform, Perceus 30-bit FBIP reuse) (`VuroHirTV.hir_passes_sound`, 0 `sorry`) + executable `vuro_hir_tv` pass validator
  - layer: L6
  - depends_on: [PLT-008, PLT-011]
  - owned_paths: formal/Specs/HirTV/, formal/Proofs/VuroHirTV.lean, formal/Proofs/VuroHirTV/, verify/gates/PLT-013.sh
  - oracle: lean:VuroHirTV.hir_passes_sound
  - tier: T3
  - budget: loc<4500
  - capability: lean4_hir_translation_validation
  - canon: [C-KOKA, C-SOA, C-MLIR]

- [x] [PLT-014] Build `Vuro v1.3` streaming `ByteCursor` & zero-copy SIMD header/boundary scanner kernels compiled via `VuroHIR` + Lean 4 TV (Apache-2.0 open core)
  - layer: L9
  - depends_on: [top#M-006, PLT-011, PLT-012, PLT-013]
  - owned_paths: platform/vuro_v13_bytes/, verify/gates/PLT-014.sh
  - oracle: verify/gates/PLT-014.sh
  - tier: T2
  - budget: loc<4200
  - capability: vuro_streaming_byte_simd_kernels
  - canon: [C-MVS, C-SOA, C-ZIG]

- [x] [PLT-015] Build `VuroHostABI v2` shared-memory ring IPC & cross-process `ExternalBufferLease` (`WebIDL/WIT -> VURO/Rust/C11` zero-copy host boundary)
  - layer: L9
  - depends_on: [top#M-006, PLT-009, PLT-011, PLT-012]
  - owned_paths: platform/host_abi_v2/, verify/gates/PLT-015.sh
  - oracle: verify/gates/PLT-015.sh
  - tier: T2
  - budget: loc<4000
  - capability: vuro_host_abi_v2_shm_ipc
  - canon: [C-V8, C-ZIG]

- [x] [PLT-016] Build persistent mmap-backed `SoaStore<T>` columnar bridge (zero-copy `Table<T>` views over WAL/FTS/vector blocks with 30-bit Perceus sticky read pinning)
  - layer: L9
  - depends_on: [PLT-015]
  - owned_paths: platform/soa_store/, verify/gates/PLT-016.sh
  - oracle: verify/gates/PLT-016.sh
  - tier: T2
  - budget: loc<4500
  - capability: vuro_persistent_soa_store_bridge
  - canon: [C-SOA, C-KOKA]

- [x] [PLT-017] Build real OS-level sandbox substrate (`macOS Seatbelt`, `Linux seccomp-bpf + Landlock + userns`, `Windows AppContainer` + Wasm/process memory guard) replacing in-process-only isolation
  - layer: L9
  - depends_on: [PLT-003, PLT-009, PLT-015]
  - owned_paths: platform/os_sandbox/, verify/gates/PLT-017.sh
  - oracle: verify/gates/PLT-017.sh
  - tier: T3
  - budget: loc<4800
  - capability: vuro_real_os_sandbox_substrate
  - canon: [C-V8, C-TB]

- [x] [PLT-018] Publish Apache-2.0/CC0 open protocol WIT IDLs (`SemanticMembrane.wit`, `HitlSignedReceipt.wit`, `AgentCapabilityManifest.wit`) — schemas & generated bindings only
  - layer: L9
  - depends_on: [PLT-015]
  - owned_paths: platform/open_idls/, verify/gates/PLT-018.sh
  - oracle: verify/gates/PLT-018.sh
  - tier: T1
  - budget: loc<2500
  - capability: open_protocol_wit_idls
  - canon: [C-MVS, C-ZIG]

- [x] [PLT-019] Build production multi-op async network & TLS 1.3 reactor (`io_uring`/`kqueue`/`IOCP` + TLS + SSRF-pinned DNS + DST deterministic replay, retiring 4-op `pal_uring.c` limit)
  - layer: L9
  - depends_on: [PLT-003, PLT-015, PLT-017]
  - owned_paths: platform/async_net_tls/, verify/gates/PLT-019.sh
  - oracle: verify/gates/PLT-019.sh
  - tier: T3
  - budget: loc<4800
  - capability: vuro_async_io_tls_reactor
  - canon: [C-TB, C-ZIG]

- [x] [PLT-020] Build Vibe-Coder & AI-Agent Zero-Friction Pack (`vuro check --json-fix` deterministic AST repair oracle for `>=98%` LLM 1-shot compile rate, `vuro-lsp` v1.3, local `vuro-mcp` boost server, `vuro-napi` v2 async bridge & `vuro vibe init` 1-command skill injector for Cursor/Claude/Antigravity/Windsurf)
  - layer: L9
  - depends_on: [PLT-014, PLT-015, PLT-018]
  - owned_paths: platform/dev_compat_pack/, verify/gates/PLT-020.sh
  - oracle: verify/gates/PLT-020.sh
  - tier: T2
  - budget: loc<4500
  - capability: vuro_dev_agent_compat_pack
  - canon: [C-ZIG, C-MLIR]

- [ ] [PLT-021] Upgrade `Vuro v1.4` to General-Purpose Zero-GC App Core & NPM-Evicting Batteries-Included Stdlib (monomorphized Generics & static Traits, Tagged Union ADTs + exhaustive `match`, zero-escape Closures, stackless `async/await` onto `PLT-019`, plus Perceus FBIP `Vec`/`HashMap`/`String`/RE2 Regex/`JsonValue`/`Date`/Crypto/Schema/CLI/Test replacing 80% of micro-npm packages natively)
  - layer: L11
  - depends_on: [top#M-007, PLT-011, PLT-013, PLT-019]
  - owned_paths: platform/vuro_v14_core/, verify/gates/PLT-021.sh
  - oracle: verify/gates/PLT-021.sh
  - tier: T3
  - budget: loc<4800
  - capability: vuro_v14_general_app_language
  - canon: [C-MVS, C-KOKA, C-ZIG, C-MLIR]

- [ ] [PLT-022] Build Hermetic Zero-`postinstall` Package Manager & Content-Addressed `.vrb` Verified Module Format (`vuro.toml`, Merkle lockfile, compile-time `effect(...)` supply-chain firewall banning unauthorized FS/net access in dependencies, SRI SHA-384, DWARF/SourceMap symbols & `<50 ms` incremental HMR)
  - layer: L11
  - depends_on: [top#M-007, PLT-015, PLT-020, PLT-021]
  - owned_paths: platform/vuro_pkg_vrb/, verify/gates/PLT-022.sh
  - oracle: verify/gates/PLT-022.sh
  - tier: T2
  - budget: loc<4500
  - capability: vuro_pkg_vrb_verified_module_format
  - canon: [C-ZIG, C-V8]

- [ ] [PLT-023] Build Single-Source Batch W3C/WHATWG `WebIDL -> VuroWebABI v1` Spec Compiler (DOM/Events, CSSOM, Canvas2D, WebGPU, Fetch/Streams/WebSocket/WebTransport, IndexedDB/OPFS, WebCrypto, WebAudio, Clipboard — eliminating `O(N)` hand-written bindings) + Columnar `VuroUI` Dirty-Patch Scene Protocol
  - layer: L11
  - depends_on: [top#M-007, PLT-015, PLT-018, PLT-021]
  - owned_paths: platform/web_abi_v1/, verify/gates/PLT-023.sh
  - oracle: verify/gates/PLT-023.sh
  - tier: T3
  - budget: loc<4800
  - capability: vuro_batch_webidl_vuroui_protocol
  - canon: [C-V8, C-MVS, C-SOA]

- [ ] [PLT-024] Build Sovereign Capability-Signed `VuroRegistry` Protocol & `--pure-sovereign` Zero-JS/Zero-NPM Toolchain (`Vuro v2.0`: content-addressed Merkle package registry with mandatory static `effect` attestations + full-stack native/WebGPU/`.vrb` build mode emitting `0` bytes `.js`, `0` `package.json`, `0` `node_modules`)
  - layer: L13
  - depends_on: [top#M-008, PLT-017, PLT-021, PLT-022, PLT-023]
  - owned_paths: platform/sovereign_registry/, verify/gates/PLT-024.sh
  - oracle: verify/gates/PLT-024.sh
  - tier: T3
  - budget: loc<4800
  - capability: vuro_sovereign_registry_zero_npm_toolchain
  - canon: [C-ZIG, C-MVS, C-KOKA]
