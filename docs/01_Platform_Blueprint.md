# VURO — Platform Blueprint (`plt`: Language × Engine Core)

```yaml
blueprint_id: plt
role: platform
same_name_gantt: docs/01_Platform_Gantt.md
stable_id_pattern: ^PLT-\d{3}$
revision: v3.2
budget_enforcement: empirical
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
  - est_loc: 3304
  - estimate_basis: measured exclusive code LOC: verify/oracle/*.py 1249 + benchmarks/*.mjs 1881 + verify/gates/PLT-001.sh 174 (excl. 6474 lines baseline JSON data)
  - canon: [C-V8]

- [x] [PLT-002] Author canonical `Vuro` language spec + Lean 4 formal soundness contracts (`EffectSoundness`, `HandleSafety`)
  - layer: L0
  - depends_on: [top#M-001]
  - owned_paths: platform/spec/, formal/Specs/, formal/Proofs/, verify/gates/PLT-002.sh
  - oracle: lean:VuroFormal.core_soundness
  - tier: T2
  - budget: loc<3000
  - capability: formal_soundness
  - est_loc: 1804
  - estimate_basis: measured exclusive disk LOC: platform/spec 864 + formal VuroFormal Lean 862 + verify/gates/PLT-002.sh 78 (excl. later PLT-008/PLT-013 subdirs)
  - canon: [C-MVS, C-KOKA, C-SOA]

- [x] [PLT-003] Implement minimal cross-OS PAL (`< 3k LOC`: VM, futex/atomics, `io_uring`/IOCP/kqueue primitives, cross-target sysroot config)
  - layer: L1
  - depends_on: [PLT-001]
  - owned_paths: platform/pal/, verify/gates/PLT-003.sh
  - oracle: verify/gates/PLT-003.sh
  - tier: T1
  - budget: loc<3000
  - capability: cross_os_pal
  - est_loc: 2433
  - estimate_basis: measured disk LOC across 12 files: platform/pal/ + verify/gates/PLT-003.sh
  - canon: [C-ZIG, C-TB]

- [x] [PLT-004] Build Zero-GC memory substrate (`Arena`, generational `Pool<T>/Handle<T>`, columnar `Table<T>` SoA slabs, Perceus FBIP, native UTF-8)
  - layer: L1
  - depends_on: [PLT-002, PLT-003]
  - owned_paths: platform/runtime_mem/, verify/gates/PLT-004.sh
  - oracle: verify/gates/PLT-004.sh
  - tier: T2
  - budget: loc<4500
  - capability: zero_gc_soa_memory
  - est_loc: 3018
  - estimate_basis: measured disk LOC across 12 files: platform/runtime_mem/ + verify/gates/PLT-004.sh
  - canon: [C-KOKA, C-SOA]

- [x] [PLT-005] Build 32-thread parallel Rust frontend (acyclic module DAG, zero-sugar parser, MVS/type/effect/contract checker, JSON fix-hints)
  - layer: L2
  - depends_on: [PLT-002]
  - owned_paths: platform/frontend/, verify/gates/PLT-005.sh
  - oracle: verify/gates/PLT-005.sh
  - tier: T2
  - budget: loc<5000
  - capability: parallel_frontend
  - est_loc: 4492
  - estimate_basis: measured disk LOC across 13 files: platform/frontend/ + verify/gates/PLT-005.sh
  - canon: [C-ZIG, C-MVS, C-KOKA]

- [x] [PLT-006] Build `VuroHIR` semantic optimizer (Deforestation loop fusion, auto-SoA layout transform, Perceus reuse insertion, `pure` dependency graph)
  - layer: L2
  - depends_on: [PLT-004, PLT-005]
  - owned_paths: platform/hir/, verify/gates/PLT-006.sh
  - oracle: verify/gates/PLT-006.sh
  - tier: T2
  - budget: loc<5000
  - capability: hir_semantic_optimizer
  - est_loc: 3810
  - estimate_basis: measured disk LOC across 11 files: platform/hir/ + verify/gates/PLT-006.sh
  - canon: [C-V8, C-KOKA, C-SOA, C-MLIR]

- [x] [PLT-007] Build decoupled typed textual MLIR emitter + 9950X3D2 parallel `mlir-opt`/LLVM driver (`-O0` Dev fast path & `-O3/ThinLTO/PGO` Release)
  - layer: L3
  - depends_on: [PLT-006]
  - owned_paths: platform/mlir_backend/, verify/gates/PLT-007.sh
  - oracle: verify/gates/PLT-007.sh
  - tier: T2
  - budget: loc<4500
  - capability: decoupled_mlir_backend
  - est_loc: 3652
  - estimate_basis: measured disk LOC across 13 files: platform/mlir_backend/ + verify/gates/PLT-007.sh
  - canon: [C-MLIR, C-ZIG]

- [x] [PLT-008] Build Lean 4 finite-width executable state machines (`PoolU32`, `PerceusI32`, `IoReactor`, `SandboxLease`, `VuroCoreSem`) & export `coverage_obligations.json`
  - layer: L4
  - depends_on: [top#M-004, PLT-002]
  - owned_paths: formal/Specs/Models/, formal/Proofs/VuroModel/, formal/coverage_obligations.json, verify/gates/PLT-008.sh
  - oracle: lean:VuroModel.model_soundness
  - tier: T2
  - budget: loc<4500
  - capability: lean4_executable_models
  - est_loc: 4007
  - estimate_basis: measured disk LOC across 13 files: formal/Specs/Models/ + formal/Proofs/VuroModel/ + coverage_obligations.json + PLT-008.sh
  - canon: [C-V8, C-MVS, C-KOKA, C-SOA, C-TB]

- [x] [PLT-009] Close V8 1:1 non-API runtime gaps: per-sandbox OOM quota, cooperative StackGuard loop watchdog, zero-copy `ExternalBufferLease`, IEEE/int edge semantics & hardened JSON/UTF-8 security validator
  - layer: L4
  - depends_on: [top#M-004, PLT-004, PLT-008]
  - owned_paths: platform/hardening/, verify/gates/PLT-009.sh
  - oracle: verify/gates/PLT-009.sh
  - tier: T2
  - budget: loc<4500
  - capability: sandbox_runtime_hardening
  - est_loc: 3347
  - estimate_basis: measured disk LOC across 16 files: platform/hardening/ + verify/gates/PLT-009.sh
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
  - est_loc: 3333
  - estimate_basis: measured disk LOC across 17 files: verify/formal_mbt/ + verify/gates/PLT-010.sh
  - canon: [C-V8, C-KOKA, C-SOA, C-TB]

- [x] [PLT-011] Upgrade `Vuro` spec, frontend & `VuroHIR` to `v1.1–v1.2`: 12-width scalars (`u8..f16`), zero-alloc `Result<T, E>`+`?`, `SharedSlice<T>`, lexical `lease(buf)`, `extern host/webidl/wit`, `@export(napi|web|faas)`, `@shader`, static CSR `signal/derived`, 30-bit Perceus sticky & overflow-free bounds
  - layer: L6
  - depends_on: [top#M-005, PLT-002, PLT-005, PLT-006]
  - owned_paths: platform/spec/vuro_spec_v1_2.md, platform/vuro_v12/, verify/gates/PLT-011.sh
  - oracle: verify/gates/PLT-011.sh
  - tier: T2
  - budget: loc<4500
  - capability: vuro_v11_language_core
  - est_loc: 3789
  - estimate_basis: measured disk LOC across 14 files: platform/spec/vuro_spec_v1_2.md + platform/vuro_v12/ + verify/gates/PLT-011.sh
  - canon: [C-MVS, C-KOKA, C-SOA, C-ZIG]

- [x] [PLT-012] Build zero-dependency `VuroHIR -> C11` fallback backend (`< 2.5k LOC`), unified `vuro run`/`vuro build --backend auto|c11|mlir` CLI (sub-0.3s Mac/Linux zero-LLVM execution), and lightweight syntax/diagnostics LSP (`lsp_lite`)
  - layer: L6
  - depends_on: [PLT-007, PLT-009, PLT-011]
  - owned_paths: platform/c11_backend/, platform/lsp_lite/, verify/gates/PLT-012.sh
  - oracle: verify/gates/PLT-012.sh
  - tier: T2
  - budget: loc<3500
  - capability: zero_dep_c11_backend_and_cli
  - est_loc: 2726
  - estimate_basis: measured disk LOC across 14 files: platform/c11_backend/ + platform/lsp_lite/ + verify/gates/PLT-012.sh
  - canon: [C-ZIG, C-MLIR]

- [x] [PLT-013] Prove Lean 4 Translation Validation for `VuroHIR` passes (Deforestation fusion, Auto-SoA columnar transform, Perceus 30-bit FBIP reuse) (`VuroHirTV.hir_passes_sound`, 0 `sorry`) + executable `vuro_hir_tv` pass validator
  - layer: L6
  - depends_on: [PLT-008, PLT-011]
  - owned_paths: formal/Specs/HirTV/, formal/Proofs/VuroHirTV.lean, formal/Proofs/VuroHirTV/, verify/gates/PLT-013.sh
  - oracle: lean:VuroHirTV.hir_passes_sound
  - tier: T3
  - budget: loc<4500
  - capability: lean4_hir_translation_validation
  - est_loc: 2574
  - estimate_basis: measured disk LOC across 9 files: formal/Specs/HirTV/ + formal/Proofs/VuroHirTV* + verify/gates/PLT-013.sh
  - canon: [C-KOKA, C-SOA, C-MLIR]

- [x] [PLT-014] Build `Vuro v1.3` streaming `ByteCursor` & zero-copy SIMD header/boundary scanner kernels compiled via `VuroHIR` + Lean 4 TV (Apache-2.0 open core)
  - layer: L9
  - depends_on: [top#M-006, PLT-011, PLT-012, PLT-013]
  - owned_paths: platform/vuro_v13_bytes/, verify/gates/PLT-014.sh
  - oracle: verify/gates/PLT-014.sh
  - tier: T2
  - budget: loc<4200
  - capability: vuro_streaming_byte_simd_kernels
  - est_loc: 3234
  - estimate_basis: measured disk LOC across 16 files: platform/vuro_v13_bytes/ (3007 crate LOC in wave5_receipt.json) + verify/gates/PLT-014.sh
  - canon: [C-MVS, C-SOA, C-ZIG]

- [x] [PLT-015] Build `VuroHostABI v2` shared-memory ring IPC & cross-process `ExternalBufferLease` (`WebIDL/WIT -> VURO/Rust/C11` zero-copy host boundary)
  - layer: L9
  - depends_on: [top#M-006, PLT-009, PLT-011, PLT-012]
  - owned_paths: platform/host_abi_v2/, verify/gates/PLT-015.sh
  - oracle: verify/gates/PLT-015.sh
  - tier: T2
  - budget: loc<4000
  - capability: vuro_host_abi_v2_shm_ipc
  - est_loc: 3507
  - estimate_basis: measured disk LOC across 15 files: platform/host_abi_v2/ (3317 crate LOC in wave5_receipt.json) + verify/gates/PLT-015.sh
  - canon: [C-V8, C-ZIG]

- [x] [PLT-016] Build persistent mmap-backed `SoaStore<T>` columnar bridge (zero-copy `Table<T>` views over WAL/FTS/vector blocks with 30-bit Perceus sticky read pinning)
  - layer: L9
  - depends_on: [PLT-015]
  - owned_paths: platform/soa_store/, verify/gates/PLT-016.sh
  - oracle: verify/gates/PLT-016.sh
  - tier: T2
  - budget: loc<4500
  - capability: vuro_persistent_soa_store_bridge
  - est_loc: 4218
  - estimate_basis: measured disk LOC across 14 files: platform/soa_store/ (4057 crate LOC in wave5_receipt.json) + verify/gates/PLT-016.sh
  - canon: [C-SOA, C-KOKA]

- [x] [PLT-017] Build real OS-level sandbox substrate (`macOS Seatbelt`, `Linux seccomp-bpf + Landlock + userns`, `Windows AppContainer` + Wasm/process memory guard) replacing in-process-only isolation
  - layer: L9
  - depends_on: [PLT-003, PLT-009, PLT-015]
  - owned_paths: platform/os_sandbox/, verify/gates/PLT-017.sh
  - oracle: verify/gates/PLT-017.sh
  - tier: T3
  - budget: loc<4800
  - capability: vuro_real_os_sandbox_substrate
  - est_loc: 4349
  - estimate_basis: measured disk LOC across 14 files: platform/os_sandbox/ (4110 crate LOC in wave5_receipt.json) + verify/gates/PLT-017.sh
  - canon: [C-V8, C-TB]

- [x] [PLT-018] Publish Apache-2.0/CC0 open protocol WIT IDLs (`SemanticMembrane.wit`, `HitlSignedReceipt.wit`, `AgentCapabilityManifest.wit`) — schemas & generated bindings only
  - layer: L9
  - depends_on: [PLT-015]
  - owned_paths: platform/open_idls/, verify/gates/PLT-018.sh
  - oracle: verify/gates/PLT-018.sh
  - tier: T1
  - budget: loc<2500
  - capability: open_protocol_wit_idls
  - est_loc: 2416
  - estimate_basis: measured disk LOC across 14 files: platform/open_idls/ (2276 crate LOC in wave5_receipt.json) + verify/gates/PLT-018.sh
  - canon: [C-MVS, C-ZIG]

- [x] [PLT-019] Build production multi-op async network & TLS 1.3 reactor (`io_uring`/`kqueue`/`IOCP` + TLS + SSRF-pinned DNS + DST deterministic replay, retiring 4-op `pal_uring.c` limit)
  - layer: L9
  - depends_on: [PLT-003, PLT-015, PLT-017]
  - owned_paths: platform/async_net_tls/, verify/gates/PLT-019.sh
  - oracle: verify/gates/PLT-019.sh
  - tier: T3
  - budget: loc<4800
  - capability: vuro_async_io_tls_reactor
  - est_loc: 3890
  - estimate_basis: measured disk LOC across 13 files: platform/async_net_tls/ (3689 crate LOC in wave5_receipt.json) + verify/gates/PLT-019.sh
  - canon: [C-TB, C-ZIG]

- [x] [PLT-020] Build Vibe-Coder & AI-Agent Zero-Friction Pack (`vuro check --json-fix` deterministic AST repair oracle for `>=98%` LLM 1-shot compile rate, `vuro-lsp` v1.3, local `vuro-mcp` boost server, `vuro-napi` v2 async bridge & `vuro vibe init` 1-command skill injector for Cursor/Claude/Antigravity/Windsurf)
  - layer: L9
  - depends_on: [PLT-014, PLT-015, PLT-018]
  - owned_paths: platform/dev_compat_pack/, verify/gates/PLT-020.sh
  - oracle: verify/gates/PLT-020.sh
  - tier: T2
  - budget: loc<4500
  - capability: vuro_dev_agent_compat_pack
  - est_loc: 3867
  - estimate_basis: measured disk LOC across 13 files: platform/dev_compat_pack/ (3658 crate LOC in wave5_receipt.json) + verify/gates/PLT-020.sh
  - canon: [C-ZIG, C-MLIR]

- [ ] [PLT-021] Upgrade `Vuro v1.4` to General-Purpose Zero-GC App Language Core (monomorphized Generics & static Traits, Tagged Union ADTs + exhaustive `match`, zero-escape Closures, and stackless `async/await` lowering onto `PLT-019`; split from stdlib `PLT-025` under `b3ehive v3.2` empirical budgeting)
  - layer: L11
  - depends_on: [top#M-007, PLT-011, PLT-013, PLT-019]
  - owned_paths: platform/vuro_v14_core/, verify/gates/PLT-021.sh
  - oracle: verify/gates/PLT-021.sh
  - tier: T3
  - budget: loc<4800
  - est_loc: 3900
  - estimate_basis: anchored to measured platform/vuro_v12 (3,789 LOC) and platform/hir (3,810 LOC): generics/traits 1,400 + ADTs/match 900 + closures 700 + stackless async/await 900
  - capability: vuro_v14_general_app_language
  - canon: [C-MVS, C-KOKA, C-ZIG, C-MLIR]

- [ ] [PLT-025] Build `Vuro v1.4` NPM-Evicting Batteries-Included Zero-GC Stdlib (Perceus FBIP `Vec`/`HashMap`/`String`, linear-time RE2 Regex, `JsonValue`, `Date`/UTC, SHA/Ed25519/AEAD Crypto reuse, Schema validator, CLI parser & `vuro test` runner — split from `PLT-021` to replace 80% of micro-npm packages cleanly under `loc<4500`)
  - layer: L11
  - depends_on: [top#M-007, PLT-004, PLT-014, PLT-021]
  - owned_paths: platform/vuro_v14_stdlib/, verify/gates/PLT-025.sh
  - oracle: verify/gates/PLT-025.sh
  - tier: T2
  - budget: loc<4500
  - est_loc: 3600
  - estimate_basis: anchored to Wave-5 avg 3,445 LOC/crate (verify/waves/wave5_receipt.json) and platform/runtime_mem (3,018 LOC): collections 1,200 + RE2/JSON/Date 1,200 + Schema/CLI/Test/gate 1,200
  - capability: vuro_v14_batteries_stdlib
  - canon: [C-MVS, C-KOKA, C-ZIG]

- [ ] [PLT-022] Build Hermetic Zero-`postinstall` Package Manager & Content-Addressed `.vrb` (`VRB2`) Verified Module Format (`vuro.toml`, Merkle lockfile, compile-time `effect(...)` supply-chain firewall banning unauthorized FS/net access in dependencies, explicit 4-value `target_isa` enum, mandatory Ed25519 signature + static `effect(...)` trailer when capability-signed aligning with `top#M-012`, SRI SHA-384, DWARF/SourceMap symbols & `<50 ms` incremental HMR)
  - layer: L11
  - depends_on: [top#M-007, PLT-015, PLT-020, PLT-021]
  - owned_paths: platform/vuro_pkg_vrb/, verify/gates/PLT-022.sh
  - oracle: verify/gates/PLT-022.sh
  - tier: T2
  - budget: loc<4500
  - est_loc: 3750
  - estimate_basis: anchored to platform/dev_compat_pack (3,867 LOC) and platform/open_idls (2,416 LOC): manifest/Merkle lockfile 1,350 + VRB2 target_isa/Ed25519/SRI packer 1,300 + effect firewall/HMR/gate 1,100
  - capability: vuro_pkg_vrb_verified_module_format
  - canon: [C-ZIG, C-V8]

- [ ] [PLT-023] Build Single-Source Batch W3C/WHATWG `WebIDL -> VuroWebABI v1` Spec Compiler (declarative codegen across DOM/Events, CSSOM, Canvas2D, WebGPU, Fetch/Streams/WebSocket/WebTransport, IndexedDB/OPFS, WebCrypto, WebAudio, Clipboard — eliminating `O(N)` hand-written bindings; split from `VuroUI` protocol `PLT-026` under `b3ehive v3.2` empirical budgeting)
  - layer: L11
  - depends_on: [top#M-007, PLT-015, PLT-018, PLT-021]
  - owned_paths: platform/web_abi_v1/, verify/gates/PLT-023.sh
  - oracle: verify/gates/PLT-023.sh
  - tier: T3
  - budget: loc<4500
  - est_loc: 3500
  - estimate_basis: anchored to platform/open_idls (2,416 LOC) and targets/migrate/web_plug (3,926 LOC): WebIDL parser/IR 1,500 + typed Vuro/C11/ESM batch emitters 1,400 + conformance tests/gate 600
  - capability: vuro_batch_webidl_vuroui_protocol
  - canon: [C-V8, C-MVS, C-SOA]

- [ ] [PLT-026] Build Columnar `VuroUI` Dirty-Patch Scene Protocol (`VUROSOA1` 64B-aligned 9-column binary codec with strict pairwise-disjoint `col_offsets` and finite-float validation, atomic `"VLS2"` zero-copy lease framing, and reactive `Signal<T>` diff packing aligning with `top#M-012` — split from `PLT-023`)
  - layer: L11
  - depends_on: [top#M-007, PLT-015, PLT-021]
  - owned_paths: platform/vuroui_protocol/, verify/gates/PLT-026.sh
  - oracle: verify/gates/PLT-026.sh
  - tier: T2
  - budget: loc<4000
  - est_loc: 2850
  - estimate_basis: anchored to platform/host_abi_v2 (3,507 LOC) and platform/soa_store (4,218 LOC): 9-column SoA encoder/decoder + overlap guard 1,250 + Signal diff packer 1,000 + adversarial tests/gate 600
  - capability: vuro_vuroui_columnar_protocol
  - canon: [C-MVS, C-SOA]

- [ ] [PLT-024] Build Sovereign Capability-Signed `VuroRegistry` Protocol & `--pure-sovereign` Zero-JS/Zero-NPM Toolchain (`Vuro v2.0`: content-addressed Merkle package registry with mandatory static `effect` attestations + full-stack native/WebGPU/`.vrb` build mode emitting `0` bytes `.js`, `0` `package.json`, `0` `node_modules`)
  - layer: L13
  - depends_on: [top#M-008, PLT-017, PLT-021, PLT-022, PLT-023, PLT-025, PLT-026]
  - owned_paths: platform/sovereign_registry/, verify/gates/PLT-024.sh
  - oracle: verify/gates/PLT-024.sh
  - tier: T3
  - budget: loc<4800
  - est_loc: 3850
  - estimate_basis: anchored to platform/soa_store (4,218 LOC) and platform/dev_compat_pack (3,867 LOC): Merkle registry protocol/signing 1,650 + --pure-sovereign build linker/verifier 1,500 + tests/gate 700
  - capability: vuro_sovereign_registry_zero_npm_toolchain
  - canon: [C-ZIG, C-MVS, C-KOKA]
