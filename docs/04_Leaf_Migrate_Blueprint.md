# VURO — Leaf Blueprint: Offline Migration & Cross-OS Distribution Arena (`mig`)

```yaml
blueprint_id: mig
role: leaf
same_name_gantt: docs/04_Leaf_Migrate_Gantt.md
stable_id_pattern: ^MIG-\d{3}$
revision: v3.2
budget_enforcement: empirical
```

> Target root: `targets/migrate/`. Owns offline absorption of strict TS/JS libraries via `b3ehive learn transform`, V8 differential fuzzing, and single-box cross-OS release packaging from `sansha-249` (Linux/Windows/macOS/iOS/Android/WASI) plus `W8` self-compilation speed verification. Zero sibling leaf imports.

## Checklist

- [x] [MIG-001] Build offline `b3ehive learn transform` TS/JS -> `Vuro` codemod with automatic `Pool<T>`/`Table<T>` refactoring suggestions
  - layer: L3
  - depends_on: [plt#PLT-001, plt#PLT-005, plt#PLT-007]
  - owned_paths: targets/migrate/ts_to_vuro/, verify/gates/MIG-001.sh
  - oracle: verify/gates/MIG-001.sh
  - tier: T2
  - budget: loc<3500
  - capability: mig_ts_transform
  - est_loc: 3105
  - estimate_basis: measured disk LOC across 8 files: targets/migrate/ts_to_vuro/ + verify/gates/MIG-001.sh
  - canon: [C-V8, C-MVS]

- [x] [MIG-002] Build automated V8 vs `Vuro` differential fuzzer verifying semantic parity and speedup multipliers
  - layer: L4
  - depends_on: [MIG-001]
  - owned_paths: targets/migrate/diff_fuzz/, verify/gates/MIG-002.sh
  - oracle: verify/gates/MIG-002.sh
  - tier: T2
  - budget: loc<2500
  - capability: mig_diff_fuzzer
  - est_loc: 1920
  - estimate_basis: measured disk LOC across 8 files: targets/migrate/diff_fuzz/ + verify/gates/MIG-002.sh
  - canon: [C-V8, C-TB]

- [x] [MIG-003] Build 9950X3D2 single-host cross-OS release matrix (Linux x86_64/ARM64/RISC-V, Windows, macOS/iOS, Android, WASI) and verify `W8` compile speed
  - layer: L4
  - depends_on: [plt#PLT-003, plt#PLT-007]
  - owned_paths: targets/migrate/cross_dist/, verify/gates/MIG-003.sh
  - oracle: verify/gates/MIG-003.sh
  - tier: T2
  - budget: loc<2500
  - capability: mig_cross_os_dist
  - est_loc: 1808
  - estimate_basis: measured disk LOC across 9 files: targets/migrate/cross_dist/ + verify/gates/MIG-003.sh
  - canon: [C-ZIG]

- [x] [MIG-004] Build browser & future-browser web layer (`vuro-web`: declarative `WebIDL/WIT -> VURO` instant API generator + reactive `Signal<T>`/`Handle<Node>` SoA scene tree + `.wasm`/`name` + `.wgsl` WebGPU + auto `.mjs`/`.d.ts`) verified live in V8 WebAssembly & native C-ABI parity
  - layer: L5
  - depends_on: [MIG-002, MIG-003, plt#PLT-009]
  - owned_paths: targets/migrate/web_plug/, verify/gates/MIG-004.sh
  - oracle: verify/gates/MIG-004.sh
  - tier: T2
  - budget: loc<4800
  - capability: mig_web_hotplug
  - est_loc: 3926
  - estimate_basis: measured disk LOC across 14 files: targets/migrate/web_plug/ + verify/gates/MIG-004.sh
  - canon: [C-V8, C-MLIR, C-ZIG]

- [x] [MIG-005] Dogfood Phase 2: upgrade pure-Rust Wasm32 emitter to a zero-LLVM `VuroHIR -> Wasm32` compiler (retiring hand-assembled bytecode prototype) + ship interactive 10,000-node `.vuro` Web Canvas/Grid Demo (`signal`/`derived` + `extern webidl/wit`, V8 Wasm == C11 native parity)
  - layer: L7
  - depends_on: [MIG-004, plt#PLT-011, plt#PLT-012, plt#PLT-013]
  - owned_paths: targets/migrate/wasm_backend/, targets/migrate/web_demo/, verify/gates/MIG-005.sh
  - oracle: verify/gates/MIG-005.sh
  - tier: T2
  - budget: loc<4800
  - capability: mig_pure_rust_wasm_dogfood
  - est_loc: 4562
  - estimate_basis: measured code LOC: wasm_backend 3011 + web_demo excl. 243 receipt JSON 1342 + verify/gates/MIG-005.sh 209
  - canon: [C-V8, C-ZIG, C-SOA]

- [ ] [MIG-006] Upgrade JS/TS Frontend to Full ES2024 + TypeScript 5.x + JSX/TSX Parser & Control-Flow Type Narrower (Apache-2.0/MIT `oxc` AST or equivalent full grammar with generics, destructuring, spread, template literals, optional chaining, regex literals, classes/private fields, `enum`, `switch`, `.d.ts` resolution — retiring 686-LOC toy `ts_parser.rs` while keeping `platform/*` 0 external crates)
  - layer: L11
  - depends_on: [top#M-007, MIG-001, plt#PLT-021]
  - owned_paths: targets/migrate/ts_frontend_v2/, verify/gates/MIG-006.sh
  - oracle: verify/gates/MIG-006.sh
  - tier: T2
  - budget: loc<4800
  - capability: mig_industrial_ts_js_frontend
  - est_loc: 4200
  - estimate_basis: reuses Apache-2.0/MIT oxc parser crate in targets/migrate/ (no hand-rolled parser); adapter + CFA type narrower + .d.ts resolver scaled from targets/migrate/ts_to_vuro (3,105 LOC)
  - canon: [C-V8, C-MVS]

- [ ] [MIG-007] Build Single-Source `vuro adapt` 3-Tier Hybrid JS/TS Partitioner & `vuro absorb` NPM Dependency Evaporator (splits any real repo into Tier A Pure `.vuro` + Tier B `VuroWebABI v1` `.vuro` + Tier C Dynamic JS Fallback over zero-copy `VuroHostABI v2`/N-API/ESM glue, AND AOT-absorbs pure TS/JS npm packages into zero-`node_modules` hermetic `.vuro`/`.vrb` bundles)
  - layer: L11
  - depends_on: [MIG-006, plt#PLT-015, plt#PLT-021, plt#PLT-022, plt#PLT-023, plt#PLT-025, plt#PLT-026]
  - owned_paths: targets/migrate/hybrid_partitioner/, verify/gates/MIG-007.sh
  - oracle: verify/gates/MIG-007.sh
  - tier: T3
  - budget: loc<4800
  - capability: mig_hybrid_tiered_js_partitioner
  - est_loc: 4100
  - estimate_basis: scaled from targets/migrate/ts_to_vuro (3,105 LOC) and platform/host_abi_v2 (3,507 LOC): 3-tier partitioner 2,000 + vuro absorb bundler 1,400 + external host Tier-C glue/gate 700 (M-013 monitors <=90% cap)
  - canon: [C-V8, C-MVS, C-KOKA]

- [ ] [MIG-008] Build Orthogonal `6×6` (36-Case) Migration Speedup Showcase Matrix & Test262 Parity Oracle (anti-Cartesian: 1 unified `ABBA/BAAB` differential runner driving 36 real-world TS->VURO cases across API/Schema, AI/RAG, 120Hz UI/CRDT, FinTech/ETL, ECS/WebGPU, and Serverless Bill-Slashers + Test262 static-subset conformance with `0` semantic divergence vs V8)
  - layer: L11
  - depends_on: [MIG-002, MIG-005, MIG-007, plt#PLT-022, plt#PLT-023]
  - owned_paths: targets/migrate/showcase_36_oracle/, verify/gates/MIG-008.sh
  - oracle: verify/gates/MIG-008.sh
  - tier: T3
  - budget: loc<4800
  - capability: mig_orthogonal_36_showcase_and_test262_oracle
  - est_loc: 3900
  - estimate_basis: single anti-Cartesian ABBA/BAAB harness scaled from targets/migrate/diff_fuzz (1,920 LOC) + 36 compact benchmark fixtures (~1,400 LOC) + Test262 runner/gate (~580 LOC)
  - canon: [C-V8, C-TB, C-SOA]

- [ ] [MIG-009] Build 2-Tier Vibe-Coder Online Adaptation Studio & Sandboxed Speedup Proof Service (Tier 1: `<2 MB` pure in-browser Wasm instant TS->VURO playground with `0` code upload; Tier 2: `PLT-017` OS-sandboxed `vuro adapt --serve` benchmark runner emitting signed `Speedup & Cloud-Bill Savings` cards + 1-click GitHub PR generator + product-agnostic configurable `host_launch_uri_template` (`web+vrb://`), 100% Apache-2.0 self-hostable)
  - layer: L11
  - depends_on: [MIG-007, MIG-008, plt#PLT-017, plt#PLT-020, plt#PLT-022]
  - owned_paths: targets/migrate/vibe_adapt_studio/, verify/gates/MIG-009.sh
  - oracle: verify/gates/MIG-009.sh
  - tier: T3
  - budget: loc<4800
  - capability: mig_vibe_online_adaptation_studio
  - est_loc: 3800
  - estimate_basis: scaled from targets/migrate/web_plug (3,926 LOC) reusing PLT-017/MIG-007: Wasm playground shell 1,500 + sandboxed --serve runner 1,600 + PR/web+vrb URI export/gate 700
  - canon: [C-V8, C-ZIG, C-TB]

- [ ] [MIG-010] Build Full-Stack TS+NPM -> Pure Sovereign VURO Graduation Pipeline & 12 Zero-JS/Zero-NPM Reference Apps (automated Tier-C dynamic-JS burn-down codemods + 12 full-stack web/API/agent/GPU apps compiled under `PLT-024` `--pure-sovereign` with `0` `.js`, `0` `node_modules`, formal `pre/post` contracts & `ABBA/BAAB` speedup receipts)
  - layer: L13
  - depends_on: [top#M-008, MIG-008, MIG-009, plt#PLT-024]
  - owned_paths: targets/migrate/sovereign_graduation/, verify/gates/MIG-010.sh
  - oracle: verify/gates/MIG-010.sh
  - tier: T3
  - budget: loc<4800
  - capability: mig_post_npm_sovereign_graduation
  - est_loc: 4000
  - estimate_basis: reuses PLT-024/MIG-007/MIG-008: Tier-C burn-down codemods 1,500 + 12 concise sovereign reference apps (~160 LOC avg = 1,920 LOC) + ABBA/BAAB receipt gate 580
  - canon: [C-V8, C-MVS, C-ZIG]
