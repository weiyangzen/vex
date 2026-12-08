# VEX — Leaf Blueprint: Offline Migration & Cross-OS Distribution Arena (`mig`)

```yaml
blueprint_id: mig
role: leaf
same_name_gantt: docs/04_Leaf_Migrate_Gantt.md
stable_id_pattern: ^MIG-\d{3}$
revision: v3
```

> Target root: `targets/migrate/`. Owns offline absorption of strict TS/JS libraries via `b3ehive learn transform`, V8 differential fuzzing, and single-box cross-OS release packaging from `sansha-249` (Linux/Windows/macOS/iOS/Android/WASI) plus `W8` self-compilation speed verification. Zero sibling leaf imports.

## Checklist

- [x] [MIG-001] Build offline `b3ehive learn transform` TS/JS -> `Vex` codemod with automatic `Pool<T>`/`Table<T>` refactoring suggestions
  - layer: L3
  - depends_on: [plt#PLT-001, plt#PLT-005, plt#PLT-007]
  - owned_paths: targets/migrate/ts_to_vex/, verify/gates/MIG-001.sh
  - oracle: verify/gates/MIG-001.sh
  - tier: T2
  - budget: loc<3500
  - capability: mig_ts_transform
  - canon: [C-V8, C-MVS]

- [x] [MIG-002] Build automated V8 vs `Vex` differential fuzzer verifying semantic parity and speedup multipliers
  - layer: L4
  - depends_on: [MIG-001]
  - owned_paths: targets/migrate/diff_fuzz/, verify/gates/MIG-002.sh
  - oracle: verify/gates/MIG-002.sh
  - tier: T2
  - budget: loc<2500
  - capability: mig_diff_fuzzer
  - canon: [C-V8, C-TB]

- [x] [MIG-003] Build 9950X3D2 single-host cross-OS release matrix (Linux x86_64/ARM64/RISC-V, Windows, macOS/iOS, Android, WASI) and verify `W8` compile speed
  - layer: L4
  - depends_on: [plt#PLT-003, plt#PLT-007]
  - owned_paths: targets/migrate/cross_dist/, verify/gates/MIG-003.sh
  - oracle: verify/gates/MIG-003.sh
  - tier: T2
  - budget: loc<2500
  - capability: mig_cross_os_dist
  - canon: [C-ZIG]

- [x] [MIG-004] Build browser & future-browser web layer (`vex-web`: declarative `WebIDL/WIT -> VEX` instant API generator + reactive `Signal<T>`/`Handle<Node>` SoA scene tree + `.wasm`/`name` + `.wgsl` WebGPU + auto `.mjs`/`.d.ts`) verified live in V8 WebAssembly & native C-ABI parity
  - layer: L5
  - depends_on: [MIG-002, MIG-003, plt#PLT-009]
  - owned_paths: targets/migrate/web_plug/, verify/gates/MIG-004.sh
  - oracle: verify/gates/MIG-004.sh
  - tier: T2
  - budget: loc<4800
  - capability: mig_web_hotplug
  - canon: [C-V8, C-MLIR, C-ZIG]

- [x] [MIG-005] Dogfood Phase 2: upgrade pure-Rust Wasm32 emitter to a zero-LLVM `VexHIR -> Wasm32` compiler (retiring hand-assembled bytecode prototype) + ship interactive 10,000-node `.vx` Web Canvas/Grid Demo (`signal`/`derived` + `extern webidl/wit`, V8 Wasm == C11 native parity)
  - layer: L7
  - depends_on: [MIG-004, plt#PLT-011, plt#PLT-012, plt#PLT-013]
  - owned_paths: targets/migrate/wasm_backend/, targets/migrate/web_demo/, verify/gates/MIG-005.sh
  - oracle: verify/gates/MIG-005.sh
  - tier: T2
  - budget: loc<4800
  - capability: mig_pure_rust_wasm_dogfood
  - canon: [C-V8, C-ZIG, C-SOA]

- [ ] [MIG-006] Upgrade JS/TS Frontend to Full ES2024 + TypeScript 5.x + JSX/TSX Parser & Control-Flow Type Narrower (Apache-2.0/MIT `oxc` AST or equivalent full grammar with generics, destructuring, spread, template literals, optional chaining, regex literals, classes/private fields, `enum`, `switch`, `.d.ts` resolution — retiring 686-LOC toy `ts_parser.rs`)
  - layer: L11
  - depends_on: [top#M-007, MIG-001, plt#PLT-021]
  - owned_paths: targets/migrate/ts_frontend_v2/, verify/gates/MIG-006.sh
  - oracle: verify/gates/MIG-006.sh
  - tier: T2
  - budget: loc<4800
  - capability: mig_industrial_ts_js_frontend
  - canon: [C-V8, C-MVS]

- [ ] [MIG-007] Build 3-Tier Hybrid JS/TS Partitioner & Zero-Copy Interop Compiler (Tier A Pure Static AOT `.vx` + Tier B `VexWebABI v1` Host-Bridged `.vx` + Tier C Dynamic JS Fallback Partition for `eval`/`Proxy`/`with`/dynamic npm packages with auto-generated zero-copy `VexHostABI v2`/N-API/ESM glue — retiring stub `vex_emit.rs` shims)
  - layer: L11
  - depends_on: [MIG-006, plt#PLT-015, plt#PLT-021, plt#PLT-022, plt#PLT-023]
  - owned_paths: targets/migrate/hybrid_partitioner/, verify/gates/MIG-007.sh
  - oracle: verify/gates/MIG-007.sh
  - tier: T3
  - budget: loc<4800
  - capability: mig_hybrid_tiered_js_partitioner
  - canon: [C-V8, C-MVS, C-KOKA]

- [ ] [MIG-008] Build JS/TS Semantic Completeness & Ecosystem Parity Oracle (Test262 static-subset conformance suite + Top-50 real npm algorithm/UI/codec library V8-vs-VEX differential oracle + `.vxb`/Wasm+JS progressive fallback parity gate)
  - layer: L11
  - depends_on: [MIG-002, MIG-005, MIG-007, plt#PLT-022, plt#PLT-023]
  - owned_paths: targets/migrate/ecosystem_oracle/, verify/gates/MIG-008.sh
  - oracle: verify/gates/MIG-008.sh
  - tier: T3
  - budget: loc<4500
  - capability: mig_test262_npm50_parity_oracle
  - canon: [C-V8, C-TB]
