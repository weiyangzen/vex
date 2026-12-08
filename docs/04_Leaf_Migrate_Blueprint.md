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

- [ ] [MIG-005] Dogfood Phase 2: upgrade pure-Rust Wasm32 emitter to a zero-LLVM `VexHIR -> Wasm32` compiler (retiring hand-assembled bytecode prototype) + ship interactive 10,000-node `.vx` Web Canvas/Grid Demo (`signal`/`derived` + `extern webidl/wit`, V8 Wasm == C11 native parity)
  - layer: L7
  - depends_on: [MIG-004, plt#PLT-011, plt#PLT-012, plt#PLT-013]
  - owned_paths: targets/migrate/wasm_backend/, targets/migrate/web_demo/, verify/gates/MIG-005.sh
  - oracle: verify/gates/MIG-005.sh
  - tier: T2
  - budget: loc<4800
  - capability: mig_pure_rust_wasm_dogfood
  - canon: [C-V8, C-ZIG, C-SOA]
