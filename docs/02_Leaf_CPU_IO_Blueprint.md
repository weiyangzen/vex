# VURO — Leaf Blueprint: CPU, I/O & Edge Arena (`cio`)

```yaml
blueprint_id: cio
role: leaf
same_name_gantt: docs/02_Leaf_CPU_IO_Gantt.md
stable_id_pattern: ^CIO-\d{3}$
revision: v3.2
budget_enforcement: empirical
```

> Target root: `targets/cpu_io/`. Owns workloads `W1` (cold start), `W2` (1,000-instance memory density), `W3` (zero-copy HTTP/JSON I/O), `W4` (ECS/SoA compute), and `W5` (GB/s parsing & crypto). Zero sibling leaf imports.

## Checklist

- [x] [CIO-001] Implement zero-copy completion async runtime (`io_uring`/`kqueue`/`IOCP`) + Deterministic Simulation Testing (DST) oracle harness
  - layer: L3
  - depends_on: [plt#PLT-001, plt#PLT-003, plt#PLT-007]
  - owned_paths: targets/cpu_io/io_runtime/, verify/gates/CIO-001.sh
  - oracle: verify/gates/CIO-001.sh
  - tier: T2
  - budget: loc<4000
  - capability: cio_async_dst
  - est_loc: 3078
  - estimate_basis: measured disk LOC across 11 files: targets/cpu_io/io_runtime/ + verify/gates/CIO-001.sh
  - canon: [C-TB]

- [x] [CIO-002] Implement compile-time schema-specialized SIMD JSON/HTTP/binary codecs and UTF-8/BLAKE3 scan pipelines (beats V8 on `W3`, `W5`)
  - layer: L4
  - depends_on: [CIO-001, plt#PLT-004]
  - owned_paths: targets/cpu_io/codecs/, verify/gates/CIO-002.sh
  - oracle: verify/gates/CIO-002.sh
  - tier: T2
  - budget: loc<3500
  - capability: cio_simd_codecs
  - est_loc: 2732
  - estimate_basis: measured code LOC: targets/cpu_io/codecs/ (.rs/.toml 2551) + verify/gates/CIO-002.sh 181 (excl. 891 receipt JSON lines)
  - canon: [C-TB, C-SOA]

- [x] [CIO-003] Optimize cold-start binary layout, dead-strip packaging, and 1,000-sandbox RSS density (beats V8 on `W1`, `W2`, `W4`)
  - layer: L4
  - depends_on: [plt#PLT-004, plt#PLT-007]
  - owned_paths: targets/cpu_io/edge_pack/, verify/gates/CIO-003.sh
  - oracle: verify/gates/CIO-003.sh
  - tier: T2
  - budget: loc<2500
  - capability: cio_edge_density
  - est_loc: 1718
  - estimate_basis: measured code LOC: targets/cpu_io/edge_pack/ (.rs/.c/.h/.sh/.toml 1487) + verify/gates/CIO-003.sh 231 (excl. 1393 receipt JSON lines)
  - canon: [C-SOA, C-ZIG]

- [x] [CIO-004] Build zero-copy C-ABI and Wasm Component Model native ecosystem interop layer
  - layer: L4
  - depends_on: [CIO-001, plt#PLT-007]
  - owned_paths: targets/cpu_io/ffi_wasm/, verify/gates/CIO-004.sh
  - oracle: verify/gates/CIO-004.sh
  - tier: T2
  - budget: loc<3000
  - capability: cio_ffi_wasm
  - est_loc: 2640
  - estimate_basis: measured disk LOC across 10 files: targets/cpu_io/ffi_wasm/ + verify/gates/CIO-004.sh
  - canon: [C-ZIG]

- [x] [CIO-005] Build zero-copy Node-API (N-API v8) hot-plug bridge (`vuro-napi` `.node` addon) with `ExternalBufferLease` guards & live Node v22/Bun paired ABBA/BAAB speedup verification
  - layer: L5
  - depends_on: [CIO-002, CIO-003, CIO-004, plt#PLT-009]
  - owned_paths: targets/cpu_io/napi_plug/, verify/gates/CIO-005.sh
  - oracle: verify/gates/CIO-005.sh
  - tier: T2
  - budget: loc<4000
  - capability: cio_napi_hotplug
  - est_loc: 3950
  - estimate_basis: measured disk LOC across 16 files: targets/cpu_io/napi_plug/ + verify/gates/CIO-005.sh
  - canon: [C-V8, C-ZIG]

- [x] [CIO-006] Dogfood Phase 1: compile real `.vuro` `@export(napi)` modules directly to `.node` (retiring hand-written C11 `kernels.c` prototype) + ship single-command multi-tenant `VURO Edge Sandbox Runner` (`vuro serve`) verified live on `sansha-249`
  - layer: L7
  - depends_on: [CIO-005, plt#PLT-011, plt#PLT-012, plt#PLT-013]
  - owned_paths: targets/cpu_io/edge_runner/, targets/cpu_io/napi_plug/vuro_src/, verify/gates/CIO-006.sh
  - oracle: verify/gates/CIO-006.sh
  - tier: T2
  - budget: loc<4500
  - capability: cio_vx_dogfood_edge_napi
  - est_loc: 3941
  - estimate_basis: measured disk LOC across 16 files: targets/cpu_io/edge_runner/ + napi_plug/vuro_src/ + verify/gates/CIO-006.sh
  - canon: [C-V8, C-ZIG, C-TB]
