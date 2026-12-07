# VEX — Leaf Blueprint: CPU, I/O & Edge Arena (`cio`)

```yaml
blueprint_id: cio
role: leaf
same_name_gantt: docs/02_Leaf_CPU_IO_Gantt.md
stable_id_pattern: ^CIO-\d{3}$
revision: v3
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
  - canon: [C-TB]

- [ ] [CIO-002] Implement compile-time schema-specialized SIMD JSON/HTTP/binary codecs and UTF-8/BLAKE3 scan pipelines (beats V8 on `W3`, `W5`)
  - layer: L4
  - depends_on: [CIO-001, plt#PLT-004]
  - owned_paths: targets/cpu_io/codecs/, verify/gates/CIO-002.sh
  - oracle: verify/gates/CIO-002.sh
  - tier: T2
  - budget: loc<3500
  - capability: cio_simd_codecs
  - canon: [C-TB, C-SOA]

- [ ] [CIO-003] Optimize cold-start binary layout, dead-strip packaging, and 1,000-sandbox RSS density (beats V8 on `W1`, `W2`, `W4`)
  - layer: L4
  - depends_on: [plt#PLT-004, plt#PLT-007]
  - owned_paths: targets/cpu_io/edge_pack/, verify/gates/CIO-003.sh
  - oracle: verify/gates/CIO-003.sh
  - tier: T2
  - budget: loc<2500
  - capability: cio_edge_density
  - canon: [C-SOA, C-ZIG]

- [ ] [CIO-004] Build zero-copy C-ABI and Wasm Component Model native ecosystem interop layer
  - layer: L4
  - depends_on: [CIO-001, plt#PLT-007]
  - owned_paths: targets/cpu_io/ffi_wasm/, verify/gates/CIO-004.sh
  - oracle: verify/gates/CIO-004.sh
  - tier: T2
  - budget: loc<3000
  - capability: cio_ffi_wasm
  - canon: [C-ZIG]
