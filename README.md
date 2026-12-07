# VEX (`Vex` Language + `VexCore` Engine)

> **Philosophy**: Abandon 1995 dynamic scripting baggage; collapse AI-Native canonical value semantics, `Pool<T>/Handle<T>` SoA memory, algebraic effects, and native contracts through a multi-core Rust frontend and decoupled MLIR/LLVM/GPU spine to saturate single-core, multi-core, and heterogeneous hardware across every operating system.

## Co-Design Architecture (`b3ehive-blueprint-stack/v1`)

| Layer / Role | Blueprint | Scope | Target LOC Cap |
| :--- | :--- | :--- | :---: |
| `master` (`top`) | [docs/00_Master_Blueprint.md](docs/00_Master_Blueprint.md) | 7-repo `b3ehive learn` canon, global `DECIDE` ledger, Wave 1 & Wave 2 full-spectrum closures | ~5.5k |
| `platform` (`plt`) | [docs/01_Platform_Blueprint.md](docs/01_Platform_Blueprint.md) | Oracle harness, Vex spec + Lean 4 soundness, cross-OS PAL, Zero-GC SoA memory, 32-thread frontend, `VexHIR`, decoupled textual MLIR emitter | ~28.5k |
| `leaf` (`cio`) | [docs/02_Leaf_CPU_IO_Blueprint.md](docs/02_Leaf_CPU_IO_Blueprint.md) | `io_uring`/IOCP/kqueue zero-copy runtime + DST, compile-time SIMD JSON/HTTP codecs, edge cold-start/density, C-ABI/Wasm FFI | ~13.0k |
| `leaf` (`gpu`) | [docs/03_Leaf_Parallel_GPU_Blueprint.md](docs/03_Leaf_Parallel_GPU_Blueprint.md) | M:N Work-Stealing `pure` auto-parallelism, MLIR `linalg`/`vector` AVX-512/NEON tiling, CUDA PTX + SPIR-V/Naga GPU offload | ~11.0k |
| `leaf` (`mig`) | [docs/04_Leaf_Migrate_Blueprint.md](docs/04_Leaf_Migrate_Blueprint.md) | Offline `b3ehive learn transform` TS/JS → Vex transpiler, V8 differential fuzzer, single-box cross-OS release toolchain | ~8.5k |

## Primary Build & CI Host

- **Host**: `sansha-249` (`192.168.50.249`, user `sansha`)
- **Hardware**: AMD Ryzen 9 9950X3D2 (16C/32T, 192 MiB L3 3D V-Cache, AVX-512) + 2× NVIDIA RTX 3090 (48 GB VRAM) + 7.4 TB NVMe
- **Cross-Compilation**: Built natively on Linux x86_64 and cross-targeted via LLVM + `lld` to Linux (`x86_64`/`aarch64`/`riscv64`), Windows, macOS/iOS (pure AOT, zero JIT/W^X issues), Android, and WASI.

## Governance & Validation

- Full-spectrum frozen Oracle contract: [docs/oracle_contract.md](docs/oracle_contract.md)
- Pinned 7-repo canon manifest: [canon/manifest.tsv](canon/manifest.tsv)
- Hardware & profiler probes: [instruments.tsv](instruments.tsv)
- Mechanical validation gate: `./verify/scripts/check_stack.sh`
