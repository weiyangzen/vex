# 01_Platform — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `docs/01_Platform_Blueprint.md` (`blueprint_id: plt`, `sha256: 9d45758564d86c4d`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **24** | Accepted `[x]`: **20** | Submitted `[_]`: **0** | Open `[ ]`: **4**

| Layer | Mark | ID | Title | Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[x]` | `PLT-001` | Freeze 8-workload Oracle Harness (`W1-W8`), pinned Node/V8 & Bun baselines on `sansha-249`, and `B3_STATS=on` ABBA/BAAB runner | `loc<3500` | `[top#M-001]` | `verify/gates/PLT-001.sh` |
| `L0` | `[x]` | `PLT-002` | Author canonical `Vuro` language spec + Lean 4 formal soundness contracts (`EffectSoundness`, `HandleSafety`) | `loc<3000` | `[top#M-001]` | `lean:VuroFormal.core_soundness` |
| `L1` | `[x]` | `PLT-003` | Implement minimal cross-OS PAL (`< 3k LOC`: VM, futex/atomics, `io_uring`/IOCP/kqueue primitives, cross-target sysroot config) | `loc<3000` | `[PLT-001]` | `verify/gates/PLT-003.sh` |
| `L1` | `[x]` | `PLT-004` | Build Zero-GC memory substrate (`Arena`, generational `Pool<T>/Handle<T>`, columnar `Table<T>` SoA slabs, Perceus FBIP, native UTF-8) | `loc<4500` | `[PLT-002, PLT-003]` | `verify/gates/PLT-004.sh` |
| `L11` | `[ ]` | `PLT-021` | Upgrade `Vuro v1.4` to General-Purpose Zero-GC App Core & NPM-Evicting Batteries-Included Stdlib (monomorphized Generics & static Traits, Tagged Union ADTs + exhaustive `match`, zero-escape Closures, stackless `async/await` onto `PLT-019`, plus Perceus FBIP `Vec`/`HashMap`/`String`/RE2 Regex/`JsonValue`/`Date`/Crypto/Schema/CLI/Test replacing 80% of micro-npm packages natively) | `loc<4800` | `[top#M-007, PLT-011, PLT-013, PLT-019]` | `verify/gates/PLT-021.sh` |
| `L11` | `[ ]` | `PLT-022` | Build Hermetic Zero-`postinstall` Package Manager & Content-Addressed `.vrb` Verified Module Format (`vuro.toml`, Merkle lockfile, compile-time `effect(...)` supply-chain firewall banning unauthorized FS/net access in dependencies, SRI SHA-384, DWARF/SourceMap symbols & `<50 ms` incremental HMR) | `loc<4500` | `[top#M-007, PLT-015, PLT-020, PLT-021]` | `verify/gates/PLT-022.sh` |
| `L11` | `[ ]` | `PLT-023` | Build Single-Source Batch W3C/WHATWG `WebIDL -> VuroWebABI v1` Spec Compiler (DOM/Events, CSSOM, Canvas2D, WebGPU, Fetch/Streams/WebSocket/WebTransport, IndexedDB/OPFS, WebCrypto, WebAudio, Clipboard — eliminating `O(N)` hand-written bindings) + Columnar `VuroUI` Dirty-Patch Scene Protocol | `loc<4800` | `[top#M-007, PLT-015, PLT-018, PLT-021]` | `verify/gates/PLT-023.sh` |
| `L13` | `[ ]` | `PLT-024` | Build Sovereign Capability-Signed `VuroRegistry` Protocol & `--pure-sovereign` Zero-JS/Zero-NPM Toolchain (`Vuro v2.0`: content-addressed Merkle package registry with mandatory static `effect` attestations + full-stack native/WebGPU/`.vrb` build mode emitting `0` bytes `.js`, `0` `package.json`, `0` `node_modules`) | `loc<4800` | `[top#M-008, PLT-017, PLT-021, PLT-022, PLT-023]` | `verify/gates/PLT-024.sh` |
| `L2` | `[x]` | `PLT-005` | Build 32-thread parallel Rust frontend (acyclic module DAG, zero-sugar parser, MVS/type/effect/contract checker, JSON fix-hints) | `loc<5000` | `[PLT-002]` | `verify/gates/PLT-005.sh` |
| `L2` | `[x]` | `PLT-006` | Build `VuroHIR` semantic optimizer (Deforestation loop fusion, auto-SoA layout transform, Perceus reuse insertion, `pure` dependency graph) | `loc<5000` | `[PLT-004, PLT-005]` | `verify/gates/PLT-006.sh` |
| `L3` | `[x]` | `PLT-007` | Build decoupled typed textual MLIR emitter + 9950X3D2 parallel `mlir-opt`/LLVM driver (`-O0` Dev fast path & `-O3/ThinLTO/PGO` Release) | `loc<4500` | `[PLT-006]` | `verify/gates/PLT-007.sh` |
| `L4` | `[x]` | `PLT-008` | Build Lean 4 finite-width executable state machines (`PoolU32`, `PerceusI32`, `IoReactor`, `SandboxLease`, `VuroCoreSem`) & export `coverage_obligations.json` | `loc<4500` | `[top#M-004, PLT-002]` | `lean:VuroModel.model_soundness` |
| `L4` | `[x]` | `PLT-009` | Close V8 1:1 non-API runtime gaps: per-sandbox OOM quota, cooperative StackGuard loop watchdog, zero-copy `ExternalBufferLease`, IEEE/int edge semantics & hardened JSON/UTF-8 security validator | `loc<4500` | `[top#M-004, PLT-004, PLT-008]` | `verify/gates/PLT-009.sh` |
| `L5` | `[x]` | `PLT-010` | Build Lean 4-guided lock-step state-machine fuzzer enforcing 100% reachable transition-cell coverage + 3-way semantic diff + ASan/UBSan/TSan/Miri hardening suite | `loc<4800` | `[PLT-007, PLT-008, PLT-009, cio#CIO-001]` | `verify/gates/PLT-010.sh` |
| `L6` | `[x]` | `PLT-011` | Upgrade `Vuro` spec, frontend & `VuroHIR` to `v1.1–v1.2`: 12-width scalars (`u8..f16`), zero-alloc `Result<T, E>`+`?`, `SharedSlice<T>`, lexical `lease(buf)`, `extern host/webidl/wit`, `@export(napi|web|faas)`, `@shader`, static CSR `signal/derived`, 30-bit Perceus sticky & overflow-free bounds | `loc<4500` | `[top#M-005, PLT-002, PLT-005, PLT-006]` | `verify/gates/PLT-011.sh` |
| `L6` | `[x]` | `PLT-012` | Build zero-dependency `VuroHIR -> C11` fallback backend (`< 2.5k LOC`), unified `vuro run`/`vuro build --backend auto|c11|mlir` CLI (sub-0.3s Mac/Linux zero-LLVM execution), and lightweight syntax/diagnostics LSP (`lsp_lite`) | `loc<3500` | `[PLT-007, PLT-009, PLT-011]` | `verify/gates/PLT-012.sh` |
| `L6` | `[x]` | `PLT-013` | Prove Lean 4 Translation Validation for `VuroHIR` passes (Deforestation fusion, Auto-SoA columnar transform, Perceus 30-bit FBIP reuse) (`VuroHirTV.hir_passes_sound`, 0 `sorry`) + executable `vuro_hir_tv` pass validator | `loc<4500` | `[PLT-008, PLT-011]` | `lean:VuroHirTV.hir_passes_sound` |
| `L9` | `[x]` | `PLT-014` | Build `Vuro v1.3` streaming `ByteCursor` & zero-copy SIMD header/boundary scanner kernels compiled via `VuroHIR` + Lean 4 TV (Apache-2.0 open core) | `loc<4200` | `[top#M-006, PLT-011, PLT-012, PLT-013]` | `verify/gates/PLT-014.sh` |
| `L9` | `[x]` | `PLT-015` | Build `VuroHostABI v2` shared-memory ring IPC & cross-process `ExternalBufferLease` (`WebIDL/WIT -> VURO/Rust/C11` zero-copy host boundary) | `loc<4000` | `[top#M-006, PLT-009, PLT-011, PLT-012]` | `verify/gates/PLT-015.sh` |
| `L9` | `[x]` | `PLT-016` | Build persistent mmap-backed `SoaStore<T>` columnar bridge (zero-copy `Table<T>` views over WAL/FTS/vector blocks with 30-bit Perceus sticky read pinning) | `loc<4500` | `[PLT-015]` | `verify/gates/PLT-016.sh` |
| `L9` | `[x]` | `PLT-017` | Build real OS-level sandbox substrate (`macOS Seatbelt`, `Linux seccomp-bpf + Landlock + userns`, `Windows AppContainer` + Wasm/process memory guard) replacing in-process-only isolation | `loc<4800` | `[PLT-003, PLT-009, PLT-015]` | `verify/gates/PLT-017.sh` |
| `L9` | `[x]` | `PLT-018` | Publish Apache-2.0/CC0 open protocol WIT IDLs (`SemanticMembrane.wit`, `HitlSignedReceipt.wit`, `AgentCapabilityManifest.wit`) — schemas & generated bindings only | `loc<2500` | `[PLT-015]` | `verify/gates/PLT-018.sh` |
| `L9` | `[x]` | `PLT-019` | Build production multi-op async network & TLS 1.3 reactor (`io_uring`/`kqueue`/`IOCP` + TLS + SSRF-pinned DNS + DST deterministic replay, retiring 4-op `pal_uring.c` limit) | `loc<4800` | `[PLT-003, PLT-015, PLT-017]` | `verify/gates/PLT-019.sh` |
| `L9` | `[x]` | `PLT-020` | Build Vibe-Coder & AI-Agent Zero-Friction Pack (`vuro check --json-fix` deterministic AST repair oracle for `>=98%` LLM 1-shot compile rate, `vuro-lsp` v1.3, local `vuro-mcp` boost server, `vuro-napi` v2 async bridge & `vuro vibe init` 1-command skill injector for Cursor/Claude/Antigravity/Windsurf) | `loc<4500` | `[PLT-014, PLT-015, PLT-018]` | `verify/gates/PLT-020.sh` |

```mermaid
flowchart LR
    PLT_001["PLT-001 [x]"]
    PLT_002["PLT-002 [x]"]
    PLT_003["PLT-003 [x]"]
    PLT_004["PLT-004 [x]"]
    PLT_005["PLT-005 [x]"]
    PLT_006["PLT-006 [x]"]
    PLT_007["PLT-007 [x]"]
    PLT_008["PLT-008 [x]"]
    PLT_009["PLT-009 [x]"]
    PLT_010["PLT-010 [x]"]
    PLT_011["PLT-011 [x]"]
    PLT_012["PLT-012 [x]"]
    PLT_013["PLT-013 [x]"]
    PLT_014["PLT-014 [x]"]
    PLT_015["PLT-015 [x]"]
    PLT_016["PLT-016 [x]"]
    PLT_017["PLT-017 [x]"]
    PLT_018["PLT-018 [x]"]
    PLT_019["PLT-019 [x]"]
    PLT_020["PLT-020 [x]"]
    PLT_021["PLT-021 [ ]"]
    PLT_022["PLT-022 [ ]"]
    PLT_023["PLT-023 [ ]"]
    PLT_024["PLT-024 [ ]"]
    PLT_001 --> PLT_003
    PLT_002 --> PLT_004
    PLT_003 --> PLT_004
    PLT_002 --> PLT_005
    PLT_004 --> PLT_006
    PLT_005 --> PLT_006
    PLT_006 --> PLT_007
    PLT_002 --> PLT_008
    PLT_004 --> PLT_009
    PLT_008 --> PLT_009
    PLT_007 --> PLT_010
    PLT_008 --> PLT_010
    PLT_009 --> PLT_010
    PLT_002 --> PLT_011
    PLT_005 --> PLT_011
    PLT_006 --> PLT_011
    PLT_007 --> PLT_012
    PLT_009 --> PLT_012
    PLT_011 --> PLT_012
    PLT_008 --> PLT_013
    PLT_011 --> PLT_013
    PLT_011 --> PLT_014
    PLT_012 --> PLT_014
    PLT_013 --> PLT_014
    PLT_009 --> PLT_015
    PLT_011 --> PLT_015
    PLT_012 --> PLT_015
    PLT_015 --> PLT_016
    PLT_003 --> PLT_017
    PLT_009 --> PLT_017
    PLT_015 --> PLT_017
    PLT_015 --> PLT_018
    PLT_003 --> PLT_019
    PLT_015 --> PLT_019
    PLT_017 --> PLT_019
    PLT_014 --> PLT_020
    PLT_015 --> PLT_020
    PLT_018 --> PLT_020
    PLT_011 --> PLT_021
    PLT_013 --> PLT_021
    PLT_019 --> PLT_021
    PLT_015 --> PLT_022
    PLT_020 --> PLT_022
    PLT_021 --> PLT_022
    PLT_015 --> PLT_023
    PLT_018 --> PLT_023
    PLT_021 --> PLT_023
    PLT_017 --> PLT_024
    PLT_021 --> PLT_024
    PLT_022 --> PLT_024
    PLT_023 --> PLT_024
```
