# 01_Platform — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `docs/01_Platform_Blueprint.md` (`blueprint_id: plt`, `sha256: bf7e1d21390b6d34`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **10** | Accepted `[x]`: **10** | Submitted `[_]`: **0** | Open `[ ]`: **0**

| Layer | Mark | ID | Title | Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[x]` | `PLT-001` | Freeze 8-workload Oracle Harness (`W1-W8`), pinned Node/V8 & Bun baselines on `sansha-249`, and `B3_STATS=on` ABBA/BAAB runner | `loc<3500` | `[top#M-001]` | `verify/gates/PLT-001.sh` |
| `L0` | `[x]` | `PLT-002` | Author canonical `Vex` language spec + Lean 4 formal soundness contracts (`EffectSoundness`, `HandleSafety`) | `loc<3000` | `[top#M-001]` | `lean:VexFormal.core_soundness` |
| `L1` | `[x]` | `PLT-003` | Implement minimal cross-OS PAL (`< 3k LOC`: VM, futex/atomics, `io_uring`/IOCP/kqueue primitives, cross-target sysroot config) | `loc<3000` | `[PLT-001]` | `verify/gates/PLT-003.sh` |
| `L1` | `[x]` | `PLT-004` | Build Zero-GC memory substrate (`Arena`, generational `Pool<T>/Handle<T>`, columnar `Table<T>` SoA slabs, Perceus FBIP, native UTF-8) | `loc<4500` | `[PLT-002, PLT-003]` | `verify/gates/PLT-004.sh` |
| `L2` | `[x]` | `PLT-005` | Build 32-thread parallel Rust frontend (acyclic module DAG, zero-sugar parser, MVS/type/effect/contract checker, JSON fix-hints) | `loc<5000` | `[PLT-002]` | `verify/gates/PLT-005.sh` |
| `L2` | `[x]` | `PLT-006` | Build `VexHIR` semantic optimizer (Deforestation loop fusion, auto-SoA layout transform, Perceus reuse insertion, `pure` dependency graph) | `loc<5000` | `[PLT-004, PLT-005]` | `verify/gates/PLT-006.sh` |
| `L3` | `[x]` | `PLT-007` | Build decoupled typed textual MLIR emitter + 9950X3D2 parallel `mlir-opt`/LLVM driver (`-O0` Dev fast path & `-O3/ThinLTO/PGO` Release) | `loc<4500` | `[PLT-006]` | `verify/gates/PLT-007.sh` |
| `L4` | `[x]` | `PLT-008` | Build Lean 4 finite-width executable state machines (`PoolU32`, `PerceusI32`, `IoReactor`, `SandboxLease`, `VexCoreSem`) & export `coverage_obligations.json` | `loc<4500` | `[top#M-004, PLT-002]` | `lean:VexModel.model_soundness` |
| `L4` | `[x]` | `PLT-009` | Close V8 1:1 non-API runtime gaps: per-sandbox OOM quota, cooperative StackGuard loop watchdog, zero-copy `ExternalBufferLease`, IEEE/int edge semantics & hardened JSON/UTF-8 security validator | `loc<4500` | `[top#M-004, PLT-004, PLT-008]` | `verify/gates/PLT-009.sh` |
| `L5` | `[x]` | `PLT-010` | Build Lean 4-guided lock-step state-machine fuzzer enforcing 100% reachable transition-cell coverage + 3-way semantic diff + ASan/UBSan/TSan/Miri hardening suite | `loc<4800` | `[PLT-007, PLT-008, PLT-009, cio#CIO-001]` | `verify/gates/PLT-010.sh` |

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
```
