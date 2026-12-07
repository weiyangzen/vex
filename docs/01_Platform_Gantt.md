# 01_Platform — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `docs/01_Platform_Blueprint.md` (`blueprint_id: plt`, `sha256: 477d7386ad6a7884`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **7** | Accepted `[x]`: **1** | Submitted `[_]`: **0** | Open `[ ]`: **6**

| Layer | Mark | ID | Title | Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[ ]` | `PLT-001` | Freeze 8-workload Oracle Harness (`W1-W8`), pinned Node/V8 & Bun baselines on `sansha-249`, and `B3_STATS=on` ABBA/BAAB runner | `loc<3500` | `[top#M-001]` | `verify/gates/PLT-001.sh` |
| `L0` | `[x]` | `PLT-002` | Author canonical `Vex` language spec + Lean 4 formal soundness contracts (`EffectSoundness`, `HandleSafety`) | `loc<3000` | `[top#M-001]` | `lean:VexFormal.core_soundness` |
| `L1` | `[ ]` | `PLT-003` | Implement minimal cross-OS PAL (`< 3k LOC`: VM, futex/atomics, `io_uring`/IOCP/kqueue primitives, cross-target sysroot config) | `loc<3000` | `[PLT-001]` | `verify/gates/PLT-003.sh` |
| `L1` | `[ ]` | `PLT-004` | Build Zero-GC memory substrate (`Arena`, generational `Pool<T>/Handle<T>`, columnar `Table<T>` SoA slabs, Perceus FBIP, native UTF-8) | `loc<4500` | `[PLT-002, PLT-003]` | `verify/gates/PLT-004.sh` |
| `L2` | `[ ]` | `PLT-005` | Build 32-thread parallel Rust frontend (acyclic module DAG, zero-sugar parser, MVS/type/effect/contract checker, JSON fix-hints) | `loc<5000` | `[PLT-002]` | `verify/gates/PLT-005.sh` |
| `L2` | `[ ]` | `PLT-006` | Build `VexHIR` semantic optimizer (Deforestation loop fusion, auto-SoA layout transform, Perceus reuse insertion, `pure` dependency graph) | `loc<5000` | `[PLT-004, PLT-005]` | `verify/gates/PLT-006.sh` |
| `L3` | `[ ]` | `PLT-007` | Build decoupled typed textual MLIR emitter + 9950X3D2 parallel `mlir-opt`/LLVM driver (`-O0` Dev fast path & `-O3/ThinLTO/PGO` Release) | `loc<4500` | `[PLT-006]` | `verify/gates/PLT-007.sh` |

```mermaid
flowchart LR
    PLT_001["PLT-001 [ ]"]
    PLT_002["PLT-002 [x]"]
    PLT_003["PLT-003 [ ]"]
    PLT_004["PLT-004 [ ]"]
    PLT_005["PLT-005 [ ]"]
    PLT_006["PLT-006 [ ]"]
    PLT_007["PLT-007 [ ]"]
    PLT_001 --> PLT_003
    PLT_002 --> PLT_004
    PLT_003 --> PLT_004
    PLT_002 --> PLT_005
    PLT_004 --> PLT_006
    PLT_005 --> PLT_006
    PLT_006 --> PLT_007
```
