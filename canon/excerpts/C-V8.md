# Canon Excerpt: `C-V8` — V8 Turboshaft, Object Model, and Heap

| Field | Value |
| :--- | :--- |
| **Canon ID** | `C-V8` |
| **Upstream Locator** | `https://github.com/v8/v8` |
| **Pinned Commit SHA** | `b280bda3e54ee506b401232b0e874aa23267fe8c` (`Cr-Commit-Position: refs/heads/main@{#113247}`, `2026-12-07T16:24:19Z`) |
| **Retrieval Date** | `2026-12-08` |
| **Mode / Level** | `extracted` / `V` (primary-source verified; promotes manifest `I` upon Master lock) |
| **License** | `BSD-3-Clause` |
| **Governs VURO Items** | `M-001`, `PLT-001`, `PLT-006`, `MIG-001`, `MIG-002` *(also referenced as benchmark baseline in Wave closures `M-002`, `M-003`)* |
| **Companion Learn Note** | `Docs/learn/files/v8/turboshaft_heap_learn.md` |

---

## Authoritative Extracted Rules for VURO

### Rule V8-1: Linear Index-Addressed IR, Fused Reducers, and Bounded CFG Cloning (`PLT-006`)
1. `VuroHIR` MUST store IR operations in a contiguous append-only arena/buffer addressed by 32-bit compact indices (analogous to Turboshaft's `OperationBuffer` + `OpIndex`, `kSlotsPerId = 2`) with inline variable-arity inputs and dense side-table IDs—never pointer-linked Sea-of-Nodes graphs.
2. `VuroHIR` optimization passes (deforestation, auto-SoA layout transform, Perceus FBIP reuse insertion, load/alias simplification) SHOULD fuse composable passes into minimal linear input-to-output traversals (mirroring `CopyingPhase<Reducers...>` CRTP static composition) using dominance-scoped `SnapshotTable`s (`O(1)` `Get`/`Set`/`Seal`).
3. Every `VuroHIR` opcode MUST carry an explicit bit-packed effect descriptor (analogous to 32-bit `OpEffects`), but unlike V8's conservative `CanCallAnything()` / `CanDeopt()` barriers, VURO MUST propagate static `effect(pure)` and MVS non-aliasing invariants across call and loop boundaries.
4. Any CFG merge-cloning, loop-peeling, or branch-folding pass in `VuroHIR` MUST enforce hard fan-in caps (V8 caps cloned merge blocks at `<= 8` predecessors and downstream targets at `<= 32` predecessors) and MUST re-verify SSA dominance whenever loop peeling alters exit merges.

### Rule V8-2: Zero-GC & Zero-Dynamic-Tax Structural Invariant (`PLT-006`, `M-001`)
1. VURO MUST NOT re-introduce V8's per-object dynamic runtime overhead: no hidden-class `Map` headers (`map_`, `properties_or_hash_`, `elements`), no `Smi` 31-bit integer tagging, no runtime `ElementsKind` transition lattices, no polymorphic UTF-16 string trees (`ConsString`/`SlicedString`/`ThinString`), no GC write barriers (`MemoryChunk::BaseAddress(a) = a & ~kAlignmentMask`), no `IsolateSafepoint` STW pauses, and no `ExternalPointerTable` indirections.
2. Static value layouts, generational `Pool<T>/Handle<T>`, columnar `Table<T>` SoA slabs, lexical arenas, Perceus FBIP, and native contiguous UTF-8 byte slices replace V8's speculative `CheckMaps`/`AssumeMap` + allocation-folding + write-barrier-elision machinery at compile time.

### Rule V8-3: Fair V8 Benchmark Oracle Calibration (`PLT-001`, `M-002`, `M-003`)
1. Node.js/V8 baseline runners on `sansha-249` MUST account for V8's multi-tier execution pipeline (Ignition -> Maglev/Turbolev -> Turboshaft):
   - For cold-start (`W1`) and density (`W2`), measure fresh processes without artificially pre-warming V8, because startup/snapshot/heap-reservation overhead is an intrinsic property of V8.
   - For steady-state throughput workloads (`W3–W7`), record and exclude warmup iterations per `docs/oracle_contract.md` so V8 reaches Turboshaft tier-up and monomorphic `ElementsKind` (`PACKED_SMI` / `PACKED_DOUBLE` / `TypedArray`) before timed pairs (`ABBA`/`BAAB`, `N >= 7`).
   - Never cripple the V8 baseline by triggering preventable `HOLEY_*`/`DICTIONARY_ELEMENTS` transitions or megamorphic object shapes in benchmark harnesses; VURO must beat idiomatic, monomorphic, well-warmed V8.

### Rule V8-4: TS/JS -> Vuro Codemod Refactoring & Differential Fuzzing Matrix (`MIG-001`, `MIG-002`)
1. The offline `b3ehive learn transform` TS/JS -> Vuro codemod (`MIG-001`) MUST recognize V8 performance anti-patterns caused by dynamic JS semantics—mutable object-graph aliasing, array-of-objects (`JSObject` per element), sparse/mixed-type arrays (`ElementsKind` deopts), and repeated string concatenation (`ConsString` trees)—and propose deterministic rewrites to VURO value structs, `Pool<T>/Handle<T>`, columnar `Table<T>`, and contiguous UTF-8 buffers.
2. The V8 vs VURO differential fuzzer (`MIG-002`) MUST explicitly cover V8 representation boundary hazards:
   - `Smi` 31-bit signed integer overflow boundaries (`-2^30`, `2^30 - 1`, `2^31 - 1`, `2^31`, `-0.0` vs `+0.0`, `NaN`).
   - Array transitions across `PACKED_SMI_ELEMENTS` -> `PACKED_DOUBLE_ELEMENTS` -> `PACKED_ELEMENTS` -> `HOLEY_*`.
   - UTF-16 surrogate pairs / code-unit vs UTF-8 code-point / byte boundaries (`String::ONE_BYTE_ENCODING` vs `TWO_BYTE_ENCODING`).
   - Nested allocation / escape and loop-peeling edge cases where V8's `LateEscapeAnalysis` or Turbolev KNA could diverge under optimization.

---

## How to Apply

- **When this entry applies**:
  - Designing `VuroHIR` memory layout, effect descriptors, alias/load elimination, and CFG cloning limits (`PLT-006`).
  - Writing or auditing Node/V8 reference benchmarks and warmup/RSS protocols (`PLT-001`).
  - Implementing TS/JS migration heuristics (`MIG-001`) and V8-vs-VURO differential fuzz generators (`MIG-002`).
- **Common misreadings to avoid**:
  - *Misreading*: "Copy Turboshaft's `AssumeMap`, `AllocateOp` folding, or write-barrier elision into `VuroHIR`." **Correction**: Those passes exist only to mitigate tracing GC and dynamic hidden classes; VURO adopts Turboshaft's *IR container, CRTP reducer fusion, effect bitmask, SnapshotTable, and CFG fan-in bounds*, NOT its GC/speculation passes.
  - *Misreading*: "Benchmark un-warmed or megamorphic JS to inflate VURO speedup numbers." **Correction**: `docs/oracle_contract.md` and Rule V8-3 require idiomatic, warmed, monomorphic V8 baselines on steady-state workloads (`W3–W7`).
  - *Misreading*: "Assume V8 still runs concurrent minor marking or stores GC marking bits in `MemoryChunk` headers." **Correction**: Both were removed upstream (`8ca8a9b47a2d`, `309ad0539526`); cite only verified current V8 heap behavior.
- **How to verify compliance**:
  - `PLT-006`: Unit tests asserting `VuroHIR` node/handle size (`<= 4B` index), bounded CFG merge cloning (`<= 8` preds / `<= 32` target fan-in), and post-transform SSA dominance verification.
  - `PLT-001`: Inspect V8 benchmark fixtures with `--trace-opt` / `--trace-deopt` during harness freeze to confirm steady-state workloads (`W3–W7`) tier up cleanly to Turboshaft without deopt loops.
  - `MIG-002`: Differential fuzz corpus contains dedicated seeds for `Smi` bounds, `ElementsKind` boundaries, and UTF-16/UTF-8 surrogate edge cases, passing 100% parity against pinned V8.

---

## Why Authoritative

Every rule above is grounded in primary source code and commit history at `v8/v8@b280bda3e54ee506b401232b0e874aa23267fe8c`:

- **Contiguous IR & 32-bit `OpIndex`**: `src/compiler/turboshaft/graph.h:33-102`, `src/compiler/turboshaft/index.h:64-126`, `src/compiler/turboshaft/operations.h:979-1009`.
- **Fused CRTP `CopyingPhase` Reducers**: `src/compiler/turboshaft/copying-phase.h:72-109,1104-1132`, `src/compiler/turboshaft/pipelines.cc:28-32`.
- **32-bit `OpEffects` & Alias/Snapshot Tracking**: `src/compiler/turboshaft/operations.h:644-844`, `src/compiler/turboshaft/snapshot-table.h:16-95`, `src/compiler/turboshaft/late-load-elimination-reducer.h:58-114`.
- **Bounded Merge Cloning & Loop-Peeling Dominance**: Commit `6004279e766689251f4e4dc2795f2bd2e0a4001b` (bounding merge cloning at `<= 8` / `<= 32` preds after `qt-TurboFan` memory blowup) and commit `b280bda3e54ee506b401232b0e874aa23267fe8c` (Turbolev `MaglevLoopPeeler` backedge KNA dominance fix).
- **GC Write-Barrier & Allocation Tax**: `src/compiler/turboshaft/memory-optimization-reducer.h:34-88,277-315`, `src/compiler/turboshaft/memory-optimization-reducer.cc:80-140`, `src/compiler/turboshaft/late-escape-analysis-reducer.h:16-59`, commit `2acc430e0d801093e42e2a73455ecc11ecefc2b3` (`~4.6–8%` gain from skipping read-only root write barriers alone).
- **Dynamic Object & String Tax**: `src/objects/smi.h:19-25`, `src/objects/map.h:219-284`, `src/objects/js-objects.h:394-409`, `src/objects/elements-kind.h:93-184`, `src/objects/string.h:123-156,895,1090,1161,1212,1308`.
- **Heap Page Alignment, Safepoints, and Sandbox Hardening**: `src/heap/memory-chunk.h:41-138,183-254`, `src/heap/safepoint.h:29-46`, `src/heap/heap-allocator.h:39-90`, commits `8ca8a9b47a2d1fc7ba054391b3009a2330dc05f8`, `309ad053952679985f9494f7fb01870f9f78b227`, and `32b01b6f5dbce5dac0276dda4b3c205dc9f2ac81`.
