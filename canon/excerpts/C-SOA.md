# Canon Excerpt `C-SOA` — Nova SoA Type-Segregated Heap Vectors, 32-Bit Handles & Object Splitting

```yaml
id: C-SOA
locator: https://github.com/trynova/nova
version: 591bf7ba0d35b095656dd31cdf397ef813a17fc2
retrieved: 2026-12-08
mode: extracted
level: V
license: MPL-2.0
governs: [M-001, PLT-002, PLT-004, PLT-006, CIO-002, CIO-003]
companion_learn_note: Docs/learn/files/nova/soa_heap_learn.md
```

## Normative Summary

Nova replaces traditional pointer-graph heaps and NaN-boxing with **homogeneous, type-segregated contiguous vectors (`Vec<T>` / `SoAVec<T>`)**, **1-based 32-bit `NonZeroU32` typed handles** (`BaseIndex<'a, T>`, where both `Handle` and `Option<Handle>` are strictly 4 bytes), **hot/cold object splitting** (separating specialized data from lazy `Option<OrdinaryObject>` backing stores and handle-keyed `AHashMap` side tables for rare cold/overflow metadata), and **power-of-two slab arrays** (`ElementArrays`) for variable-sized property/element storage (`nova_vm/src/heap.rs:69-165`, `heap/indexes.rs:23-70`, `heap/element_array.rs:91-125,1221-1241,1586-1635`, `ordinary/shape.rs:28-52`, `heap/README.md:54-150`).

## How to apply

### Conditions & Governed VURO Rules
1. **Language Spec & Handle Safety (`PLT-002`)**:
   - Define `Handle<T>` as a typed, non-zero 32-bit index (or `(index: u32, gen: u32)` when generational safety is required for `Pool<T>`, reserving `NonZeroU32` niche so `Option<RawIndex<T>>` stays 4 bytes as in `nova_vm/src/heap/indexes.rs:68-70`).
   - Specify `Pool<T>` (generational free-list typed slab) and `Table<T>` (dense columnar SoA slab) as first-class value-owned containers whose handles never carry Rust lifetime parameters `'a`, replacing raw pointer graphs.
   - Formalize `HandleSafety` in Lean 4: indexing `Pool<T>` with a stale generation fails deterministically instead of causing use-after-free or requiring Nova's stop-the-world `GcScope`/`CompactionList` remapping.
2. **Zero-GC Memory Substrate (`PLT-004`)**:
   - Segregate every runtime entity category into homogeneous contiguous arenas (`SoAVec`-style single-allocation columnar storage for bulk-scanned records; `Vec<T>` for co-accessed small records) instead of heterogeneous allocator chunks (`nova_vm/src/heap.rs:69-165`, `nova_vm/src/heap/README.md:54-84,128-150`).
   - Apply Nova's **object splitting** principle: keep hot data dense and move optional/cold/overflow attributes (rare metadata, oversized lengths, debug tags) into sentinel-triggered side maps keyed by the 32-bit handle so common instances pay **0 bytes** (`nova_vm/src/heap.rs:73,133-157`, `array_buffer/data.rs:15-57`).
   - Use fixed-size power-of-two slab pools for small variable-length arrays/buffers (`2, 4, 8, 16, ...` as in `ElementArrays`, `nova_vm/src/heap/element_array.rs:91-125,1586-1635`), but tighten size classes above 16 elements to avoid Nova's coarse `2^16 -> 2^24` slack gap.
   - Adopt Nova's 7-byte inline UTF-8 small-string optimization (`SmallString`, `value.rs:115-120`) for native UTF-8 strings (`PLT-004`).
   - **Intentional VURO Departures**:
     - Do **not** adopt Nova's tracing/compacting GC (`heap_gc.rs`, `CompactionList`) or dynamic `Value` enum (`value.rs:97-150`): VURO's `dyn_lane=none` keeps scalars strictly unboxed native registers (`i64`/`f64`), and VURO's `Pool<T>/Handle<T>` + Lexical Arena + Perceus FBIP eliminate GC pauses and `O(log S)` handle-shift sweeps completely.
3. **`VuroHIR` Auto-SoA Layout Transform (`PLT-006`)**:
   - Automatically split homogeneous `Table<Struct>` allocations into single-allocation columnar segments (`SoAVec` model) whenever loops access a strict subset of fields or vectorize with SIMD (`W4`), while respecting Nova's documented cache-line tradeoff (`nova_vm/src/heap/README.md:146-150`): keep tightly co-accessed hot fields grouped if random point lookups dominate.
4. **SIMD Codecs & 1,000-Sandbox Edge Density (`CIO-002`, `CIO-003`)**:
   - Lay out parsed JSON/HTTP/binary DOM or schema-specialized records in contiguous columnar slabs indexed by 32-bit `NonZeroU32` handles (`CIO-002`) so AVX-512/NEON scans stream linearly without pointer chasing.
   - Enforce compile-time `size_of` static assertions on all core runtime handles and records (`indexes.rs:68-70`, `value.rs:398-401`) to lock per-sandbox RSS under `W2` (1,000-sandbox density) and minimize cold-start memory pages (`W1`, `CIO-003`).

### Common Misreadings
- **Misreading**: "Every vector in Nova's `Heap` is already a `SoAVec<T>`." **Correction**: At commit `591bf7ba`, `arrays`, `maps`, `sets`, `finalization_registries`, and GC `CompactionList.shifts` use `SoAVec<T>`, while `objects`, `array_buffers`, `typed_arrays`, and `ecmascript_functions` use homogeneous AoS `Vec<T>` (`nova_vm/src/heap.rs:71-165`, `heap_bits.rs:1345-1347`). Both type segregation (homogeneous arenas) and intra-struct column splitting (`SoAVec`) matter independently.
- **Misreading**: "SoA is always faster than AoS for every access pattern." **Correction**: Nova's own heap design doc warns that splitting co-accessed fields (e.g., array length vs capacity/pointer) forces loading multiple cache lines in parallel on single-object lookups (`nova_vm/src/heap/README.md:146-150`).
- **Misreading**: "MPL-2.0 allows copying Nova Rust source files verbatim into an Apache-2.0/MIT VURO crate." **Correction**: MPL-2.0 is file-level copyleft; VURO extracts **architectural patterns and invariants only** (`mode: extracted`), writing all VURO Rust/MLIR code clean-room from scratch.

### Compliance Verification
- Assert `size_of::<RawHandle<T>>() == 4` and `size_of::<Option<RawHandle<T>>>() == 4` (and `size_of::<Handle<T>>() == 8` with 32-bit generation) at compile time in `platform/runtime_mem/` (`PLT-004`).
- Verify via hardware perf counters (`W4` ECS/SoA oracle, `CIO-003` `W2` RSS oracle) that hot-column iteration streams contiguously without pulling cold fields into L1 cache lines, and that empty/default objects allocate zero cold side-table entries.
- Audit license hygiene: zero copied MPL-2.0 source files in `platform/` or `targets/`.

## Why authoritative

- **Primary source (`level: V`)**: Directly extracted from the Nova JavaScript engine codebase and architecture docs at pinned commit `591bf7ba0d35b095656dd31cdf397ef813a17fc2` (MPL-2.0):
  - `README.md:18-76`
  - `nova_vm/src/heap/README.md:1-150`
  - `nova_vm/src/heap.rs:69-165`
  - `nova_vm/src/heap/indexes.rs:17-160`
  - `nova_vm/src/heap/element_array.rs:19-125,190-196,1221-1241,1586-1635`
  - `nova_vm/src/heap/heap_gc.rs:48-140`, `nova_vm/src/heap/heap_bits.rs:1345-1470,2343-2381`
  - `nova_vm/src/ecmascript/types/language/object/data.rs:15-141`
  - `nova_vm/src/ecmascript/builtins/ordinary/shape.rs:28-100`
  - `nova_vm/src/ecmascript/builtins/array/data.rs:13-58`
  - `nova_vm/src/ecmascript/builtins/array_buffer/data.rs:11-105,180-206`
  - `nova_vm/src/ecmascript/builtins/map/data.rs:22-55`
  - `nova_vm/src/ecmascript/types/language/value.rs:56-160,398-401`
- **Authority scope**: Nova is the premier production Rust implementation proving data-oriented SoA heap segregation, 32-bit `NonZeroU32` handles, and aggressive hot/cold object splitting in a full language runtime; extracting its layout invariants while stripping tracing GC and dynamic tagging directly governs VURO's `PLT-004`, `PLT-006`, `CIO-002`, and `CIO-003`.
