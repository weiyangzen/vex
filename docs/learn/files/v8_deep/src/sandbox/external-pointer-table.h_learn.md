# `src/sandbox/external-pointer-table.h` — Architectural Learn Note (`depth=why`)

- **Upstream Repository**: `https://github.com/v8/v8`
- **Pinned Commit SHA**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Source File**: `src/sandbox/external-pointer-table.h` (464 LOC; companion `src/sandbox/external-pointer-table-inl.h`, 480 LOC)
- **Subsystem**: V8 Sandbox Type-Tagged Out-of-Sandbox Handle Indirection (`V8_COMPRESS_POINTERS`)

## What

`src/sandbox/external-pointer-table.h` defines `ExternalPointerTableEntry`, `ExternalPointerTable`, its `Space` partition, compaction traits (`ExternalEntityTableCompactionTraits`), and `ManagedResource`. Instead of storing raw 64-bit host/embedder pointers inside the attacker-corruptible V8 sandbox heap, in-sandbox objects hold 32-bit `ExternalPointerHandle` indices into a per-Isolate out-of-sandbox `ExternalPointerTable` (`src/sandbox/external-pointer-table.h:194-208`). Each 64-bit atomic table slot encodes a pointer, an inline GC mark bit, and an upper-bit type tag (`ExternalPointerTag`), simultaneously delivering pointer compression, branchless type-confusion hardening, concurrent lock-free access, generational evacuation, table compaction, and temporal safety against dangling external pointers.

## How

- Pack every `ExternalPointerTableEntry` into a single 64-bit `std::atomic<Payload>` (`static_assert(sizeof == 8)` outside LSan) discriminated by upper-bit tags into three states: live tagged pointer (with inline mark bit), freelist node (`kExternalPointerFreeEntryTag` + 32-bit next index), or compaction evacuation entry (`kExternalPointerEvacuationEntryTag` + handle-slot address) — evidence: `src/sandbox/external-pointer-table.h:25-38,115-129,145-174`
- Enforce branchless type safety by OR-ing a type-specific `ExternalPointerTag` into unused upper pointer bits on store (`MakeExternalPointerEntry`/`SetExternalPointer`) and AND-ing the expected `ExternalPointerTagRange` away on load (`GetExternalPointer`), so any mismatched tag leaves non-zero upper bits that fault on dereference — evidence: `src/sandbox/external-pointer-table.h:45-56,209-214` and `src/sandbox/external-pointer-table-inl.h:36-41`
- Eliminate write barriers on pointer updates by setting the inline mark bit automatically during stores/exchanges and masking it off during loads, while concurrent GC visitors set it via atomic CAS in `Mark(tag_range)` (`SBXCHECK` verifying tag-range match before marking) — evidence: `src/sandbox/external-pointer-table.h:102-104,226-238` and `src/sandbox/external-pointer-table-inl.h:57-70,111-128`
- Allow speculative lock-free freelist popping (`GetNextFreelistEntryIndex` may be called even on non-freelist entries, returning `std::optional<uint32_t>` valid only if tagged as free) and require stop-the-world mutator pause only for `Sweep`, `SweepAndCompact`, and `EvacuateAndSweepAndCompact` — evidence: `src/sandbox/external-pointer-table.h:76-84,361-380` and `src/sandbox/external-pointer-table-inl.h:105-109`
- Partition entries across generational `Space`s (young EPT space vs old EPT space) supporting atomic `Evacuate(from_space, to_space, ...)` that claims and zaps the source entry via `compare_exchange_strong` (`SBXCHECK` trapping if a corrupted sandbox has duplicate handles targeting one slot) and relocates `ManagedResource` back-links — evidence: `src/sandbox/external-pointer-table.h:239-253,353-359` and `src/sandbox/external-pointer-table-inl.h:283-338`
- Track host-object field morphing during compaction via `Space::NotifyExternalPointerFieldInvalidated(field_address, tag_range)` so recorded handle-slot evacuation candidates are not overwritten after a sandbox object changes layout — evidence: `src/sandbox/external-pointer-table.h:281-294` and `src/sandbox/external-pointer-table-inl.h:377-389`
- Prevent out-of-sandbox use-after-free on host-lifetime objects through `ExternalPointerTable::ManagedResource` back-links (`owning_table_`, `ept_entry_`), offering `ZapExternalPointerTableEntry()` (writes `kExternalPointerZappedEntryTag` + `kNullAddress` so dereference crashes) and `ClearExternalPointerTableEntry()` (nulls pointer while preserving tag & mark bit for still-reachable owners) — evidence: `src/sandbox/external-pointer-table.h:72-74,390-424,435-439` and `src/sandbox/external-pointer-table-inl.h:93-96,391-446`
- Keep `ExternalPointerTableEntry::IsWriteProtected = false` and guard LSan "fat" 16-byte entries (`raw_pointer_for_lsan_`) with an explicit non-secure testing-only warning because attackers can forge handles targeting the unencoded second word — evidence: `src/sandbox/external-pointer-table.h:106,150-174,267-272` and `src/sandbox/external-pointer-table-inl.h:350-361`

## Why

### Upper-Bit Pointer Tagging (OR on Store / AND on Load) Over Out-of-Band Tag Arrays
- driver: Preventing cross-type external-pointer confusion when an attacker inside the sandbox swaps two valid 32-bit `ExternalPointerHandle`s, without adding a second cache miss or conditional branch on every JIT external pointer load.
- alternatives: Storing a separate parallel `ExternalPointerTag[]` array checked with a branch, or using distinct tables per C++ type — worse: parallel arrays double cache footprint and add speculative-execution-bypassable branches; per-type tables fragment virtual address reservations and complicate generic GC sweeping.
- tradeoff: Reserves upper virtual-address bits (constraining compatibility with 5-level paging/hardware pointer tagging) and yields an unaddressable crash rather than a recoverable error on tag mismatch.
- significance: Reveals a major security contrast with VURO's `Handle<T>` (`platform/runtime_mem/src/pool.rs:50-54`), whose type `T` is pure `PhantomData` erased at C-ABI/FFI boundaries (`VuroHandle` in `vuro_rt.h:51-54`).
- level: V (`src/sandbox/external-pointer-table.h:45-56,115-129,209-214`, `src/sandbox/external-pointer-table-inl.h:23-24,36-41`)

### Inline Mark Bit in the 64-Bit Entry Word to Avoid Write Barriers
- driver: Eliminating write-barrier overhead on every `Set()`/`Exchange()` of external pointers while supporting concurrent incremental marking from background GC threads.
- alternatives: Maintaining an external marking bitmap per table segment updated via a write barrier on every store — worse: adds extra atomic bit-twiddling and cache-line traffic to every external pointer mutation.
- tradeoff: `ExchangeExternalPointer` must run a weak-CAS loop to preserve a concurrently set mark bit (`external-pointer-table-inl.h:57-70`), and `SweepAndCompact` must clear mark bits during stop-the-world pauses.
- significance: Confirms why VURO's zero-GC generational `Pool<T>` avoids mark-bit CAS loops altogether for internal data, while showing how atomic single-word state machines work when concurrent reclamation or host-resource invalidation IS required.
- level: V (`src/sandbox/external-pointer-table.h:224-238`, `src/sandbox/external-pointer-table-inl.h:57-70,111-128`)

### Atomic CAS Claim-and-Zap During `Evacuate` and Explicit `ManagedResource` Back-Links
- driver: Upholding temporal memory safety even under the sandbox threat model where an attacker duplicates a single `ExternalPointerHandle` across two in-sandbox objects or triggers premature host-object destruction.
- alternatives: Assuming 1:1 handle-to-entry uniqueness without CAS during evacuation, or letting host objects destruct without updating the table — worse: duplicate handles cause double-evacuation / use-after-free outside the sandbox, and early host destruction leaves live dangling pointers in the EPT.
- tradeoff: `ManagedResource` adds 16 bytes of back-link overhead (`owning_table_`, `ept_entry_`) and forces `RelocateManagedResourceIfPresent` updates during compaction/evacuation (comments note table-owned destruction as a cleaner future alternative, `external-pointer-table.h:401-404`).
- significance: Directly exposes a lifecycle gap in VURO FFI/Wasm resource bridges: generational `Handle<T>` catches UAF *after* `Pool::free()`, but if an external C/OS resource is destroyed out-of-band before VURO frees the handle, VURO needs an explicit atomic `Zap`/`Clear` state transition.
- level: V (`src/sandbox/external-pointer-table.h:390-424`, `src/sandbox/external-pointer-table-inl.h:309-337,391-446`)

### Compaction-Time Field Invalidation Tracking (`NotifyExternalPointerFieldInvalidated`)
- driver: Reclaiming sparse trailing EPT virtual-memory segments back to the OS without corrupting sandbox objects whose layouts morphed (e.g., object transition/trimming) between concurrent marking and stop-the-world evacuation.
- alternatives: Never compacting the EPT (unbounded memory fragmentation under bursty external allocations) or walking the entire V8 heap during the pause to locate handle slots (unacceptable pause latency).
- tradeoff: Forces every mutator path that overwrites an external-pointer field with a non-pointer field to call `NotifyExternalPointerFieldInvalidated`, and currently disallows invalidating managed external-pointer fields (`external-pointer-table-inl.h:379-382`).
- significance: Explains the hidden complexity of moving/compacting handle tables: VURO's non-moving `Pool<T>` avoids handle-slot patching entirely, but needs segment-level decommit (`vmem::decommit_pages`) for empty trailing slab chunks to avoid RSS retention on bursty `W2` workloads.
- level: V (`src/sandbox/external-pointer-table.h:281-294`, `src/sandbox/external-pointer-table-inl.h:377-389`)

## VURO Gap & Lean 4 Obligations

- **Gap 1 — Erased Type Safety at C-ABI / `RawPool` Boundary (`platform/runtime_mem/src/pool.rs:48-54,235-316`, `include/vuro_rt.h:51-54`)**: VURO's `Handle<T>` carries only compile-time `PhantomData<fn() -> T>`; across C-ABI (`VuroHandle { uint32_t idx; uint32_t gen; }`) and `RawPool`, there is **zero runtime `type_tag`** (or upper-bit tagged pointer encoding). A forged/mismatched handle passed across FFI/Wasm plugins causes silent type confusion.
- **Gap 2 — `RawHandle<T>` Drops Generation Checks (`platform/runtime_mem/src/pool.rs:17-46`)**: VURO's 4-byte `RawHandle<T>` (`NonZeroU32`) omits generation bits entirely, whereas V8's 4-byte `ExternalPointerHandle` retains temporal safety via out-of-band table zapping/sweeping.
- **Gap 3 — No Atomic Concurrent Table Operations or `ManagedResource` Zap/Clear Protocol (`pool.rs:97-166`)**: `Pool<T>`/`RawPool` require exclusive `&mut self`, lack lock-free concurrent read/zap, have no `Zapped` vs `Cleared` slot state for externally retired host/FFI resources, and never decommit empty trailing segments (`Vec<Slot<T>>` never shrinks).
- **Gap 4 — `Specs.HandleSafety` Unmodeled Safety Boundaries (`formal/Specs/HandleSafety.lean:13-168`)**: Current Lean 4 spec uses unbounded `Nat` generations (omitting `pool.rs:15,162`'s 32-bit `RETIRED_GEN = u32::MAX` saturation!), models only a single homogeneous `Pool α` (no runtime `type_tag` / `TagRange`), and models neither `Zapped`/`Cleared` host-resource revocation nor compaction/evacuation.
- **Lean 4 Obligation (`Specs.ExternalHandleTable`)**: Extend `Specs.HandleSafety` with a 4-state slot automaton `SlotState := Free (next : Option Nat) | Live (ptr : Addr) (tag : Tag) (gen : UInt32) | Zapped (gen : UInt32) | Retired` (with `gen < RETIRED_GEN` wrap-guard) plus transitions `alloc`, `get(h, tagRange)`, `zap(h)`, `clear(h)`, `free(h)`, `evacuate(from, to)` and prove:
  1. **Bounded-UInt32 Wrap-Guard ABA Immunity**: Even with finite 32-bit `gen`, once `gen` reaches `RETIRED_GEN`, slot transitions to `Retired` and never re-enters `Free`, preserving permanent ABA immunity without `Nat` idealization.
  2. **Type-Tag Soundness**: `get(table, h, range) = some ptr → ∃ tag ∈ range, slot.state = Live ptr tag h.gen` (any tag outside `range` returns `none` / faults).
  3. **Host-Revocation Temporal Safety**: After `zap(h)` (host resource destroyed early), `get(table', h, range) = none` for all `range`, while `slot.gen` prevents premature slot reuse until owner frees/sweeps.
  4. **Duplicate-Handle Evacuation Exclusivity**: Attempting to `evacuate` the same `from_idx` twice transitions the first to `Zapped` and forces the second to fail/trap, preventing double-ownership.
