# `src/sandbox/` Folder — Architectural Learn Note (`depth=why`)

- **Upstream Repository**: `https://github.com/v8/v8`
- **Pinned Commit SHA**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Folder Scope**: `src/sandbox/` (58 files; deep-audited anchors: `README.md`, `sandbox.h`, `sandbox.cc`, `external-pointer-table.h`, `external-pointer-table-inl.h`)
- **Subsystem**: V8 In-Process Software+Hardware Sandbox Architecture

## What

`src/sandbox/` implements V8's in-process isolation boundary modeled directly on userland/kernel separation (`src/sandbox/README.md:5-14`). Under the explicit threat model that an attacker can arbitrarily and concurrently read/write any memory inside the sandbox (and even read outside via side channels), `src/sandbox/` prevents *writes* from corrupting host process memory outside the sandbox (`src/sandbox/README.md:15-28`). The directory decomposes this boundary into five coordinated layers: (1) virtual address reservation & guard cages (`sandbox.h`, `sandbox-zero-segment.h`, `sandboxed-pointer.h`, `bounded-size.h`, `external-strings-cage.h`); (2) out-of-sandbox segmented pointer-indirection tables (`segmented-table.h`, `external-entity-table.h`, `compactible-external-entity-table.h`, `tagged-payload.h`, `external-pointer-table.h`, `trusted-pointer-table.h`, `js-dispatch-table.h`, `cppheap-pointer-table.h`); (3) code/bytecode verification (`bytecode-verifier.h`, `generated-code-validator.h`, `code-entrypoint-tag.h`, `code-sandboxing-mode.h`); (4) optional hardware MPK/PKEY enforcement (`hardware-support.h`, `sandboxable-thread.h`); and (5) adversarial self-testing (`testing.h`, `trap-fuzzer.h`, `check.h`).

## How

- Confine untrusted heap objects, `ArrayBuffer` backing stores, and Wasm buffers inside a non-executable (`kReadWrite` max) virtual address subspace bracketed by 32 GB front/back guard regions (`Sandbox`), replacing raw in-sandbox pointers with sandbox-base offsets (`sandboxed-pointer.h`) and bounded sizes (`bounded-size.h`) — evidence: `src/sandbox/sandbox.h:49-61` and `src/sandbox/README.md:5-13,107-113`
- Indirect every reference from inside the sandbox to out-of-sandbox host resources (`external-pointer-table.h`), trusted V8 metadata (`trusted-pointer-table.h`), CppHeap objects (`cppheap-pointer-table.h`), and executable JS entrypoints (`js-dispatch-table.h`) through 32-bit handle indices into segmented out-of-sandbox tables built atop `segmented-table.h` / `compactible-external-entity-table.h` — evidence: `src/sandbox/external-pointer-table.h:194-218,260-265` and `src/sandbox/README.md:114-128`
- Enforce branchless cross-type isolation inside pointer tables via upper-bit `TaggedPayload` OR/AND schemes (`ExternalPointerTag`, `TrustedPointerTag`, `CodeEntrypointTag`) plus `SBXCHECK` runtime invariants (`check.h`) and 4 GB zero-segment checks (`sandbox-zero-segment.h`, `has_zero_segment_`) — evidence: `src/sandbox/external-pointer-table.h:115-129,209-214`, `src/sandbox/sandbox.h:127-134,402-404`, and `src/sandbox/external-pointer-table-inl.h:117,315-317`
- Decouple temporal safety for out-of-sandbox host objects via table-level GC marking/sweeping/compaction (`Mark`, `Evacuate`, `SweepAndCompact`) paired with explicit `ManagedResource` back-link revocation (`ZapExternalPointerTableEntry`, `ClearExternalPointerTableEntry`) — evidence: `src/sandbox/external-pointer-table.h:215-258,390-424` and `src/sandbox/external-pointer-table-inl.h:391-446`
- Augment software isolation with optional hardware memory protection keys (`hardware-support.h`, `SandboxHardwareSupport::SandboxPkey()`), verified bytecode/machine-code invariants (`bytecode-verifier.h`, `generated-code-validator.h`), and `MADV_DONTDUMP` reservation exclusion — evidence: `src/sandbox/sandbox.cc:47-52,426-431,464-472` and `src/sandbox/README.md:129-136`
- Make sandbox guarantees continuously falsifiable in CI and fuzzing via `v8_enable_memory_corruption_api` (`testing.h`, `trap-fuzzer.h`), exposing an in-JS `Sandbox.MemoryView` corruption primitive coupled to a Linux crash filter distinguishing harmless in-sandbox faults (`--sandbox-testing` exit 0) from true out-of-sandbox escapes — evidence: `src/sandbox/README.md:37-94` and `src/sandbox/sandbox.cc:581-588`

## Why

### Converting Every Raw Pointer Crossing the Trust Boundary Into an Offset or Table Handle
- driver: Typical JIT/runtime bugs grant arbitrary in-heap read/write; as long as even a single raw 64-bit host pointer or vtable pointer sits inside the heap, an attacker can overwrite it and hijack arbitrary process memory or control flow.
- alternatives: Attempting to eliminate 100% of memory-corruption bugs in a multi-million-LOC optimizing JIT compiler, or running every JS realm in a separate OS process — worse: zero-bug JITs are empirically unachievable, and OS process-per-realm breaks synchronous embedder APIs and blows up RSS.
- tradeoff: Pays one base-add or table-index load + upper-bit untag mask on cross-boundary dereferences, duplicates allocator/GC infrastructure across untrusted vs trusted spaces, and requires strict `OutsideSandbox()` / `SBXCHECK` discipline across the codebase.
- significance: Establishes the exact architectural boundary principle VURO needs whenever hosting untrusted Wasm/FFI plugins or multi-tenant edge workers (`W2`): never place raw host pointers or allocator headers (`AllocHeader`) inside tenant-addressable memory.
- level: V (`src/sandbox/README.md:5-28`, `src/sandbox/sandbox.h:26-48,370-379`, `src/sandbox/external-pointer-table.h:194-223`)

### Separating Untrusted Heap, Trusted Space, and Multiple Specialized Segmented Tables
- driver: Different out-of-sandbox targets have incompatible security, write-protection, and lifecycle requirements (e.g., `ExternalPointerTableEntry::IsWriteProtected = false` for mutable embedder pointers vs write-protected code/trusted tables and bytecode verification).
- alternatives: Routing every external, trusted, and executable pointer through one monolithic table — worse: prevents applying stricter hardware write protection (MPK) to code/trusted tables and weakens fault isolation between embedder pointers and JIT code entrypoints.
- tradeoff: Multiplies table types (`ExternalPointerTable`, `TrustedPointerTable`, `JSDispatchTable`, `CppHeapPointerTable`), each needing its own virtual reservation, tag enum, GC visitor, and compaction hooks (`CompactibleExternalEntityTable`).
- significance: Guides VURO to stay minimal rather than copying V8's 4-table sprawl: because VURO has zero JIT (`dyn_lane=none`) and zero tracing GC, VURO needs only **one** formally verified typed-handle table (`ExternalHandleTable`) for host/FFI/Wasm resources plus out-of-band PAL allocator headers.
- level: V (`src/sandbox/external-pointer-table.h:106,260-265`, `src/sandbox/README.md:114-128`)

### Adversarial Self-Testing With Memory Corruption API + Crash Filter (`--sandbox-fuzzing`)
- driver: Security boundaries that cannot be actively fuzzed silently regress whenever new features store a raw pointer or skip a bounds check; waiting for full end-to-end JIT exploits delays discovery by months.
- alternatives: Relying solely on code review, unit tests, and external exploit reports — worse: misses subtle cross-subsystem sandbox escapes (e.g., duplicate EPT handles during concurrent evacuation or unguarded `shared_space_allocator_` null paths).
- tradeoff: Requires compile-time isolation (`v8_enable_memory_corruption_api`) so the corruption primitive is never shipped to production, and maintaining OS-specific signal-handler crash filters (currently Linux-only, `README.md:53`).
- significance: Inspires a concrete VURO verification weapon: combine Lean 4 proofs (`formal/Specs/`) with a DST/fuzz fault-injection mode in `verify/` that deliberately mutates guest handles, triggers out-of-band `ManagedResource` zaps, and asserts zero out-of-cage writes or host crashes!
- level: V (`src/sandbox/README.md:37-94`, `src/sandbox/sandbox.h:78-86`, `src/sandbox/sandbox.cc:581-588,674`)

## VURO Gap & Lean 4 Obligations

- **Cross-Cutting Gap Summary (Non-API Architectural Deficits in VURO)**:
  1. **Spatial Cage Deficit**: `platform/pal/src/vmem.rs` embeds `AllocHeader` inline at `user_addr - 64` (`vmem.rs:21-28,71`) and lacks a guarded `VirtualCage` subspace (`front/back PROT_NONE`, non-executable cap, `MADV_DONTDUMP`, `empty_sentinel` guard page).
  2. **Runtime Handle-Tag & Revocation Deficit**: `platform/runtime_mem/src/pool.rs` erases `Handle<T>` types across C-ABI (`VuroHandle` has zero `type_tag`), omits generation checks on 4-byte `RawHandle<T>`, and lacks atomic `Zap`/`Clear` host-resource revocation and trailing-segment decommit.
  3. **Execution Preemption & Stack-Redzone Deficit**: `platform/hir` and `platform/mlir_backend` emit no prologue stack-limit checks, no loop back-edge interrupt polls, no `Effect`-tiered `InterruptLevel` mask, and no lock-free CAS stack-switching limit update.
  4. **Graceful Quota & Fault-Injection Deficit**: `Arena` (`arena.rs:87,142,150,161`) and `Pool` (`pool.rs:107`) panic/abort the host process on OOM instead of enforcing soft/hard tenant quotas (`MemError::QuotaExceeded`) with bounded reclaim retries and deterministic DST OOM injection.
- **Unified Lean 4 Formalization Roadmap (4 New Contract Modules Extending `formal/Specs/`)**:
  - `formal/Specs/VirtualCageSafety.lean`: Guard-region `NoAccess` disjointness, non-executable cage invariant, `InsideCage`/`OutsideCage` soundness, and out-of-band `AllocHeader` write-isolation theorem.
  - `formal/Specs/ExternalHandleTable.lean`: Extends `Specs.HandleSafety` with finite `UInt32` `RETIRED_GEN` wrap-guard ABA proof, runtime `TagRange` type-safety theorem, atomic `Zapped`/`Cleared` host-revocation safety, and single-owner evacuation exclusivity.
  - `formal/Specs/StackGuardProtocol.lean`: Proves `activeLimit ∈ {realLimit, kInterruptLimit}`, zero lost interrupts under lock-free CAS stack switching, effect-level monotonicity integrating with `Specs.EffectSoundness`, and `TERMINATE_EXECUTION` resumability.
  - `formal/Specs/QuotaAllocator.lean`: Proves hard-quota invariant (`usedBytes ≤ hardLimit`), bounded reclaim termination (`≤ K` retries, no livelock), byte conservation, and atomic zero-leak rollback on `Err(.QuotaExceeded)`.
