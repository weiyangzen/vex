# `src/sandbox/sandbox.h` — Architectural Learn Note (`depth=why`)

- **Upstream Repository**: `https://github.com/v8/v8`
- **Pinned Commit SHA**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Source File**: `src/sandbox/sandbox.h` (409 LOC; companion `src/sandbox/sandbox.cc`, 685 LOC)
- **Subsystem**: V8 In-Process Virtual Address Cage (`V8_ENABLE_SANDBOX`)

## What

`src/sandbox/sandbox.h` defines `v8::internal::Sandbox`, the process-wide (or per-cage) virtual address space reservation that confines untrusted V8 heap objects, `ArrayBuffer` backing stores, and WebAssembly memory buffers so arbitrary concurrent in-sandbox memory corruption cannot corrupt out-of-sandbox host process memory (`src/sandbox/sandbox.h:26-48`). Structurally, a full sandbox reserves an ideally 1 TB virtual address window bracketed by front and back 32 GB inaccessible guard regions (`src/sandbox/sandbox.h:51-61`), places the 4 GB pointer-compression heap at the base, exposes bounded `VirtualAddressSpace` / `PageAllocator` / `Allocator` interfaces to the embedder, and enforces strict address-containment predicates (`InsideSandbox`, `OutsideSandbox`, `has_zero_segment`, `IsTaggingMaskCompatible`) across JIT codegen and runtime boundaries.

## How

- Bracket the ideally 1 TB addressable sandbox `[base_, end_)` with front and back 32 GB inaccessible guard regions (plus trailing guard padding), placing the 4 GB V8 compressed-pointer heap at the start and `ArrayBuffer` / Wasm buffers in the remainder — evidence: `src/sandbox/sandbox.h:41-61` and `src/sandbox/sandbox.cc:445-449,492-499`
- Track logical bounds (`base_`, `end_`, `size_`) separately from actual OS virtual-reservation bounds (`reservation_base_`, `reservation_size_`), allowing `is_partially_reserved()` (`reservation_size_ < size_`) fallback via `EmulatedVirtualAddressSubspace` when the OS cannot reserve a full subspace — evidence: `src/sandbox/sandbox.h:73,114-124,158-164,305-308,324-332`
- Differentiate `Contains(addr)` (checks `[base_, base_ + size_)`) from `ReservationContains(addr)` (checks `[reservation_base_, reservation_base_ + reservation_size_)`) and route `OutsideSandbox(addr)` through `!ReservationContains(addr)` so trusted-object placement checks stay sound even under partially-reserved sandboxes where unrelated mappings can enter the unreserved tail — evidence: `src/sandbox/sandbox.h:193-220,370-388`
- Detect an inaccessible 4 GB zero segment (`has_zero_segment_`) during initialization so 32-bit `Smi`/integer values mistakenly dereferenced as raw pointers deterministically fault instead of reading low memory — evidence: `src/sandbox/sandbox.h:127-134,352-357` and `src/sandbox/sandbox.cc:576-580`
- Expose `page_allocator_weak()` (`std::weak_ptr<v8::PageAllocator>`) alongside `page_allocator()` and a swappable `std::shared_ptr<v8::Allocator> in_sandbox_allocator_` so embedder-owned `BackingStore` objects can safely outlive `Sandbox::TearDown()` without dangling allocator pointers — evidence: `src/sandbox/sandbox.h:178-188,270-277,344-348`
- Pin a constant `empty_backing_store_buffer_` inside `SandboxedPointerConstants` (pointing to `end_ - 1` inside a trailing guard page reserved in `FinishInitialization`) and export `base_address()`, `end_address()`, `size_address()`, and `empty_backing_store_buffer_address()` for JIT external references — evidence: `src/sandbox/sandbox.h:222-243,390-397` and `src/sandbox/sandbox.cc:590-612`
- Support single process-wide default (`default_sandbox_`) or multi-cage thread-local dispatch (`thread_local static Sandbox* current_`) under `V8_COMPRESS_POINTERS_IN_MULTIPLE_CAGES`, routing component builds (`USING_V8_SHARED_PRIVATE`) through non-inlined accessors to avoid cross-DSO TLS violations — evidence: `src/sandbox/sandbox.h:245-268,317-322,359-361`
- Cap sandbox page permissions strictly at `PagePermissions::kReadWrite` (zero executable pages), exclude the multi-TB reservation from Linux core dumps (`MADV_DONTDUMP`), optionally bind a hardware MPK pkey, and check x64 hardware address-tagging compatibility (`IsTaggingMaskCompatible`) via `base::OS::GetAddressUntagMask()` — evidence: `src/sandbox/sandbox.h:399-404` and `src/sandbox/sandbox.cc:47-52,426-431,453-476`

## Why

### Software Virtual-Address Cage With 32 GB Guard Regions Over Hardware-Only Isolation
- driver: Containing pervasive in-process V8 memory corruption exploits across heterogeneous 64-bit CPUs (x64, ARM64, RISC-V, Loong64) without paying syscall or per-process IPC latency.
- alternatives: OS process-per-isolate isolation (too slow for synchronous DOM/embedder calls and memory-heavy) or mandatory hardware MPK/CHERI enforcement (unavailable across most ARM64/older x64 fleets).
- tradeoff: Consumes >1 TB of virtual address space per cage, requires 64-bit hosts, forces `MADV_DONTDUMP` handling on Linux, and leaves read-side-channel attacks outside the threat model (`src/sandbox/README.md:17-20`).
- significance: Demonstrates that deterministic spatial containment inside a single process requires reserving explicit unmapped guard windows and banning executable pages (`kReadWrite` max) inside untrusted cages, which directly informs VURO multi-tenant edge worker isolation.
- level: V (`src/sandbox/sandbox.h:26-61`, `src/sandbox/sandbox.cc:453-460`, `src/sandbox/README.md:5-28`)

### Separate `Contains` vs `ReservationContains` Predicates for Partially-Reserved Fallback
- driver: Supporting VA-constrained platforms (iOS 64 GB VA cap, older Windows without `VirtualAlloc2`, 40-bit ARM64 Android/ChromeOS) without aborting startup while preventing false negatives on `OutsideSandbox()` security assertions.
- alternatives: Hard-failing whenever a full 1 TB subspace cannot be reserved, or using `Contains()` for `OutsideSandbox()` checks — worse: breaks mobile/legacy platforms or spuriously fails trusted-space checks when the OS maps trusted pages into the unreserved tail of `[base_, end_)`.
- tradeoff: Partially-reserved mode loses guard regions and allows unrelated host mappings inside `[base_, end_)`, forcing V8 to add `--sandbox_prohibit_insecure_mode` for high-assurance deployments (`src/sandbox/sandbox.cc:408-415`).
- significance: Highlights the critical formal distinction between *logical address span* and *exclusively reserved VA span*: any cage invariant proved in Lean 4 must explicitly parameterize full-reservation vs degraded modes.
- level: V (`src/sandbox/sandbox.h:114-124,204-220,370-379`, `src/sandbox/sandbox.cc:351-374,408-415`)

### Trailing Guard Page for `empty_backing_store_buffer_` at `end_ - 1`
- driver: Preventing out-of-sandbox pointer construction when zero-length `ArrayBufferView`s compute `buffer.base + buffer.byteLength` at the top edge of the sandbox, while ensuring accidental dereferences of empty buffers crash safely.
- alternatives: Using `nullptr` (`0x0`) as the empty backing store pointer — worse: `nullptr` is outside `[base_, end_)`, violating the invariant that every sandboxed pointer resolves to an offset inside the sandbox cage.
- tradeoff: Sacrifices one `allocation_granularity` page at the top of the sandbox (`end_ - allocation_granularity`) and requires `EmptyBackingStoreBuffer()` indirection instead of literal `nullptr`.
- significance: Shows how sentinel values inside an address-bounded arena/cage must sit on an unmapped guard page *inside* the logical cage boundary rather than at `0x0`, preserving monotonic offset invariants.
- level: V (`src/sandbox/sandbox.h:222-239,390-397`, `src/sandbox/sandbox.cc:590-612`)

### Non-Executable Sandbox (`kReadWrite` Max) and Zero-Segment Smi Mitigation
- driver: Eliminating trivial code-injection pivot paths inside the sandbox (and avoiding multi-second macOS `MAP_JIT` `fork()` stalls) while catching 32-bit Smi/integer-as-pointer type confusions in hardware without branch checks.
- alternatives: Allowing JIT/Wasm code inside the sandbox with W^X `mprotect` toggling and inserting software tag-checks on every pointer dereference — worse: attacker write primitives inside the sandbox race W^X windows, and extra branches regress hot-loop throughput.
- tradeoff: Requires separating executable code and trusted metadata into out-of-sandbox spaces referenced through indirect tables (`CodePointerTable`, `TrustedPointerTable`) and relies on the embedder/OS to reserve the 0..4 GB zero segment.
- significance: Validates VURO's `DECIDE dyn_lane=none` (zero JIT/W^X inside tenant heaps) while exposing VURO's need for out-of-band allocator metadata outside any tenant memory region.
- level: V (`src/sandbox/sandbox.h:127-134,352-357`, `src/sandbox/sandbox.cc:453-460,576-580`)

## VURO Gap & Lean 4 Obligations

- **Gap 1 — Inline Allocator Metadata Inside Mapped User Memory (`platform/pal/src/vmem.rs:21-28,71-80`)**: VURO's `vmem::alloc_aligned` stores `AllocHeader { magic, map_base, map_len, user_size, align }` inline at `user_addr - 64`, immediately adjacent to user payload bytes. Unlike V8's out-of-sandbox metadata separation, an underflow bug inside untrusted tenant/FFI code can forge `map_base`/`map_len` and corrupt `free_aligned` (`vmem.rs:95-101`).
- **Gap 2 — No Virtual Address Cage / Guard-Region Subspace in PAL (`platform/pal/src/vmem.rs:104-146`)**: `vmem.rs` provides flat `reserve_pages`/`commit_pages`/`decommit_pages`/`release_pages` without a `VirtualCage` abstraction (no front/back `PROT_NONE` guard regions, no `[base, end)` vs `[res_base, res_end)` containment predicates, no `MADV_DONTDUMP` on Linux, no zero-segment detection, and no weak-ref page allocator lifecycle for outliving backing stores).
- **Gap 3 — No Hardware Tag-Mask / MPK Integration**: VURO has no `IsTaggingMaskCompatible`-equivalent check when packing metadata bits into upper pointer bits on x64 LAM / ARM64 TBI, nor optional MPK domain isolation for multi-tenant edge workers (`W2`).
- **Lean 4 Obligation (`Specs.VirtualCageSafety`)**: Formalize a cage state machine over `CageState := { resBase, resSize, base, size, guardFront, guardBack : Nat, fullyReserved : Bool, mappings : Nat -> PagePerm }` with transitions `reserveCage`, `commitPage`, `decommitPage`, `tearDown` and prove:
  1. **Guard-Region Disjointness**: `fullyReserved = true → ∀ a ∈ [resBase, base) ∪ [base + size, resBase + resSize), mappings a = .NoAccess`.
  2. **Non-Executable Cage Invariant**: `∀ a ∈ [base, base + size), mappings a ≠ .Exec ∧ mappings a ≠ .ReadWriteExec`.
  3. **Containment Soundness**: `InsideCage(a) → a ∈ [base, base + size)` and `OutsideCage(a) → ¬ ReservationContains(a)`, plus sentinel safety `emptySentinel = base + size - 1 → mappings (pageOf emptySentinel) = .NoAccess`.
  4. **Out-of-Band Metadata Non-Overlap**: Every allocator header address `h` satisfies `OutsideCage(h)` so any arbitrary write constrained to `InsideCage` preserves all allocator metadata (`∀ a, InsideCage(a) → write(s, a, v).meta = s.meta`).
