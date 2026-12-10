# V8 `include/v8-array-buffer.h` — 1:1 Deep Learn Note (`depth=why`)

## What

- **source_path**: `include/v8-array-buffer.h` (`https://github.com/v8/v8`, 641 LOC, sha256 `e307919a3749446c59a0cce816513f27bcd42feb576a50f77706375236b87f41`)
- **source_sha**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Purpose**: Public binary-buffer memory ownership and view ABI (`BackingStore`, `ArrayBuffer::Allocator`, `ArrayBufferBase`, `ArrayBuffer`, `SharedArrayBuffer`, `ArrayBufferView`, `DataView`) coordinating off-heap allocation, cross-isolate sharing, detachment, resizability, immutability, and sandbox confinement.
- **Entry Points**: `BackingStore` (`:50-130`, `Data`, `ByteLength`, `ByteSpan`, `MaxByteLength`, `IsShared`, `IsImmutable`, `IsResizableByUserJavaScript`, `DeleterCallback`, `EmptyDeleter`), `ArrayBufferBase` (`:143-239`, `GetBackingStore`, `CopyArrayBufferBytes`, `Data`, `IsDetachable`, `WasDetached`, `IsImmutable`, `kMaxByteLength`), `ArrayBuffer::Allocator` (`:261-335`), `ArrayBuffer` (`:244-461`, `New`, `MaybeNew`, `NewBackingStore`, `NewResizableBackingStore`, `Detach`, `SetDetachKey`), `ArrayBufferView` (`:472-528`, `GetBuffer`, `ByteOffset`, `ByteLength`, `CopyContents`, `GetContents`, `HasBuffer`), `DataView` (`:533-547`), `SharedArrayBuffer` (`:552-637`).
- **State & Data Model**: Ownership separates GC-managed JS wrappers (`ArrayBuffer`/`SharedArrayBuffer` carrying `kInternalFieldCount = 2`, `:28-31,219-221`) from reference-counted off-heap `BackingStore` descriptors (`std::unique_ptr`/`std::shared_ptr`, `:41-44`). Buffer state is a product of flags `{shared, detachable, detached, immutable, resizable_by_js, externalized}` plus `(data, byte_length, max_byte_length)` and optional `[[ArrayBufferDetachKey]]`. `ArrayBufferView` additionally splits between small on-heap storage (`<= typed_array_max_size_in_heap`, default 64 B, `HasBuffer() == false`) and off-heap `BackingStore` slices (`:498-512`).
- **Invariants**:
  1. `ByteLength() <= MaxByteLength() <= kMaxByteLength` (with `MaxByteLength() == ByteLength()` when non-resizable; `kMaxByteLength` is `kMaxSafeBufferSizeForSandbox`, `INT_MAX` on 32-bit, or `2^53 - 1` on 64-bit, `:74-78,223-232`).
  2. `SharedArrayBuffer` is NEVER detachable, NEVER detached, and NEVER immutable (`:161-176`); immutable `ArrayBuffer` is NEVER detachable (`:161-164`).
  3. `GetBackingStore()` NEVER returns an empty `shared_ptr`, even after detach — callers MUST inspect `WasDetached()` (`:195-196`); `Data()` is only valid while the buffer or `BackingStore` lives (`:56-57,207-208`).
  4. `NewBackingStore(void*, ...)` transfers exclusive ownership: the raw pointer must NEVER be passed to V8 again (`:402-403,620-621`), and `EmptyDeleter` requires manual free ONLY AFTER `Detach()` (`:118-120`).
  5. `ArrayBuffer::Allocator` methods must be thread-safe and MUST NOT call back into V8 (`:247,258-259`).
- **VURO Gap Classification**: `GAP-CLOSE-NOW` (`PLT-009`, `CIO-005`: zero-copy `ExternalBufferLease` with detach/resize/immutable/shared/on-heap guards); `GAP-LEAN4-OBLIGATION` (`PLT-008`: `SandboxLease` executable state machine for buffer lifetime, views, and detachment); `GAP-DELEGATE-HOST` (`CIO-005`, `MIG-004`: V8 Sandbox page reservation, GC retry inside `NewBackingStore`, JS object internal fields).

## How

- Manage raw buffer lifetime through C++ smart pointers (`std::unique_ptr`/`std::shared_ptr<BackingStore>`) and an unsized `operator delete(void*)` to prevent C++14 sized-delete UB on internal subclass layout — evidence: `include/v8-array-buffer.h:41-52,99-103,129`
- Expose explicit buffer capability predicates (`IsShared`, `IsImmutable`, `IsDetachable`, `WasDetached`, `IsResizableByUserJavaScript`, `MaxByteLength`) on both `BackingStore` and `ArrayBufferBase` — evidence: `include/v8-array-buffer.h:78-96,148-176,204`
- Cap maximum buffer sizes conditionally at compile time (`kMaxSafeBufferSizeForSandbox` when sandboxed, `INT_MAX` on 32-bit, `2^53 - 1` on 64-bit) and enforce `MaxAllocationSize() <= kMaxByteLength` on custom allocators — evidence: `include/v8-array-buffer.h:223-232,283-290`
- Require embedder-provided thread-safe, non-reentrant `ArrayBuffer::Allocator` implementations (`Allocate`, `AllocateUninitialized`, `Free`, `GetPageAllocator`, `AllocationMode::{kNormal,kReservation}`) while shifting external-memory accounting on externalization — evidence: `include/v8-array-buffer.h:247-335`
- Offer fallible (`MaybeNew`, `BackingStoreOnFailureMode::kReturnNull`) and fatal (`New`, `kOutOfMemory`) allocation paths plus isolate-free `NewResizableBackingStore` that cannot trigger GC retries — evidence: `include/v8-array-buffer.h:33-35,344-422,560-613`
- Guard detachment with `[[ArrayBufferDetachKey]]` via `SetDetachKey` and `V8_WARN_UNUSED_RESULT Maybe<bool> Detach(Local<Value> key)`, zeroing byte length of the buffer and every view upon success — evidence: `include/v8-array-buffer.h:425-448`
- Provide `CopyArrayBufferBytes` returning 0 when source/target is detached or target is immutable, and require callers of `GetBackingStore()` to check `WasDetached()` because returned `shared_ptr` is always non-null — evidence: `include/v8-array-buffer.h:178-198`
- Avoid unnecessary on-heap `ArrayBuffer` materialization on `ArrayBufferView` via `HasBuffer()`, `CopyContents(dest, len)`, and `GetContents(std::span<uint8_t> storage)` which copies <=64 B on-heap TypedArrays into caller scratch storage or returns a zero-copy off-heap span — evidence: `include/v8-array-buffer.h:472-512`
- Support zero-copy external ownership via `BackingStore::DeleterCallback` and `EmptyDeleter`, documenting that manual deallocation is only sound after detaching the `ArrayBuffer` — evidence: `include/v8-array-buffer.h:105-122,397-407,615-625`

## Why

### `std::shared_ptr<BackingStore>` Coordinated Across Isolates & Detach
- driver: `SharedArrayBuffer`s and `ArrayBuffer` transfers (`postMessage`, Wasm memory, worker threads, async host I/O) outlive individual JS objects and can be aliased across isolates and embedder threads simultaneously.
- alternatives: Raw `void*` externalization with manual `Externalize()`/`Free()` ownership handoff (V8's legacy model, crbug.com/v8/9908) — worse: rampant use-after-free and double-free bugs whenever GC, `Detach`, and worker threads raced.
- tradeoff: Allocates a control block per `BackingStore` with atomic refcount increments on `GetBackingStore()`, and `GetBackingStore()` still returns a non-null empty store after detach, requiring explicit `WasDetached()` checks.
- significance: Directly dictates VURO's `ExternalBufferLease` (`PLT-009`, `CIO-005`): zero-copy N-API interop MUST hold a pinned lease/refcount for the entire duration of native/async/SIMD access rather than caching raw `Data()` pointers across JS turns.
- level: V (`include/v8-array-buffer.h:39-44,189-198,206-210`)

### On-Heap Small `TypedArray` Optimization Exposed via `HasBuffer()` & `GetContents(storage)`
- driver: Small TypedArrays (`<= 64 B`, e.g., 3D vectors, UUIDs, small crypto hashes) dominate JS workloads; allocating a separate off-heap `BackingStore` + `JSArrayBuffer` per view multiplies malloc overhead and GC pressure.
- alternatives: Always allocate an off-heap `ArrayBuffer` for every `TypedArray` — worse: regresses small-array allocation throughput and memory density.
- tradeoff: Calling `ArrayBufferView::GetBuffer()` lazily allocates and promotes the buffer off-heap (requiring JS execution allowance), whereas zero-allocation embedder reads must pass a `>= 64 B` scratch `std::span` to `GetContents()`.
- significance: Critical trap for `CIO-005` (`vuro-napi`): a naive N-API addon assuming every `TypedArray` has a stable off-heap pointer triggers hidden heap allocations or copies; `ExternalBufferLease` must explicitly classify `OnHeapSmall` vs `OffHeapPinned` views!
- level: V (`include/v8-array-buffer.h:487-512`)

### Keyed Detachment (`[[ArrayBufferDetachKey]]`) & Immutability Blocking Detach
- driver: Host APIs (WebAssembly linear memory, WebGPU mapped buffers, N-API pinned buffers) wrap memory in an `ArrayBuffer` whose backing pages must NOT be detached by arbitrary user JS (`structuredClone`/`transfer`), while immutable buffers (ES proposal) forbid mutation and detachment alike.
- alternatives: Unconditional `Detach()` without keys — worse: lets untrusted JS detach Wasm memory or in-flight DMA/GPU buffers out from under native code, causing UAF or spec violations.
- tradeoff: Embedders must pass matching keys and check `Maybe<bool>` (`V8_WARN_UNUSED_RESULT`) because `Detach(key)` fails cleanly (`Nothing`) on key mismatch; deprecated keyless `Detach()` remains a footgun.
- significance: Directly shapes `PLT-008`/`PLT-009` `SandboxLease`: an active VURO native/io_uring/GPU lease acts as an unforgeable detach lock preventing host or guest detachment until the lease is released.
- level: V (`include/v8-array-buffer.h:160-176,425-448`)

### Custom Unsized `operator delete(void*)` on `BackingStore`
- driver: `v8::BackingStore` is a zero-field public facade base over the larger internal `v8::internal::BackingStore`; C++14 sized deallocation (`operator delete(void*, size_t)`) would pass `sizeof(v8::BackingStore)` instead of `sizeof(i::BackingStore)` to allocators like tcmalloc/PartitionAlloc, corrupting size-class freelists.
- alternatives: Virtual destructor on `BackingStore` — worse: injects an 8-byte vtable pointer into every internal `BackingStore` object and adds indirect-call overhead.
- tradeoff: Requires manual forwarding inside `~BackingStore()` and hiding constructors so callers cannot subclass or stack-allocate `BackingStore`.
- significance: Reinforces VURO's C-ABI / N-API boundary rule (`CIO-004`, `CIO-005`): never pass C++ polymorphic/opaque inheritance layouts across FFI; expose plain `#[repr(C)]` lease descriptors with explicit destructor function pointers.
- level: V (`include/v8-array-buffer.h:50-52,98-103,124-129`)

### Isolate-Free `NewResizableBackingStore` Without GC Retry
- driver: Embedders (workers, network/media threads) need to allocate resizable backing stores off the JS thread before attaching them to an `Isolate`.
- alternatives: Requiring an `Isolate*` to reserve virtual address space for resizable buffers — worse: forces main-thread synchronization before background I/O can stage data.
- tradeoff: Cannot trigger V8 GC on allocation failure and crashes with OOM rather than returning `nullptr`, creating an asymmetry with `NewBackingStore(..., kReturnNull)`.
- significance: Highlights why VURO (`PLT-004`, `PLT-009`) keeps all buffer/arena reservation fallible and quota-checked independently of VM thread state, avoiding both GC-coupling and fatal OOM crashes.
- level: V (`include/v8-array-buffer.h:381-395,410-422`)

## VURO Gap & Lean 4 Obligations

- **`GAP-CLOSE-NOW` (`PLT-009`, `CIO-005` — Zero-Copy `ExternalBufferLease` Guard)**: Enforce all V8 buffer boundary invariants at the N-API/Wasm boundary: (1) reject detached/OOB buffers before constructing a slice; (2) block write leases on `IsImmutable()` buffers (`include/v8-array-buffer.h:176,182`); (3) require atomic-only operations on `IsShared()` buffers (`:84,158`); (4) forbid raw pointer double-wrapping (`:402-403`) and enforce `EmptyDeleter` detach-before-free (`:118-120`); (5) handle on-heap `<=64 B` views (`HasBuffer() == false`, `:500-512`) without unexpected heap promotion; (6) prevent host/VURO re-entry inside custom allocators (`:258-259`).
- **`GAP-LEAN4-OBLIGATION` (`PLT-008` — `SandboxLease` Buffer Lifetime & Resize/Detach State Machine)**: Formalize executable finite-width transitions over buffer state `{kind: Unshared|Shared, immutable: Bool, resizable: Bool, detachable: Bool, detached: Bool, detach_key: Option Key, len: U32, max_len: U32, active_read_leases: U32, active_write_leases: U32, refcount: U32}` plus derived view `{offset: U32, view_len: U32, auto_length: Bool}` proving:
  1. `len <= max_len <= kMaxByteLength` always; `¬resizable → len == max_len` (`:74-78,223-232`).
  2. `kind == Shared → ¬detachable ∧ ¬detached ∧ ¬immutable` (`:161-176`) and resize is monotonic (`new_len >= len`, grow-only).
  3. `immutable → ¬detachable ∧ active_write_leases == 0` (`:161-164,182`).
  4. `Detach(k)` succeeds iff `detachable ∧ ¬detached ∧ key_matches(k) ∧ active_read_leases == 0 ∧ active_write_leases == 0`, transitioning to `detached = true, len = 0` and forcing every view's effective `(offset, len)` to `(0, 0)` (`:425-443`).
  5. `Resize(new_len)` requires `resizable ∧ ¬detached ∧ new_len <= max_len ∧ active_leases == 0` (or monotonic grow for `Shared`), and any fixed-length view with `offset + view_len > new_len` evaluates `IsOutOfBounds = true` (effective length `0`).
  6. `Deallocate`/`Deleter` fires iff `refcount == 0 ∧ active_read_leases == 0 ∧ active_write_leases == 0`, eliminating UAF across `Data()` and `EmptyDeleter` (`:56-57,118-120`).
- **`GAP-DELEGATE-HOST` (`CIO-005`, `MIG-004`)**: V8 Sandbox address-cage backing allocation (`:313-328`), GC retry loops in `NewBackingStore` (`:381-382`), and JS wrapper `kInternalFieldCount` slots (`:219-221,521-523`) remain host responsibilities.
