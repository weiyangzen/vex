# V8 `include/` (Embedding Boundary Headers) — Folder Synthesis Learn Note (`depth=why`)

## What

- **source_path**: `include/` (`include/v8-isolate.h`, `include/v8-array-buffer.h`, `include/v8-typed-array.h` paired with `src/api/api.cc`)
- **source_sha**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Purpose**: Synthesizes V8's public C++ API & Embedding Boundary layer across tenancy/execution control (`v8-isolate.h`), binary memory ownership (`v8-array-buffer.h`), and typed binary views (`v8-typed-array.h`), contrasting V8's GC+Sandbox C++ ABI against VURO's zero-GC N-API/Wasm hot-plug strategy (`DECIDE pluggability_strategy=napi_and_web_bridges`).
- **Entry Points**: Execution & resource tenancy (`IsolateGroup`, `Isolate`, `ResourceConstraints`, RAII execution/microtask scopes, cross-thread `TerminateExecution`/`RequestInterrupt`), off-heap binary ownership (`BackingStore`, `ArrayBuffer::Allocator`, `ArrayBufferBase`, `ArrayBuffer`, `SharedArrayBuffer`, `ArrayBufferView`, `DataView`), and 12 element-typed views (`TypedArray` and `Uint8Array`..`BigUint64Array`).
- **State & Data Model**: Three tightly coupled state machines cross every embedder-to-VM call:
  1. **Tenancy & Execution Machine** (`v8-isolate.h`): `IsolateGroup` refcount -> `Isolate` two-phase lifecycle -> thread-local `Enter`/`Exit` depth -> `DisallowJavascriptExecution` 3-flag stack -> `StackGuard` limit & `Terminating` bit -> `NearHeapLimit` -> `Dead`.
  2. **Buffer Ownership Machine** (`v8-array-buffer.h`): `shared_ptr<BackingStore>` (plus `shared_ptr<Allocator>`) coordinating `{Unshared|Shared, Detachable, Detached, Immutable, Resizable(len, max), OnHeapSmall|OffHeap}` with `[[ArrayBufferDetachKey]]` and `DeleterCallback`/`EmptyDeleter`.
  3. **Typed View Projection Machine** (`v8-typed-array.h`): Element stride `w ∈ {1,2,4,8}` projecting `(byte_offset, length)` onto an `ArrayBufferBase` subject to `kMaxLength = kMaxByteLength / w`, alignment, dynamic detach/RAB shrink (`OutOfBounds -> 0`), and shared-memory concurrency erasure.
- **Invariants**: Every header hides internal layouts behind opaque/deleted-ctor handles, enforces stack-only RAII scopes for boundary transitions, and relies on non-API runtime invariants (termination non-swallowing, sandbox pointer confinement, atomic relaxed shared copies, zero-length immediate disposal) that only surface when reading `src/api/api.cc` alongside `include/*.h`.
- **VURO Gap Classification**: `GAP-CLOSE-NOW` (`PLT-009`, `CIO-005`: non-fatal OOM quotas, cooperative `StackGuard` watchdog, `ExternalBufferLease` covering all 12 typed views + detach/resize/shared/immutable/on-heap rules); `GAP-LEAN4-OBLIGATION` (`PLT-008`: `SandboxLease` & `VuroCoreSem` executable transition models); `GAP-DELEGATE-HOST` (`CIO-005`, `MIG-004`: V8 C++ ABI, `IsolateGroup` 4 GiB cage, `CppHeap`, `Intl`, JS prototypes).

## How

- Enforce strict C++ ABI opacity across all three headers by deleting `Isolate` constructors/operators, privatizing `BackingStore`/`ArrayBuffer`/`TypedArray` constructors, and overriding unsized `BackingStore::operator delete(void*)` — evidence: `include/v8-isolate.h:1913-1922`, `include/v8-array-buffer.h:99-103,129,235,458,526,635`, `include/v8-typed-array.h:48,81`
- Compose stack-only RAII boundary guards (`Isolate::Scope`, `DisallowJavascriptExecutionScope`, `AllowJavascriptExecutionScope`, `SuppressMicrotaskExecutionScope`) with lock-free cross-thread preemption (`TerminateExecution`, `CancelTerminateExecution`, `RequestInterrupt`, `MemoryPressureNotification`) — evidence: `include/v8-isolate.h:385-468,878-881,1304-1340`
- Decouple binary storage lifetime from GC-managed JS wrappers via `std::shared_ptr<BackingStore>` and `CreateParams::array_buffer_allocator_shared`, preventing allocator UAF after `Isolate::Dispose()` — evidence: `include/v8-isolate.h:342-352`, `include/v8-array-buffer.h:41-48,189-198`
- Unify `ArrayBuffer` and `SharedArrayBuffer` under `ArrayBufferBase` across all 12 `TypedArray::New` factories while dynamically exposing `IsShared`, `IsImmutable`, `IsDetachable`, `WasDetached`, `IsResizableByUserJavaScript`, and `HasBuffer` — evidence: `include/v8-array-buffer.h:143-210,472-512`, `include/v8-typed-array.h:64-65,249-250,353-354`
- Bound all binary buffer and typed-array allocations to sandbox-safe compile-time caps (`kMaxSafeBufferSizeForSandbox` / `2^53 - 1`, `kMaxLength = kMaxByteLength / sizeof(ElemT)`) while leaving `byte_offset + length * w <= ByteLength` and `IsDetachedOrOutOfBounds()` to runtime checks in `api.cc` — evidence: `include/v8-array-buffer.h:223-232`, `include/v8-typed-array.h:27-32,60-62,297-299`, `src/api/api.cc:9483,9520-9544`

## Why

### Rejecting V8's `include/v8-*.h` C++ ABI in Favor of N-API v8 + Wasm/WGSL Bridges
- driver: V8's public headers couple embedders to V8's internal GC roots, `HandleScope` stack discipline, pointer-compression/sandbox cages (`V8_ENABLE_SANDBOX`), and per-minor-version C++ ABI churn.
- alternatives: Embedding or binary-linking VURO directly against `include/v8-*.h` — worse: breaks across every Node/Electron/Chrome V8 upgrade, inherits V8's 4 GiB cage and sandbox allocator restrictions, and cannot run in Bun/Deno/browsers without engine-specific forks.
- tradeoff: Targeting stable N-API v8 (`CIO-005`) and Wasm+WGSL (`MIG-004`) hides V8 internals behind C-ABI opaque calls, requiring VURO to re-enforce critical non-API invariants (`ExternalBufferLease`, detach/resize/shared guards, termination propagation) defensively on VURO's side of the bridge.
- significance: Mechanically validates `DECIDE pluggability_strategy=napi_and_web_bridges` and `DECIDE wave3_roi_scope=v8_1to1_gap_plus_lean4_mbt_plus_hotplug`: VURO extracts 100% of V8's battle-tested safety state machines with `< 5k LOC` per bridge and zero C++ ABI lock-in.
- level: V (`include/v8-isolate.h:203-224,304-379`, `include/v8-array-buffer.h:223-232,308-335`, `src/api/api.cc:9378-9385`)

### Separating Public Header Contracts From Hidden Non-API Runtime Invariants
- driver: Header signatures alone look deceptively simple (`GetBackingStore()`, `Detach(key)`, `Data()`, `Cast()`, `NewExternalOneByte`), hiding fatal invariants implemented only in `src/api/api.cc` (non-null detached `BackingStore`, immediate zero-length external string disposal, termination non-swallowing, relaxed-atomic shared copy, release-mode `Cast` elision).
- alternatives: Designing VURO's runtime/FFI solely from high-level JS/N-API specs without auditing V8's real boundary code — worse: misses edge transitions (zero-length external finalize, RAB shrink OOB, nested termination swallowing, TSan UB on `SharedArrayBuffer` memcpy) that cause production crashes and fuzzing failures.
- tradeoff: Requires upfront 1:1 source auditing (`M-004`) and formalizing each discovered state machine in Lean 4 (`PLT-008`) before implementing `PLT-009` and `CIO-005`.
- significance: Supplies the exact transition tables and adversarial test vectors that `PLT-010`'s Lean 4-guided lock-step fuzzer needs to achieve 100% reachable state-machine transition coverage.
- level: V (`include/v8-array-buffer.h:195-196,498-512`, `include/v8-typed-array.h:40-45`, `src/api/api.cc:3028-3066,4418-4424,7795-7800,9483-9544`)

## VURO Gap & Lean 4 Obligations

- **`GAP-CLOSE-NOW` (`PLT-009`, `CIO-005` — Unified Embedding Boundary Hardening)**: Close four concrete runtime gaps across `platform/hardening/` and `targets/cpu_io/napi_plug/`: (1) non-fatal per-sandbox OOM byte quotas with `NearHeapLimit`-style high-water hook; (2) atomic `StackGuard` loop watchdog with cross-thread `Terminate`/`Cancel`/`Interrupt` and non-swallowable nested propagation; (3) `ExternalBufferLease` enforcing detach/key/resize/immutable/shared/on-heap/zero-length/sandbox-fallback invariants across all 12 `TypedArray` widths; (4) RAII `DisallowReentryScope` preventing host/guest re-entrancy corruption.
- **`GAP-LEAN4-OBLIGATION` (`PLT-008` — `SandboxLease` & `VuroCoreSem` Cross-Header State Machines)**: Export `coverage_obligations.json` covering 100% reachable cells of: (1) Isolate/Sandbox lifecycle + `DisallowReentry` + `CallDepth` + non-swallowable `Terminating` unwind; (2) `BackingStore`/`ArrayBuffer`/`SharedArrayBuffer` detach + RAB/GSAB resize + `Immutable` + `EmptyDeleter`/refcount + zero-length immediate disposal; (3) 12-width `TypedArray` finite-width stride/alignment/overflow/OOB arithmetic + `ToUint8Clamp` & IEEE-754 `f16`/`f32`/`f64` edge conversions.
- **`GAP-DELEGATE-HOST` (`CIO-005`, `MIG-004`)**: `IsolateGroup` 4 GiB pointer-compression cage, `CppHeap`, `UseCounterFeature`, `JitCodeEventHandler`/ETW, `SnapshotCreator`, `Intl` locale caches, `ShadowRealm`, and `%TypedArray%.prototype` JS surface stay in host V8/browser engines.
