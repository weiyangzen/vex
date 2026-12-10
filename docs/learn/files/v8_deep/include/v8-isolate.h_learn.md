# V8 `include/v8-isolate.h` — 1:1 Deep Learn Note (`depth=why`)

## What

- **source_path**: `include/v8-isolate.h` (`https://github.com/v8/v8`, 1961 LOC, sha256 `e1548aef5a0bab41894201feb2b864bcfda0cefcc2ad7278c4403534461cf33a`)
- **source_sha**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Purpose**: Public C++ embedding boundary for VM tenancy, memory/stack resource budgets, sandbox/cage grouping, thread entry, re-entrancy guards, asynchronous termination/interrupts, microtask scheduling, and OOM/fatal failure escalation.
- **Entry Points**: `ResourceConstraints` (`:61-166`), `IsolateGroup` (`:226-289`), `Isolate::CreateParams` (`:304-379`), RAII scopes (`Scope`, `DisallowJavascriptExecutionScope`, `AllowJavascriptExecutionScope`, `SuppressMicrotaskExecutionScope`, `:385-468`), two-phase lifecycle (`Allocate`/`Initialize`/`New`/`Deinitialize`/`Free`/`Dispose`, `:733-756,937-952`), thread binding (`Enter`/`Exit`/`GetCurrent`/`TryGetCurrent`, `:764-777,922-931`), cross-thread watchdogs (`TerminateExecution`, `CancelTerminateExecution`, `RequestInterrupt`, `MemoryPressureNotification`, `:881,1304-1340`), exception/OOM hooks (`ThrowException`, `HasPendingException`, `AddNearHeapLimitCallback`, `SetOOMErrorHandler`, `SetStackLimit`, `IsDead`, `:1176-1184,1650,1698-1725,1790`).
- **State & Data Model**: `Isolate` is a non-constructible opaque handle (`ctor`/`dtor`/`new`/`delete` all deleted, `:1913-1922`) partitioned into ref-counted `IsolateGroup`s (each owning a sandbox and 4 GiB pointer-compression cage, `:203-224,288`). Execution state tracks a re-entrant thread-entry stack, active context/microtask queue, exception slot, `StackGuard` limit/termination flag, LIFO `NearHeapLimitCallback` stack, and `kNumIsolateDataSlots` embedder slots (`:973-985,1934-1947`).
- **Invariants**:
  1. Single-threaded entry at a time per `Isolate` (synchronized via `Locker`/`Unlocker`, `:295-297`); `Exit()` requires `this == GetCurrent()` (`:929`); `Dispose()`/`Deinitialize()` requires `!IsInUse()` (`:934-942,1839`).
  2. Heap limits in `ResourceConstraints` are immutable post-init (`:54-55`); stack limits must be set per thread while holding `Locker` (`:57-59,1646-1648`).
  3. While an exception is scheduled (`ThrowException`), invoking any JS operation is illegal (`:1171-1175`).
  4. `TerminateExecution`/`CancelTerminateExecution`/`RequestInterrupt`/`MemoryPressureNotification` are lock-free/cross-thread safe, but `InterruptCallback` MUST NOT re-enter the interrupted `Isolate` (`:878-880,1301-1302,1327-1328,1337-1338`).
  5. Shared JS objects cannot cross `IsolateGroup` boundaries (`:222-223`), and `SetInSandboxAllocator` must run before the first `Isolate` in a group (`:273-276`).
- **VURO Gap Classification**: `GAP-CLOSE-NOW` (`PLT-009`: per-sandbox OOM quota, cooperative `StackGuard` termination/interrupts, re-entrancy guards); `GAP-LEAN4-OBLIGATION` (`PLT-008`: `SandboxLease` & `VuroCoreSem` lifecycle/termination/re-entrancy state machines); `GAP-DELEGATE-HOST` (`CIO-005`/`MIG-004`: `IsolateGroup` 4 GiB cage, `CppHeap`, `UseCounterFeature`, `JitCodeEventHandler`, `Intl`/ETW/ShadowRealm).

## How

- Configure young/old heap budgets, code-range size, and per-thread stack bounds before VM init via `ResourceConstraints`, escalating heap exhaustion through GC retries and `NearHeapLimitCallback` before `FatalProcessOutOfMemory` — evidence: `include/v8-isolate.h:53-166`
- Partition isolates into reference-counted `IsolateGroup`s that own a sandbox virtual address space and 4 GiB pointer-compression cage, exposing `SandboxContains` and pre-init `SetInSandboxAllocator` — evidence: `include/v8-isolate.h:203-289`
- Share `ArrayBuffer::Allocator` lifetime across an `Isolate` and every detached/escaped `BackingStore` via `CreateParams::array_buffer_allocator_shared`, while taking ownership of optional `CppHeap` and trusted `snapshot_blob` — evidence: `include/v8-isolate.h:304-379`
- Enforce deterministic boundary transitions via non-copyable `V8_NODISCARD` RAII scopes (`Isolate::Scope`, `DisallowJavascriptExecutionScope` with `CRASH`/`THROW`/`DUMP` policies, `AllowJavascriptExecutionScope` saving three independent flags, and stack-allocated `SuppressMicrotaskExecutionScope`) — evidence: `include/v8-isolate.h:385-468`
- Split isolate construction and teardown into two-phase `Allocate`/`Initialize` and `Deinitialize`/`Free` APIs while deleting constructors, destructors, and `operator new`/`delete` so embedders can attach `SetData` before heap bootstrap — evidence: `include/v8-isolate.h:719-756,933-952,1913-1922`
- Support cross-thread preemption without acquiring `Locker` via `TerminateExecution`, `IsExecutionTerminating`, `CancelTerminateExecution`, `RequestInterrupt` (non-reentrant callback), and `MemoryPressureNotification` — evidence: `include/v8-isolate.h:875-881,1297-1340`
- Distinguish per-reentry `AddBeforeCallEnteredCallback` from outermost-exit-only `AddCallCompletedCallback` and re-entry-suppressed `AddMicrotasksCompletedCallback` to prevent recursive host hook storms — evidence: `include/v8-isolate.h:1378-1403,1463-1484`
- Manage recoverable near-OOM headroom with a LIFO `NearHeapLimitCallback` stack (`Add`/`Remove` restoring explicit limit) plus `RetryCustomAllocate` GC-retry loops, marking fatally failed isolates unusable via `IsDead()` — evidence: `include/v8-isolate.h:883-887,1698-1735,1786-1790`
- Export signal-safe, zero-allocation stack/code introspection (`CopyCodePages` with `kMinCodePagesBufferSize = 32`, `GetStackSample` requiring paused thread) and inline embedder TLS slots (`SetData`/`GetData`) — evidence: `include/v8-isolate.h:969-985,1100-1104,1680-1695,1934-1947`
- Track spec/optimization invalidation via monotonic `UseCounterFeature` IDs including `kInvalidatedArrayBufferDetachingProtector = 90`, `kResizableArrayBuffer = 145`, `kGrowableSharedArrayBuffer = 146`, and `kInvalidatedArrayBufferMutableProtector = 184` — evidence: `include/v8-isolate.h:487-689`

## Why

### Opaque Two-Phase Isolate Lifecycle (`Allocate`/`Initialize` + `Deinitialize`/`Free`)
- driver: Embedders (Blink, Node) must attach per-isolate metadata (`SetData`), bind an `IsolateGroup`, or initialize a `SnapshotCreator` before heap/snapshot deserialization begins, while preserving ABI opacity across V8 versions.
- alternatives: Public C++ constructor/destructor exposing `Isolate` fields — worse: breaks binary compatibility on every internal layout change and forbids embedder slot setup prior to bootstrap callbacks.
- tradeoff: Embedders face a multi-state lifecycle (`Allocated` -> `Initialized` -> `Entered` -> `Deinitialized` -> `Freed`) where calling most APIs before `Initialize` or disposing while `IsInUse()` is illegal.
- significance: Mirrors VURO's `SandboxLease` lifecycle (`PLT-008`/`PLT-009`), proving that initialization, active-entry refcounting, and teardown must be modeled as explicit checked state transitions rather than ad-hoc booleans.
- level: V (`include/v8-isolate.h:719-756,933-952,1913-1922`)

### Lock-Free Cross-Thread Termination & Interrupts Over Cooperative Polling Alone
- driver: Untrusted or runaway guest scripts/loops in multi-tenant hosts (browsers, edge workers) must be halted by watchdog threads without waiting for the stuck thread to release `Locker`.
- alternatives: Requiring `Locker` acquisition before signaling termination or relying on OS thread killing (`pthread_cancel`) — worse: `Locker` deadlocks against an infinite loop, and killing threads corrupts shared allocator/heap locks.
- tradeoff: Termination installs an uncatchable exception that must propagate through every nested JS/C++ frame until explicitly cleared by `CancelTerminateExecution`, and `InterruptCallback` cannot re-enter the isolate.
- significance: Directly mandates `PLT-009`'s atomic `StackGuard` loop watchdog and `PLT-008`'s termination-propagation obligations so VURO sandboxes halt infinite loops deterministically without corrupting host state.
- level: V (`include/v8-isolate.h:1297-1340`)

### Three-Tier `DisallowJavascriptExecutionScope` & Asymmetric Entry/Completion Hooks
- driver: Re-entrant JS invocation during GC, DOM mutation, or buffer detachment violates host structural invariants, while nested API calls would trigger O(depth) redundant microtask/cleanup flushes if completion callbacks fired at every level.
- alternatives: Single boolean "in-JS" flag or firing completion hooks on every nested exit — worse: cannot differentiate fatal invariant violations (`CRASH`) from recoverable script errors (`THROW`) and breaks nested re-entrancy cleanup ordering.
- tradeoff: Requires stack-scoped state restoration across 3 independent disallow flags (`assert`/`throws`/`dump`) plus explicit call-depth tracking in `ThreadLocalTop`.
- significance: Guides VURO's N-API bridge (`CIO-005`) and `VuroCoreSem` (`PLT-008`): host-to-VURO and VURO-to-host re-entrancy must enforce explicit capability scopes and outermost-exit flush semantics.
- level: V (`include/v8-isolate.h:404-468,1378-1403`)

### Fatal-by-Default OOM With Soft `NearHeapLimitCallback` Escape Hatch
- driver: In a tracing GC with arbitrary JIT/heap allocation sites, propagating fallible OOM errors through every bytecode/stub would add pervasive branches and risk half-initialized heap corruption.
- alternatives: Fallible `Result<T, Oom>` at every allocation site (as in Rust/VURO arenas) — worse for a dynamic JIT VM with thousands of allocation sites, though far safer for multi-tenant process density.
- tradeoff: Unless `NearHeapLimitCallback` raises the limit or terminates the script in time, a single isolate OOM kills the entire host process (`FatalProcessOutOfMemory`), leaving `IsDead() == true`.
- significance: Exposes a premier VURO advantage and `GAP-CLOSE-NOW` (`PLT-009`): because VURO uses explicit `Arena`/`Pool<T>` allocations without a tracing GC, per-sandbox byte quotas can return deterministic non-fatal `OomQuotaExceeded` errors without crashing sibling sandboxes in `W2` (1,000-instance density).
- level: V (`include/v8-isolate.h:75-79,115-119,1711-1735,1786-1790`)

### `IsolateGroup` Cage Isolation & `array_buffer_allocator_shared`
- driver: 32-bit pointer compression caps a single cage at 4 GiB, and `BackingStore` objects can outlive the `Isolate` that allocated them (e.g., transferred to worker threads or host I/O queues).
- alternatives: Single global 4 GiB cage and raw `ArrayBuffer::Allocator*` pointers — worse: caps process-wide JS heap at 4 GiB and causes use-after-free when a surviving `BackingStore` calls `allocator->Free()` after `Isolate::Dispose()`.
- tradeoff: Forbids sharing JS objects across `IsolateGroup`s and adds atomic refcount traffic on `shared_ptr<Allocator>` / `IsolateGroup`.
- significance: Directly informs `PLT-009`/`CIO-005` `ExternalBufferLease`: any VURO buffer exported to or borrowed from a host must pin its owning allocator/arena epoch until all external leases drop.
- level: V (`include/v8-isolate.h:203-224,342-352`)

## VURO Gap & Lean 4 Obligations

- **`GAP-CLOSE-NOW` (`PLT-009` — Per-Sandbox Non-Fatal OOM Quota)**: Implement hard byte-accounting quotas on VURO `Arena`/`Pool<T>` with a soft high-water callback (analogous to `NearHeapLimitCallback` at `include/v8-isolate.h:1715`) that fails closed with a catchable `OomQuotaExceeded` trap instead of process-fatal `FatalProcessOutOfMemory` (`:79,119`), marking breached sandboxes `Dead` (`:1790`) while keeping sibling sandboxes intact.
- **`GAP-CLOSE-NOW` (`PLT-009` — Cooperative `StackGuard` Loop Watchdog & Cross-Thread Interrupts)**: Mirror `TerminateExecution`/`CancelTerminateExecution`/`RequestInterrupt`/`SetStackLimit` (`include/v8-isolate.h:1304-1340,1650`) with an atomic single-word `StackGuard` check at loop backedges and function prologues, strictly prohibiting interrupt callbacks from re-entering the active sandbox.
- **`GAP-CLOSE-NOW` (`PLT-009`, `CIO-005` — Re-Entrancy Capability Guard)**: Provide RAII `DisallowReentryScope` (`Crash` / `ReturnErr`) and `CallDepth` tracking mirroring `DisallowJavascriptExecutionScope` (`:404-421`) and `AddCallCompletedCallback` (`:1393-1398`) so N-API callbacks cannot mutate borrowed VURO pools re-entrantly or flush finalizers mid-call.
- **`GAP-LEAN4-OBLIGATION` (`PLT-008` — `SandboxLease` Isolate Lifecycle & Termination State Machine)**: Formalize executable finite-width transitions over `{Allocated, Initialized, Active(enter_depth, call_depth, disallow_mask), Terminating(enter_depth, call_depth), Dead, Deinitialized, Freed}` proving: (1) `Deinitialize`/`Dispose` requires `enter_depth == 0` (`:934-942`); (2) `Exit` requires `enter_depth > 0` (`:929`); (3) `Terminating` blocks new guest calls until `CancelTerminate` or `call_depth == 0` unwind (`:1320-1330`); (4) `Dead` is absorbing until teardown (`:1787-1790`); (5) nested `Disallow`/`Allow` scopes restore exact prior bitmasks (`:404-442`).
- **`GAP-DELEGATE-HOST` (`CIO-005`, `MIG-004`)**: `IsolateGroup` 4 GiB pointer-compression cage (`:203-224`), `CppHeap` Oilpan integration (`:378,1284`), `UseCounterFeature` Chrome telemetry (`:487-689`), `JitCodeEventHandler`/`ETW` (`:865-873,1638`), `Intl`/timezone caches (`:1873-1906`), and `ShadowRealm` (`:837`) are delegated to the host runtime or deleted by VURO's zero-GC AOT design.
