# V8 `src/api/api.cc` — 1:1 Deep Learn Note (`depth=why`)

## What

- **source_path**: `src/api/api.cc` (`https://github.com/v8/v8`, 12728 LOC, sha256 `ca15c8ef48f3ffeed40e8b612a8d458f21a45e38bb7840162ed0e40dca796426`)
- **source_sha**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Purpose**: Implementation of the V8 C++-to-VM embedding boundary: handle scopes, `TryCatch` exception/termination propagation, `ArrayBuffer`/`BackingStore`/`TypedArray`/`SharedArrayBuffer` detachment and memory safety, `ExternalOneByteStringResource` lifecycle, fatal/OOM escalation, and `Isolate` entry/re-entrancy/interrupt transitions.
- **Entry Points**: Fatal/OOM handlers (`i::V8::FatalProcessOutOfMemory`, `Utils::ReportApiFailure`, `Utils::ReportOOMFailure`, `:250-331`), `ArrayBufferAllocator` (`:342-385,9137-9154`), `HandleScope`/`EscapableHandleScopeBase`/`SealHandleScope` (`:765-863`), `Script::Run` & `Function::Call` (`:1997-2035,5728-5752`), `TryCatch` (`:3000-3180`), `BackingStore` & `ArrayBufferBase::GetBackingStore` & `CopyArrayBufferBytesImpl` (`:4344-4476`), `ExternalOneByteStringResource` & `String::NewExternalOneByte`/`MakeExternal` (`:515-546,6131-6192,7760-7868`), `ArrayBuffer::Detach`/`New`/`NewBackingStore`/`NewResizableBackingStore` & `ArrayBufferView`/`TypedArray`/`SharedArrayBuffer` (`:9158-9703`), `Isolate` exception/termination/lifecycle/re-entrancy scopes (`:10016-10468,10881-11100`).
- **State & Data Model**: Boundary transitions compose nested stack-only scopes (`EnterV8Scope`, `EnterV8NoScriptScope`, `EnterV8NoScriptNoExceptionScope`, `EnterV8BasicScope`, `PrepareForExecutionScope`, `HandleScope`, `TryCatch`, `DisallowJavascriptExecutionScope`, `SuppressMicrotaskExecutionScope`) linked into `Isolate`'s `ThreadLocalTop` (`try_catch_handler_`, `call_depth`, `rethrowing_message_`, `handle_scope_data`, `stack_guard`). Both `HandleScope` (`:803-806`) and `TryCatch` (`:3068-3071`) forbid heap allocation by aborting in `operator new`/`delete`.
- **Invariants**:
  1. `TryCatch` MUST propagate (never swallow or `Reset()`) a termination exception whenever `next_ != nullptr || !CallDepthIsZero() || should_check_side_effects()` (`:3028-3066,3125-3134`).
  2. `ArrayBuffer::Detach(key)` requires `AllowJavascriptExecution::IsAllowed` and `obj->is_detachable()` (`:9206-9208`); detached/OOB views return `0` from `ByteOffset`/`ByteLength`/`Length` and `{}` from `GetContents` (`:9483,9520-9544`).
  3. Under `V8_ENABLE_SANDBOX`, `ArrayBuffer::NewBackingStore(void*, ...)` rejects raw pointers outside `Sandbox::current()` (`:9378-9385`), and `ExtensionResource` copies external strings into `ExternalStringsCage` when fuzzing memory corruption (`:515-528`).
  4. Shared buffer copies (`CopyArrayBufferBytes`, `ArrayBufferView::CopyContents`) hold `DisallowGarbageCollection` and use `base::Relaxed_Memmove`/`Relaxed_Memcpy` whenever either operand is shared (`:4418-4424,9179-9194,9455-9474`).
  5. `String::NewExternalOneByte` IMMEDIATELY calls `Unaccount` + `Dispose` on a zero-length resource (`:7795-7800`); `EscapableHandleScopeBase::EscapeSlot` asserts single-escape against `the_hole_value()` (`:836-845`).
  6. `Isolate::Dispose`/`Deinitialize` reject entered isolates (`!IsInUse()`, `:10318-10332`); `FatalProcessOutOfMemory` unconditionally terminates the process even if the embedder's OOM/fatal handler returns (`:288-291`).
- **VURO Gap Classification**: `GAP-CLOSE-NOW` (`PLT-009`, `CIO-005`: non-swallowable termination propagation across nested host/guest calls, detached/OOB view zeroing, relaxed-atomic shared copy vs unshared memcpy, zero-length external string disposal safety, sandbox pointer confinement); `GAP-LEAN4-OBLIGATION` (`PLT-008`: `TryCatch`/termination stack unwinding, `HandleScope`/lease LIFO discipline, `ArrayBuffer::Detach` + RAB/GSAB OOB state machine); `GAP-DELEGATE-HOST` (`CIO-005`: V8 handle-zapping, ETW JIT logging, snapshot deserialization, `RuntimeCallStats`).

## How

- Enforce `Locker` discipline centrally in `HandleScope::DoInitializeAsserts`, verify LIFO level matching and zap/MSan-poison closed slots in `DoCloseScopeAsserts`, enforce single-escape via `the_hole_value()` in `EscapableHandleScopeBase`, and trap handle allocation via `SealHandleScope` setting `limit = next` — evidence: `src/api/api.cc:765-863`
- Maintain an intrusive stack of `TryCatch` frames packed into 5 bitfields (`IsVerbose`, `CanContinue`, `CaptureMessage`, `Rethrow`, `IsInternal`), encoding empty slots as `the_hole_value()` and masking `termination_exception()` as `null` in `Exception()` — evidence: `src/api/api.cc:3000-3020,3068-3094,3136-3180`
- Force `TryCatch::~TryCatch()` and `TryCatch::Reset()` to propagate termination exceptions whenever an outer `TryCatch` exists (`next_ != nullptr`), nested API execution is active (`!CallDepthIsZero()`), or `should_check_side_effects()` holds, restoring `pending_message` via `rethrowing_message_ = true` — evidence: `src/api/api.cc:3028-3066,3125-3134`
- Route `Isolate::TerminateExecution` and `CancelTerminateExecution` through `stack_guard()` plus isolate termination state, pair `SetStackLimit` with `SetStackSize(GetStackStart() - stack_limit)`, and forward `RequestInterrupt` without requiring `Locker` — evidence: `src/api/api.cc:10115-10134,10940-10945`
- Escalate unrecoverable OOM through `FatalProcessOutOfMemory` (recording heap stats + crash keys, invoking isolate OOM handler -> fatal handler -> global `g_oom_error_callback` -> `SignalFatalError()`, then unconditional `FATAL`) while making `ThrowException({})` gracefully throw `undefined` — evidence: `src/api/api.cc:250-331,10020-10042`
- Guard `ArrayBuffer::Detach(key)` with `AllowJavascriptExecution::IsAllowed` and `is_detachable()`, branching between context-free `.Check()` and `EnterV8NoScriptScope<>` returning `Maybe<bool>` on `[[ArrayBufferDetachKey]]` mismatch — evidence: `src/api/api.cc:9203-9240`
- Synthesize `EmptyBackingStore(self->is_shared())` in `ArrayBufferBase::GetBackingStore()` when detached/empty, reject cross-kind `ArrayBuffer::New`/`SharedArrayBuffer::New` stores, propagate `is_immutable()`, and require `Sandbox::current()->Contains(data)` in `ArrayBuffer::NewBackingStore(void*, ...)` under `V8_ENABLE_SANDBOX` — evidence: `src/api/api.cc:4344-4393,9301-9392,9644-9703`
- Implement `ArrayBuffer::NewResizableBackingStore` via `GetResizableBackingStorePageConfiguration` + `TryAllocateAndPartiallyCommitMemory(nullptr, ...)` with hard OOM crash on failure and no GC retry — evidence: `src/api/api.cc:9395-9424`
- Prevent stale/racy buffer reads by holding `DisallowGarbageCollection`, returning `0`/`{}` on `IsDetachedOrOutOfBounds()` across `ByteOffset`, `ByteLength`, `TypedArray::Length`, and `GetContents`, copying on-heap `TypedArray` bytes into caller `storage`, and dispatching shared copies to `base::Relaxed_Memmove`/`Relaxed_Memcpy` — evidence: `src/api/api.cc:4403-4426,9175-9194,9426-9544`
- Dispose zero-length `ExternalOneByteStringResource` immediately in `String::NewExternalOneByte`, unwrap `ThinString` indirection before `MakeExternal`/`GetExternalOneByteStringResourceSlow`, validate cached `data()` invariants, and cage extension strings under sandbox memory-corruption fuzzing — evidence: `src/api/api.cc:515-546,6131-6192,7760-7868`
- Gate VM re-entry with typed API scopes (`EnterV8Scope<InternalEscapableScope>` in `Script::Run`/`Function::Call`, `EnterV8NoScriptNoExceptionScope` in allocations), LIFO `Disallow`/`AllowJavascriptExecutionScope` 3-flag scopes, `SuppressMicrotaskExecutionScope` incrementing `CallDepth` + suppression count, and `!IsInUse()` checks in `Isolate::Dispose`/`Deinitialize` — evidence: `src/api/api.cc:1997-2035,5728-5752,10212-10358,10404-10468`

## Why

### Non-Swallowable Termination Propagation Across Nested `TryCatch` and `CallDepth`
- driver: An inner C++ API callback (e.g., DOM getter, N-API addon, or debug side-effect check) installing a local `v8::TryCatch` and calling `Reset()` or exiting normally would otherwise swallow an asynchronous `TerminateExecution()` watchdog signal, letting an infinite loop keep running!
- alternatives: Allowing any `TryCatch` to clear termination on destruction or `Reset()` — worse: breaks browser tab/worker kill guarantees and violates `Debug::StopSideEffectCheckMode()` across sequential top-level API calls.
- tradeoff: Embedders catching termination at an inner frame MUST let it unwind to the outermost boundary (or explicitly call `CancelTerminateExecution()`), and `TryCatch::Exception()` intentionally hides the internal `termination_exception()` sentinel behind `null`.
- significance: Exposes a subtle non-API bug class that `PLT-008` (`VuroCoreSem`) and `PLT-009` MUST formalize: a VURO trap/watchdog cancellation inside a nested VURO -> host -> VURO call stack must NEVER be swallowed by an inner `catch`/N-API error boundary while `call_depth > 0`.
- level: V (`src/api/api.cc:3028-3066,3077-3094,3125-3134`)

### Centralizing `Locker` Enforcement in `HandleScope` & Stack-Only Scope Discipline
- driver: Checking thread-lock ownership on every one of V8's hundreds of C++ API functions would bloat instruction cache and hurt boundary call latency.
- alternatives: Per-API-call `Locker` check or heap-allocated `HandleScope`/`TryCatch` frames — worse: slows every API entry and breaks LIFO unwinding of `HandleScopeData` bump pointers and intrusive `try_catch_handler_` linked lists.
- tradeoff: Aborting on `operator new`/`delete` forbids storing `HandleScope` or `TryCatch` in async state machines/coroutines across suspension points, and `DoInitializeAsserts` only runs under `V8_ENABLE_CHECKS`.
- significance: Directly shapes `CIO-005` (`vuro-napi`) and `CIO-001` (async `io_uring` runtime): VURO async I/O completions MUST NEVER hold stack-pinned host handle scopes across `.await`/SQE submission; all cross-suspension buffers must promote to refcounted `ExternalBufferLease` handles.
- level: V (`src/api/api.cc:765-806,834-863,3007-3020,3068-3071`)

### Atomic Relaxed Copies for `SharedArrayBuffer` vs `memcpy`/`memmove` for `ArrayBuffer`
- driver: Under the C++ memory model, calling `std::memcpy`/`std::memmove` while another thread concurrently writes to a `SharedArrayBuffer` is a formal data race (Undefined Behavior), allowing compilers to tear loads or miscompile bounds checks.
- alternatives: Using `std::memmove` everywhere or taking a global mutex around shared copies — worse: `std::memmove` triggers TSan failures and compiler UB on shared buffers; a mutex serializes all parallel workers.
- tradeoff: `base::Relaxed_Memmove`/`Relaxed_Memcpy` adds atomic-load/store constraints (lower vectorization freedom than unshared `memmove`) and still requires `DisallowGarbageCollection` so pointers stay pinned during the copy.
- significance: Directly feeds `PLT-010` (TSan hardening suite) and `CIO-005` (`vuro-napi`): VURO's `ExternalBufferLease` MUST branch shared-buffer copies onto atomic byte loads/stores rather than `ptr::copy_nonoverlapping` so TSan/Miri stay 100% clean on `SharedArrayBuffer` workloads!
- level: V (`src/api/api.cc:4403-4426,9175-9194,9451-9477`)

### Immediate Disposal of Zero-Length `ExternalOneByteStringResource` & `ThinString` Unwrapping
- driver: V8 canonicalizes empty strings to a single read-only `empty_string()` singleton to avoid allocating dead zero-byte `ExternalString` objects on the heap; meanwhile internalized strings are replaced in-place by `ThinString` forwarding wrappers.
- alternatives: Keeping a heap-allocated zero-length `ExternalString` wrapping the caller's resource — worse: breaks empty-string identity fast paths and leaks embedder allocations for empty buffers.
- tradeoff: Callers passing a zero-length `ExternalOneByteStringResource` suffer immediate synchronous `Unaccount` + `Dispose()` BEFORE `NewExternalOneByte` even returns — a deadly UAF trap if the caller dereferences `resource` afterward!
- significance: Warns `CIO-005` (`vuro-napi` zero-copy string bridge) and `PLT-008`: zero-length external string/buffer handoffs MUST be an explicit edge transition in the lease state machine (immediate finalize on `len == 0` -> canonical empty slice, never touching `data == null`).
- level: V (`src/api/api.cc:6149-6192,7784-7862`)

### Sandbox Pointer Confinement in `ArrayBuffer::NewBackingStore` & `ExtensionResource`
- driver: Under V8's in-process Sandbox threat model, an attacker with arbitrary in-sandbox write could corrupt a `JSArrayBuffer`'s length or `ExternalString`'s length to read/write host memory outside the sandbox cage.
- alternatives: Allowing arbitrary malloc/stack pointers as `ArrayBuffer` backing stores inside a sandboxed isolate — worse: turns any length corruption into arbitrary host memory corruption (sandbox escape).
- tradeoff: Embedders wrapping existing native buffers in a sandboxed V8 isolate MUST allocate them via the isolate group's sandbox allocator (forcing a copy if data originated outside the cage).
- significance: Explains why `CIO-005` (`vuro-napi`) must respect host-owned allocation policies when Node v22 runs with pointer compression/sandbox enabled (e.g., allocating output buffers via `napi_create_arraybuffer` or guarded `napi_create_external_arraybuffer` with fallback copy when sandbox rejects external pointers).
- level: V (`src/api/api.cc:339-385,515-528,9374-9392`)

## VURO Gap & Lean 4 Obligations

- **`GAP-CLOSE-NOW` (`PLT-009`, `CIO-005` — Non-Swallowable Trap/Termination Stack)**: Implement `CallDepth` + nested error-scope propagation matching `MustPropagateTerminationException` (`src/api/api.cc:3028-3066,3125-3134`) so `WatchdogTerminated` and `OomQuotaExceeded` traps unwind through all nested host/VURO frames without inner `catch`/N-API handlers dropping termination state.
- **`GAP-CLOSE-NOW` (`PLT-009`, `CIO-005` — TSan-Clean Shared Buffer Copy & Detach/OOB Guard)**: Enforce `IsDetachedOrOutOfBounds()` returning `0`/empty span (`:9483,9520-9544`), dispatch `SharedArrayBuffer` copies to atomic relaxed byte ops (`:4418-4421,9469-9471`), handle `len == 0` external resources with immediate finalization (`:7795-7800`), and support sandbox-aware fallback when external pointers are rejected (`:9378-9385`).
- **`GAP-LEAN4-OBLIGATION` (`PLT-008` — `VuroCoreSem` Exception/Termination Stack & `SandboxLease` Boundary Protocol)**: Formalize executable transitions for:
  1. Nested `TryCatch` stack `List TryFrame` + `call_depth: Nat` + `side_effect_check: Bool` + `terminating: Bool` proving that `PopTryFrame`/`ResetTryFrame` NEVER clears `terminating` while `outer_frames ≠ [] ∨ call_depth > 0 ∨ side_effect_check` (`:3036-3066,3125-3134`).
  2. `HandleScope`/`EscapableScope`/`SealScope` LIFO invariants: `EscapeSlot` succeeds at most once (`slot == Hole -> slot := Val`, second escape forbidden, `:836-845`); `SealScope` rejects all allocations until closed (`:848-863`).
  3. `ExternalResource(len == 0)` transition: `CreateExternal(r, 0)` transitions `r` directly to `Disposed` and yields canonical `Empty` with zero live references (`:7795-7800`).
  4. `ArrayBuffer::Detach(key)` precondition: requires `js_exec_allowed ∧ is_detachable ∧ ¬was_detached ∧ ¬is_immutable ∧ ¬is_shared` (`:9162-9173,9206-9230`) and forces all derived views into `DetachedOrOOB` returning `(offset=0, byte_len=0, elem_len=0)` (`:9520-9544`).
- **`GAP-DELEGATE-HOST` (`CIO-005`, `MIG-004`)**: V8 `HandleScope` zapping/MSan poisoning (`:784-799`), `SnapshotCreator` (`:389-460`), `ETW` JIT stack walking (`:2013-2026`), and `RuntimeCallStats` remain host-only internals.
