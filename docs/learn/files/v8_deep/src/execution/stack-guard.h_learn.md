# `src/execution/stack-guard.h` — Architectural Learn Note (`depth=why`)

- **Upstream Repository**: `https://github.com/v8/v8`
- **Pinned Commit SHA**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Source File**: `src/execution/stack-guard.h` (322 LOC; companion `src/execution/stack-guard.cc`, 423 LOC)
- **Subsystem**: V8 Execution Stack Overflow Redzone & Cooperative Atomic Interrupt Dispatch

## What

`src/execution/stack-guard.h` defines `v8::internal::StackGuard`, V8's per-Isolate mechanism that unifies stack-overflow detection and asynchronous cross-thread cooperative interrupts into a single fast-path comparison executed at function prologues and loop back-edges (`src/execution/stack-guard.h:21-24,232-238`). By maintaining a pair of stack limits (`real_jslimit_` for the true stack redzone vs atomic `jslimit_` overwritten with the unsigned-max sentinel `kInterruptLimit` whenever an interrupt is pending), compiled code pays only one load-and-compare (`SP < jslimit_`) in the common case, while `HandleInterrupts(InterruptLevel)` and a 3-byte `interrupt_requested_` array allow effect-restricted sites (including non-GC-safe loops) to poll subsets of the 11 interrupt causes safely.

## How

- Maintain dual stack-limit slots inside standard-layout `ThreadLocal`: `real_jslimit_` holds the true downward-growing stack redzone while atomic `base::AtomicWord jslimit_` mirrors `real_jslimit_` normally and flips to `kInterruptLimit` (`0xfffffffffffffffe` on 64-bit, `0xfffffffe` on 32-bit) whenever any interrupt flag is active — evidence: `src/execution/stack-guard.h:215-221,232-276,314` and `src/execution/stack-guard.cc:37-50`
- Organize 11 asynchronous interrupt causes (`TERMINATE_EXECUTION`, `GC_REQUEST`, `INSTALL_CODE`, `INSTALL_BASELINE_CODE`, `API_INTERRUPT`, `GROW_SHARED_MEMORY`, `LOG_WASM_CODE`, `WASM_CODE_GC`, `INSTALL_MAGLEV_CODE`, `GLOBAL_SAFEPOINT`, `START_INCREMENTAL_MARKING`) into a strictly inclusive 3-tier `InterruptLevel` lattice (`kNoGC < kNoHeapWrites < kAnyEffect`) with compile-time bitmask synthesis via `InterruptLevelMask(level)` — evidence: `src/execution/stack-guard.h:81-128`
- Mirror pending interrupts into a lock-free 3-byte `base::Atomic8 interrupt_requested_[3]` table (`Relaxed_Load`/`Relaxed_Store`), enabling GC-unsafe loops to poll `HasTerminationRequest()` (via `InterruptLevel::kNoGC`) or `no_heap_write_interrupt_request_offset()` without acquiring `ExecutionAccess` — evidence: `src/execution/stack-guard.h:155-158,170-174,183-186,287-299` and `src/execution/stack-guard.cc:51-56,212-223`
- Export `constexpr` byte offsets (`jslimit_offset()`, `real_jslimit_offset()`, `no_heap_write_interrupt_request_offset()`) and fixed `kSizeInBytes = 8 * kSystemPointerSize` with explicit `padding1_`/`padding2_` when `!USE_SIMULATOR` so JIT/builtin codegen and cross-compiled `mksnapshot` share identical ABI offsets and cache-line alignment — evidence: `src/execution/stack-guard.h:160-174,188,242-268,317`
- Support lock-free Wasm/JS stack switching via `SetStackLimitForStackSwitching(uintptr_t limit)` using `Relaxed_CompareAndSwap(&jslimit_, real_jslimit_, limit)` relying on the strict invariant that concurrent writers only ever replace `real_jslimit_` with `kInterruptLimit` — evidence: `src/execution/stack-guard.h:37-40,259-262` and `src/execution/stack-guard.cc:81-90`
- Preserve the binary invariant `jslimit_ ∈ {real_jslimit_, kInterruptLimit}` even under simulator C-stack overflow via `AdjustStackLimitForSimulatorScope`, which forces `kInterruptLimit` on entry and restores `real_jslimit_` on exit only if `!has_pending_interrupts` — evidence: `src/execution/stack-guard.h:42-71` and `src/execution/stack-guard.cc:93-122`
- Allow scoped postponement/re-enabling of specific interrupt masks via a linked stack of `InterruptsScope` nodes (`PushInterruptsScope`/`PopInterruptsScope`), waking any blocked futex via `futex_wait_list_node()->NotifyWake()` upon `RequestInterrupt` — evidence: `src/execution/stack-guard.h:223-224,301-302` and `src/execution/stack-guard.cc:125-197`
- Prioritize `TERMINATE_EXECUTION` inside `FetchAndClearInterrupts(level)` (fetching and clearing ONLY `TERMINATE_EXECUTION` when set, leaving other pending interrupts intact for resumability) and enforce `DisallowSideEffectsInInterruptHandler` whenever `level != kAnyEffect` — evidence: `src/execution/stack-guard.h:176-181,198` and `src/execution/stack-guard.cc:225-240,334-342`
- Support OS-thread migration of an Isolate by snapshotting and restoring the fixed-size `ThreadLocal` block (`ArchiveStackGuard`, `RestoreStackGuard`, `InitThread`, `FreeThreadResources`) under `ExecutionAccess` — evidence: `src/execution/stack-guard.h:73-79,190-192` and `src/execution/stack-guard.cc:242-285`

## Why

### Multiplexing Stack Overflow and Interrupt Polling Into One `SP < jslimit_` Check
- driver: Minimizing per-call and per-loop-back-edge code size and register pressure in JIT-compiled JS/Wasm hot loops, where checking both stack depth and a separate interrupt flag would double branches and loads.
- alternatives: Checking `SP < real_jslimit_` AND separately loading an atomic `interrupt_flags_` word at every prologue/back-edge, or relying on POSIX signals / guard-page `SIGSEGV` traps — worse: dual checks bloat every hot loop, while OS signals are non-portable, slow, and unsafe across arbitrary non-async-signal-safe JIT states.
- tradeoff: On a slow-path trigger (`SP < jslimit_`), the runtime must disambiguate a real stack overflow (`SP < real_jslimit_`) from an interrupt (`jslimit_ == kInterruptLimit`), and `jslimit_` must strictly preserve the 2-state invariant `{real_jslimit_, kInterruptLimit}` for lock-free CAS stack switching.
- significance: Gives VURO a blueprint for zero-overhead deterministic preemption and stack-redzone protection in AOT-compiled `VuroHIR`/MLIR loops (`W1`/`W2`/`W6` multi-tenant execution) at the cost of a single register compare against a thread-local limit word.
- level: V (`src/execution/stack-guard.h:215-221,232-238`, `src/execution/stack-guard.cc:37-50,81-107`)

### Inclusive 3-Level `InterruptLevel` Lattice (`kNoGC < kNoHeapWrites < kAnyEffect`)
- driver: Preventing re-entrancy crashes and GC corruption when long-running runtime/Wasm loops or non-GC-safe C++ kernels need to honor `TERMINATE_EXECUTION` or `GLOBAL_SAFEPOINT` without triggering arbitrary JS callbacks or allocations.
- alternatives: A single global "handle all interrupts" entry point, or disabling all interrupts entirely inside sensitive regions — worse: handling all interrupts triggers illegal GC/heap writes mid-transition; disabling all interrupts allows malicious infinite loops inside uninterruptible builtins to hang the thread forever.
- tradeoff: Requires classifying every interrupt cause by its maximum allowed side effect and maintaining 3 pre-computed atomic boolean poll slots (`interrupt_requested_[3]`) synced under `ExecutionAccess`.
- significance: Maps cleanly onto VURO's algebraic effect lattice (`pure <= io <= async` in `formal/Specs/EffectSoundness.lean:11-26`): `effect(pure)` loops can safely poll `kTerminateOnly`/`kSafepoint` interrupts without violating pure frame preservation!
- level: V (`src/execution/stack-guard.h:81-128,176-186,287-299`, `src/execution/stack-guard.cc:212-223,334-342`)

### Lock-Free CAS Stack-Limit Switching With Strict `ExecutionAccess` Writer Discipline
- driver: Fast Wasm stack switching (JSPI / coroutines) cannot afford acquiring the global `ExecutionAccess` mutex on every fiber switch, yet must never clobber a concurrent cross-thread `kInterruptLimit` request.
- alternatives: Taking `ExecutionAccess` on every coroutine switch (severe latency penalty), or blindly storing `jslimit_ = new_limit` (lost-wakeup race where an async `RequestInterrupt` is silently overwritten by a stack switch).
- tradeoff: Constrains all non-lock-holding writers to only ever CAS `real_jslimit_ -> new_limit`, and forbids any other sentinel value in `jslimit_` (even simulator C-stack adjustment must use `kInterruptLimit`, `stack-guard.cc:102-106`).
- significance: Directly relevant to VURO's `effect(async)` fiber/task scheduling (`io_runtime`, `multicore` work-stealing pool): any fiber stack switch that updates a thread-local stack redzone MUST use the exact same CAS-against-`real_limit` protocol to prevent lost cancellation interrupts.
- level: V (`src/execution/stack-guard.h:37-40,259-262`, `src/execution/stack-guard.cc:81-107`)

### Explicit Cross-Build Struct Padding (`padding1_`, `padding2_`) and `is_standard_layout`
- driver: Ensuring `jslimit_offset()` compiled into snapshot builtins by `mksnapshot` matches runtime V8 layout even when host/target `USE_SIMULATOR` differs, and preserving cache-line alignment of adjacent `IsolateData` `LinearAllocationArea` fields.
- alternatives: Conditional field omission without padding — worse: silently shifts `jslimit_offset()` across cross-compilation builds and splits `IsolateData` LAB fields across two 64-byte cache lines.
- tradeoff: Wastes 16 bytes (`2 * kSystemPointerSize`) per `StackGuard` on non-simulator 64-bit builds.
- significance: Reinforces VURO's cross-compilation ABI discipline (`targets/migrate/cross_dist` & `platform/runtime_mem/src/lib.rs:112-124` compile-time `size_of`/`align_of` assertions): any AOT-inlined thread-context guard offset must be ABI-frozen across host/target builds.
- level: V (`src/execution/stack-guard.h:160-174,188,246-268,314,317`)

## VURO Gap & Lean 4 Obligations

- **Gap 1 — Zero Stack Overflow Redzone or Loop Back-Edge Poll in VURO (`platform/hir/src/ir.rs`, `platform/mlir_backend/`)**: A full codebase audit confirmed VURO emits **no** stack-limit check at function prologues and **no** interrupt/cancellation poll at `CountedLoop` / `FusedColumnLoop` / unbounded `while` back-edges. Deep recursion crashes the host process with raw `SIGSEGV`, and non-terminating loops starve `targets/parallel_gpu/multicore` worker threads indefinitely.
- **Gap 2 — No Effect-Tiered Cooperative Interrupt Controller (`InterruptLevel` <-> `Specs.EffectSoundness.Effect`)**: VURO has `Effect::{Pure, Io, Async}` (`ir.rs:73-82`), but no runtime `VuroStackGuard` struct (`real_limit`, atomic `active_limit`, `interrupt_flags`, `interrupt_requested[level]`), no `TERMINATE_EXECUTION` / `QUOTA_EXCEEDED` / `PREEMPT_YIELD` flags, and no futex wakeup integration with `platform/pal/src/sync.rs`.
- **Gap 3 — No Lock-Free Fiber Stack-Switch Guard Update**: When VURO `effect(async)` tasks switch stacks or migrate across work-stealing worker threads (`multicore/src/pool.rs`), there is no `ArchiveStackGuard`/`RestoreStackGuard` or `CAS(active_limit, real_limit, new_limit)` protocol to prevent lost preemption interrupts.
- **Lean 4 Obligation (`Specs.StackGuardProtocol`)**: Formalize a concurrent state machine `GuardState := { realLimit : Nat, activeLimit : Nat, flags : Finset InterruptFlag, scopes : List (ScopeMode × Finset InterruptFlag), futexSleeping : Bool }` with atomic transitions `requestInterrupt`, `clearInterrupt`, `setLimitLockFreeCAS` (stack switch), `pushScope`/`popScope`, `handleInterrupts(level)` and prove:
  1. **Two-Value Limit Invariant**: `activeLimit = realLimit ∨ activeLimit = kInterruptLimit`, and `flags ≠ ∅ → activeLimit = kInterruptLimit`.
  2. **Zero Lost-Interrupt Under Stack Switching**: For any interleaving of `requestInterrupt(f)` and `setLimitLockFreeCAS(newLimit)`, `f ∈ flags' → activeLimit' = kInterruptLimit` (CAS fails iff an interrupt raced, never overwriting `kInterruptLimit`).
  3. **Effect-Level Soundness**: `handleInterrupts(level)` clears and dispatches ONLY flags `f` with `effectRank(f) ≤ level`, preserving all higher-effect pending flags and upholding `Specs.EffectSoundness.PureFramePreservationSpec` when `level = .NoHeapWrites` / `.NoAlloc`.
  4. **Termination Priority & Resumability**: If `TERMINATE_EXECUTION ∈ flags`, `fetchAndClear(level)` returns `{TERMINATE_EXECUTION}` alone and preserves `flags \ {TERMINATE_EXECUTION}` intact for subsequent resume.
