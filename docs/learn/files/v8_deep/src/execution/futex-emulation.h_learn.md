# `src/execution/futex-emulation.h` — V8 Deep Learn Note (`depth=why`)

- **Upstream Repository**: `https://github.com/v8/v8`
- **Pinned Commit SHA**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Primary Source**: `src/execution/futex-emulation.h` (paired with `src/execution/futex-emulation.cc`)
- **Scope**: Cross-platform futex wait-queue emulation, ECMAScript `Atomics.wait`/`waitAsync`/`notify`, WebAssembly 32/64-bit & WasmGC managed waitqueues, spurious-wakeup/timeout/interrupt loops, and ABA-safe backing-store validation.

## What

`src/execution/futex-emulation.h` declares V8's unified userspace futex wait-queue engine (`FutexEmulation`, `FutexWaitListNode`, `FutexWaitListNode::AsyncState`, and `FutexManagedObjectWaitList`) that implements ECMAScript `Atomics.wait`/`Atomics.waitAsync`/`Atomics.notify` (`WaitJs32`/`WaitJs64`/`Wake`) as well as WebAssembly `memory.atomic.wait32`/`wait64`/`notify` and WasmGC `WaitWasmManagedObject`. Rather than exposing heterogeneous OS primitives (`SYS_futex`, `__ulock_wait`, `WaitOnAddress`) directly to JS/Wasm semantics, V8 maintains a mutex-guarded intrusive doubly linked wait list per wait address (plus per-managed-object queues for WasmGC) with per-node condition variables, ensuring deterministic FIFO wake counts, immunity to spurious wakeups, interruptible waits, monotonic absolute deadlines, safe async Promise resolution, and immunity to virtual-address-reuse ABA when a `BackingStore` dies during an async wait.

## How

- Separate zero-allocation synchronous waiter fields (`cond_`, intrusive `prev_`/`next_`, `wait_location_`, atomic `waiting_`, `interrupted_`, `in_sync_wait_`) from lazily heap-allocated `std::unique_ptr<AsyncState>` (owning `isolate_for_async_waiters`, `task_runner`, `std::weak_ptr<BackingStore>`, weak `Global<Promise>`/`Global<Context>`, `timeout_time`, `timeout_task_id`, and `waiting_for_main_thread_cleanup`) so synchronous `Isolate::futex_wait_list_node()` waiters never heap-allocate — evidence: `src/execution/futex-emulation.h:49-155` and `src/execution/futex-emulation.cc:455,585-597`
- Linearize the expected-value atomic load (`std::atomic<T>::load()`), mismatch exit (`kNotEqualValue`), and FIFO queue insertion (`AddNode`) inside a single `NoGarbageCollectionMutexGuard` over `FutexWaitList::mutex_` backed by a 16-slot inline `base::SmallMap<std::map<void*, HeadAndTail>, 16>` to eliminate critical-section heap allocation and race windows with `Wake()` — evidence: `src/execution/futex-emulation.h:220-225,309-314` and `src/execution/futex-emulation.cc:110-127,470-504`
- Defeat spurious wakeups, timeout-reset livelock, and interrupt-lock deadlocks in `WaitSyncImpl` via a `while (true)` loop under `mutex_`: clear `interrupted_` and temporarily unlock `mutex_` around `stack_guard()->HandleInterrupts()`, re-check `interrupted_` upon re-lock, exit with `kOk` ONLY when `Wake()` clears `node->waiting_ = false`, and recompute remaining `timeout_time - TimeTicks::Now()` against a fixed monotonic deadline before `cond_.WaitFor` — evidence: `src/execution/futex-emulation.h:64-69,145-151,309-314` and `src/execution/futex-emulation.cc:149-162,488-573`
- Guard synchronous wait invariants and arithmetic boundaries: forbid nested sync waits via `InSyncWaitScope` + `IsInSyncWait()` (throwing `kAtomicsOperationNotAllowed`), validate Wasm address alignment and bounds via `SBXCHECK(IsAligned(addr, sizeof(T)))` + `IsInBounds(..., byte_length(acquire))`, and treat `rel_timeout_ms * 1e6 > INT64_MAX` (~292 years) as infinite to avoid float-to-int UB — evidence: `src/execution/futex-emulation.h:68-69,239-248` and `src/execution/futex-emulation.cc:48-55,336-370,419-435,457-462`
- Prevent virtual-address-reuse ABA during `Wake(void*, uint32_t)` by verifying `!node->IsAsync() || !node->async_state_->backing_store.expired()`: if a prior `BackingStore` was freed and a new one mapped at the same address, the stale async waiter is skipped (not counted in `num_waiters_woken`) and, when it has no timeout task, flagged `waiting_for_main_thread_cleanup = true` and queued for safe main-thread deletion — evidence: `src/execution/futex-emulation.h:106-109,127-129,259-268` and `src/execution/futex-emulation.cc:731-812`
- Synchronize cross-thread `Wake()` against `AsyncWaiterTimeoutTask` and `Isolate` teardown: `NotifyAsyncWaiter` zeroes `timeout_time = TimeTicks()`, unlinks the node from `location_lists_`, and appends it to `isolate_promises_to_resolve_`; `HandleAsyncWaiterTimeout` returns immediately if `!node->waiting_`; `ResolveAsyncWaiterPromise` runs on the owning isolate thread outside `mutex_`, cancels any pending timeout via `CancelTimeoutTask()`, distinguishes `"ok"` vs `"timed-out"` via `timeout_time`, and `IsolateDeinit` purges all nodes owned by a dying isolate — evidence: `src/execution/futex-emulation.h:71-72,118-126,273-274,317-326` and `src/execution/futex-emulation.cc:136-147,191-223,847-1034`
- Support movable WasmGC heap objects via `FutexManagedObjectWaitList` wrapped in `Managed<...>` behind sandbox `ExternalPointerTag::kWasmFutexManagedObjectWaitListTag`, attaching an intrusive FIFO wait list directly to the managed waitqueue rather than keying a global map by moving GC addresses — evidence: `src/execution/futex-emulation.h:158-210,250-257,269-271` and `src/execution/futex-emulation.cc:356-394,815-845`

## Why

### Unified Userspace Wait-Queue Over Direct OS Futex Syscalls
- driver: ECMAScript `Atomics.wait`/`waitAsync`/`notify` and WebAssembly `atomic.wait64`/`notify` require exact woken-waiter counts, 64-bit value checks, strict FIFO semantics, non-blocking async Promise notifications, and identical behavior across Linux, macOS, Windows, and Android.
- alternatives: Calling Linux `SYS_futex`, Darwin `__ulock_wait`, and Windows `WaitOnAddress` directly — worse: Linux futex is 32-bit only (requiring hash/truncation hacks for `i64`), Darwin `__ulock_wake` and Windows `WakeByAddress*` cannot return exact woken counts or wake an arbitrary `N` waiters, and none natively support JS `Atomics.waitAsync` or GC-safe interruptible waits.
- tradeoff: Serializes wait/wake queue mutations through a single global `FutexWaitList::mutex_` (mitigated by 16-entry `SmallMap` avoiding heap allocs in the critical section and per-node `cond_` avoiding thundering-herd wakeups).
- significance: Directly exposes why VURO's thin OS-wrapper `platform/pal/src/sync.rs` cannot by itself satisfy cross-OS exact-count `notify(n)`, 64-bit wait, or async waitqueue semantics.
- level: V (`src/execution/futex-emulation.h:18-24,220-271`, `src/execution/futex-emulation.cc:110-127,731-776`)

### `std::weak_ptr<BackingStore>` Liveness Check for Async Wait/Wake ABA Immunity
- driver: An `Atomics.waitAsync` call does not block the thread or keep a `SharedArrayBuffer` pinned forever; if the buffer is garbage-collected, its virtual memory range can be unmapped and reused by a brand-new `BackingStore` at the identical `wait_location_`.
- alternatives: Matching solely by raw `void* wait_location_` or holding a strong `shared_ptr<BackingStore>` in `AsyncState` — worse: raw address matching causes cross-buffer ABA (spurious wakeups and inflated `Atomics.notify` counts), whereas holding a strong `shared_ptr` leaks dead gigabyte `SharedArrayBuffer`s until timeout.
- tradeoff: Adds a `weak_ptr::expired()` check on every async node visited by `Wake()` plus deferred `waiting_for_main_thread_cleanup` plumbing so dead nodes without timeouts are reclaimed on their owning isolate thread.
- significance: Mirrors VURO's generational `Handle<T>` anti-ABA principle (`formal/Specs/HandleSafety.lean`): raw virtual addresses are never sufficient waiter identities when backing buffers can be freed and reused.
- level: V (`src/execution/futex-emulation.h:106-109,127-129`, `src/execution/futex-emulation.cc:746-808`)

### Monotonic Absolute Deadline + Lock-Drop Interrupt Loop + Explicit `waiting_` Bit
- driver: Condition variables suffer OS spurious wakeups, POSIX/V8 interrupts can arrive before or during a wait, and invoking `HandleInterrupts()` while holding `FutexWaitList::mutex_` causes lock-order inversion deadlocks with GC/safepoint locks.
- alternatives: Trusting `cond_.WaitFor` return values directly without a `waiting_` predicate, or passing unadjusted relative timeouts on retry — worse: spurious wakeups falsely return `"ok"`, relative timeout retries livelock under periodic signals, and holding `mutex_` during interrupts deadlocks.
- tradeoff: Requires carefully ordering three interrupt arrival windows (before lock, during unlock, during `WaitFor`) via `interrupted_` and re-checking `interrupted_` before `waiting_` and `Now() >= timeout_time`.
- significance: Provides the exact state-machine specification VURO's PAL futex loop (`platform/pal/src/sync.rs`) and deterministic simulation (`DST`) clock must implement.
- level: V (`src/execution/futex-emulation.h:64-69,145-151`, `src/execution/futex-emulation.cc:149-162,505-572`)

### Separate Heap-Allocated `AsyncState` + Main-Thread Deferred Promise Resolution
- driver: Sync waits are latency-critical and execute 1:1 per thread (`Isolate::futex_wait_list_node()`), while async waits can be notified from any worker thread that is forbidden from touching another `Isolate`'s GC heap or resolving its `JSPromise` directly.
- alternatives: Embedding all async handles/timers directly inside every `FutexWaitListNode` or resolving Promises under `FutexWaitList::mutex_` — worse: bloats sync nodes, causes cross-isolate GC corruption, and deadlocks if Promise resolution allocates or re-enters `Atomics`.
- tradeoff: Requires cross-thread `TaskRunner::PostNonNestableTask` batching (`isolate_promises_to_resolve_`) and `CancelableTaskManager` synchronization so `ResolveAsyncWaiterPromise` and `HandleAsyncWaiterTimeout` never double-delete or double-resolve a node.
- significance: Establishes the lock-free-of-allocation handoff pattern VURO needs when bridging `vuro-pal` waitqueues with `vuro-io-runtime` async completions and work-stealing workers.
- level: V (`src/execution/futex-emulation.h:81-130,153-155,317-326`, `src/execution/futex-emulation.cc:191-223,847-991`)

## VURO Gap & Lean 4 Obligations

### Concrete Non-API Gaps Discovered in VURO
- **Lost wakeup & cross-address spurious wakeup in WASI/fallback futex (`platform/pal/src/sync.rs:288-326`)**: The 64-bucket `Condvar` table has no per-address linked list and no `waiting_` predicate loop; `futex_wake_one` calls `b.cv.notify_one()` on a hash-shared bucket, which can wake a waiter on colliding address `B` (causing a false `Woken`) while **permanently starving (lost wakeup)** the real waiter on address `A`, and `wake_one`/`wake_all` hardcode return `1`.
- **Cross-OS timeout truncation, race misclassification & bogus wake counts (`platform/pal/src/sync.rs:129-275`)**:
  - macOS `__ulock_wait` (`sync.rs:202-226`) clamps `timeout_us` to `u32::MAX` (~71.5 min), maps mismatch return `0` to `Woken` instead of `ValueChanged`, and `__ulock_wake` returns `0`/`1` rather than actual woken count.
  - Windows `WaitOnAddress`/`WakeByAddress*` (`sync.rs:252-274`) clamps `ms` to `INFINITE - 1` (~49.7 days), conflates spurious wakeup/mismatch with `Woken`, and hardcodes wake count `1`.
  - Linux `FUTEX_WAIT_PRIVATE` (`sync.rs:129-147`) passes relative `Timespec` and surfaces `EINTR` without monotonic absolute-deadline recalculation, risking timeout reset livelock under frequent signals.
- **Missing 64-bit wait, exact `wake(n)`, and ABA-safe async WaitQueue**: `platform/pal/src/sync.rs` only supports `AtomicU32` `wake_one`/`wake_all`; it lacks `AtomicU64` wait (`BigInt64Array`/Wasm64), FIFO `wake(n)` returning exact woken count, and generational `Handle<T>` buffer-identity checks to prevent async address-reuse ABA.

### Lean 4 Proof Obligations (`formal/Specs/FutexWaitQueue.lean`)
- `Futex_NoLostWakeup_ExactCount`: When `notify(loc, n)` runs on a waitqueue containing `k` live waiters at `loc`, it transitions strictly the first `min(n, k)` FIFO waiters at `loc` from `Waiting` to `Woken`, returns `min(n, k)`, and leaves all waiters at `loc' ≠ loc` undisturbed.
- `Futex_SpuriousWakeup_And_Deadline`: A waiter loop exits with `Ok` iff `waiting = false` was set by `notify`, and exits with `TimedOut` iff `waiting = true ∧ now ≥ deadline`; spurious wakes and `EINTR` retries preserve the original monotonic `deadline`.
- `Futex_Async_ABA_Immunity`: Extending `Specs.HandleSafety.ZeroABAOnReuseSpec`, an async wait node bound to generational buffer handle `h` is never woken or counted by `notify(addr, h')` when `h.gen ≠ h'.gen`, even when `addr` is identical.
- `Futex_Async_SingleResolution`: Every enqueued async waiter resolves strictly once to `"ok"` or `"timed-out"` (mutually exclusive between `notify` and timeout) and leaks zero nodes upon worker/isolate shutdown.
