# TigerBeetle `stdx/io`, Static Allocation & VOPR DST — Surgical Learn Note (`depth=why`)

- **Canon ID**: `C-TB`
- **Upstream Repository**: `https://github.com/tigerbeetle/tigerbeetle`
- **Pinned Commit SHA**: `b5958419b082656de469499cc16f5cd2e3157033` (`2026-12-04T20:07:43Z`)
- **Retrieved**: `2026-12-08`
- **License**: `Apache-2.0`
- **Governed VURO Items**: `M-001`, `PLT-003`, `CIO-001`, `CIO-002`, `MIG-002` (and `M-003`)

## What

TigerBeetle is a mission-critical financial accounting database implemented in Zig that achieves deterministic, tail-latency-free execution through three interlocking engineering pillars directly relevant to VURO: a cross-OS zero-allocation completion-based async I/O engine (`src/stdx/io/`), strict static memory allocation enforced at runtime (`src/static_allocator.zig`, `src/stdx/iops.zig`), and a single-threaded Deterministic Simulation Testing engine (`src/vopr.zig`, `src/testing/`).

- **Purpose & Scope for VURO**: Anchors VURO's cross-OS PAL (`PLT-003`), zero-copy completion async runtime + DST oracle (`CIO-001`), zero-allocation SIMD codec buffers (`CIO-002`), and deterministic differential fuzzing discipline (`MIG-002`), directly enabling VURO's `W2` (RSS density) and `W3` (zero-copy HTTP/JSON RPS & p99 latency) beats over V8.
- **Entry Points**:
  - **Cross-OS I/O Dispatch**: `src/stdx/io.zig` (comptime OS dispatch selecting `io/linux.zig` `io_uring`, `io/linux_epoll.zig` client-only epoll, `io/darwin.zig` `kqueue`, `io/windows.zig` IOCP, and `io/io_testing.zig`).
  - **Linux `io_uring` Engine**: `src/stdx/io/linux.zig` (`IO.init`, `run`, `run_for_ns`, `flush_submissions`, `flush_completions`, `enter_ext`, `Completion`).
  - **Darwin `kqueue` & Windows `IOCP` Engines**: `src/stdx/io/darwin.zig` (`kevent` batching with `EV.ONESHOT` emulating completion semantics) and `src/stdx/io/windows.zig` (`GetQueuedCompletionStatusEx` batching `OVERLAPPED_ENTRY`).
  - **Shared I/O Primitives & Queues**: `src/stdx/io/common.zig` (`sector_size = 4096`, socket/TCP options), `src/stdx/queue.zig` (intrusive FIFO `QueueType(T)`), `src/stdx/iops.zig` (bounded bitset-backed `IOPSType(T, size)`).
  - **Static Allocation & Memory Locking**: `src/static_allocator.zig` (`init -> static -> deinit` state machine), `src/counting_allocator.zig`, `src/vsr/replica.zig` (freezes allocator after `open`), `src/tigerbeetle/main.zig` (`huge_page_allocator`, `madv_dont_dump`, `memory_lock_allocated`, tick-paced `io.run_for_ns`).
  - **Deterministic Simulation Testing (VOPR)**: `src/vopr.zig` (seeded swarm/lite/perf simulator CLI), `src/stdx/time.zig` (`Time` interface with `TimeOS` and `TimeSim`), `src/stdx/prng.zig` (integer-only `PRNG` + `Ratio`), `src/testing/cluster.zig`, `src/testing/storage.zig`, `src/testing/packet_simulator.zig`, `docs/internals/vopr.md`, and `docs/TIGER_STYLE.md`.
- **Execution Flow**:
  1. **Startup Allocation & Freeze**: All pools (`MessagePool`, `IOPSType`, grid cache, LSM buffers) allocate upfront during initialization through `StaticAllocator` (backed by `CountingAllocator` / `huge_page_allocator`), then `transition_from_init_to_static()` permanently disables dynamic allocation before entering the main event loop (`src/vsr/replica.zig:664-739`, `src/tigerbeetle/main.zig:591-595`).
  2. **Paced Completion Event Loop**: The main loop executes `replica.tick()` followed by `io.run_for_ns(tick_ms * ns_per_ms)`. Callers pass caller-owned `*IO.Completion` structs embedded in fixed `IOPSType` slots; submissions batch in the `io_uring` SQ (or `io_pending` / IOCP calls) and flush via a single syscall (`io_uring_enter` with `IORING_ENTER_EXT_ARG`, `kevent`, or `GetQueuedCompletionStatusEx`).
  3. **Deferred Callback Dispatch**: Kernel completions are copied into fixed stack arrays (`[256]io_uring_cqe`, `[256]Kevent`, `[64]OVERLAPPED_ENTRY`), linked into the intrusive `self.completed` queue via `user_data`/`udata`/`@fieldParentPtr`, and drained iteratively without recursion.
  4. **Deterministic Simulation**: VOPR swaps `IO`/`Storage`/`Network`/`TimeOS` with `IOTest`/`testing.Storage`/`PacketSimulator`/`TimeSim` driven solely by a single `u64` seed and integer `PRNG.Ratio`, running production `StateMachine` and `Replica` code under continuous fault injection (packet loss/reorder/asymmetric partitions, disk read/write faults, clock skew, crashes) while `StateChecker`/`StorageChecker`/`GridChecker`/`JournalChecker` and always-on assertions validate safety and liveness.
- **Data Structures & Invariants**: Intrusive singly-linked `QueueType(Completion)` with `verify_push = true`; fixed `IOPSType(T, u8)` with bitset occupancy tracking and `undefined` poisoning on release; 4 KiB sector-aligned Direct I/O (`sector_size = 4096`); `TimeOS.monotonic_guard` panicking on kernel monotonic clock regression.
- **Risks & Unknowns for VURO**:
  - `io_uring` can be blocked by container seccomp profiles or `kernel.io_uring_disabled` sysctl (as TigerBeetle explicitly detects in `linux.zig:52-71` and mitigates for clients via `linux_epoll.zig`); VURO's `PLT-003` PAL must detect missing `IORING_FEAT_EXT_ARG` / seccomp blocks cleanly and decide whether edge deployments need an `epoll` fallback.
  - Note on path evolution: in current TigerBeetle (`b5958419`), I/O moved from historical `src/io/` into `src/stdx/io/`; VURO references must cite `src/stdx/io/`.

## How

- Cross-OS I/O backend selection is resolved strictly at compile time (`linux` `io_uring` or client-only `epoll`, `windows` IOCP, `macos`/`ios` `kqueue`) behind one uniform completion-oriented `IO` surface — evidence: `src/stdx/io.zig:14-31`, `src/stdx/io/linux_epoll.zig:1-9`
- Every in-flight async I/O operation embeds its intrusive queue link (`QueueType(Completion).Link`), tagged `Operation` payload, and type-erased callback inside a caller-owned `Completion` struct passed by pointer into kernel `user_data`/`udata`/`OVERLAPPED`, eliminating per-operation heap allocations — evidence: `src/stdx/io/linux.zig:377-462`, `src/stdx/io/darwin.zig:184-229`, `src/stdx/io/windows.zig:168-239`, `src/stdx/queue.zig:4-38`
- Completion callbacks are never invoked directly inside kernel polling functions; instead CQEs/events are copied into fixed stack buffers (`[256]io_uring_cqe`, `[256]Kevent`, `[64]OVERLAPPED_ENTRY`) and pushed onto `self.completed` to prevent recursion, unbounded stack growth, and tangled stack traces — evidence: `src/stdx/io/linux.zig:179-202`, `src/stdx/io/darwin.zig:113-168`, `src/stdx/io/windows.zig:153-197`
- Linux `io_uring` requires kernel `>= 5.11` (`IORING_FEAT_EXT_ARG`) to pass timeouts directly in `io_uring_enter` via `syscall6` with `io_uring_getevents_arg`, guarding against empty syscalls and draining CQEs on `CompletionQueueOvercommitted`/`SystemResources` — evidence: `src/stdx/io/linux.zig:68-71`, `src/stdx/io/linux.zig:130-176`, `src/stdx/io/linux.zig:248-335`
- Direct I/O enforces a 4 KiB minimum alignment (`sector_size = 4096`) to match Advanced Format disks and kernel pages without silent bounce-buffer copies — evidence: `src/stdx/io/common.zig:13-17`
- Static allocation after initialization is mechanically enforced by `StaticAllocator`, a 3-state machine (`.init -> .static -> .deinit`) whose `alloc`/`resize`/`remap` vtable hooks assert `self.state == .init`, invoked via `transition_from_init_to_static()` at the end of `Replica.open` and `Repl.init` — evidence: `src/static_allocator.zig:14-82`, `src/vsr/replica.zig:199-201`, `src/vsr/replica.zig:664-739`, `src/repl.zig:629-666`
- Concurrent in-flight operation slots are bounded at compile time by `IOPSType(T, u8)` (max 255 slots tracked by a compact bitset), poisoning released slots with `undefined` and asserting occupancy on release — evidence: `src/stdx/iops.zig:5-35`
- Production replicas track total startup allocation via `CountingAllocator`, allocate from `huge_page_allocator`, exclude cache memory from core dumps (`MADV_DONTDUMP`), lock resident pages with `memory_lock_allocated` to prevent swap-induced corruption, and execute on a tick-paced `io.run_for_ns` loop rather than reacting directly to external events — evidence: `src/tigerbeetle/main.zig:67-69`, `src/tigerbeetle/main.zig:319-320`, `src/tigerbeetle/main.zig:470-506`, `src/tigerbeetle/main.zig:561-595`, `src/counting_allocator.zig:1-38`, `docs/TIGER_STYLE.md:179-183`
- Monotonic clocks use suspend-aware OS primitives (`CLOCK_BOOTTIME` on Linux, `mach_continuous_time` on Darwin, `QueryPerformanceCounter` on Windows) guarded by a monotonic regression panic, while DST swaps in `TimeSim` behind the exact same `Time` vtable with deterministic linear/periodic/step/non-ideal clock drift models — evidence: `src/stdx/time.zig:28-111`, `src/stdx/time.zig:142-225`
- VOPR achieves bit-exact single-seed reproducibility by routing all randomness through a float-free integer `stdx.PRNG` with exact `Ratio` probabilities, stubbing storage (`testing/storage.zig` with priority-queued async reads/writes and fault injection) and networking (`testing/packet_simulator.zig` with configurable loss/replay/clog/partition modes), and enforcing always-on assertions plus cluster checkers — evidence: `src/stdx/prng.zig:9-40`, `src/vopr.zig:94-260`, `src/testing/cluster.zig:16-78`, `src/testing/storage.zig:94-110`, `src/testing/packet_simulator.zig:13-100`, `docs/internals/vopr.md:26-63`
- TigerStyle mandates fail-fast bounded loops/queues, no recursion, >=2 assertions per function covering positive and negative space with paired contract assertions, explicit integer widths, and `<= 70`-line functions — evidence: `docs/TIGER_STYLE.md:90-176`

## Why

### Static Allocation Frozen After Startup (`StaticAllocator` + `IOPSType`)
- driver: safety and predictable tail latency (`W2`, `W3`) — runtime heap allocation introduces unpredictable latency spikes, OOM failure paths deep inside state transitions, and use-after-free bugs.
- alternatives: general-purpose runtime heap allocation per request/operation (or tracing GC / per-future `Box` allocation) — worse: creates fragmentation, non-deterministic p99 latency spikes, and forces every error path to survive partial allocation failures.
- tradeoff: maximum concurrency (`IOPSType` capacity, message pools, pipeline limits) and memory budgets must be dimensioned upfront at startup, returning backpressure (`null` / busy) instead of growing dynamically under burst load.
- significance: shapes VURO's `PLT-003` PAL, `CIO-001` async runtime, and `CIO-002` SIMD codec slab architecture: pre-sized completion rings and caller-owned operation slots eliminate allocator overhead on every HTTP/JSON request.
- level: V (`docs/TIGER_STYLE.md:151-156`, `src/static_allocator.zig:1-23`, `src/vsr/replica.zig:199-201`)

### Completion-Based Async I/O Surface (`io_uring` / IOCP / Emulated `kqueue`) Over Readiness Polling
- driver: performance and cross-OS architectural uniformity (`PLT-003`, `CIO-001`, `W3`) — modern kernel storage and network I/O (`io_uring` on Linux, IOCP on Windows) are natively completion-based (proactor), allowing zero-copy async disk Direct I/O and batched syscalls without kernel-thread pools.
- alternatives: readiness-based reactor (`epoll`/`kqueue` everywhere) with a thread pool for blocking file I/O — worse: cannot exploit `io_uring` SQE/CQE batching or zero-copy async Direct I/O on Linux, and introduces cross-thread synchronization and non-determinism for disk ops.
- tradeoff: macOS/Darwin (`kqueue`) must emulate completion semantics using `EV.ONESHOT` readiness notifications plus non-blocking syscalls inside callbacks (`src/stdx/io/darwin.zig:170-194`), and Linux requires `>= 5.11` (`IORING_FEAT_EXT_ARG`) for full `io_uring` support (requiring a separate `linux_epoll.zig` backend for restricted client environments).
- significance: defines the exact PAL boundary for VURO (`PLT-003`/`CIO-001`): exposing a completion/proactor interface (`Completion` + `run_for_ns`) lets Linux `io_uring` and Windows IOCP run at full native speed while `kqueue` adapts cleanly behind the same zero-allocation API.
- level: V (`src/stdx/io.zig:20-29`, `src/stdx/io/linux.zig:68-71`, `src/stdx/io/linux_epoll.zig:1-9`, `src/stdx/io/darwin.zig:170-194`, `src/stdx/io/windows.zig:141-197`)

### Deferred Intrusive Completion Queue Instead of Direct Callback Invocation
- driver: safety and stack-depth determinism — invoking user callbacks directly inside `flush_completions` lets a callback submit new I/O or trigger another flush, causing re-entrant recursion and unbounded stack growth.
- alternatives: executing completion callbacks inline while iterating the CQE/event buffer — worse: risks deep re-entrancy through `flush_submissions()`/`flush_completions()`, stack overflow under synchronous completions, and unreadable stack traces.
- tradeoff: adds one intrusive pointer-link push/pop (`self.completed`) per completed operation before callback dispatch.
- significance: directly informs VURO's `CIO-001` runtime loop: intrusive `Completion` links guarantee O(1) zero-allocation deferred dispatch and flat, bounded stack frames under extreme I/O bursts.
- level: V (`src/stdx/io/linux.zig:193-197`, `src/stdx/io/darwin.zig:159-165`, `src/stdx/io/windows.zig:185-194`)

### Tick-Paced Self-Driven Loop (`run_for_ns`) Over Event-Reactive Execution
- driver: safety, throughput batching, and bounded work per unit time — letting external packets or events drive control flow immediately risks livelock, excessive context switches, and unbounded CPU work per arrival.
- alternatives: immediately reacting to every single incoming socket/disk readiness event — worse: forfeits natural syscall/compute batching and allows external peers to dictate internal scheduling cadence.
- tradeoff: introduces up to one tick/batch interval of scheduling granularity when coalescing work (mitigated in `linux.zig:91-94` and `116-123` by flushing newly queued SQEs immediately and refusing to sleep while `self.completed` is non-empty).
- significance: gives VURO's `CIO-001` runtime a clean boundary between deterministic state-machine ticks and batched kernel waits, simplifying both profiling (`time_kernel` vs `time_callbacks`) and DST simulation.
- level: V (`docs/TIGER_STYLE.md:179-183`, `src/stdx/io/linux.zig:91-128`, `src/tigerbeetle/main.zig:591-605`)

### Float-Free Deterministic Simulation Testing (`VOPR` + `TimeSim` + Always-On Assertions)
- driver: correctness verification under concurrency, I/O faults, and differential fuzzing (`CIO-001`, `MIG-002`) — distributed and async I/O bugs rarely reproduce under wall-clock integration tests, and floating-point PRNG math can diverge across architectures or compiler flags.
- alternatives: real-time multi-process chaos tests with wall-clock timers and standard floating-point random APIs — worse: slow (cannot compress days into minutes), flaky, and non-reproducible from a single 64-bit seed.
- tradeoff: every non-deterministic boundary (clock, RNG, storage, network, I/O) must be abstracted behind explicit interfaces (`Time`, `PRNG`, `IO`/`Storage`/`MessageBus`), and assertions remain compiled in production (`ReleaseSafe`), costing minor branch overhead in exchange for fail-stop safety.
- significance: directly governs VURO's `CIO-001` DST oracle harness and `MIG-002` V8 differential fuzzer: single-seed deterministic replay turns rare async/codec/compiler-parity bugs into instant, deterministic regression tests.
- level: V (`docs/internals/vopr.md:6-63`, `src/stdx/prng.zig:9-15`, `src/stdx/time.zig:142-217`, `docs/TIGER_STYLE.md:104-149`)

### Suspend-Aware Monotonic Clock Guard (`CLOCK_BOOTTIME` + Regression Panic)
- driver: safety and liveness — `CLOCK_MONOTONIC` on Linux pauses during VM migration or host suspend, and hardware/kernel bugs can cause monotonic clocks to jump backward, hanging deadline loops indefinitely.
- alternatives: using `CLOCK_MONOTONIC` or `CLOCK_MONOTONIC_RAW` without a regression check — worse: causes silent timeout drift across VM suspends and risks infinite loops if a kernel bug regresses time.
- tradeoff: requires Linux `CLOCK_BOOTTIME` support and terminates the process immediately if the kernel violates monotonicity (`@panic`), trading availability of a broken node for fail-fast safety.
- significance: establishes a concrete PAL invariant for VURO `PLT-003`: cross-OS monotonic timers must include suspend time (`CLOCK_BOOTTIME` / `mach_continuous_time` / `QPC`) and enforce non-regression.
- level: V (`src/stdx/time.zig:40-98`)

### Separate `linux_epoll.zig` Client Backend Despite `io_uring` Server Standard
- driver: deployment compatibility — container runtimes and hardened Linux hosts frequently block `io_uring_setup` via seccomp or `kernel.io_uring_disabled`, preventing client processes that only need TCP sockets from starting.
- alternatives: mandating `io_uring` for both server and client binaries, or abandoning `io_uring` on servers — worse: either breaks client adoption in locked-down Linux containers or sacrifices server async Direct I/O performance.
- tradeoff: maintains a second Linux I/O backend (`epoll` + `timerfd` with pointer-tagged completion bits) that intentionally omits disk operations (`read`/`write`/`fsync`/`openat`).
- significance: informs VURO's `PLT-003` and `CIO-003` edge-deployment design: `io_uring` should be the primary Linux server engine (`W3`), while a minimal `epoll` fallback is likely necessary for restricted serverless/container edge sandboxes (`W1`/`W2`).
- level: I (likely because `src/stdx/io/linux.zig:52-62` documents seccomp/sysctl blocking `io_uring`, and `src/stdx/io/linux_epoll.zig:1-9` restricts the epoll backend strictly to client TCP network I/O without disk ops)
