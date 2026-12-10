# Canon Excerpt: `C-TB` — TigerBeetle (`stdx/io`, Static Allocation & VOPR DST)

- **Canon ID**: `C-TB`
- **Locator**: `https://github.com/tigerbeetle/tigerbeetle`
- **Pinned Commit SHA**: `b5958419b082656de469499cc16f5cd2e3157033` (commit date `2026-12-04T20:07:43Z`)
- **Retrieved**: `2026-12-08`
- **Mode**: `extracted`
- **Level**: `V` (primary source code, TigerStyle design spec, and VOPR architecture verified at pinned commit)
- **License**: `Apache-2.0`
- **Governed Items**: `M-001`, `PLT-003`, `CIO-001`, `CIO-002`, `MIG-002` (also cited by `M-003`)
- **Companion Deep Learn Note**: `Docs/learn/files/tigerbeetle/io_dst_learn.md`

## Extracted Primary-Source Facts

1. **Cross-OS Zero-Allocation Completion I/O (`src/stdx/io/`)**:
   - Compile-time OS dispatch (`src/stdx/io.zig:20-31`) exposes a single completion-based `IO` interface backed by Linux `io_uring` (`src/stdx/io/linux.zig`), Linux client-only `epoll` (`src/stdx/io/linux_epoll.zig`), Darwin `kqueue` (`src/stdx/io/darwin.zig`), Windows `IOCP` (`src/stdx/io/windows.zig`), and simulation `IOTest` (`src/stdx/io/io_testing.zig`).
   - Caller-owned `IO.Completion` structs embed an intrusive `QueueType(Completion).Link` (`src/stdx/queue.zig:4-38`), tagged `Operation` payload, and type-erased callback; pointers are passed straight to kernel `sqe.user_data` (`linux.zig:377-462`), `kevent.udata` with `EV.ONESHOT` (`darwin.zig:184-229`), or `OVERLAPPED` recovered via `@fieldParentPtr` (`windows.zig:168-239`).
   - Kernel completions are harvested into fixed stack arrays (`[256]io_uring_cqe`, `[256]Kevent`, `[64]OVERLAPPED_ENTRY`) and pushed onto `self.completed` rather than executing callbacks inline, preventing re-entrant recursion and stack blowup (`linux.zig:179-202`, `darwin.zig:113-168`, `windows.zig:153-197`).
   - Linux `io_uring` requires kernel `>= 5.11` (`IORING_FEAT_EXT_ARG`) for combined submit+wait timeouts via `syscall6` (`linux.zig:68-71`, `248-335`) and handles `CompletionQueueOvercommitted`/`SystemResources` by draining CQEs (`linux.zig:157-167`). Direct I/O enforces `sector_size = 4096` (`src/stdx/io/common.zig:13-17`).
2. **Mechanically Enforced Static Allocation & Bounded Concurrency**:
   - `StaticAllocator` implements an `.init -> .static -> .deinit` state machine asserting `self.state == .init` on every `alloc`/`resize`/`remap` (`src/static_allocator.zig:14-82`), permanently frozen via `transition_from_init_to_static()` at the end of `Replica.open` (`src/vsr/replica.zig:199-201`, `664-739`) and `Repl.init` (`src/repl.zig:629-666`).
   - In-flight operation slots are statically bounded by `IOPSType(T, u8)` (max 255 items tracked via compact bitset with `undefined` poisoning on release; `src/stdx/iops.zig:5-35`).
   - Startup memory is measured with `CountingAllocator` (`src/counting_allocator.zig:1-38`), backed by `huge_page_allocator`, marked `MADV_DONTDUMP`, and pinned with `memory_lock_allocated` (`src/tigerbeetle/main.zig:67-69`, `319-320`, `470-506`, `561-582`).
   - Execution is tick-paced (`replica.tick(); io.run_for_ns(...)`; `src/tigerbeetle/main.zig:591-605`, `docs/TIGER_STYLE.md:179-183`), never purely reactive to external events.
3. **Deterministic Simulation Testing (VOPR) & TigerStyle Safety Discipline**:
   - `Time` vtable abstracts `TimeOS` (suspend-aware `CLOCK_BOOTTIME` / `mach_continuous_time` / `QPC` with panic on monotonic regression) and `TimeSim` (linear/periodic/step/non-ideal drift models) (`src/stdx/time.zig:28-225`).
   - `stdx.PRNG` removes floating point entirely and represents fault probabilities as exact integer `Ratio`s for cross-platform determinism (`src/stdx/prng.zig:9-40`).
   - VOPR (`src/vopr.zig:94-260`, `src/testing/cluster.zig:16-78`, `src/testing/storage.zig:94-110`, `src/testing/packet_simulator.zig:13-100`, `docs/internals/vopr.md:6-63`) runs production state machines under deterministic fault injection (packet loss/replay/asymmetric partition, storage read/write faults, replica crashes) with always-on assertions (`>= 2` per function, positive + negative space, paired contract assertions; `docs/TIGER_STYLE.md:90-176`).

## How to Apply

### Applicable Conditions & Concrete Rules for VURO

- **`PLT-003` (Minimal Cross-OS PAL `< 3k LOC`)**:
  - **Rule 1 (Uniform Completion/Proactor Interface)**: Expose one zero-allocation completion-based PAL (`Completion`, `submit`, `run`, `run_for_ns`) dispatching at compile time to Linux `io_uring`, macOS/iOS `kqueue` (`EV.ONESHOT` emulation), and Windows `IOCP` (`GetQueuedCompletionStatusEx`), plus a simulation backend (`IOTest`).
  - **Rule 2 (Suspend-Aware Monotonic Clocks)**: Implement PAL monotonic time using `CLOCK_BOOTTIME` (Linux), `mach_continuous_time` (Darwin), and `QueryPerformanceCounter` (Windows), asserting non-regression on every read, behind a swappable `Time` trait/vtable for DST.
  - **Rule 3 (Linux Container Detection & Fallback)**: Check `IORING_FEAT_EXT_ARG` at startup and emit explicit diagnostics for seccomp/`kernel.io_uring_disabled`; if restricted edge sandboxes (`CIO-003`) disable `io_uring`, provide a minimal TCP-only `epoll` fallback (mirroring `src/stdx/io/linux_epoll.zig`).
- **`CIO-001` (Zero-Copy Completion Async Runtime & DST Oracle)**:
  - **Rule 4 (Zero Runtime Heap Allocation)**: Embed intrusive queue links and operation state directly in caller-owned `Completion` structs drawn from fixed-size bitset pools (`IOPSType` equivalent). Enforce post-init allocation freeze in runtime loops using a `StaticAllocator`-equivalent guard that panics/aborts on any steady-state heap call.
  - **Rule 5 (Deferred Non-Reentrant Dispatch & Paced Ticks)**: Copy kernel CQEs/events into fixed stack arrays, enqueue onto an intrusive `completed` FIFO, and drain callbacks iteratively outside the kernel wait function. Pace runtime loops with bounded `run_for_ns` quanta and track separate `time_kernel` vs. `time_callbacks` budgets.
  - **Rule 6 (Single-Seed Deterministic Simulation)**: Drive the DST harness exclusively from a 64-bit seed using integer-only PRNG (`Ratio` probabilities, zero floats) with simulated time (`TimeSim`), simulated packet delays/drops/reordering, and simulated storage faults—replaying any failure bit-for-bit from `(git_sha, seed)`.
- **`CIO-002` (Compile-Time SIMD JSON/HTTP/Binary Codecs)**:
  - **Rule 7 (Aligned Pre-Allocated Slabs & Explicit Limits)**: Operate SIMD parsers/encoders directly over caller-owned, 4 KiB-aligned (`sector_size`) / cache-line-aligned fixed buffers with explicit compile-time maximum bounds (`Put a limit on everything`), zero per-request `malloc`/`free`, and paired pre/postcondition assertions on slice bounds and UTF-8 invariants.
- **`MIG-002` (V8 vs. VURO Differential Fuzzer)**:
  - **Rule 8 (Seeded Deterministic Replay & Always-On Invariant Checks)**: Parameterize differential fuzzing with integer-only PRNG seeds and keep contract/boundary assertions enabled in `ReleaseSafe`-equivalent test builds so any V8-vs-VURO divergence or memory-safety violation crashes immediately with a reproducible seed.

### Common Misreadings & Pitfalls

- **Misreading 1**: Assuming `src/io/` is still the path in TigerBeetle. **Correction**: At pinned commit `b5958419`, I/O lives under `src/stdx/io/` (`src/stdx/io.zig`, `linux.zig`, `linux_epoll.zig`, `darwin.zig`, `windows.zig`, `common.zig`, `io_testing.zig`).
- **Misreading 2**: Invoking user callbacks inline inside CQE/IOCP/kevent harvest loops to save queue overhead. **Correction**: `linux.zig:193-197` explicitly warns this causes recursion through `flush_submissions()`/`flush_completions()` and unbounded stack usage; always push to the intrusive `completed` queue first.
- **Misreading 3**: Using floating-point `f64` probabilities in DST harnesses. **Correction**: `src/stdx/prng.zig:11` explicitly eliminates floats from the PRNG API to guarantee cross-architecture determinism.

### How to Verify Compliance

1. **Zero-Allocation Gate (`CIO-001`, `CIO-002`, `W2`/`W3`)**: Wrap steady-state HTTP/JSON request handling and async I/O ticks with a `StaticAllocator`-style freeze guard; any dynamic allocation after initialization fails the gate immediately.
2. **Cross-OS PAL Parity (`PLT-003`)**: Run the same completion test suite (mirroring `src/stdx/io/test.zig`: open/write/read/close/timeout/TCP) across `io_uring`, `kqueue`, `IOCP`, and `IOTest`.
3. **DST Replay Determinism (`CIO-001`, `MIG-002`)**: Execute two independent runs with the same 64-bit seed and verify bit-identical event trace hashes and state-checker digests; inject faults (packet drops, timeouts, short reads/writes) and verify assertions catch invariant violations fail-fast.

## Why Authoritative

- **Battle-Tested Blueprint for Zero-GC High-Throughput Async Systems**: TigerBeetle achieves extreme throughput and sub-millisecond p99 tail latency in production financial infrastructure without garbage collection, runtime heap allocation, or multi-threaded lock contention—the exact failure modes that bottleneck V8 on `W2` (1,000-instance RSS) and `W3` (HTTP/JSON RPS & p99 latency).
- **Direct Architectural Match with VURO**: TigerBeetle's `StaticAllocator` + `IOPSType` + intrusive `QueueType(Completion)` concrete patterns map directly onto VURO's `route_x_mvs_pool_arena` memory paradigm (`docs/00_Master_Blueprint.md:20`), while VOPR's `TimeSim` + integer `PRNG` + swappable `IO` directly blueprint VURO's `CIO-001` DST oracle and `MIG-002` differential fuzzer.
- **Alternatives Rejected**: Readiness-only reactors with blocking thread pools (e.g., libuv/Node.js model — forfeits `io_uring` batching, adds cross-thread overhead, and breaks single-threaded determinism) or heap-boxed async futures per I/O op (e.g., naive `Box<dyn Future>` — introduces allocator latency spikes and violates VURO's zero-GC density targets).
