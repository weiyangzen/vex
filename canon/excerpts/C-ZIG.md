# Canon Excerpt: `C-ZIG` — Zig `InternPool`, `Compilation`, and Cross-Target Compilation

| Field | Value |
| :--- | :--- |
| **Canon ID** | `C-ZIG` |
| **Upstream Locator** | `https://github.com/ziglang/zig` |
| **Pinned Commit SHA** | `738d2be9d6b6ef3ff3559130c05159ef53336224` (`2025-11-27T01:42:52Z`, final GitHub mirror `HEAD`) |
| **Retrieval Date** | `2026-12-08` |
| **Mode / Level** | `extracted` / `V` (primary-source verified; promotes manifest `I` upon Master lock) |
| **License** | `MIT` |
| **Governs VURO Items** | `M-001`, `PLT-003`, `PLT-005`, `PLT-007`, `CIO-003`, `CIO-004`, `MIG-003` *(also referenced in Wave 2 cross-OS release closure `M-003`)* |
| **Companion Learn Note** | `Docs/learn/files/zig/internpool_compilation_learn.md` |

---

## Authoritative Extracted Rules for VURO

### Rule ZIG-1: Lock-Free-Read Sharded `InternPool` for 32-Thread Frontend (`PLT-005`, `W8`)
1. VURO's parallel Rust frontend MUST partition interned types, canonical constants, symbols, and strings across per-thread local arenas (`locals[tid]`, cache-line isolated between shared-readable views and thread-owned mutable heads) plus power-of-two sharded hash tables (`shards[hash & mask]`, cache-line isolated per-shard mutexes)—never a single global `RwLock` or contended global allocator.
2. Interned handles (`TypeId`, `ConstId`, `SymbolId`, `StringId`) MUST stay 32-bit, packing the owning worker `tid` in the top `tid_width` bits and a dense local slot index in the lower bits, enabling O(1) structural type equality via integer comparison and O(1) lock-free lookup on `Shard.Map` (acquire-load probe fast path, shard-lock insert slow path, release-store publish).
3. String handles MUST index a sequential per-thread offset table (`strings[local_idx]` -> `string_bytes[offset..]`) rather than encoding raw byte offsets in the bit-packed 32-bit handle, preventing 32-bit overflow on large multi-threaded workspaces (Zig commit `906ce2ad7cb3`).
4. Incremental invalidation edges MUST be tracked at fine-grained analysis-unit granularity (`AnalUnit`-style keys separating type signatures, declaration values, and function bodies) so incremental rebuilds avoid whole-module cascades.

### Rule ZIG-2: Prioritized Staged Work Queues & Atomic Content-Addressed Caching (`PLT-005`, `PLT-007`)
1. `VuroCore`'s compilation driver MUST separate type/contract resolution from backend MLIR/LLVM lowering across prioritized work stages (stage 0: type resolution, function analysis, and codegen dispatch ahead of ancillary tasks) so backend threads (`mlir-opt` / LLVM) begin lowering completed modules immediately while frontend threads continue checking independent acyclic DAG modules (`W8 < 1.5s` Dev / `< 6.0s` Release).
2. Prelink/background worker synchronization MUST use wait-group-style reference counting (initial count `1`, increment before spawn, decrement unconditionally on scope exit/error, final release after spawn loop) so early errors never deadlock the compiler driver (Zig commit `e17a050bc695`).
3. Build caching MUST distinguish `none` (ephemeral direct CLI), `incremental` (in-place workspace iteration), and `whole` (content-addressed global artifacts such as runtime/PAL/CRT archives and release builds), writing outputs into `<cache>/tmp/` during input discovery and atomically promoting to `<cache>/o/<digest>/` only after manifest finalization.

### Rule ZIG-3: Centralized Target `Config.resolve()` and Zero-Sysroot Cross-Compilation (`PLT-003`, `MIG-003`)
1. All target-dependent compilation invariants—OS libc requirement (`osRequiresLibC`: Darwin `libSystem`, FreeBSD/NetBSD), dynamic-link bans (`freestanding`, SPIR-V), PIC/PIE mandates (Android, Windows, glibc dynamic, Darwin executables), LTO-requires-LLD coupling, WASI `command`/`reactor` execution models, and Wasm `shared_memory` (`atomics` + `bulk_memory`)—MUST be validated once upfront in a pure `Config::resolve()` gate before codegen or linking starts.
2. Single-host cross-OS distribution from `sansha-249` (Linux x86_64 -> Linux `x86_64`/`aarch64`/`riscv64`, Windows, macOS/iOS, Android, WASI) MUST NOT depend on pre-installed target sysroots or external host compilers:
   - **Linux glibc**: Synthesize version-exact dummy `.so` link stubs (`.symver <sym>, <name>@@GLIBC_X.Y, remove` + version map + weak `_IO_stdin_used` + `libc.so`-first link order) from compact bundled ABI metadata (`< 800 KiB` `abilists`) and cache globally.
   - **Linux musl / WASI / runtime CRT**: Compile target PAL and C-runtime units on demand via recursive cached sub-compilations (`build_crt_file` pattern) with `-ffunction-sections -fdata-sections`.
   - **Windows**: Generate `.lib` DLL import libraries on demand from bundled `.def` symbol definitions into global cache and link via `lld-link`.
   - **macOS / iOS**: Parse Apple TAPI `.tbd` v3/v4 YAML stubs for pure AOT Mach-O cross-linking (zero JIT / W^X).

### Rule ZIG-4: Cold-Start Binary Density & C-ABI / Wasm Interop Discipline (`CIO-003`, `CIO-004`)
1. Cross-compiled VURO executables MUST default to static linking wherever the target OS ABI permits (`Linux musl`, `WASI`, standalone runtimes), compile all object units with per-function/per-data sections (`-ffunction-sections`, `-fdata-sections`), and invoke embedded LLD with `--gc-sections` and `-s` (strip in Release) to hit `W1 >= 20x` cold start and `W2 <= 1/15` RSS vs V8.
2. C-ABI and Wasm Component Model interop (`CIO-004`) MUST explicitly model WASI `command` vs `reactor` entry points (`crt1-command.o` vs `crt1-reactor.o`), explicit `import_memory`/`export_memory` exclusivity under dynamic/static link modes, and target-specific `libunwind` / PIC contracts enforced by `Config::resolve()`.

---

## How to Apply

- **When this entry applies**:
  - Implementing `VuroCore`'s 32-thread parallel frontend interner and incremental invalidation store (`PLT-005`).
  - Building `VuroCore`'s parallel MLIR/LLVM driver, job queues, and Dev/Release artifact cache (`PLT-007`).
  - Implementing the `< 3k LOC` cross-OS PAL target config (`PLT-003`) and single-host `sansha-249` cross-OS release matrix (`MIG-003`).
  - Tuning dead-stripped cold-start binary packaging (`CIO-003`) and C-ABI/WASI interop (`CIO-004`).
- **Common misreadings to avoid**:
  - *Misreading*: "Store raw UTF-8 byte offsets inside 32-bit `tid`-packed string handles." **Correction**: On 32-thread builds (`tid_width = 5`), only 27 bits remain (`128 MiB` byte limit per thread); always use sequential string IDs indexing an offset array (`InternPool.zig:1786-1792`, commit `906ce2ad7cb3`).
  - *Misreading*: "Link glibc statically for portable Linux binaries." **Correction**: Cross-compiled glibc requires dynamic linking against versioned `.so` stubs (`Config.zig:271-279`); use static `musl` when zero-dependency static Linux binaries are desired.
  - *Misreading*: "Use LLD `--gc-sections` without emitting per-function/data sections." **Correction**: Section GC only strips dead code/data when object compilation enables `-ffunction-sections` and `-fdata-sections` (`musl.zig:66-67`, `Compilation.zig:92-93`).
- **How to verify compliance**:
  - `PLT-005`: Multi-thread stress test (32 threads on `sansha-249`) verifying zero lock-contention regression on `InternPool` lookups, O(1) `u32` type-handle equality, and `perf c2c` showing no false sharing across `Local`/`Shard` cache lines.
  - `PLT-003` & `MIG-003`: Matrix gate compiling & linking hello/oracle binaries from Linux x86_64 (`sansha-249`) to Linux (`x86_64`/`aarch64`/`riscv64` musl & glibc), Windows (`x86_64`), macOS/iOS (`aarch64`), Android (`aarch64`), and WASI (`wasm32`) with zero external target sysroots installed.
  - `CIO-003` & `CIO-004`: Binary audit verifying `--gc-sections` + `-s` stripped ELF/Mach-O/PE/Wasm outputs and passing `command` + `reactor` WASI invocation tests.

---

## Why Authoritative

Every rule above is grounded in primary source code and commit history at `ziglang/zig@738d2be9d6b6ef3ff3559130c05159ef53336224`:

- **Sharded Lock-Free-Read `InternPool` & Cache-Line Isolation**: `src/InternPool.zig:1-33,192-270,1043-1109,1524-1545,1605-1656,4549-4566,6870-6885,7846-7915`.
- **Sequential String Indices**: `src/InternPool.zig:1748-1792` and commit `906ce2ad7cb3960eb579ab46b79dff3b9eae1ef5`.
- **Fine-Grained Incremental Dependency Graph**: `src/InternPool.zig:34-72,405-455`.
- **Staged Work Queues, Separate Codegen Thread, Wait-Group Prelink, and `CacheMode`**: `src/Compilation.zig:119-127,957-1014,1533-1595,4973-5013,5205-5209` and commit `e17a050bc695f7d117b89adb1d258813593ca111`.
- **Deterministic `Config.resolve()` & Target ABI Rules**: `src/Compilation/Config.zig:161-495`, `src/target.zig:13-80`.
- **Zero-Sysroot Cross-Target Libs & Stub Synthesis**: `src/libs/glibc.zig:37-57,660-945` (and commit `031b0d6063107aee0feb2c41393ac8eba423c2f4`), `src/Compilation.zig:7914-7975`, `src/libs/musl.zig:65-93`, `src/libs/mingw.zig:234-305`, `src/libs/wasi_libc.zig:15-70`, `src/link/tapi.zig:16-60`.
- **Embedded LLD Section GC & Stripping**: `src/link/Lld.zig:1-73,913-955,1414-1420`.
