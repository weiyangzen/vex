# Zig `InternPool`, `Compilation`, and Cross-Target Compilation (`C-ZIG`) — Architectural Learn Note (`depth=why`)

- **Upstream Repository**: `https://github.com/ziglang/zig`
- **Pinned Commit SHA**: `738d2be9d6b6ef3ff3559130c05159ef53336224` (`2025-11-27T01:42:52Z`, final GitHub mirror `HEAD` noting Codeberg migration with complete compiler tree intact)
- **Retrieved**: `2026-12-08`
- **License**: `MIT`
- **Focus Scope**: `src/InternPool.zig`, `src/Compilation.zig`, `src/Compilation/Config.zig`, `src/target.zig`, `src/libs/{glibc,musl,mingw,wasi_libc}.zig`, `src/link.zig`, `src/link/Lld.zig`, `src/link/tapi.zig`
- **Governs VURO Items**: `M-001`, `PLT-003`, `PLT-005`, `PLT-007`, `CIO-003`, `CIO-004`, `MIG-003` (plus Wave 2 cross-OS acceptance in `M-003`)

## What

Zig's compiler architecture combines three tightly co-designed subsystems that directly inform VURO's multi-core frontend (`PLT-005`), parallel backend driver (`PLT-007`), minimal cross-OS PAL (`PLT-003`), compact binary packaging (`CIO-003`), C-ABI/Wasm interop (`CIO-004`), and single-host cross-OS release toolchain (`MIG-003`):

- **Concurrent Deduplicated `InternPool` (`src/InternPool.zig`)**: A self-contained, sharded, thread-safe database storing every canonical type, comptime value, interned string, tracked ZIR instruction, declaration (`Nav`), and incremental dependency edge (`AnalUnit`). Every interned entity receives a compact 32-bit `Index` packing the owning worker thread ID (`tid`) in its upper bits and a dense local slot index in its lower bits, enabling O(1) structural type/value equality via integer comparison and lock-free concurrent reads without global allocator or hash-table bottlenecks.
- **Staged Incremental `Compilation` Driver (`src/Compilation.zig`, `src/Compilation/Config.zig`)**: Orchestrates parsing, semantic analysis (`Zcu`/`Sema`), code generation (`Air` -> LLVM or self-hosted backends), C/CRT sub-compilations, and linking behind a pure upfront configuration resolver (`Config.resolve()`), prioritized multi-stage work queues (`work_queues`), separate codegen/link concurrency (`separateCodegenThreadOk()`), and three explicit content-addressed caching modes (`none`, `incremental`, `whole`).
- **Zero-Sysroot Cross-Target Compilation (`src/target.zig`, `src/libs/*.zig`, `src/link.zig`, `src/link/Lld.zig`, `src/link/tapi.zig`)**: Compiles and links binaries from a single host (such as VURO's `sansha-249` Linux x86_64 box) to Linux (`glibc` with arbitrary target versions, `musl`), Windows (`mingw-w64`), macOS/iOS (`MachO` + TAPI `.tbd`), Android, FreeBSD/NetBSD, and WASI without pre-installed target OS sysroots—by shipping compact ABI metadata (`glibc/abilists`), `.def` import tables, `.tbd` stub parsers, and bundled C library sources compiled on demand as globally cached sub-compilations and linked via embedded LLD or self-hosted linkers.

## How

- Deduplicate all compiler types and typed comptime values into compact `(tag: Tag, data: u32)` `Item` entries plus flat overflow `extra: List(u32)` slices so canonical `InternPool.Index` handles (`enum(u32)`) support O(1) structural equality by integer comparison — evidence: `src/InternPool.zig:1-2,4549-4566,7846-7915`
- Partition `InternPool` state across per-thread `locals: []Local` (with cache-line-separated `shared` and `mutate` structs plus a thread-owned `ArenaAllocator`) and power-of-two `shards: []Shard` (with cache-line-aligned per-shard `Mutate` recursive mutexes) — evidence: `src/InternPool.zig:18-33,1043-1109,1524-1545,6870-6885`
- Pack the owning thread ID (`tid`) into the top `tid_width` bits of 32-bit indices (`TrackedInst.Index`, `String`, `MapIndex`) using precomputed `tid_shift_30/31/32` shifts so any reader locates the owning `Local` slice in O(1) bit operations — evidence: `src/InternPool.zig:25-32,192-208,1605-1611,1640-1656,1768-1792`
- Execute lock-free acquire-load probing on `Shard.Map` before taking the per-shard mutex on miss, double-check under lock, append into the thread's own `Local` buffer, and publish via release-store (`entry.release`), relying on the per-thread arena to keep old resized hash-table buffers valid for racing readers — evidence: `src/InternPool.zig:224-270,1050-1058`
- Index interned strings via sequential 32-bit `strings` table indices that indirectly look up byte offsets in `string_bytes` instead of storing raw byte offsets directly in `String`, enlarging addressable string storage within bit-packed 32-bit handles — evidence: `src/InternPool.zig:1748-1792` and commit `906ce2ad7cb3960eb579ab46b79dff3b9eae1ef5`
- Track fine-grained incremental invalidation edges directly inside `InternPool` using 64-bit packed `AnalUnit` keys (`comptime`, `nav_val`, `nav_ty`, `type`, `func`, `memoized_state`) linked to `src_hash_deps`, `nav_val_deps`, `nav_ty_deps`, `interned_deps`, `namespace_deps`, and `namespace_name_deps` — evidence: `src/InternPool.zig:34-72,405-455`
- Order compilation jobs across prioritized `work_queues` via `Job.stage` (stage 0: `.resolve_type_fully`, `.analyze_func`, `.codegen_func`; stage 1: all others) with a compile-time assertion `stage(.resolve_type_fully) <= stage(.codegen_func)`, feeding concurrent backend execution whenever `separateCodegenThreadOk()` holds — evidence: `src/Compilation.zig:119-127,957-1014,4976-5013,5205-5209`
- Guard asynchronous prelink tasks with wait-group-style reference counting (initialized to `1`, incremented before spawn, decremented via `defer`, and released after spawning) to eliminate deadlocks when prelink jobs fail early — evidence: `src/Compilation.zig:4973-4981` and commit `e17a050bc695f7d117b89adb1d258813593ca111`
- Support three explicit `CacheMode` strategies (`none`, `incremental`, `whole`), writing `whole`-mode outputs into `<cache>/tmp/` during discovery and atomically moving them into `<cache>/o/<hash>/` once all source, linker, and embedded inputs are finalized in `Cache.Manifest` — evidence: `src/Compilation.zig:1533-1595`
- Resolve all target, ABI, backend, linker, LTO, PIC/PIE, strip, debug-format, and WASI execution-model interactions deterministically up front in `Compilation.Config.resolve()` backed by target capability predicates in `src/target.zig` — evidence: `src/Compilation/Config.zig:161-495` and `src/target.zig:13-80`
- Synthesize version-exact glibc dummy shared objects (`libc.so.6`, `libm.so.6`, `ld`, `libresolv`, and pre-2.34 split libs) from a bundled `< 800 KiB` `libc/glibc/abilists` database by emitting `.symver <sym>, <name>@@GLIBC_X.Y, remove` assembly stubs, `all.map` version scripts, and weak `_IO_stdin_used` references, then caching outputs in global cache — evidence: `src/libs/glibc.zig:37-57,660-945` and commit `031b0d6063107aee0feb2c41393ac8eba423c2f4`
- Compile target CRT/libc artifacts (`musl`, `wasi-libc`, `mingw`) on demand through recursive `Compilation.build_crt_file()` sub-compilations with section-splitting flags (`function_sections`, `data_sections`) and generate Windows DLL import `.lib` archives directly from bundled `.def` files using Aro + global cache manifests — evidence: `src/Compilation.zig:7914-7975`, `src/libs/musl.zig:65-93`, `src/libs/wasi_libc.zig:15-70`, and `src/libs/mingw.zig:234-305`
- Parse Apple TAPI `.tbd` v3/v4 YAML stubs (`TbdV3`, `TbdV4`) for Darwin cross-linking and drive embedded LLD (`elf`, `coff`, `wasm`) with dead-stripping flags (`--gc-sections`, `-s`, `--eh-frame-hdr`, and Wasm default GC sections) for minimal binary size — evidence: `src/link/tapi.zig:16-60` and `src/link/Lld.zig:1-73,913-955,1414-1420`

## Why

### Thread-Local Arenas, `tid`-Packed 32-bit Handles, and Sharded Lock-Free-Read Hash Maps in `InternPool`
- driver: Multi-core compilation scaling without global allocator lock contention, false sharing, or complex lock-free memory reclamation during hash-table resizes.
- alternatives: A single mutex-protected global interner, or lock-free epoch-based reclamation / hazard pointers for resized hash tables — worse: a global mutex serializes 32-thread frontends (blocking `W8 < 1.5s`), while epoch/hazard reclamation adds read-side barriers and runtime complexity for structures whose lifetime already matches `Compilation`.
- tradeoff: Old resized hash-table metadata buffers remain allocated in per-thread arenas until compilation teardown (or future GC), trading modest transient compiler RAM for zero read-side locks and zero GPA contention; packing `tid` steals `tid_width` bits from each 32-bit local index range.
- significance: Provides the exact concurrency blueprint for VURO's 32-thread Rust frontend (`PLT-005`) on `sansha-249` (16C/32T Ryzen 9 9950X3D2): thread-local typed arenas + power-of-two sharded intern tables with `tid`-tagged `u32` IDs maximize L3 V-Cache locality and eliminate lock contention.
- level: V (`src/InternPool.zig:18-33,224-270,1043-1073,1524-1545`)

### Sequential String Indices Over Direct Byte Offsets in `InternPool.String`
- driver: Addressable string storage exhaustion when packing both `tid` bits and a byte offset into a single 32-bit `String` handle on large multi-threaded builds (`Closes #22867`, `#25297`, `#25339`).
- alternatives: Encoding raw byte offsets into `string_bytes` directly inside `String` (or widening `String` to `u64`) — worse: raw byte offsets overflow once a thread's interned bytes exceed `2^(32 - tid_width)`, whereas widening every handle to `u64` doubles memory bandwidth across all AST/IR/intern structures.
- tradeoff: Adds one array indirection (`strings[unwrapped.index]` -> `string_bytes[...]`) when materializing a string slice.
- significance: Directly constrains VURO's `PLT-005` symbol/string interner: keep handles 32-bit for cache density on 32-thread workloads, and separate sequential `StringId` indices from the contiguous UTF-8 byte slab so large 100k+ LOC builds never overflow bit-packed IDs.
- level: V (commit `906ce2ad7cb3960eb579ab46b79dff3b9eae1ef5`, `src/InternPool.zig:1748-1792`)

### Prioritized Two-Stage `work_queues` Separating Type Resolution from Codegen Dispatch
- driver: Overlapping frontend semantic analysis with backend code generation on a separate thread (`separateCodegenThreadOk()`) while strictly enforcing that all referenced container types finish resolving before codegen or linking touches them.
- alternatives: Single FIFO work queue or serial barrier waiting for all Sema across the entire program before starting codegen — worse: a serial barrier leaves backend cores idle during frontend analysis, while an unprioritized FIFO queue can emit `codegen_func` before `resolve_type_fully` completes or starve codegen behind non-function comptime units.
- tradeoff: Requires explicit `Job` handoff states (`analyze_func` -> `codegen_func` -> `link.ZcuTask`) and a `comptime` invariant asserting `stage(.resolve_type_fully) <= stage(.codegen_func)`.
- significance: Guides VURO's `PLT-005` -> `PLT-006` -> `PLT-007` pipeline on 32 threads: stream completed module HIR units immediately to parallel `mlir-opt`/LLVM workers while frontend workers continue parsing/checking independent acyclic DAG modules (`W8`).
- level: V (`src/Compilation.zig:957-1014,4976-5013,5205-5209`)

### Explicit Tri-Modal `CacheMode` (`none`, `incremental`, `whole`) with Atomic `<cache>/tmp/` Promotion
- driver: Balancing zero-overhead direct CLI runs, whole-artifact global caching (reused across projects for `compiler_rt`/libc and release builds), and in-place binary patching for incremental dev loops without exposing half-written cache entries.
- alternatives: Caching everything through one single mechanism or writing directly into `<cache>/o/<hash>/` before inputs are discovered — worse: inputs discovered lazily during compilation (imports, `@embedFile`, linker inputs) mean the final manifest digest is unknown until compilation finishes, and direct CLI runs would pay unnecessary cache hashing overhead.
- tradeoff: `whole` mode requires directory rename/promotion from `<cache>/tmp/` to `<cache>/o/<hash>/` and filesystem lock files (`man.toOwnedLock()`), while `incremental` mode omits source hashes from the outer cache key and relies on `InternPool`'s internal `AnalUnit` dependency graph.
- significance: Directly informs `PLT-007` (Dev `-O0` vs Release `-O3/ThinLTO/PGO` caching) and `MIG-003` (global cache for reusable cross-OS runtime/CRT artifacts on `sansha-249`).
- level: V (`src/Compilation.zig:1533-1595`, `src/libs/mingw.zig:271-295`)

### Centralized Deterministic `Compilation.Config.resolve()` Gate
- driver: Preventing invalid, target-dependent flag combinations (e.g., static linking on Darwin, LTO without LLD, Wasm threads without `shared_memory` + `atomics`/`bulk_memory`, non-PIC on Android/Windows, or mismatched `use_llvm`/`use_lld`) from silently producing broken binaries deep in codegen or linking.
- alternatives: Scattering ad-hoc `if (target.os == ...)` checks across frontend, backend, and linker phases — worse: creates conflicting defaults across subsystems and hides ABI incompatibilities until link failure.
- tradeoff: Requires resolving every cross-cutting target/module flag (`any_non_single_threaded`, `any_unwind_tables`, `link_libc`, `link_mode`, `lto`, `pie`) before emitting code, making `Config` a strict global contract.
- significance: Direct template for VURO's `PLT-003` (cross-target sysroot/PAL config) and `PLT-007`/`MIG-003`: freeze one validated target matrix resolver so Linux/Windows/macOS/iOS/Android/WASI builds fail fast with actionable diagnostics before invoking MLIR/LLVM/LLD.
- level: V (`src/Compilation/Config.zig:161-495`, `src/target.zig:13-80`)

### Synthesizing Versioned glibc Stub `.so` Libraries from Bundled `< 800 KiB` `abilists`
- driver: Enabling any host OS to cross-compile dynamically linked Linux executables targeting any historical glibc version (e.g., `2.17`..latest) without downloading multi-gigabyte per-arch/per-distro sysroots.
- alternatives: Requiring users to install distro sysroots/Docker containers, or statically linking glibc — worse: sysroots break single-box reproducible cross-compilation (`MIG-003`), and glibc does not support portable static linking across kernels/NSS (`Config.zig:274`).
- tradeoff: Must maintain the compact `abilists` matrix (including library link ordering preferring `libc.so` over pre-2.34 split libs like `libpthread`/`libdl`, duplicate-version deduplication like `lgammal`, and subtle ABI markers like `_IO_stdin_used`) and synthesize dummy `.so` artifacts on first cache miss.
- significance: Proves how VURO `MIG-003` achieves single-host cross-OS Linux distribution from `sansha-249` with exact glibc compatibility or zero-dependency static musl executables without target sysroots.
- level: V (`src/libs/glibc.zig:37-57,660-945`, `src/Compilation/Config.zig:271-279`, commit `031b0d6063107aee0feb2c41393ac8eba423c2f4`)

### Recursive Cached `build_crt_file()` Sub-Compilations, Windows `.def` Import Gen, and Apple `.tbd` Stubs
- driver: Eliminating external SDK/toolchain dependencies for `musl`, `wasi-libc`, `mingw-w64`, `compiler_rt`, and Darwin frameworks while keeping compiler distribution size small and builds reproducible.
- alternatives: Shipping prebuilt static archives for every `(arch, os, abi, optimize_mode, lto)` tuple, or invoking external host `gcc`/`msvc`/`xcode` toolchains — worse: combinatorial explosion of prebuilt binaries and fragile host-dependent build environments.
- tradeoff: Cold first-time cross-builds incur a one-time sub-compilation cost per target configuration (amortized via global content-addressed cache `<global_cache>/o/<digest>/`), and per-libc quirks (such as musl's `-fomit-frame-pointer` or MinGW's `-funwind-tables` and `all_crt` flags) must be encoded explicitly.
- significance: Blueprint for VURO `PLT-003` + `MIG-003` + `CIO-004`: compile VURO's `< 3k LOC` PAL and runtime C-ABI/WASI shims on demand into a content-addressed cache per target triple, and use `.def` / `.tbd` stubs + LLD to link Windows and Apple targets directly from Linux.
- level: V (`src/Compilation.zig:7914-7975`, `src/libs/musl.zig:65-93`, `src/libs/mingw.zig:234-305`, `src/libs/wasi_libc.zig:15-70`, `src/link/tapi.zig:16-60`)

### Static-By-Default Cross-Linking and Aggressive Section GC / Stripping in Embedded LLD
- driver: Maximizing deployment portability, cold-start speed, and minimal binary/RSS footprint (`W1`, `W2`) when OS ABI contracts allow static executables.
- alternatives: Dynamic linking by default and retaining unreferenced functions/debug symbols in release binaries — worse: incurs dynamic loader (`ld.so`) startup overhead, runtime `.so` dependency drift across hosts, and bloated instruction cache / RSS pages.
- tradeoff: Targets whose stable syscall boundary is libc (Darwin `libSystem`, FreeBSD/NetBSD, cross-compiled glibc, Fuchsia) must still link dynamically (`Config.zig:271-297`), and `--gc-sections` requires compiling object files with `-ffunction-sections` and `-fdata-sections` (`musl.zig:66-67`).
- significance: Directly governs VURO `CIO-003` (cold-start binary layout & dead-strip packaging for `W1 >= 20x` and `W2 <= 1/15` RSS vs V8) and `CIO-004` (WASI `command`/`reactor` link layout with Wasm `--gc-sections` on by default).
- level: V (`src/Compilation/Config.zig:271-301`, `src/link/Lld.zig:913-942,1414-1420`, `src/libs/musl.zig:66-67`)
